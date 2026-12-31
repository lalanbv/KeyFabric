#!/usr/bin/env python3
"""宿主对外管理的 C 接口对照（KF-18，#345）。需要 Rust 1.88 与 Python 3.11，Linux 上另需 nm。

    python -B KeyFabric/Tests/ffi-control/run.py

构建 keynexus-ffi 的三种动态库并比较导出，再把带 control 的一种与 keyscout-ffi 装入本进程，只经两个
头文件中的函数配对、写入、取钥、撤销、取走记录、停止与重开。结构按头文件手写，不读取 Rust 源码。

动态库放在临时目录。Linux 使用私有的 XDG_RUNTIME_DIR。Windows 会在本用户的运行目录中短暂登记一个
合成宿主，结束时撤下。只用合成 Key，不访问网络。
"""

import contextlib
import ctypes as c
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from ctypes import byref
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WINDOWS = os.name == "nt"
NEXUS_H = ROOT / "KeyNexus/crates/keynexus-ffi/include/keynexus.h"
CONTROL_H = ROOT / "KeyNexus/crates/keynexus-ffi/include/keynexus_control.h"
SCOUT_H = ROOT / "KeyScout/crates/keyscout-ffi/include/keyscout.h"

LOWER = "keynexus-host/control,keynexus-transport/control"
BUILDS = {
    "default": ("KeyNexus", "keynexus-ffi", []),
    # 只有下层包开启同名特性。
    "lower": ("KeyNexus", "keynexus-ffi", ["-p", "keynexus-transport", "--features", LOWER]),
    "control": ("KeyNexus", "keynexus-ffi", ["--features", "control"]),
    "scout": ("KeyScout", "keyscout-ffi", []),
}

KEY = b"kf-synthetic-baseline"
LENT = b"kf-synthetic-lent"


def build(work):
    """逐个构建并复制，三种宿主库在 cargo 的目录里同名。"""
    libraries = {}
    for kind, (sdk, package, extra) in BUILDS.items():
        name = package.replace("-", "_")
        name = f"{name}.dll" if WINDOWS else f"lib{name}.so"
        done = subprocess.run(
            ["cargo", "build", "--manifest-path", str(ROOT / sdk / "Cargo.toml"), "-p", package]
            + [*extra, "--locked", "--message-format=json-render-diagnostics"],
            stdout=subprocess.PIPE,
            check=True,
            encoding="utf-8",
        )
        found = [
            path
            for message in map(json.loads, done.stdout.splitlines())
            if message["reason"] == "compiler-artifact"
            for path in message["filenames"]
            if Path(path).name == name
        ]
        assert len(found) == 1, (kind, found)
        libraries[kind] = work / f"{kind}-{name}"
        shutil.copy2(found[0], libraries[kind])
    return libraries


# ---- 导出 ----


def pe_exports(data):
    """PE 导出表中的名称。"""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe : pe + 4] == b"PE\0\0"
    sections, optional = struct.unpack_from("<H", data, pe + 6)[0], pe + 24
    assert struct.unpack_from("<H", data, optional)[0] == 0x20B, "只支持 64 位"
    table = optional + struct.unpack_from("<H", data, pe + 20)[0]

    def at(rva):
        for n in range(sections):
            size, start, raw_size, raw = struct.unpack_from("<4I", data, table + 40 * n + 8)
            if start <= rva < start + max(size, raw_size):
                return raw + rva - start
        raise ValueError(rva)

    directory = at(struct.unpack_from("<I", data, optional + 112)[0])
    count = struct.unpack_from("<I", data, directory + 24)[0]
    names = at(struct.unpack_from("<I", data, directory + 32)[0])
    starts = [at(rva) for rva in struct.unpack_from(f"<{count}I", data, names)]
    return {data[start : data.index(0, start)].decode() for start in starts}


def exports(path):
    if WINDOWS:
        return pe_exports(path.read_bytes())
    listed = subprocess.run(
        ["nm", "-D", "--defined-only", "--format=posix", str(path)],
        stdout=subprocess.PIPE,
        check=True,
        encoding="utf-8",
    )
    return {line.split()[0] for line in listed.stdout.splitlines()}


def code(header):
    return re.sub(r"/\*.*?\*/", "", header.read_text(encoding="utf-8"), flags=re.S)


def declared(header):
    return set(re.findall(r"^(?:kf_status_t|uint32_t|void) (kf_\w+)\(", code(header), re.M))


def check_exports(libraries):
    local, control = declared(NEXUS_H), declared(CONTROL_H)
    assert (len(local), len(control)) == (25, 33) and not local & control
    assert exports(libraries["default"]) == local
    assert exports(libraries["lower"]) == local, "下层特性改变了默认库的导出"
    assert exports(libraries["control"]) == local | control
    assert exports(libraries["scout"]) == declared(SCOUT_H)


# ---- 头文件中的结构 ----

u8, u32, u64 = c.c_uint8, c.c_uint32, c.c_uint64
id16 = u8 * 16


class View(c.Structure):
    _fields_ = [("ptr", c.c_char_p), ("len", c.c_size_t)]


class Buffer(c.Structure):
    _fields_ = [("ptr", c.c_void_p), ("capacity", c.c_size_t), ("len", c.c_size_t)]


class Text64(c.Structure):
    _fields_ = [("len", u8), ("bytes", u8 * 64)]


class Text256(c.Structure):
    _fields_ = [("len", c.c_uint16), ("bytes", u8 * 256)]


class Sized(c.Structure):
    _fields_ = [("size", u32), ("version", u32)]

    def __init__(self, **members):
        super().__init__(c.sizeof(self), 1)
        for name, value in members.items():
            setattr(self, name, value)


class LocalSetting(Sized):
    _fields_ = [("operations", u32), ("reserved", u32), ("binding_id", id16), ("base_url", View)]
    _fields_ += [("provider_id", Text64), ("endpoint_id", Text64), ("label", Text64)]
    _fields_ += [("reserved_tail", u8 * 5)]


class ModelSpec(c.Structure):
    _fields_ = [("operations", u32), ("enabled", u8), ("reserved", u8)]
    _fields_ += [("provider_model_id", Text256), ("label", Text64), ("reserved_tail", u8 * 3)]


class LocalSlot(Sized):
    _fields_ = [("rev", u64), ("policy_rev", u64), ("credential_rev", u64)]
    _fields_ += [("last_admitted_credential_rev", u64), ("change_seq", u64), ("state", u32)]
    _fields_ += [("external_writes_allowed", u8), ("reserved", u8 * 3), ("slot_id", id16)]
    _fields_ += [("binding_id", id16), ("profile_id", Text64), ("provider_id", Text64)]
    _fields_ += [("endpoint_id", Text64), ("reserved_tail", u8 * 5)]


class Evidence(Sized):
    _fields_ = [("tls_boundary", u32), ("tls_chain_verified", u8), ("followed_redirect", u8)]
    _fields_ += [("reused_from_pool", u8), ("peer_ip_len", u8), ("peer_ip", id16)]
    _fields_ += [("pool_policy_epoch", u64), ("current_policy_epoch", u64)]
    _fields_ += [("dialed_base_url", View), ("tls_server_name", View), ("proxy_authority", View)]


class Policy(Sized):
    _fields_ = [("tls_boundary", u32), ("allow", u8 * 4), ("approved_proxy_authority", View)]


CLOCK = c.CFUNCTYPE(u32, c.c_void_p, c.POINTER(u64), c.POINTER(u64))


class ControlOptions(Sized):
    _fields_ = [("clock_sample", CLOCK), ("clock_context", c.c_void_p), ("label", Text64)]
    _fields_ += [("reserved_tail", u8 * 7)]


class ControlInfo(Sized):
    _fields_ = [("state", u32), ("connections", u32), ("clock_failed", u8), ("published", u8)]
    _fields_ += [("reserved", u8 * 6), ("instance_id", id16), ("epoch", id16)]


class GrantRequest(Sized):
    _fields_ = [("capabilities", u32), ("has_owner", u8), ("has_binding", u8)]
    _fields_ += [("reserved", u8 * 2), ("ttl_ms", u64), ("owner_id", id16), ("auth_scheme", u32)]
    _fields_ += [("tls_boundary", u32), ("audience", View), ("scope", View), ("dialect", Text64)]
    _fields_ += [("api_version", Text64), ("reserved_tail", u8 * 6)]


class ConfirmationInfo(Sized):
    _fields_ = [("ttl_ms", u64), ("observed_rev", u64), ("deadline_ms", u64)]
    _fields_ += [("capabilities", u32), ("approved", u8), ("reserved", u8 * 3)]
    _fields_ += [("instance_id", id16), ("epoch", id16), ("slot_id", id16), ("offer_id", id16)]
    _fields_ += [("client_leaf_sha256", u8 * 32), ("profile_id", Text64), ("reserved_tail", u8 * 7)]


class Grant(c.Structure):
    _fields_ = [("remaining_ms", u64), ("capabilities", u32), ("holds_lease", u8)]
    _fields_ += [("pending_key_read", u8), ("reserved", u8 * 2), ("grant_id", id16)]
    _fields_ += [("client_leaf_sha256", u8 * 32)]


class AuditEvent(c.Structure):
    _fields_ = [("rev", u64), ("credential_rev", u64), ("elapsed_us", u64), ("action", u32)]
    _fields_ += [("outcome", u32), ("has_instance", u8), ("has_slot", u8), ("has_grant", u8)]
    _fields_ += [("reserved", u8 * 5), ("instance_id", id16), ("slot_id", id16), ("grant_id", id16)]


class KeyRead(c.Structure):
    _fields_ = [("recorded_at_ms", u64), ("policy_rev", u64), ("credential_rev", u64)]
    _fields_ += [("slot_id", id16), ("grant_id", id16), ("client_leaf_sha256", u8 * 32)]
    _fields_ += [("profile_id", Text64), ("reserved_tail", u8 * 7)]


class Setting(c.Structure):
    _fields_ = [("setting_rev", u64), ("dispatch_rev", u64), ("operations", u32)]
    _fields_ += [("use_kind", u32), ("model_count", u32), ("has_owner", u8), ("has_slot", u8)]
    _fields_ += [("disabled", u8), ("reserved", u8), ("setting_id", id16), ("scope_slot_id", id16)]
    _fields_ += [("slot_id", id16), ("binding_id", id16), ("owner_id", id16), ("grant_id", id16)]
    _fields_ += [("label", Text64), ("reserved_tail", u8 * 7)]


class SettingModel(c.Structure):
    _fields_ = [("operations", u32), ("enabled", u8), ("reserved", u8 * 3), ("id", id16)]
    _fields_ += [("provider_model_id", Text256), ("label", Text64), ("reserved_tail", u8)]


class OnboardingRow(c.Structure):
    _fields_ = [("new_setting", c.POINTER(LocalSetting)), ("models", c.POINTER(ModelSpec))]
    _fields_ += [("model_count", c.c_size_t), ("request", c.POINTER(GrantRequest)), ("offer", View)]
    _fields_ += [("access", u32), ("profile_id", Text64), ("reserved_tail", u8 * 3)]


class OnboardingResult(Sized):
    _fields_ = [("status", u32), ("reserved", u32), ("rev", u64), ("setting_id", id16)]
    _fields_ += [("slot_id", id16), ("grant_id", id16)]


class TrustedTarget(c.Structure):
    _fields_ = [("instance_id", id16), ("epoch", id16), ("slot_id", id16), ("profile_id", Text64)]


class Candidate(c.Structure):
    _fields_ = [("instance_id", id16), ("epoch", id16), ("label", Text64), ("has_label", u8)]


class SessionInfo(Sized):
    _fields_ = [("capabilities", u32), ("has_binding", u8), ("has_setting", u8)]
    _fields_ += [("reserved", u8 * 2), ("instance_id", id16), ("epoch", id16), ("slot_id", id16)]
    _fields_ += [("grant_id", id16), ("binding_id", id16), ("setting_id", id16)]
    _fields_ += [("profile_id", Text64), ("reserved_tail", u8 * 3)]


class SlotSnapshot(Sized):
    _fields_ = [("rev", u64), ("policy_rev", u64), ("credential_rev", u64)]
    _fields_ += [("last_admitted_credential_rev", u64), ("state", u32), ("capabilities", u32)]
    _fields_ += [("lease", u32), ("lease_remaining_ms", u32), ("present", u32)]
    _fields_ += [("external_writes_allowed", u8), ("reserved", u8 * 3), ("lease_id", id16)]
    _fields_ += [("instance_id", id16), ("epoch", id16), ("slot_id", id16), ("profile_id", Text64)]
    _fields_ += [("application_id", Text64), ("provider_id", Text64), ("endpoint_id", Text64)]
    _fields_ += [("display_name", Text64), ("application_version", Text64)]
    _fields_ += [("sdk_version", Text64), ("slot_label", Text64)]


class WriteReport(Sized):
    _fields_ = [("kind", u32), ("outcome", u32), ("host_error", u32), ("reserved", u32)]
    _fields_ += [("seq", u64), ("rev", u64), ("lease_id", id16), ("setting_id", id16)]
    _fields_ += [("model_entry_id", id16)]


LAYOUTS = {
    "kf_bytes_view_t": View,
    "kf_reveal_buffer_t": Buffer,
    "kf_auth_buffer_t": Buffer,
    "kf_text64_t": Text64,
    "kf_text256_t": Text256,
    "kf_local_setting_t": LocalSetting,
    "kf_model_spec_t": ModelSpec,
    "kf_local_slot_t": LocalSlot,
    "kf_connection_evidence_t": Evidence,
    "kf_control_options_t": ControlOptions,
    "kf_control_info_t": ControlInfo,
    "kf_grant_request_t": GrantRequest,
    "kf_confirmation_info_t": ConfirmationInfo,
    "kf_grant_t": Grant,
    "kf_audit_event_t": AuditEvent,
    "kf_key_read_t": KeyRead,
    "kf_setting_t": Setting,
    "kf_setting_model_t": SettingModel,
    "kf_onboarding_row_t": OnboardingRow,
    "kf_onboarding_result_t": OnboardingResult,
    "kf_trusted_target_t": TrustedTarget,
    "kf_candidate_t": Candidate,
    "kf_session_info_t": SessionInfo,
    "kf_slot_snapshot_t": SlotSnapshot,
    "kf_write_report_t": WriteReport,
}


# 与 Scout 一侧的同名成员区分，读取时更短。
MODEL_ID = "kf_setting_model_t", "model_entry_id"


def check_layouts():
    seen = set()
    for header in (NEXUS_H, CONTROL_H, SCOUT_H):
        text = code(header)
        for name, size in re.findall(r"sizeof\((\w+)\) == (\d+)", text):
            if name in LAYOUTS:
                seen.add(name)
                assert c.sizeof(LAYOUTS[name]) == int(size), name
        for name, member, offset in re.findall(r"offsetof\((\w+), (\w+)\) == (\d+)", text):
            if name in LAYOUTS:
                member = "id" if (name, member) == MODEL_ID else member
                assert getattr(LAYOUTS[name], member).offset == int(offset), (name, member)
    assert seen == set(LAYOUTS)


def constants():
    """头文件中的枚举常量，两个 SDK 共有的必须同值。"""
    found = {}
    for header in (NEXUS_H, CONTROL_H, SCOUT_H):
        for name, value in re.findall(r"\b(KF_\w+) = (\d+)", code(header)):
            assert found.setdefault(name, int(value)) == int(value), name
    return found


K = constants()
OK = K["KF_OK"]
STATUS = {
    K[name]: name
    for name in re.findall(r"\b(KF_\w+) = \d+", code(NEXUS_H).split("enum {")[1].split("}")[0])
}


def text(value):
    value = value.encode()
    return Text64(len(value), (u8 * 64)(*value))


def read(value):
    return bytes(value.bytes[: value.len]).decode()


def view(value):
    return View(value, len(value))


def endpoint(info):
    """该实例的命名管道或 socket 是否存在。"""
    sockets = os.environ.get("XDG_RUNTIME_DIR", "") + "/keyfabric/sock"
    names = os.listdir("\\\\.\\pipe\\" if WINDOWS else sockets)
    return any(bytes(info.instance_id).hex() in name for name in names)


def expect(status, wanted="KF_OK"):
    status = STATUS.get(status, status)
    assert status == wanted, f"应得 {wanted}，实得 {status}"


class Library:
    """按库句柄取函数。调用期间不持有解释器锁。"""

    def __init__(self, path):
        self.loaded = c.CDLL(str(path))

    def __getattr__(self, name):
        function = getattr(self.loaded, name)
        function.restype = u32
        return function


def material(function, *first):
    buffer, length = c.create_string_buffer(K["KF_MAX_MATERIAL_BYTES"]), c.c_size_t()
    expect(function(*first, buffer, c.c_size_t(len(buffer)), byref(length)))
    return buffer.raw[: length.value]


# ---- 宿主 ----


class Host:
    """一个设置，已自设 Key 并选中。"""

    PROFILE, URL, NAME = "main", b"https://a.example.invalid/v1", b"a.example.invalid"

    def __init__(self, library):
        self.lib, self.nexus, self.admin = library, c.c_void_p(), c.c_void_p()
        self.slot_id, setting_id, model_id = id16(), id16(), id16()
        profile, rev, builder = text(self.PROFILE), u64(), c.c_void_p()
        expect(library.kf_nexus_builder_create(byref(text("ffi-control")), byref(builder)))
        expect(library.kf_nexus_builder_add_profile(builder, byref(profile), byref(text("Main"))))
        self.setting_id, self.selections = setting_id, 1
        self.endpoint = setting = LocalSetting(
            operations=K["KF_OP_OPENAI_RESPONSES"],
            binding_id=id16(*[1] * 16),
            base_url=view(self.URL),
            provider_id=text("openai"),
            endpoint_id=text("primary"),
            label=text("Synthetic"),
        )
        model = ModelSpec(operations=K["KF_OP_OPENAI_RESPONSES"], enabled=1, label=text("Model"))
        model.provider_model_id = Text256(4, (u8 * 256)(*b"fast"))
        expect(
            library.kf_nexus_builder_add_setting(
                builder,
                byref(profile),
                byref(setting),
                byref(model),
                c.c_size_t(1),
                byref(setting_id),
                byref(self.slot_id),
                byref(model_id),
            )
        )
        expect(library.kf_nexus_start(builder, byref(self.nexus)))
        expect(library.kf_nexus_builder_release(byref(builder)))
        expect(library.kf_local_admin_open(self.nexus, byref(self.slot_id), byref(self.admin)))
        expect(library.kf_local_set_key(self.admin, u64(0), view(KEY), byref(rev)))
        expect(
            library.kf_nexus_select(
                self.nexus,
                byref(profile),
                u64(0),
                byref(setting_id),
                byref(model_id),
                u32(K["KF_OP_OPENAI_RESPONSES"]),
                byref(rev),
            )
        )

    def slot(self):
        slot = LocalSlot()
        expect(self.lib.kf_local_slot_snapshot(self.admin, byref(slot)))
        return slot

    def settings(self):
        items, count = (Setting * 16)(), c.c_size_t()
        profile = byref(text(self.PROFILE))
        room = c.c_size_t(len(items))
        expect(self.lib.kf_nexus_list_settings(self.nexus, profile, items, room, byref(count)))
        return {bytes(item.setting_id): item for item in items[: count.value]}

    def models(self, setting_id):
        items, count = (SettingModel * 4)(), c.c_size_t()
        target = byref(text(self.PROFILE)), byref(setting_id)
        function = self.lib.kf_nexus_list_setting_models
        expect(function(self.nexus, *target, items, c.c_size_t(4), byref(count)))
        return items[: count.value]

    def select(self, setting_id, model_id):
        """用户改选，返回状态。"""
        status = self.lib.kf_nexus_select(
            self.nexus,
            byref(text(self.PROFILE)),
            u64(self.selections),
            byref(setting_id),
            byref(model_id),
            u32(K["KF_OP_OPENAI_RESPONSES"]),
            byref(u64()),
        )
        self.selections += status == OK
        return STATUS[status]

    def allow_use(self, setting_id, grant=None):
        """可信页面：批准该设置使用本 slot 的 Key。"""
        status = self.lib.kf_nexus_approve_use(
            self.nexus,
            byref(text(self.PROFILE)),
            byref(setting_id),
            byref(self.slot_id),
            byref(self.endpoint),
            grant and byref(grant),
            byref(u64()),
        )
        return STATUS[status]

    def key(self):
        """一次本地请求取得的 Key，没有时为 None。"""
        status, key = self.request()
        if status == "KF_NOT_FOUND":
            return None
        expect(K[status])
        return key

    def request(self):
        """按当前选择准备并准入一次请求，返回状态与 Key。"""
        lib, attempt = self.lib, c.c_void_p()
        profile = byref(text(self.PROFILE))
        status = lib.kf_attempt_prepare(self.nexus, profile, byref(attempt))
        if status != OK:
            return STATUS[status], b""
        seen = Evidence(tls_boundary=K["KF_TLS_DIRECT"], tls_chain_verified=1, peer_ip_len=4)
        seen.peer_ip = id16(93, 184, 216, 34)
        seen.dialed_base_url, seen.tls_server_name = view(self.URL), view(self.NAME)
        policy = Policy(tls_boundary=K["KF_TLS_DIRECT"])
        memory, revision = c.create_string_buffer(K["KF_MAX_KEY_BYTES"]), u64()
        buffer = Buffer(c.addressof(memory), len(memory), 0)
        status = lib.kf_attempt_admit_auth(
            attempt, byref(seen), byref(policy), byref(buffer), byref(revision)
        )
        key = memory.raw[: buffer.len]
        lib.kf_auth_buffer_clear(byref(buffer))
        expect(lib.kf_attempt_finish(byref(attempt)))
        return STATUS[status], key

    def local(self, name, *arguments):
        """以当前 rev 调用一个本地管理函数。"""
        rev = u64()
        expect(getattr(self.lib, name)(self.admin, u64(self.slot().rev), *arguments, byref(rev)))
        assert self.slot().rev == rev.value

    def share(self, *access):
        self.local("kf_local_set_access", u32(sum(K[f"KF_ACCESS_{name}"] for name in access)))

    def grants(self):
        items, count = (Grant * K["KF_MAX_SLOT_GRANTS"])(), c.c_size_t()
        expect(self.lib.kf_local_list_grants(self.admin, items, c.c_size_t(8), byref(count)))
        return items[: count.value]

    def revoke(self, grant):
        expect(self.lib.kf_local_remove_grant(self.admin, byref(grant), None))

    def records(self):
        """取走全部审计事件。本测试不应丢失任何一条。"""
        items, count, lost = (AuditEvent * K["KF_MAX_AUDIT_EVENTS"])(), c.c_size_t(), u64()
        room = c.c_size_t(len(items))
        expect(
            self.lib.kf_nexus_drain_audit(self.nexus, items, room, byref(count), byref(lost))
        )
        assert not lost.value
        return items[: count.value]

    @contextlib.contextmanager
    def change(self):
        """其间的变更应唤醒已在等待的线程。"""
        handle, seen = c.c_void_p(), []
        expect(self.lib.kf_subscription_open(self.nexus, byref(handle)))

        def wait():
            seen.append(self.lib.kf_subscription_wait(handle, u32(10_000), byref(u64())))

        expect(self.lib.kf_subscription_wait(handle, u32(0), byref(u64())), "KF_TIMED_OUT")
        thread = threading.Thread(target=wait, daemon=True)
        thread.start()
        yield
        thread.join(20)
        assert seen == [OK], seen
        expect(self.lib.kf_subscription_release(byref(handle)))

    def close(self):
        expect(self.lib.kf_nexus_stop(self.nexus, u32(10_000)))
        expect(self.lib.kf_local_admin_release(byref(self.admin)))
        expect(self.lib.kf_nexus_destroy(byref(self.nexus)))
        assert not self.nexus


class Control:
    """一个控制期，由两个线程接待。时钟只供测试：本进程运行期间不会休眠。"""

    THREADS = 2

    def __init__(self, host):
        self.host, self.lib, self.handle = host, host.lib, c.c_void_p()
        self.released = False
        self.late = 0

        def sample(_, earliest, latest):
            self.late += self.released
            now = time.monotonic_ns() // 1_000_000
            earliest[0], latest[0] = now, now + 1
            return OK

        # 库只保存函数地址，对象由这里留住。
        self.clock = CLOCK(sample)
        options = ControlOptions(clock_sample=self.clock, label=text("Synthetic host"))
        expect(self.lib.kf_control_open(host.nexus, byref(options), byref(self.handle)))
        self.ends, self.last = [], []
        self.threads = [threading.Thread(target=self.serve, daemon=True) for _ in range(self.THREADS)]
        for thread in self.threads:
            thread.start()

    def serve(self):
        while True:
            end = u32()
            status = self.lib.kf_control_serve(self.handle, u32(500), byref(end))
            if status == OK:
                self.ends.append(STATUS[end.value])
            elif status != K["KF_TIMED_OUT"]:
                self.last.append(STATUS[status])
                return

    def info(self):
        info = ControlInfo()
        expect(self.lib.kf_control_info(self.handle, byref(info)))
        return info

    def until(self, what, done):
        end = time.monotonic() + 20
        while not done():
            assert time.monotonic() < end, (what, self.ends)
            time.sleep(0.005)

    def request(self, *capabilities, owner=True):
        wanted = sum(K[f"KF_GRANT_{name}"] for name in capabilities)
        request = GrantRequest(capabilities=wanted, has_owner=owner, has_binding=1)
        request.ttl_ms, request.owner_id = 600_000, id16(*[3 * owner] * 16)
        request.auth_scheme, request.tls_boundary = K["KF_AUTH_BEARER"], K["KF_TLS_DIRECT"]
        request.audience, request.dialect = view(b"api.example.invalid"), text("openai")
        return request

    def onboard(self, offers):
        """可信页面：为每份提议新建一条设置，逐行返回结果与两份材料。"""
        lib, batch = self.lib, c.c_void_p()
        request = self.request("INSPECT", "WRITE", "PREVIEW_CONFIG", "EDIT_OWN_SETTINGS")
        model = ModelSpec(operations=K["KF_OP_OPENAI_RESPONSES"], enabled=1, label=text("Model"))
        model.provider_model_id = Text256(4, (u8 * 256)(*b"fast"))
        access = "PAIR", "INSPECT", "WRITE_KEY", "PREVIEW_CONFIG", "WRITE_CONFIG"
        settings = [LocalSetting.from_buffer_copy(self.host.endpoint) for _ in offers]
        rows = (OnboardingRow * len(offers))()
        for nth, (row, setting, offer) in enumerate(zip(rows, settings, offers)):
            setting.binding_id, setting.label = id16(*[0x20 + nth] * 16), text(f"New {nth}")
            row.new_setting, row.request = c.pointer(setting), c.pointer(request)
            row.models, row.model_count = c.pointer(model), 1
            row.offer, row.profile_id = view(offer), text(Host.PROFILE)
            row.access = sum(K[f"KF_ACCESS_{name}"] for name in access)
        count = c.c_size_t(len(offers))
        expect(lib.kf_onboarding_run(self.handle, rows, count, byref(batch)))
        results = []
        for nth in map(c.c_size_t, range(len(offers))):
            result, papers = OnboardingResult(), None
            expect(lib.kf_onboarding_result(batch, nth, byref(result)))
            if result.status == OK:
                papers = [
                    material(lib.kf_onboarding_material, batch, nth, u32(K[kind]))
                    for kind in ("KF_MATERIAL_APPROVAL", "KF_MATERIAL_BINDING")
                ]
            results.append((STATUS[result.status], result, papers))
        expect(lib.kf_onboarding_release(byref(batch)))
        return results

    def approve(self, offer, *capabilities, owner=True):
        """可信页面：导入、核对所示内容、批准，返回授权标识与两份材料。"""
        lib, confirmation = self.lib, c.c_void_p()
        request = self.request(*capabilities, owner=owner)
        wanted = request.capabilities
        arguments = byref(text(Host.PROFILE)), byref(self.host.slot_id), view(offer)
        status = lib.kf_confirmation_open(
            self.handle, *arguments, byref(request), byref(confirmation)
        )
        if status != OK:
            assert not confirmation
            return STATUS[status], None, None
        shown, before = ConfirmationInfo(), len(self.host.grants())
        expect(lib.kf_confirmation_info(confirmation, byref(shown)))
        assert (shown.capabilities, shown.approved, shown.ttl_ms) == (wanted, 0, 600_000)
        assert bytes(shown.slot_id) == bytes(self.host.slot_id)
        assert bytes(shown.epoch) == bytes(self.info().epoch)
        grant, rev = id16(), u64()
        status = lib.kf_confirmation_approve(confirmation, byref(grant), byref(rev))
        if status == OK:
            assert len(self.host.grants()) == before + 1
            kinds = "KF_MATERIAL_APPROVAL", "KF_MATERIAL_BINDING"
            papers = [
                material(lib.kf_confirmation_material, confirmation, u32(K[kind]))
                for kind in kinds
            ]
        else:
            papers = None
        expect(lib.kf_confirmation_release(byref(confirmation)))
        return STATUS[status], grant, papers

    def approve_read(self, grant):
        slot, read_id = self.host.slot(), id16()
        expect(
            self.lib.kf_control_approve_key_read(
                self.handle,
                byref(text(Host.PROFILE)),
                byref(self.host.slot_id),
                byref(grant),
                u64(slot.policy_rev),
                u64(slot.credential_rev),
                byref(read_id),
            )
        )
        return read_id, slot.credential_rev

    def key_reads(self, room=None):
        """取走取钥记录，最多 room 条。"""
        room = K["KF_MAX_KEY_READS"] if room is None else room
        items, count = (KeyRead * room)(), c.c_size_t()
        function = self.lib.kf_control_drain_key_reads
        expect(function(self.handle, items, c.c_size_t(room), byref(count)))
        return items[: count.value]

    def stop(self, timeout_ms=10_000):
        return self.lib.kf_control_stop(self.handle, u32(timeout_ms))

    def close(self):
        expect(self.stop())
        for thread in self.threads:
            thread.join(20)
            assert not thread.is_alive()
        assert self.last == ["KF_STOPPED"] * self.THREADS, self.last
        expect(self.lib.kf_control_release(byref(self.handle)))
        self.released = True


# ---- 控制器 ----


class Controller:
    def __init__(self, library):
        self.lib, self.scout = library, c.c_void_p()
        expect(library.kf_scout_create(None, byref(self.scout)))

    def finds(self, instance):
        items, count = (Candidate * K["KF_MAX_CANDIDATES"])(), c.c_size_t()
        room = c.c_size_t(len(items))
        expect(self.lib.kf_scout_discover(self.scout, items, room, byref(count), byref(u8())))
        own = [item for item in items[: count.value] if bytes(item.instance_id) == bytes(instance)]
        assert all(read(item.label) == "Synthetic host" for item in own)
        return bool(own)

    def offer(self, locator, slot_id):
        target, pairing = TrustedTarget(profile_id=text(Host.PROFILE)), c.c_void_p()
        target.slot_id = slot_id
        ids = byref(target, 0), byref(target, TrustedTarget.epoch.offset)
        expect(self.lib.kf_directed_target_decode(view(locator), *ids))
        expect(self.lib.kf_pairing_begin(self.scout, byref(target), byref(pairing)))
        return pairing, material(self.lib.kf_pairing_offer, pairing)

    def offer_new(self, info):
        """slot 尚不存在时的提议。"""
        pairing, ids = c.c_void_p(), (byref(info.instance_id), byref(info.epoch))
        expect(self.lib.kf_pairing_begin_new_slot(self.scout, *ids, byref(pairing)))
        return pairing, material(self.lib.kf_pairing_offer, pairing)

    def complete_new(self, pairing, info, slot_id, papers):
        """slot_id 由可信页面另外告知，不从批准中读取。"""
        target = TrustedTarget(info.instance_id, info.epoch, slot_id, text(Host.PROFILE))
        (approval, binding), session = map(view, papers), c.c_void_p()
        status = self.lib.kf_pairing_complete_new_slot(
            pairing, byref(target), approval, byref(binding), byref(session)
        )
        return STATUS[status], Session(self.lib, session) if session else None

    def complete(self, pairing, papers):
        """用两份材料换得会话。没有材料时只放弃提议。"""
        session = c.c_void_p()
        if papers:
            approval, binding = map(view, papers)
            expect(
                self.lib.kf_pairing_complete(pairing, approval, byref(binding), byref(session))
            )
        expect(self.lib.kf_pairing_release(byref(pairing)))
        return Session(self.lib, session) if papers else None

    def pair(self, control, *capabilities, owner=True):
        locator = material(control.lib.kf_control_target, control.handle)
        pairing, offer = self.offer(locator, control.host.slot_id)
        status, grant, papers = control.approve(offer, *capabilities, owner=owner)
        return status, grant, self.complete(pairing, papers)

    def close(self):
        expect(self.lib.kf_scout_stop(self.scout, u32(10_000)))
        expect(self.lib.kf_scout_destroy(byref(self.scout)))


class Session:
    def __init__(self, library, handle):
        self.lib, self.handle = library, handle

    def slot(self):
        slot = SlotSnapshot()
        status = self.lib.kf_scout_get_slot(self.handle, byref(slot))
        return STATUS[status], slot

    def lend(self, rev, key):
        report = WriteReport()
        mode, ttl = u32(K["KF_ACQUIRE_UNLEASED"]), u32(60_000)
        status = self.lib.kf_scout_acquire(
            self.handle, u64(rev), mode, ttl, view(key), byref(report)
        )
        return STATUS[status], report

    def draft(self, rev):
        report = WriteReport()
        status = self.lib.kf_scout_create_setting(
            self.handle, u64(rev), view(b"Draft"), byref(report)
        )
        return STATUS[status], report

    def add_model(self, rev, setting, name, operation="KF_OP_OPENAI_RESPONSES"):
        report = WriteReport()
        expect(
            self.lib.kf_scout_add_model(
                self.handle,
                u64(rev),
                byref(setting.setting_id),
                u64(setting.setting_rev),
                view(name),
                view(b"Model"),
                u32(K[operation]),
                byref(report),
            )
        )
        return report.model_entry_id

    def read(self, read_id, credential_rev):
        approval = c.c_void_p()
        arguments = byref(read_id), u64(credential_rev), u32(5_000)
        expect(self.lib.kf_key_read_approval_create(*arguments, byref(approval)))
        memory = c.create_string_buffer(K["KF_MAX_KEY_BYTES"])
        buffer = Buffer(c.addressof(memory), len(memory), 0)
        status = self.lib.kf_scout_get_key_into(self.handle, approval, byref(buffer))
        key = memory.raw[: buffer.len]
        self.lib.kf_reveal_buffer_clear(byref(buffer))
        expect(self.lib.kf_key_read_approval_release(byref(approval)))
        return STATUS[status], key

    def close(self):
        expect(self.lib.kf_target_session_release(byref(self.handle)))


ALL = "INSPECT", "WRITE", "RENEW", "GET_KEY"
GONE = "KF_FORBIDDEN", "KF_UNAVAILABLE", "KF_NOT_VERIFIED", "KF_NOT_FOUND"


def local_only(path):
    """没有 control 的库仍能完整服务本地请求，也查不到管理函数。"""
    library = Library(path)
    expect(library.kf_nexus_abi_version())
    for name in declared(CONTROL_H):
        assert not hasattr(library.loaded, name), name
    host = Host(library)
    assert host.key() == KEY
    host.close()


def recorded(host, control, session, grant):
    """每次取钥留下一条记录。没有取走的记录占满名额后不再交付 Key，取走即恢复。"""
    (first,) = control.key_reads()
    slot = host.slot()
    assert (first.policy_rev, first.credential_rev) == (slot.policy_rev, slot.credential_rev)
    assert (bytes(first.grant_id), bytes(first.slot_id)) == (bytes(grant), bytes(host.slot_id))
    assert bytes(first.client_leaf_sha256) == bytes(host.grants()[0].client_leaf_sha256)
    assert read(first.profile_id) == Host.PROFILE and first.recorded_at_ms
    assert not control.key_reads()

    events = host.records()
    assert all(event.has_slot and event.outcome == OK for event in events)
    assert events[0].action == K["KF_AUDIT_SET_KEY"]
    assert events[-1].action == K["KF_AUDIT_KEY_READ"] and events[-1].has_grant
    assert bytes(events[-1].grant_id) == bytes(grant)
    assert [event.has_grant for event in events].count(1) == 1, "只有取钥出自控制器"

    room = K["KF_MAX_KEY_READS"]
    for _ in range(room):
        assert session.read(*control.approve_read(grant)) == ("KF_OK", LENT)
    approved = control.approve_read(grant)
    assert session.read(*approved) == ("KF_BUSY", b"")
    # 被拒的读取没有用掉批准。
    assert host.grants()[0].pending_key_read
    assert len(control.key_reads(1)) == 1
    assert session.read(*approved) == ("KF_OK", LENT)
    assert len(control.key_reads()) == room


def drafted(host, session, grant, setting_id):
    """控制器起草的设置，经宿主批准后才能用于请求。"""
    owned = host.settings()[bytes(host.setting_id)]
    assert not owned.has_owner and owned.use_kind == K["KF_USE_LOCAL"]
    draft = host.settings()[bytes(setting_id)]
    assert (read(draft.label), draft.has_owner) == ("Draft", 1)
    assert bytes(draft.owner_id) == bytes([3] * 16)
    assert (draft.use_kind, draft.has_slot, draft.operations) == (K["KF_USE_NONE"], 0, 0)
    assert bytes(draft.scope_slot_id) == bytes(host.slot_id) and not host.models(setting_id)
    fast = session.add_model(host.slot().rev, draft, b"fast")
    (model,) = host.models(setting_id)
    assert bytes(model.id) == bytes(fast) and model.enabled
    assert bytes(model.provider_model_id.bytes[: model.provider_model_id.len]) == b"fast"
    assert host.select(setting_id, fast) == "KF_FORBIDDEN" and host.key() == KEY

    # 批准之后由用户改选。控制器仍可增加模型，但不能超出该地址的操作。
    assert host.allow_use(setting_id) == "KF_OK"
    assert host.key() == KEY and host.select(setting_id, fast) == "KF_OK"
    now = host.settings()[bytes(setting_id)]
    assert (now.use_kind, now.operations) == (K["KF_USE_LOCAL"], K["KF_OP_OPENAI_RESPONSES"])
    session.add_model(host.slot().rev, now, b"slow")
    assert len(host.models(setting_id)) == 2 and host.key() == KEY

    # 依赖授权的批准随该授权结束，设置和选择都还在。
    assert host.allow_use(setting_id, grant) == "KF_OK"
    now = host.settings()[bytes(setting_id)]
    assert now.use_kind == K["KF_USE_GRANT"] and bytes(now.grant_id) == bytes(grant)
    assert host.key() == KEY
    host.revoke(grant)
    assert host.request() == ("KF_FORBIDDEN", b"")
    assert host.allow_use(setting_id, grant) == "KF_FORBIDDEN"
    assert host.allow_use(setting_id) == "KF_OK" and host.key() == KEY
    address = byref(text(Host.PROFILE)), byref(setting_id)
    expect(host.lib.kf_nexus_revoke_use(host.nexus, *address))
    assert host.request() == ("KF_FORBIDDEN", b"")
    expect(host.lib.kf_nexus_delete_setting(host.nexus, *address))
    assert set(host.settings()) == {bytes(host.setting_id)}


def onboarded(host, control, controller):
    """一次新增两条设置，第三行重复使用第一份提议，只有它失败。"""
    info, before = control.info(), set(host.settings())
    first, second = controller.offer_new(info), controller.offer_new(info)
    rows = control.onboard([first[1], second[1], first[1]])
    assert [row[0] for row in rows] == ["KF_OK", "KF_OK", "KF_FORBIDDEN"]
    made = [row[1] for row in rows[:2]]
    assert set(host.settings()) == before | {bytes(result.setting_id) for result in made}
    # 告知的 slot 与批准不符时不导入，提议仍可使用。
    status, nothing = controller.complete_new(first[0], info, made[1].slot_id, rows[0][2])
    assert (status, nothing) == ("KF_FORBIDDEN", None)

    for (pairing, _), (_, result, papers), key in zip((first, second), rows, (LENT, KEY[::-1])):
        status, session = controller.complete_new(pairing, info, result.slot_id, papers)
        expect(K[status])
        expect(controller.lib.kf_pairing_release(byref(pairing)))
        seen = SessionInfo()
        expect(controller.lib.kf_target_session_info(session.handle, byref(seen)))
        assert seen.has_setting and bytes(seen.setting_id) == bytes(result.setting_id)
        assert bytes(seen.slot_id) == bytes(result.slot_id)
        status, slot = session.slot()
        assert (status, slot.rev) == ("KF_OK", result.rev)
        # 新 slot 没有 Key，写入须由宿主另行开启。
        assert session.lend(slot.rev, key)[0] == "KF_UNAVAILABLE"
        admin, rev = c.c_void_p(), u64()
        expect(host.lib.kf_local_admin_open(host.nexus, byref(result.slot_id), byref(admin)))
        expect(host.lib.kf_local_allow_external(admin, u64(slot.rev), byref(rev)))
        status, report = session.lend(rev.value, key)
        assert (status, report.outcome) == ("KF_OK", K["KF_OUTCOME_ACQUIRED"])
        expect(host.lib.kf_local_admin_release(byref(admin)))
        # 用户改选之后才使用这条设置和它自己的 Key。
        (model,) = host.models(result.setting_id)
        assert host.request()[1] != key
        assert host.select(result.setting_id, model.id) == "KF_OK" and host.key() == key
        session.add_model(report.rev, host.settings()[bytes(result.setting_id)], b"slow")
        assert len(host.models(result.setting_id)) == 2 and host.key() == key
        session.close()


def managed(nexus, scout):
    host, controller = Host(nexus), Controller(scout)
    control = Control(host)
    first = control.info()

    # 私有 slot 不登记，也不接受配对。
    assert endpoint(first) and not first.published and not controller.finds(first.instance_id)
    status, _, nothing = controller.pair(control, "INSPECT")
    assert (status, nothing) == ("KF_FORBIDDEN", None) and not host.grants()

    # 开放可发现之后才登记，关闭时撤下。
    host.share("PUBLIC", "PAIR", "INSPECT", "WRITE_KEY", "GET_KEY", "DISCOVER")
    assert control.info().published and controller.finds(first.instance_id)
    host.share("PUBLIC", "PAIR", "INSPECT", "WRITE_KEY", "GET_KEY")
    assert not control.info().published and not controller.finds(first.instance_id)
    host.share("PUBLIC", "PAIR", "INSPECT", "WRITE_KEY", "GET_KEY", "DISCOVER")

    # 配对，两侧看到同一授权。
    status, grant, session = controller.pair(control, *ALL)
    expect(K[status])
    info = SessionInfo()
    expect(scout.kf_target_session_info(session.handle, byref(info)))
    assert bytes(info.grant_id) == bytes(grant) and info.has_binding
    assert info.capabilities == host.grants()[0].capabilities
    audience = material(
        scout.kf_target_session_binding_text, session.handle, u32(K["KF_BINDING_AUDIENCE"])
    )
    assert audience == b"api.example.invalid"

    # 写入另有开关。借来的 Key 随即用于本地请求。
    status, slot = session.slot()
    assert status == "KF_OK" and slot.rev == host.slot().rev
    status, report = session.lend(slot.rev, LENT)
    assert (status, report.host_error) == ("KF_UNAVAILABLE", K["KF_HOST_UNAVAILABLE"])
    host.local("kf_local_allow_external")
    with host.change():
        status, report = session.lend(host.slot().rev, LENT)
    assert (status, report.outcome) == ("KF_OK", K["KF_OUTCOME_ACQUIRED"])
    assert report.rev == host.slot().rev and host.key() == LENT
    assert host.grants()[0].holds_lease and control.info().connections == 1

    # 每次取钥单独批准，只交付一次。
    approved = control.approve_read(grant)
    assert host.grants()[0].pending_key_read
    assert session.read(*approved) == ("KF_OK", LENT)
    assert session.read(*approved)[1] == b""
    assert not host.grants()[0].pending_key_read
    recorded(host, control, session, grant)

    # 撤销只影响这一个授权。已有的连接逐次拒绝，由控制器离开时结束。
    status, _, other = controller.pair(control, "INSPECT")
    expect(K[status])
    assert other.slot()[0] == "KF_OK"
    host.revoke(grant)
    assert host.key() != LENT
    assert session.slot()[0] in GONE and session.slot()[0] in GONE
    assert other.slot()[0] == "KF_OK"
    session.close()
    control.until("连接没有结束", lambda: control.ends == ["KF_OK"])

    # 连接之前就已撤销的身份，握手都不能完成。
    status, grant, session = controller.pair(control, "INSPECT")
    expect(K[status])
    host.revoke(grant)
    assert session.slot()[0] in GONE
    control.until("没有拒绝被撤销的身份", lambda: control.ends[1:] == ["KF_NOT_VERIFIED"])
    session.close()

    # 连接占用时停止：先超时，保留所有权，再等到结束。本地请求不受影响。
    host.lib.kf_local_set_key(host.admin, u64(host.slot().rev), view(KEY), byref(u64()))
    assert control.info().connections == 1
    expect(control.stop(0), "KF_BUSY")
    same = c.c_void_p(control.handle.value)
    expect(nexus.kf_control_release(byref(same)), "KF_BUSY")
    assert host.key() == KEY
    expect(control.stop())
    assert not endpoint(first), "端点应在停止时关闭，不等句柄释放"
    control.close()
    assert not controller.finds(first.instance_id) and not host.grants()
    assert other.slot()[0] in GONE and host.key() == KEY

    # 重开是另一个实例。旧提议、旧会话都不能沿用。
    again = Control(host)
    second = again.info()
    assert bytes(second.instance_id) != bytes(first.instance_id)
    assert controller.finds(second.instance_id)
    locator = material(nexus.kf_control_target, again.handle)
    pairing, offer = controller.offer(locator, host.slot_id)
    again.close()
    third = Control(host)
    assert third.approve(offer, "INSPECT")[0] == "KF_FORBIDDEN"
    controller.complete(pairing, None)
    assert other.slot()[0] in GONE
    other.close()
    status, _, session = controller.pair(third, "INSPECT")
    expect(K[status])
    assert session.slot()[0] == "KF_OK"
    session.close()

    # 只有带归属标识的授权能起草设置。
    host.share("PAIR", "INSPECT", "PREVIEW_CONFIG", "WRITE_CONFIG")
    for owner, wanted in [
        (True, ("KF_OK", "KF_OUTCOME_SETTING_CREATED")),
        (False, ("KF_FORBIDDEN", "KF_OUTCOME_NONE")),
    ]:
        edit = "INSPECT", "PREVIEW_CONFIG", "EDIT_OWN_SETTINGS"
        status, grant, session = controller.pair(third, *edit, owner=owner)
        expect(K[status])
        status, report = session.draft(host.slot().rev)
        assert (status, report.outcome) == (wanted[0], K[wanted[1]])
        if owner:
            drafted(host, session, grant, report.setting_id)
            session.close()

    onboarded(host, third, controller)

    # 停止宿主时控制期一并结束，控制句柄释放之后才能销毁。
    expect(nexus.kf_nexus_stop(host.nexus, u32(10_000)))
    same = c.c_void_p(host.nexus.value)
    expect(nexus.kf_nexus_destroy(byref(same)), "KF_BUSY")
    assert not controller.finds(third.info().instance_id)
    third.close()
    session.close()
    controller.close()
    host.close()
    assert [control.late, again.late, third.late] == [0] * 3, "释放之后仍调用了时钟"


@contextlib.contextmanager
def run_directory(work):
    """Linux：私有的运行目录，结束时不得留下端点或登记。"""
    if WINDOWS:
        yield
        return
    run = work / "run"
    run.mkdir(mode=0o700)
    os.environ["XDG_RUNTIME_DIR"] = str(run)
    yield
    left = [path for path in run.rglob("*") if not path.is_dir()]
    assert not left, left


def main():
    # 托管 Windows 的默认编码写不出中文。
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    if not (WINDOWS or sys.platform == "linux"):
        sys.exit("只支持 Windows x64 与 Linux x64")
    check_layouts()
    # Windows 不能删除已装载的动态库，留给系统清理临时目录会失败，所以在子进程里装载。
    if len(sys.argv) == 2:
        work = Path(sys.argv[1])
        libraries = {path.name.split("-")[0]: path for path in work.iterdir() if path.is_file()}
        try:
            with run_directory(work):
                local_only(libraries["default"])
                local_only(libraries["lower"])
                managed(Library(libraries["control"]), Library(libraries["scout"]))
        except BaseException:
            # 中途失败时监听线程还在库里，正常退出会与它们相争。
            traceback.print_exc()
            sys.stderr.flush()
            os._exit(1)
        return
    with tempfile.TemporaryDirectory(prefix="kfctl-") as name:
        work = Path(name)
        check_exports(build(work))
        print("导出：默认 25，仅下层开启 25，control 58")
        command = [sys.executable, "-B", __file__, name]
        done = subprocess.run(command, timeout=60)
        if done.returncode:
            sys.exit(done.returncode)
        print("两个动态库经 C 函数配对、写入、取钥、撤销、记录、停止与重开：通过")


if __name__ == "__main__":
    main()
