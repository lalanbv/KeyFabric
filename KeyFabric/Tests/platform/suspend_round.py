"""KF-06：Windows 睡眠（S3）与休眠（S4）一轮实机取样。

挂起前后各用网络时间应答夹住一次本机时钟读数，得到参照经过量的区间，再与候选时钟
QueryInterruptTimePrecise 的经过量相减。只用标准库，不读取凭证，不改动 SDK。

    python -B suspend_round.py check               查看环境与参照，不挂起
    python -B suspend_round.py run --mode control  走完整流程但不挂起，作对照
    python -B suspend_round.py run --mode s4       休眠一轮
    python -B suspend_round.py run --mode s3       睡眠一轮
    python -B suspend_round.py report <记录>...    由原始记录重新计算
    python -B suspend_round.py restore-away-mode   意外中断后恢复离开模式设置

判定口径见 README.md「重复取样」。输出的是单轮观测区间，不是平台误差界。
"""

import argparse
import contextlib
import json
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from itertools import chain
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROUNDS = HERE / "suspend-rounds"
FORMAT = "kf06-suspend-round-1"
SERVERS = ("ntp.aliyun.com", "time.windows.com", "ntp.tencent.com")

SECOND = 10_000_000  # 时钟统一以 100 ns 为单位
# 精度是有符号单字节的二进制指数，最大为 127。两个 16.16 定点项之和不足 2**17 秒。
DECLARED_ERROR_LIMIT = (1 << 128) * SECOND
NTP_TO_FILETIME = 299 * 365 * 86400 + 72 * 86400  # 1601-01-01 至 1900-01-01 的秒数
BRACKETS = 4  # 每个参照在每个窗口内夹取的次数
NTP_TIMEOUT = 1.5
NETWORK_WAIT = 90.0
SETTLE_WAIT = 15.0  # 首个参照恢复后，再等其余参照的时间
RESUME_WAIT = 60.0
MIN_SUSPEND = 5 * SECOND
TARGET_STATE = {"s3": 4, "s4": 5}
MODE_NAME = {"s3": "S3 睡眠", "s4": "S4 休眠", "control": "不挂起对照"}

POWER_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager\Power"
AWAY_VALUE = "AwayModeEnabled"


class RoundError(Exception):
    """可以直接显示给操作者的失败原因。"""


# ---------------- 参照：NTP 报文 ----------------


def parse_reply(data: bytes, cookie: bytes) -> dict:
    """核对一份 NTP 应答，返回以 100 ns 计的服务器收、发时间与自报误差。"""
    if len(data) < 48:
        raise ValueError("应答不足 48 字节")
    leap, mode = data[0] >> 6, data[0] & 7
    stratum, precision = data[1], struct.unpack("!b", data[3:4])[0]
    if mode != 4:
        raise ValueError(f"应答模式为 {mode}")
    if data[24:32] != cookie:
        raise ValueError("应答与请求不对应")
    if leap == 3 or not 1 <= stratum <= 15:
        raise ValueError(f"服务器未同步（leap={leap}，stratum={stratum}）")
    delay, dispersion = struct.unpack("!iI", data[4:12])
    received, sent = (ntp_to_filetime(data[i : i + 8]) for i in (32, 40))
    if not received or not sent or sent < received:
        raise ValueError("服务器时间戳无效")
    # 根时延的一半加根离散度是服务器自报的误差，再计入它的时钟精度。向上取整。
    root = (abs(delay) / 2 + dispersion) / 65536 + 2.0**precision
    return {
        "server_received": received,
        "server_sent": sent,
        "declared_error": int(root * SECOND) + 1,
        "stratum": stratum,
        "refid": data[12:16].hex(),
    }


def ntp_to_filetime(raw: bytes) -> int:
    """64 位 NTP 时间戳换算为 FILETIME。最高位为 0 的属于 2036 年之后的纪元。"""
    seconds, fraction = struct.unpack("!II", raw)
    if seconds == 0 and fraction == 0:
        return 0
    if seconds < 1 << 31:
        seconds += 1 << 32
    return (seconds + NTP_TO_FILETIME) * SECOND + (fraction * SECOND >> 32)


def query(address: str, clock) -> dict:
    """一次收发。请求只带随机标记，不带本机时间。"""
    cookie = secrets.token_bytes(8)
    packet = bytes([0x23]) + bytes(39) + cookie
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(NTP_TIMEOUT)
        sock.connect((address, 123))
        before = clock()
        sock.send(packet)
        data = sock.recv(512)
        after = clock()
    reply = parse_reply(data, cookie)
    return {"local_sent": before, "local_received": after, **reply}


# ---------------- 计算 ----------------


def bracket(before: dict, candidate: int, after: dict) -> dict:
    """前一次应答发出之后、后一次请求到达之前读取了候选时钟，由此界定当时的参照时间。

    只依赖先后次序，不假设网络往返对称，也不假设本机时钟的快慢。
    """
    if not before["local_received"] <= candidate <= after["local_sent"]:
        raise ValueError("候选读数不在两次应答之间")
    low, high = before["server_sent"], after["server_received"]
    if high < low:
        raise ValueError("参照时间倒退")
    return {
        "candidate": candidate,
        "low": low,
        "high": high,
        "low_with_error": low - before["declared_error"],
        "high_with_error": high + after["declared_error"],
    }


def tightest(brackets: list[dict]) -> dict:
    return min(brackets, key=lambda b: b["high_with_error"] - b["low_with_error"])


def error_interval(first: dict, last: dict, suffix: str = "_with_error") -> dict:
    """参照经过量 [L1-U0, U1-L0]，候选误差 [C-(U1-L0), C-(L1-U0)]。负值表示候选少计。"""
    elapsed = last["candidate"] - first["candidate"]
    shortest = last["low" + suffix] - first["high" + suffix]
    longest = last["high" + suffix] - first["low" + suffix]
    return {
        "candidate": elapsed,
        "reference": [shortest, longest],
        "error": [elapsed - longest, elapsed - shortest],
    }


def gained_bias(first: dict, last: dict) -> list[int]:
    """两份样本之间 interrupt − unbiased 的增加量区间。

    两个时钟不能同时读取，所以每份样本在 interrupt 前后各读一次 unbiased，以此界定差值。
    """

    def bias(sample: dict) -> tuple[int, int]:
        interrupt = sample["interrupt_precise"]
        return interrupt - sample["unbiased_end"], interrupt - sample["unbiased_precise"]

    (low0, high0), (low1, high1) = bias(first), bias(last)
    return [low1 - high0, high1 - low0]


def evaluate(record: dict) -> dict:
    """由原始记录得出区间与有效性，不使用记录里没有的内容。"""
    mode, problems = record["mode"], []
    if "suspend_error" in record:
        problems.append(f"挂起请求失败：{record['suspend_error']}")
    if "watch_error" in record:
        problems.append(f"连续取样失败：{record['watch_error']}")
    results = {}
    for name in record["servers"]:
        sources = [
            record.get(side, {}).get("references", {}).get(name, {})
            for side in ("before", "after")
        ]
        if any(
            q["local_received"] < q["local_sent"]
            for source in sources for q in source.get("queries", []) if "error" not in q
        ):
            problems.append(f"{name} 的本地收发时钟倒退")
        sides = [source.get("brackets", []) for source in sources]
        if not all(sides):
            continue
        first, last = (tightest(side) for side in sides)
        # 保留能从原始读数算出的真值，包括少计与负数。跨窗口倒退另作明确诊断。
        if last["candidate"] < first["candidate"]:
            problems.append(f"{name} 的候选时钟倒退")
        if last["high"] < first["low"]:
            problems.append(f"{name} 的参照时钟倒退")
        results[name] = {
            **error_interval(first, last),
            "without_declared_error": error_interval(first, last, "")["error"],
        }
    if not results:
        problems.append("没有一个参照在挂起前后都取得应答")
    elif max(r["error"][0] for r in results.values()) > min(
        r["error"][1] for r in results.values()
    ):
        problems.append("各参照的误差区间互不相交")

    if "after" not in record:
        problems.append("没有挂起后的记录")
        return {"results": results, "problems": problems, "gained_bias": None}

    first, last = record["before"]["sample"], record["after"]["sample"]
    # 主线程的两份样本包围连续读数。只核对参与偏置计算的单调时钟，墙钟可能经过校时。
    unbiased = interrupt = 0
    for sample in chain((first,), record.get("watch", []), (last,)):
        if (not unbiased <= sample["unbiased_precise"] <= sample["unbiased_end"]
                or interrupt > sample["interrupt_precise"]):
            problems.append("本机偏置取样时钟倒退")
            break
        unbiased, interrupt = sample["unbiased_end"], sample["interrupt_precise"]
    gained = gained_bias(first, last)
    events = record["after"].get("events")
    if events is None:
        problems.append("没有读到系统日志")
        events = []
    # 事件编号只在各自的提供程序内有意义。不能把另一来源的同号事件当成挂起。
    transitions = [e for e in events if e["id"] == 42 and e.get("source") == "Kernel-Power"]
    sleeps = [e.get("TargetState") for e in transitions]
    if any(e["id"] == 59 for e in events):
        problems.append("系统进入了离开模式（Kernel-Power 59）")
    if any(e["id"] in (12, 13) for e in events):
        problems.append("期间有关机或启动记录")
    if mode == "control":
        if sleeps or gained[1] >= SECOND // 10:
            problems.append("对照期间发生了挂起")
    else:
        if sleeps != [str(TARGET_STATE[mode])]:
            problems.append(f"系统日志的挂起记录为 {sleeps or '无'}，不是一次 {MODE_NAME[mode]}")
        elif transitions[0].get("EffectiveState", sleeps[0]) != sleeps[0]:
            problems.append("系统日志的实际状态与目标状态不一致")
        if gained[0] < MIN_SUSPEND:
            problems.append("interrupt − unbiased 的增加不足 5 秒")
    return {"results": results, "problems": problems, "gained_bias": gained}


def first_after_resume(samples: list[dict]) -> dict | None:
    """连续取样里墙钟首次跳过 1 秒以上的位置，以及那份样本是否已显示偏置增加。

    跳变按墙钟判断，不按偏置判断，否则“第一份样本就有信号”会自证。
    """
    for before, after in zip(samples, samples[1:]):
        if after["wall"] - before["wall"] > SECOND:
            gained = gained_bias(before, after)
            return {
                "gap": after["wall"] - before["wall"],
                "gained_bias": gained,
                "signalled": gained[0] >= SECOND,
            }
    return None


# ---------------- 报告 ----------------


def seconds(value: int, signed: bool = False) -> str:
    return f"{value / SECOND:{'+' if signed else ''}.4f}"


def span(values: list[int], signed: bool = False) -> str:
    return "[" + ", ".join(seconds(v, signed) for v in values) + "]"


def report(record: dict, name: str) -> str:
    result = evaluate(record)
    environment = record["environment"]
    lines = [
        f"## {MODE_NAME[record['mode']]} · 第 {record['round']}/{record['planned']} 轮 · {name}",
        "",
        f"- 环境：Windows {environment['build']}，HypervisorPresent={environment['hypervisor']}；"
        f"BIOS {environment['bios']}；{environment['power']}；时间服务 {environment['time_service']}",
        f"- 源码：`{environment['source']}`，Python {environment['python']}",
        f"- 判定：{'可用于比较' if not result['problems'] else '无效：' + '；'.join(result['problems'])}",
    ]
    if result["results"]:
        lines += [
            "",
            "| 参照 | 参照经过量 (s) | 候选经过量 (s) | 候选误差 (s，负值为少计) | 不计服务器自报误差 (s) | 往返时延 前 / 后 (ms) |",
            "|---|---|---|---|---|---|",
        ]
    for server, value in result["results"].items():
        delays = " / ".join(
            delay_range(record[side]["references"][server]["queries"])
            for side in ("before", "after")
        )
        lines.append(
            f"| `{server}` | {span(value['reference'])} | {seconds(value['candidate'])} "
            f"| {span(value['error'], True)} | {span(value['without_declared_error'], True)} | {delays} |"
        )
    if "after" in record:
        first, last = record["before"]["sample"], record["after"]["sample"]
        deltas = {k: last[k] - first[k] for k in ("wall", "interrupt_precise", "tick64", "qpc")}
        lines += [
            "",
            "- 前后两份本机样本的经过量："
            + "，".join(f"{k} {seconds(v)} s" for k, v in deltas.items()),
            f"- interrupt − unbiased 增加 {span(result['gained_bias'], True)} s",
        ]
        resumed = first_after_resume(record.get("watch", []))
        if resumed:
            lines.append(
                f"- 恢复后的第一份连续样本：墙钟跳过 {seconds(resumed['gap'])} s，"
                f"偏置{'已' if resumed['signalled'] else '**未**'}增加（{span(resumed['gained_bias'], True)} s）。"
                "这只是取样程序的观察，不是宿主的首个决定"
            )
        for event in record["after"].get("events") or []:
            fields = " ".join(f"{k}={v}" for k, v in event.items() if k not in ("id", "source", "time"))
            lines.append(f"- 日志 {event['source']} {event['id']} {event['time']} {fields}".rstrip())
    lines += ["", "单轮观测区间，不是平台误差界；服务器自报误差未经独立核实。"]
    return "\n".join(lines)


def delay_range(queries: list[dict]) -> str:
    """往返时延扣除服务器处理时间。"""
    values = [
        (q["local_received"] - q["local_sent"] - (q["server_sent"] - q["server_received"])) / 10_000
        for q in queries
        if "error" not in q
    ]
    return f"{min(values):.1f}–{max(values):.1f}" if values else "无"


# ---------------- Windows ----------------


class Windows:
    """本机时钟、挂起请求与环境读取。其他平台不实例化。"""

    def __init__(self):
        import ctypes
        import winreg

        self.ctypes, self.winreg = ctypes, winreg
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel.GetTickCount64.restype = ctypes.c_uint64
        self.kernel.GetCurrentProcess.restype = ctypes.c_void_p
        realtime = ctypes.WinDLL("api-ms-win-core-realtime-l1-1-1.dll")
        self.interrupt = realtime.QueryInterruptTimePrecise
        self.unbiased = realtime.QueryUnbiasedInterruptTimePrecise
        for function in (self.interrupt, self.unbiased):
            function.restype = None
        frequency = ctypes.c_int64()
        self.kernel.QueryPerformanceFrequency(ctypes.byref(frequency))
        self.frequency = frequency.value

    def _read(self, function) -> int:
        value = self.ctypes.c_uint64()
        function(self.ctypes.byref(value))
        return value.value

    def candidate(self) -> int:
        return self._read(self.interrupt)

    def sample(self) -> dict:
        # 字典按书写次序求值，这个次序就是读取次序。
        return {
            "unbiased_precise": self._read(self.unbiased),
            "interrupt_precise": self._read(self.interrupt),
            "unbiased_end": self._read(self.unbiased),
            "wall": self._read(self.kernel.GetSystemTimePreciseAsFileTime),
            "tick64": self.kernel.GetTickCount64() * 10_000,
            "qpc": self._read(self.kernel.QueryPerformanceCounter) * SECOND // self.frequency,
        }

    def is_admin(self) -> bool:
        return bool(self.ctypes.windll.shell32.IsUserAnAdmin())

    def enable_shutdown_privilege(self) -> None:
        """挂起请求需要 SeShutdownPrivilege，普通用户持有但默认未启用。"""
        c = self.ctypes

        class Privileges(c.Structure):
            _pack_ = 4
            _fields_ = [("count", c.c_uint32), ("luid", c.c_int64), ("attributes", c.c_uint32)]

        advapi = c.WinDLL("advapi32", use_last_error=True)
        advapi.OpenProcessToken.argtypes = [c.c_void_p, c.c_uint32, c.POINTER(c.c_void_p)]
        advapi.AdjustTokenPrivileges.argtypes = [
            c.c_void_p, c.c_int, c.c_void_p, c.c_uint32, c.c_void_p, c.c_void_p,
        ]
        self.kernel.CloseHandle.argtypes = [c.c_void_p]
        token, luid = c.c_void_p(), c.c_int64()
        if not advapi.OpenProcessToken(self.kernel.GetCurrentProcess(), 0x28, c.byref(token)):
            raise RoundError(f"无法打开进程令牌：{c.get_last_error()}")
        try:
            if not advapi.LookupPrivilegeValueW(None, "SeShutdownPrivilege", c.byref(luid)):
                raise RoundError(f"无法查找关机权限：{c.get_last_error()}")
            wanted = Privileges(1, luid.value, 2)
            done = advapi.AdjustTokenPrivileges(token, 0, c.byref(wanted), 0, None, None)
            # 未持有该权限时函数仍返回成功，错误码为 1300。
            if not done or c.get_last_error():
                raise RoundError(f"无法启用关机权限：{c.get_last_error()}")
        finally:
            self.kernel.CloseHandle(token)

    def suspend(self, mode: str) -> None:
        """请求挂起，恢复后才返回。不强制，也不禁用唤醒事件。"""
        powrprof = self.ctypes.WinDLL("powrprof", use_last_error=True)
        powrprof.SetSuspendState.argtypes = [self.ctypes.c_ubyte] * 3
        powrprof.SetSuspendState.restype = self.ctypes.c_ubyte
        if not powrprof.SetSuspendState(mode == "s4", 0, 0):
            raise RoundError(f"系统拒绝了挂起请求：{self.ctypes.get_last_error()}")

    def registry(self, path: str, name: str):
        try:
            with self.winreg.OpenKey(self.winreg.HKEY_LOCAL_MACHINE, path) as key:
                return self.winreg.QueryValueEx(key, name)[0]
        except FileNotFoundError:
            return None

    def away_mode(self) -> int | None:
        return self.registry(POWER_KEY, AWAY_VALUE)

    def set_away_mode(self, value: int | None) -> None:
        w = self.winreg
        with w.OpenKey(w.HKEY_LOCAL_MACHINE, POWER_KEY, 0, w.KEY_SET_VALUE) as key:
            if value is None:
                with contextlib.suppress(FileNotFoundError):
                    w.DeleteValue(key, AWAY_VALUE)
            else:
                w.SetValueEx(key, AWAY_VALUE, 0, w.REG_DWORD, value)
        if self.away_mode() != value:
            raise RoundError("离开模式的设置回读不一致")

    def environment(self) -> dict:
        class Power(self.ctypes.Structure):
            _fields_ = [(n, self.ctypes.c_ubyte) for n in ("ac", "flag", "percent", "saver")] + [
                (n, self.ctypes.c_uint32) for n in ("life", "full")
            ]

        power = Power()
        self.kernel.GetSystemPowerStatus(self.ctypes.byref(power))
        version = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        service = run_text(["sc", "query", "w32time"])
        state = re.search(r"STATE\s*:\s*\d+\s+(\w+)", service)
        return {
            "build": f"{self.registry(version, 'CurrentBuild')}.{self.registry(version, 'UBR')}",
            "bios": self.registry(r"HARDWARE\DESCRIPTION\System\BIOS", "BIOSVersion"),
            "hypervisor": run_text(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                 "(Get-CimInstance Win32_ComputerSystem).HypervisorPresent"]
            ).strip(),
            "power": {0: "电池供电", 1: "交流供电"}.get(power.ac, "供电未知"),
            "time_service": state.group(1) if state else "未知",
            "away_mode": self.away_mode(),
            "source": source_id(),
            "python": sys.version.split()[0],
        }

    def events(self, since: str) -> list[dict] | None:
        """读取起点之后的电源、启动与改时记录。读不到返回 None，与“没有记录”区分。"""
        script = """
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$since = [DateTimeOffset]::Parse('%s').LocalDateTime
$names = 'Microsoft-Windows-Kernel-Power','Microsoft-Windows-Kernel-General','Microsoft-Windows-Power-Troubleshooter'
$found = @()
try { $found = @(Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName=$names; Id=1,12,13,42,59,107; StartTime=$since}) }
catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
$rows = foreach ($e in ($found | Sort-Object RecordId)) {
    $row = [ordered]@{ id = $e.Id; source = $e.ProviderName -replace '^Microsoft-Windows-'; time = $e.TimeCreated.ToUniversalTime().ToString('o') }
    foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) {
        if ($d.Name -in 'TargetState','EffectiveState','Reason','SleepTime','WakeTime','OldTime','NewTime','TimeDeltaInMs') { $row[$d.Name] = $d.'#text' }
    }
    [pscustomobject]$row
}
ConvertTo-Json -Compress -InputObject @($rows)
""" % since
        try:
            text = run_text(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script])
            return json.loads(text.lstrip("\ufeff"))
        except (subprocess.SubprocessError, ValueError) as error:
            print(f"读取系统日志失败：{type(error).__name__}")
            return None


def run_text(command: list[str]) -> str:
    result = subprocess.run(
        command, capture_output=True, encoding="utf-8", errors="replace", timeout=60, check=True
    )
    return result.stdout


def source_id() -> str:
    """当前提交；工作区有改动时注明，避免把结果记到别的源码上。"""
    try:
        head = run_text(["git", "-C", str(HERE), "rev-parse", "HEAD"]).strip()
        dirty = run_text(["git", "-C", str(HERE), "status", "--porcelain", "--", str(HERE)])
    except (OSError, subprocess.SubprocessError):
        return "未知"
    return head + ("（有未提交的改动）" if dirty.strip() else "")


# ---------------- 一轮取样 ----------------


def resolve(servers) -> dict:
    """挂起前解析一次，前后使用同一地址，免得换成另一台服务器。"""
    found = {}
    for name in servers:
        try:
            found[name] = socket.getaddrinfo(name, 123, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
        except OSError:
            print(f"  {name}：无法解析")
    return found


def collect(address: str, clock, count: int = BRACKETS) -> dict:
    """连续收发，相邻两次有效应答之间读一次候选时钟。失败的查询原样保留。"""
    queries, brackets, previous, candidate = [], [], None, None
    for _ in range(count + 1):
        try:
            current = query(address, clock)
        except (OSError, ValueError) as error:
            queries.append({"error": f"{type(error).__name__}: {error}"})
            previous = None
            continue
        queries.append(current)
        if previous is not None:
            try:
                brackets.append(bracket(previous, candidate, current))
            except ValueError as error:
                current["bracket_error"] = str(error)
        previous, candidate = current, clock()
    return {"address": address, "queries": queries, "brackets": brackets}


def references(addresses: dict, clock) -> dict:
    """各参照同时取样，使窗口尽量短。"""
    if not addresses:
        return {}
    # 普通网络错误已由 collect 逐次记录。工作线程本身若异常，等所有任务结束并拒绝部分结果。
    with ThreadPoolExecutor(max_workers=len(addresses)) as pool:
        tasks = {name: pool.submit(collect, address, clock) for name, address in addresses.items()}
        results = {}
        for name, task in tasks.items():
            try:
                results[name] = task.result()
            except Exception as error:
                raise RoundError(f"参照 {name} 取样失败：{type(error).__name__}") from error
        return results


def references_after_resume(addresses: dict, clock) -> tuple[dict, list[dict]]:
    """等网络恢复。已取得的参照不再重取，只补还没有应答的；失败的尝试一并返回。"""
    kept, attempts, settled = {}, [], None
    deadline = time.monotonic() + NETWORK_WAIT
    while True:
        pending = {name: a for name, a in addresses.items() if name not in kept}
        collected = references(pending, clock)
        kept |= {name: value for name, value in collected.items() if value["brackets"]}
        now = time.monotonic()
        if kept and settled is None:
            settled = now + SETTLE_WAIT
        if len(kept) == len(addresses) or now > min(deadline, settled or deadline):
            return {**collected, **kept}, attempts
        attempts.append({n: v for n, v in collected.items() if n not in kept})
        time.sleep(2)


def describe(collected: dict) -> int:
    usable = 0
    for name, value in collected.items():
        if value["brackets"]:
            usable += 1
            best = tightest(value["brackets"])
            width = (best["high_with_error"] - best["low_with_error"]) / 10_000
            print(f"  {name}：往返 {delay_range(value['queries'])} ms，区间宽 {width:.1f} ms")
        else:
            print(f"  {name}：没有取得可用的应答")
    return usable


class Watcher(threading.Thread):
    """每毫秒左右取一份样本。保留挂起前最后一份与恢复后的若干份。"""

    KEEP = 50

    def __init__(self, sample):
        """<summary>在调用线程读到挂起前的样本后才能请求挂起，不能假定新线程先获调度。</summary>"""
        super().__init__()
        self.take, self.kept, self.stopping = sample, [], threading.Event()
        self.initial = sample()
        self.error: str | None = None

    def run(self) -> None:
        """<summary>结束信号唤醒后仍读最后一次，覆盖线程首次运行时已恢复的情况。</summary>"""
        previous = self.initial
        try:
            while True:
                stopping = self.stopping.wait(0.001)
                current = self.take()
                if not self.kept and current["wall"] - previous["wall"] > SECOND:
                    self.kept.append(previous)
                if self.kept:
                    self.kept.append(current)
                if stopping or len(self.kept) >= self.KEEP + 1:
                    return
                previous = current
        except Exception as error:
            # 不把线程异常丢到标准错误后继续给出有效结论。保留已读样本，交由主线程落盘。
            self.error = type(error).__name__

    def finish(self) -> list[dict]:
        """<summary>等最后一次本机读钟结束，确保返回的样本不会在序列化过程中再被改写。</summary>"""
        self.stopping.set()
        # 启动本身也可能失败。不能在未启动的线程上调用 join 而掩盖最初的异常。
        if self.ident is not None:
            self.join()
        return self.kept


def wait_for_resume(windows, before: dict) -> None:
    """挂起请求可能在真正挂起之前就返回。看到偏置增加才算恢复，否则等满时限按未挂起记录。"""
    deadline = time.monotonic() + RESUME_WAIT
    while gained_bias(before, windows.sample())[0] < MIN_SUSPEND:
        if time.monotonic() > deadline:
            print("没有检测到挂起。")
            return
        time.sleep(0.1)
    time.sleep(1)


def save(path: Path, record: dict) -> None:
    """先写临时文件再替换，中途断电不会留下半份记录。"""
    temporary = path.with_suffix(".tmp")
    with open(temporary, "w", encoding="utf-8", newline="\n") as file:
        json.dump(record, file, ensure_ascii=False, indent=1)
        file.flush()
        os.fsync(file.fileno())
    os.replace(temporary, path)


def round_number(directory: Path, mode: str) -> int:
    """无效的轮次也计数，不能靠重跑覆盖。"""
    return 1 + len(list(directory.glob(f"*-{mode}.json")))


def start_record(directory: Path, record: dict) -> Path:
    """<summary>独占预留序号后再写入首份样本，避免并发启动或时钟回拨覆盖旧轮次。</summary>"""
    while True:
        path = directory / f"round-{record['round']:06d}-{record['mode']}.json"
        # 占号与正式记录分离。进程若在首次写盘前退出，后续取样跳过仍被预留的编号。
        pending = path.with_suffix(".pending")
        try:
            pending.touch(exist_ok=False)
        except FileExistsError:
            record["round"] += 1
            continue
        try:
            # 在预留成功后复查已发布的轮次，防止另一轮刚刚完成写入并释放预留。
            if not path.exists():
                # 只有预留成功的本轮能用该路径和对应的临时文件，后续阶段仍原子替换。
                save(path, record)
                return path
        finally:
            pending.unlink()
        record["round"] += 1


def checked_away_value(value: object) -> int:
    """<summary>只备份和恢复已启用的无符号双字值，拒绝布尔值、空值和越界数据。</summary>"""
    if type(value) is not int or not 1 <= value <= 0xFFFF_FFFF:
        raise RoundError("离开模式原值无效，未改动设置，请核对原始记录")
    return value


@contextlib.contextmanager
def away_mode_off(windows, backup: Path):
    """临时关闭离开模式。先落盘原值，断电后仍可用 restore-away-mode 恢复。"""
    original = windows.away_mode()
    if not original:
        yield
        return
    original = checked_away_value(original)
    # 先独占创建。若已有备份，打开失败不能误删其他轮次的原值。
    file = open(backup, "x", encoding="utf-8")
    try:
        with file:
            json.dump({AWAY_VALUE: original}, file)
            file.flush()
            os.fsync(file.fileno())
    except BaseException:
        # 此时尚未改动设置。开始改动后恢复失败则必须保留完整备份。
        backup.unlink(missing_ok=True)
        raise
    try:
        windows.set_away_mode(0)
        print(f"已临时关闭离开模式（原值 {original}）。")
        yield
    finally:
        restore_away_mode(windows, backup)


def restore_away_mode(windows, backup: Path) -> None:
    """<summary>校验备份后恢复原设置。仅在写入与回读成功后删除原始备份。</summary>"""
    try:
        original = read_json(backup)[AWAY_VALUE]
    except (ValueError, TypeError, KeyError, RecursionError) as error:
        raise RoundError("离开模式备份损坏，已保留原文件，未改动设置") from error
    original = checked_away_value(original)
    windows.set_away_mode(original)
    backup.unlink()
    print(f"离开模式已恢复为 {original}。")


def check_mode(windows, mode: str, change_away_mode: bool, backup: Path) -> None:
    """挂起前能发现的问题都在这里拒绝，不留到睡下去之后。"""
    if backup.exists():
        raise RoundError("上次中断后离开模式还没有恢复。请先以管理员运行 restore-away-mode")
    if mode == "control":
        return
    windows.enable_shutdown_privilege()
    if mode == "s3" and windows.away_mode():
        if not change_away_mode:
            raise RoundError(
                "离开模式已启用，点「睡眠」不会真正挂起。要在本轮临时关闭它，"
                "请以管理员运行并加上 --disable-away-mode，结束后自动恢复"
            )
        if not windows.is_admin():
            raise RoundError("临时关闭离开模式需要管理员权限，请在管理员终端中运行")


def confirm(mode: str) -> None:
    print(
        f"\n接下来电脑会进入{MODE_NAME[mode]}，所有程序都会暂停。请先保存工作。\n"
        "等屏幕熄灭后至少过 90 秒，再按电源键唤醒；登录后回到这个窗口，等它显示结果。"
    )
    try:
        answer = input("准备好后输入 y 并回车，其他输入取消：")
    except EOFError:
        answer = ""
    if answer.strip().lower() != "y":
        raise RoundError("已取消，没有挂起")


def run_round(windows, args) -> Path:
    directory = args.directory
    directory.mkdir(parents=True, exist_ok=True)
    backup = directory / "away-mode-backup.json"
    check_mode(windows, args.mode, args.disable_away_mode, backup)
    if args.mode != "control":
        confirm(args.mode)

    print("挂起前的参照：")
    addresses = resolve(SERVERS)
    # 取整到秒再退一秒，日志时间精度不影响起点。
    started = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=1)
    record = {
        "format": FORMAT,
        "mode": args.mode,
        "round": round_number(directory, args.mode),
        "planned": args.planned,
        "started": started.isoformat(),
        "servers": list(addresses),
        "environment": windows.environment(),
    }
    disable = args.mode == "s3" and args.disable_away_mode
    with away_mode_off(windows, backup) if disable else contextlib.nullcontext():
        collected = references(addresses, windows.candidate)
        if not describe(collected):
            raise RoundError("没有可用的参照，本轮未开始，也没有挂起")
        record["before"] = {"references": collected, "sample": windows.sample()}
        path = start_record(directory, record)
        watcher = Watcher(windows.sample)
        try:
            watcher.start()
            if args.mode == "control":
                time.sleep(args.control_seconds)
            else:
                windows.suspend(args.mode)
                wait_for_resume(windows, record["before"]["sample"])
        except RoundError as error:
            record["suspend_error"] = str(error)
            print(error)
        finally:
            record["watch"] = watcher.finish()
            if watcher.error is not None:
                record["watch_error"] = watcher.error

    record["after"] = {"sample": windows.sample()}
    save(path, record)
    print("挂起后的参照（等待网络恢复，最多 90 秒）：")
    collected, attempts = references_after_resume(addresses, windows.candidate)
    describe(collected)
    record["after"] |= {"references": collected, "failed_attempts": attempts}
    save(path, record)
    # 电源事件可能稍迟写入日志。
    if args.mode != "control":
        time.sleep(5)
    record["after"]["events"] = windows.events(record["started"])
    save(path, record)
    return path


def read_json(path: Path) -> dict:
    """<summary>备份和测量记录共用同一读取规则，拒绝歧义和不能用 UTF-8 输出的字段。</summary>"""
    def unique_fields(pairs: list[tuple]) -> dict:
        """<summary>防止同名字段静默覆盖原始记录，转义后的孤立代理码也不能进入报告。</summary>"""
        fields = {}
        for key, value in pairs:
            if key in fields:
                raise ValueError("记录中有重复字段")
            key.encode("utf-8")
            if isinstance(value, str):
                value.encode("utf-8")
            fields[key] = value
        return fields

    def bad_number(token: str) -> None:
        """<summary>标准 JSON 不允许 NaN 和无穷值，Python 默认接受这些扩展。</summary>"""
        raise ValueError(f"无效数字 {token}")

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields, parse_constant=bad_number)


def require_ticks(row: dict, *keys: str) -> None:
    """<summary>时钟读数来自整数计数器。拒绝布尔值、浮点近似和超出计数器范围的数。</summary>"""
    for key in keys:
        if type(row[key]) is not int or not 0 <= row[key] < 1 << 64:
            raise ValueError(f"{key} 不是有效的时钟读数")


def check_reference(value: dict) -> None:
    """<summary>按采集时的相邻关系重算每个区间，拒绝丢失、额外或与应答不符的计算结果。</summary>"""
    if (not isinstance(value["queries"], list) or not value["queries"]
            or not isinstance(value["brackets"], list)):
        raise ValueError("参照查询或区间格式错误")
    saved = iter(value["brackets"])
    missing = object()
    previous = None
    for current in value["queries"]:
        if not isinstance(current, dict):
            raise ValueError("参照应答格式错误")
        if "error" in current:
            # 失败请求打断相邻关系。不能用失败前的应答跨过丢包重新夹取。
            if not isinstance(current["error"], str) or len(current) != 1:
                raise ValueError("参照查询的失败记录无效")
            previous = None
            continue
        require_ticks(current, "local_sent", "local_received", "server_received", "server_sent")
        if current["server_sent"] < current["server_received"]:
            raise ValueError("参照应答的发送早于接收")
        if (type(current["declared_error"]) is not int
                or not 0 <= current["declared_error"] < DECLARED_ERROR_LIMIT):
            raise ValueError("参照自报误差无效")
        if "bracket_error" in current and (previous is None or not isinstance(current["bracket_error"], str)):
            raise ValueError("夹取失败记录无效")
        if previous is not None and "bracket_error" not in current:
            entry = next(saved, None)
            if not isinstance(entry, dict):
                raise ValueError("缺少相邻应答之间的区间")
            require_ticks(entry, "candidate")
            expected = bracket(previous, entry["candidate"], current)
            if any(type(entry[k]) is not int or entry[k] != v for k, v in expected.items()):
                raise ValueError("保存的区间与原始应答不一致")
        # 本次夹取失败不会丢弃本次应答，它仍然是下一对的起点。
        previous = current
    if next(saved, missing) is not missing:
        raise ValueError("存在没有对应应答的区间")


def check_record(record: dict) -> None:
    """<summary>只核对复算所依赖的原始字段。首份记录和恢复后尚未取齐证据的记录仍可报告。</summary>"""
    if not isinstance(record, dict) or record.get("format") != FORMAT:
        raise ValueError("不是本脚本的记录")
    if record["mode"] not in MODE_NAME:
        raise ValueError("未知的取样模式")
    if any(type(record[k]) is not int or record[k] < 1 for k in ("round", "planned")):
        raise ValueError("轮次与计划轮数必须为正整数")
    env = record["environment"]
    required = ("build", "hypervisor", "power", "time_service", "source", "python")
    if not isinstance(env, dict) or not all(isinstance(env[k], str) for k in required):
        raise ValueError("取样环境字段无效")
    bios = env["bios"]
    if bios is not None and not isinstance(bios, str) and not (
        isinstance(bios, list) and all(isinstance(item, str) for item in bios)
    ):
        raise ValueError("固件版本格式错误")
    names = record["servers"]
    if not isinstance(names, list) or not names or not all(isinstance(n, str) and n for n in names):
        raise ValueError("参照名单无效")
    expected = set(names)
    if len(expected) != len(names):
        raise ValueError("参照名单重复")
    watch = record.get("watch", [])
    if not isinstance(watch, list):
        raise ValueError("连续取样格式错误")
    clocks = ("unbiased_precise", "unbiased_end", "interrupt_precise", "wall", "tick64", "qpc")
    for sample in watch:
        require_ticks(sample, *clocks)
    addresses = {}
    for phase in ("before", "after"):
        if phase == "after" and phase not in record:
            break
        side = record[phase]
        require_ticks(side["sample"], *clocks)
        if phase == "after" and "references" not in side:
            continue
        refs = side["references"]
        # 当某一阶段已经发布参照时，所有已解析的地址都有条目，包括始终超时的参照。
        if not isinstance(refs, dict) or refs.keys() != expected:
            raise ValueError("参照与名单不符")
        for name, value in refs.items():
            address = value["address"]
            if not isinstance(address, str) or not address or addresses.setdefault(name, address) != address:
                raise ValueError("同一参照缺少地址或前后地址不同")
            check_reference(value)
    events = record.get("after", {}).get("events")
    if events is not None:
        if not isinstance(events, list) or not all(
            isinstance(event, dict) and type(event["id"]) is int
            and all(isinstance(event[k], str) and event[k] for k in ("source", "time"))
            for event in events
        ):
            raise ValueError("电源事件格式错误")


def load(path: Path) -> dict:
    """<summary>在文件边界报告损坏原因。复算过程不改写记录，也不补造缺失的读数。</summary>"""
    try:
        record = read_json(path)
        check_record(record)
    except (ValueError, TypeError, KeyError, RecursionError) as error:
        raise RoundError(f"{path.name} 无法复算：{error}") from error
    return record


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="KF-06 Windows 挂起取样")
    parser.add_argument("--directory", type=Path, default=ROUNDS, help="原始记录目录")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="查看环境与参照，不挂起")
    run = commands.add_parser("run", help="完成一轮")
    run.add_argument("--mode", choices=("control", "s3", "s4"), required=True)
    run.add_argument("--planned", type=int, default=3, help="该状态事先计划的轮数")
    run.add_argument("--control-seconds", type=float, default=5)
    run.add_argument("--disable-away-mode", action="store_true", help="S3 期间临时关闭离开模式")
    commands.add_parser("report", help="重新计算").add_argument("records", type=Path, nargs="+")
    commands.add_parser("restore-away-mode", help="恢复离开模式设置")
    args = parser.parse_args(argv)
    if args.command == "run":
        # 先拒绝无效参数，避免占用轮次、启用特权或请求挂起后才在等待时失败。
        if args.planned < 1:
            run.error("--planned 必须为正整数")
        if not 0 <= args.control_seconds <= threading.TIMEOUT_MAX:
            run.error("--control-seconds 必须为系统可等待的非负秒数")
    try:
        if args.command == "report":
            print("\n\n".join(report(load(p), p.name) for p in args.records))
            return 0
        if sys.platform != "win32":
            raise RoundError("取样只支持 Windows")
        windows = Windows()
        if args.command == "restore-away-mode":
            backup = args.directory / "away-mode-backup.json"
            if not backup.exists():
                print(f"没有待恢复的设置。当前值：{windows.away_mode()}")
            else:
                restore_away_mode(windows, backup)
            return 0
        if args.command == "check":
            for key, value in windows.environment().items():
                print(f"{key}：{value}")
            windows.enable_shutdown_privilege()
            print("挂起权限：可用\n参照：")
            return 0 if describe(references(resolve(SERVERS), windows.candidate)) else 1
        path = run_round(windows, args)
        record = load(path)
        print("\n" + report(record, path.name) + f"\n\n原始记录：{path}")
        return 1 if evaluate(record)["problems"] else 0
    except (RoundError, OSError) as error:
        print(f"未完成：{error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
