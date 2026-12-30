"""<summary>用合成数据验证挂起取样脚本的区间计算、有效性判定和设置恢复，不触发挂起。</summary>"""

import contextlib
import copy
import importlib.util
import io
import json
import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent / "platform" / "suspend_round.py"
SPEC = importlib.util.spec_from_file_location("suspend_round", SCRIPT)
rounds = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rounds)

SECOND = 10_000_000
COOKIE = b"12345678"


def ticks(value: float) -> int:
    return round(value * SECOND)


def reply(first=0x24, stratum=2, precision=-20, delay=0, dispersion=0, received=1 << 63, sent=None):
    sent = received if sent is None else sent
    return (
        struct.pack("!BBbbiI", first, stratum, 0, precision, delay, dispersion)
        + b"test" + bytes(8) + COOKIE + struct.pack("!QQ", received, sent)
    )


def window(candidate, low, high, error=0.0):
    return {
        "candidate": ticks(candidate),
        "low": ticks(low),
        "high": ticks(high),
        "low_with_error": ticks(low - error),
        "high_with_error": ticks(high + error),
    }


def sample(wall, interrupt, unbiased, spread=0.0):
    return {
        "unbiased_precise": ticks(unbiased),
        "interrupt_precise": ticks(interrupt),
        "unbiased_end": ticks(unbiased + spread),
        "wall": ticks(wall),
        "tick64": ticks(interrupt),
        "qpc": ticks(interrupt),
    }


def reference(bracket, address="-"):
    """<summary>两次独立应答夹住读数，模拟落盘时保留的原始计算依据。</summary>"""
    candidate, lo, hi = bracket["candidate"], bracket["low"], bracket["high"]
    first = {
        "local_sent": max(0, candidate - 200_000), "local_received": candidate,
        "server_received": lo, "server_sent": lo, "declared_error": lo - bracket["low_with_error"],
    }
    last = {
        "local_sent": candidate, "local_received": candidate + 200_000,
        "server_received": hi, "server_sent": hi, "declared_error": bracket["high_with_error"] - hi,
    }
    return {"address": address, "queries": [first, last], "brackets": [bracket]}


def side(clocks, bracket):
    """<summary>取样的任一侧都能够从原始应答复算。</summary>"""
    return {
        "sample": clocks,
        "references": {"ref": reference(bracket)},
    }


def record(mode="s3", state="4"):
    """候选时钟经过 90 秒，参照经过 90.48 至 90.54 秒，与 #5 交接单里的算例相同。"""
    before = side(sample(0, 100, 50), window(0, 0.0, 0.020))
    after = side(sample(90, 190, 70), window(90, 90.500, 90.540))
    after["events"] = [{"id": 42, "source": "Kernel-Power", "time": "t", "TargetState": state}]
    environment = dict.fromkeys(
        ("build", "bios", "power", "time_service", "source", "python", "hypervisor"), "-"
    )
    return {
        "format": rounds.FORMAT, "mode": mode, "round": 1, "planned": 3, "servers": ["ref"],
        "environment": environment, "before": before, "after": after, "watch": [],
    }


class ReplyTests(unittest.TestCase):
    """<summary>参照应答的核对与换算。</summary>"""

    def test_epoch_and_declared_error(self):
        # 1970-01-01 在 NTP 中是 2208988800，在 FILETIME 中是 116444736000000000。
        stamp = (2_208_988_800 << 32) | (1 << 31)
        value = rounds.parse_reply(reply(received=stamp, delay=1 << 15, dispersion=1 << 14), COOKIE)
        self.assertEqual(value["server_received"], 116_444_736_000_000_000 + SECOND // 2)
        self.assertGreaterEqual(value["declared_error"], ticks(0.5))
        self.assertLess(value["declared_error"], ticks(0.5001))

    def test_second_ntp_era_follows_the_first(self):
        last = rounds.ntp_to_filetime(struct.pack("!II", 0xFFFF_FFFF, 0))
        self.assertEqual(rounds.ntp_to_filetime(struct.pack("!II", 0, 1 << 31)), last + SECOND * 3 // 2)

    def test_untrustworthy_replies_are_refused(self):
        cases = {
            "short": reply()[:47],
            "client mode": reply(first=0x23),
            "unsynchronised": reply(first=0xE4),
            "kiss of death": reply(stratum=0),
            "stratum 16": reply(stratum=16),
            "no timestamp": reply(received=0),
            "sent before received": reply(received=5 << 40, sent=4 << 40),
        }
        for name, data in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                rounds.parse_reply(data, COOKIE)
        with self.assertRaises(ValueError):
            rounds.parse_reply(reply(), b"another!")


class IntervalTests(unittest.TestCase):
    """<summary>参照区间与候选误差。</summary>"""

    def test_bracket_uses_only_order(self):
        def exchange(sent, received, server, error=1):
            return {
                "local_sent": sent, "local_received": received,
                "server_received": server, "server_sent": server + 2, "declared_error": error,
            }

        got = rounds.bracket(exchange(0, 10, 1000), 11, exchange(12, 90, 1020, 3))
        self.assertEqual((got["low"], got["high"]), (1002, 1020))
        self.assertEqual((got["low_with_error"], got["high_with_error"]), (1001, 1023))
        for candidate in (9, 13):
            with self.assertRaises(ValueError):
                rounds.bracket(exchange(0, 10, 1000), candidate, exchange(12, 90, 1020))
        with self.assertRaises(ValueError):
            rounds.bracket(exchange(0, 10, 1000), 11, exchange(12, 90, 1001))

    def test_handoff_example(self):
        got = rounds.error_interval(window(0, 0, 0.020), window(90, 90.5, 90.54))
        self.assertEqual(got["reference"], [ticks(90.48), ticks(90.54)])
        self.assertEqual(got["error"], [ticks(-0.54), ticks(-0.48)])

    def test_declared_error_widens_both_ends(self):
        first, last = window(0, 0, 0.02, 0.01), window(90, 90.5, 90.54, 0.03)
        self.assertEqual(rounds.error_interval(first, last)["error"], [ticks(-0.58), ticks(-0.44)])
        self.assertEqual(rounds.error_interval(first, last, "")["error"], [ticks(-0.54), ticks(-0.48)])

    def test_bias_counts_the_reading_gap(self):
        got = rounds.gained_bias(sample(0, 100, 50, 0.5), sample(0, 200, 60, 0.25))
        self.assertEqual(got, [ticks(89.75), ticks(90.5)])


class CollectTests(unittest.TestCase):
    """<summary>失败的查询保留在记录里，也不参与夹取。</summary>"""

    def test_reference_worker_failure_does_not_return_partial_results(self):
        """<summary>网络超时由查询层记录。工作线程异常不能悄悄少报一份参照。</summary>"""
        def collect(address, _clock):
            """<summary>一个参照采集失败，另一个可以正常返回。</summary>"""
            if address == "failed":
                raise RuntimeError("模拟取样中断")
            return {"brackets": []}

        with mock.patch.object(rounds, "collect", collect):
            with self.assertRaises(rounds.RoundError):
                rounds.references({"a": "ok", "b": "failed"}, None)
            self.assertEqual(rounds.references({}, None), {})

    def test_a_lost_reply_breaks_the_bracket(self):
        clock = iter(range(0, 10_000, 10)).__next__

        def answer(_address, read):
            sent = read()
            if answer.lost == sent:
                raise TimeoutError("timed out")
            received = read()
            return {
                "local_sent": sent, "local_received": received,
                "server_received": sent, "server_sent": sent, "declared_error": 0,
            }

        answer.lost = 60
        with mock.patch.object(rounds, "query", answer):
            got = rounds.collect("-", clock, 4)
        self.assertEqual(len(got["queries"]), 5)
        self.assertIn("TimeoutError", got["queries"][2]["error"])
        self.assertEqual(len(got["brackets"]), 2)

    def test_waits_for_the_remaining_references(self):
        calls = []

        def collected(pending, _clock):
            calls.append(sorted(pending))
            ready = {1: [], 2: ["a"], 3: ["b"]}[len(calls)]
            return {n: {"brackets": [len(calls)] if n in ready else []} for n in pending}

        with mock.patch.object(rounds, "references", collected), mock.patch.object(rounds.time, "sleep"):
            got, attempts = rounds.references_after_resume({"a": "-", "b": "-"}, None)
        self.assertEqual(calls, [["a", "b"], ["a", "b"], ["b"]])
        self.assertEqual({n: v["brackets"] for n, v in got.items()}, {"a": [2], "b": [3]})
        self.assertEqual([sorted(a) for a in attempts], [["a", "b"], ["b"]])


class EvaluationTests(unittest.TestCase):
    """<summary>没有真正进入所声明状态的轮次不能算有效。</summary>"""

    def problems(self, change, mode="s3", state="4"):
        value = record(mode, state)
        change(value)
        return rounds.evaluate(value)["problems"]

    def test_valid_rounds(self):
        self.assertEqual(self.problems(lambda r: None), [])
        self.assertEqual(self.problems(lambda r: None, "s4", "5"), [])

    def test_each_defect_invalidates(self):
        def set_after(key, value):
            return lambda r: r["after"].__setitem__(key, value)

        def add_event(number):
            return lambda r: r["after"]["events"].append({"id": number, "source": "-", "time": "-"})

        def disagree(r):
            r["servers"].append("other")
            for part, bracket in (("before", window(0, 0, 0.02)), ("after", window(90, 95, 95.02))):
                r[part]["references"]["other"] = reference(bracket, "other")

        cases = {
            "离开模式": add_event(59),
            "关机或启动": add_event(12),
            "没有读到系统日志": set_after("events", None),
            "不是一次": set_after("events", []),
            "不足 5 秒": set_after("sample", sample(90, 190, 139)),
            "没有一个参照": set_after("references", {}),
            "没有挂起后的记录": lambda r: r.pop("after"),
            "互不相交": disagree,
        }
        for expected, change in cases.items():
            with self.subTest(expected):
                self.assertTrue(any(expected in p for p in self.problems(change)))
        self.assertTrue(self.problems(lambda r: None, "s3", "5"))
        self.assertTrue(self.problems(lambda r: r["after"]["events"].append(r["after"]["events"][0])))
        self.assertTrue(self.problems(lambda r: None, "control"))

    def test_suspend_failure_or_conflicting_event_rejects_round(self):
        """<summary>请求失败或实际状态冲突时，其他证据不能把该轮判回有效。</summary>"""
        for mode, target, other in (("s3", "4", "5"), ("s4", "5", "4")):
            with self.subTest(mode):
                value = record(mode, target)
                event = value["after"]["events"][0]
                event["EffectiveState"] = target
                self.assertFalse(rounds.evaluate(value)["problems"])
                event["EffectiveState"] = other
                self.assertIn("实际状态", rounds.report(value, "synthetic"))
                event["EffectiveState"] = target
                value["suspend_error"] = "系统拒绝"
                self.assertIn("系统拒绝", rounds.report(value, "synthetic"))
                del value["suspend_error"]
                event["source"] = "Kernel-General"
                self.assertTrue(rounds.evaluate(value)["problems"])

    def test_control_round(self):
        def awake(r):
            r["after"] |= {"events": [], "sample": sample(5, 105, 55)}

        self.assertEqual(self.problems(awake, "control"), [])

    def test_first_sample_is_found_by_wall_clock(self):
        early, last = sample(0, 100, 50), sample(0.001, 100.001, 50.001)
        silent, late = sample(80, 180, 129.9), sample(80.001, 180.001, 50.1)
        got = rounds.first_after_resume([early, last, silent, late])
        self.assertFalse(got["signalled"])
        self.assertTrue(rounds.first_after_resume([early, last, late])["signalled"])
        self.assertIsNone(rounds.first_after_resume([early, last]))

    def test_report_states_result_and_limits(self):
        text = rounds.report(record(), "synthetic")
        self.assertIn("[-0.5400, -0.4800]", text)
        self.assertIn("20.0–20.0", text)
        self.assertIn("不是平台误差界", text)
        broken = record()
        del broken["after"]
        self.assertIn("无效", rounds.report(broken, "synthetic"))


class FakeWindows:
    def __init__(self, away=1, admin=True):
        self.away, self.admin, self.writes = away, admin, []

    def away_mode(self):
        return self.away

    def set_away_mode(self, value):
        self.writes.append(value)
        self.away = value

    def is_admin(self):
        return self.admin

    def enable_shutdown_privilege(self):
        pass


class AwayModeTests(unittest.TestCase):
    """<summary>系统设置只在明确同意时改动，并且总能恢复。</summary>"""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.backup = Path(directory.name) / "backup.json"
        output = contextlib.redirect_stdout(io.StringIO())
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def test_restored_after_success_and_failure(self):
        for failure in (None, rounds.RoundError, KeyboardInterrupt):
            windows = FakeWindows()
            with self.subTest(failure), contextlib.suppress(rounds.RoundError, KeyboardInterrupt):
                with rounds.away_mode_off(windows, self.backup):
                    self.assertEqual(windows.away, 0)
                    self.assertTrue(self.backup.exists())
                    if failure:
                        raise failure
            self.assertEqual((windows.away, windows.writes), (1, [0, 1]))
            self.assertFalse(self.backup.exists())

    def test_untouched_when_already_off(self):
        for value in (None, 0):
            windows = FakeWindows(value)
            with rounds.away_mode_off(windows, self.backup):
                pass
            self.assertEqual(windows.writes, [])

    def test_failed_backup_sync_does_not_block_an_unmodified_machine(self):
        """<summary>设置尚未改动时，首份备份同步失败不应留下无法恢复的半份文件。</summary>"""
        windows = FakeWindows()
        with mock.patch.object(rounds.os, "fsync", side_effect=OSError("同步失败")):
            with self.assertRaises(OSError), rounds.away_mode_off(windows, self.backup):
                self.fail("备份未落盘不能改设置")
        self.assertFalse(self.backup.exists())
        self.assertEqual((windows.away, windows.writes), (1, []))

    def test_failed_reservation_does_not_delete_another_rounds_backup(self):
        """<summary>其他轮次已经占用备份时，新一轮不能改动原文件和设置。</summary>"""
        windows = FakeWindows()
        self.backup.write_bytes(b"previous")
        with self.assertRaises(FileExistsError), rounds.away_mode_off(windows, self.backup):
            self.fail("已有备份不能进入临时修改")
        self.assertEqual(self.backup.read_bytes(), b"previous")
        self.assertEqual((windows.away, windows.writes), (1, []))

    def test_broken_backup_is_preserved_and_does_not_change_settings(self):
        """<summary>空文件、截断和错误数据都应保留供核对，不能据此写设置。</summary>"""
        windows = FakeWindows(0)
        for raw in (
            "", "{", "[]", "{}", '{"AwayModeEnabled":true}', '{"AwayModeEnabled":-1}',
            '{"AwayModeEnabled":1,"AwayModeEnabled":2}',
        ):
            with self.subTest(raw=raw):
                self.backup.write_text(raw, encoding="utf-8")
                with self.assertRaises(rounds.RoundError):
                    rounds.restore_away_mode(windows, self.backup)
                self.assertEqual(self.backup.read_text(encoding="utf-8"), raw)
                self.assertEqual((windows.away, windows.writes), (0, []))

    def test_incomplete_restore_keeps_the_original_backup(self):
        """<summary>恢复未完成时必须保留已落盘的原值，允许之后再恢复。</summary>"""
        windows = FakeWindows()
        with self.assertRaises(OSError), rounds.away_mode_off(windows, self.backup):
            windows.set_away_mode = mock.Mock(side_effect=OSError("恢复失败"))
        self.assertTrue(self.backup.exists())
        self.assertEqual(windows.away, 0)
        del windows.set_away_mode
        rounds.restore_away_mode(windows, self.backup)
        self.assertEqual(windows.away, 1)
        self.assertFalse(self.backup.exists())

    def test_refused_before_suspending(self):
        cases = [
            (FakeWindows(), "s3", False),
            (FakeWindows(admin=False), "s3", True),
        ]
        for windows, mode, allowed in cases:
            with self.assertRaises(rounds.RoundError):
                rounds.check_mode(windows, mode, allowed, self.backup)
        rounds.check_mode(FakeWindows(), "s3", True, self.backup)
        rounds.check_mode(FakeWindows(admin=False), "s4", False, self.backup)
        self.backup.write_text("{}", encoding="utf-8")
        with self.assertRaises(rounds.RoundError):
            rounds.check_mode(FakeWindows(), "s4", False, self.backup)


class ReplayTests(unittest.TestCase):
    """<summary>复算只读原文件。结构损坏、缺证和真实负误差必须分别处理。</summary>"""

    def replay(self, text):
        """<summary>通过实际命令入口核对诊断和原件。任何情况下都不实例化 Windows。</summary>"""
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "round-000001-s3.json"
            path.write_bytes(text.encode("utf-8"))
            stdout = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
            stderr = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
            with mock.patch.object(rounds.sys, "stdout", stdout), mock.patch.object(
                rounds.sys, "stderr", stderr
            ), mock.patch.object(rounds, "Windows", side_effect=AssertionError("只允许离线复算")):
                code = rounds.main(["report", str(path)])
            stdout.flush()
            stderr.flush()
            self.assertEqual(path.read_bytes(), text.encode("utf-8"))
            return code, stdout.buffer.getvalue().decode(), stderr.buffer.getvalue().decode()

    def assert_invalid(self, text):
        """<summary>损坏的输入不可计算出正常区间，也不向操作者抛出异常栈。</summary>"""
        code, output, error = self.replay(text)
        self.assertEqual(code, 2)
        self.assertFalse(output)
        self.assertIn("round-000001-s3.json", error)
        self.assertNotIn("Traceback", error)

    def test_damage_is_reported_without_a_traceback(self):
        """<summary>截断、错误顶层类型与重复字段不能悄悄覆盖首次保存的结果。</summary>"""
        good = json.dumps(record())
        for text in (
            "{", "null", "[]", '{"mode": "control",' + good[1:],
            '{"extra":NaN,' + good[1:], '{"extra":Infinity,' + good[1:],
        ):
            with self.subTest(text=text[:20]):
                self.assert_invalid(text)

    def test_shape_and_metadata_do_not_accept_ambiguous_values(self):
        """<summary>布尔型不可冒充计数或时钟。缺少报告依赖的字段应明确报错。</summary>"""
        for field, wrong in (
            ("environment", {}), ("mode", "other"), ("round", False), ("planned", 0),
            ("servers", ["ref", "ref"]), ("servers", []), ("watch", [{}]), ("before", []),
        ):
            with self.subTest(field=field, wrong=wrong):
                self.assert_invalid(json.dumps({**record(), field: wrong}))
        for edit in (
            lambda r: r["after"]["sample"].update(wall=True),
            lambda r: r["after"].update(events=[{"id": 42}]),
            lambda r: r["after"].update(events={}),
            lambda r: r["after"]["sample"].pop("tick64"),
            lambda r: r["after"]["events"][0].update(time=""),
            lambda r: r["environment"].update(build=[]),
            lambda r: r["environment"].update(source="\ud800"),
            lambda r: r["environment"].update(bios={}),
        ):
            with self.subTest(line=edit.__code__.co_firstlineno):
                value = record()
                edit(value)
                self.assert_invalid(json.dumps(value))

    def test_reference_address_must_survive_replay(self):
        """<summary>前后同名但不同地址不能当成同一来源；正常的另一台服务器不能掩盖它。</summary>"""
        value = record()
        value["servers"].append("other")
        for part in ("before", "after"):
            refs = value[part]["references"]
            refs["other"] = copy.deepcopy(refs["ref"])
        value["after"]["references"]["other"]["address"] = "changed"
        self.assert_invalid(json.dumps(value))

    def test_optional_firmware_and_extra_rounds(self):
        """<summary>旧格式支持多字符串固件信息。无效轮次占号，补测可超出计划。</summary>"""
        for bios in (None, ["旧版", "实机"], "固件"):
            value = record()
            value["environment"]["bios"] = bios
            value["round"] = 4
            code, text, error = self.replay(json.dumps(value))
            self.assertEqual((code, error), (0, ""))
            self.assertIn("第 4/3 轮", text)
            self.assertIn("可用于比较", text)

    def test_every_bracket_needs_the_matching_adjacent_queries(self):
        """<summary>核对所有夹取记录和原始应答，不能只核对最终选中的最窄一份。</summary>"""
        for edit in (
            lambda r: r["brackets"][0].update(candidate=-1),
            lambda r: r["brackets"][0].update(candidate=True),
            lambda r: r["brackets"][0].update(low_with_error=True),
            lambda r: r["brackets"][0].update(high=-1),
            lambda r: r["brackets"][0].update(high_with_error=999_999),
            lambda r: r["queries"][0].update(declared_error=-1),
            lambda r: r["queries"][0].update(server_sent=1),
            lambda r: r["queries"][1].update(local_sent=-1),
            lambda r: r["queries"].insert(1, {"error": "超时"}),
            lambda r: r["queries"].pop(),
            lambda r: r["brackets"].append(window(0, 0, 5)),
            lambda r: r["brackets"].clear(),
        ):
            with self.subTest(line=edit.__code__.co_firstlineno):
                value = record()
                edit(value["before"]["references"]["ref"])
                self.assert_invalid(json.dumps(value))

    def test_real_collection_replays_after_lost_and_unusable_replies(self):
        """<summary>失败打断相邻关系，夹取失败的应答仍可作下一对的起点。</summary>"""
        clock = iter(range(0, 1000, 10)).__next__
        servers = iter((10, 8, 30, None, 40, 50))

        def answer(_address, read):
            """<summary>先让参照倒退，稍后模拟丢包，最后恢复。</summary>"""
            server = next(servers)
            if server is None:
                raise TimeoutError("模拟丢包")
            return {
                "local_sent": read(), "local_received": read(), "declared_error": 1,
                "server_received": server, "server_sent": server,
            }

        with mock.patch.object(rounds, "query", answer):
            data = rounds.collect("-", clock, 5)
        self.assertIn("bracket_error", data["queries"][1])
        self.assertIn("error", data["queries"][3])
        self.assertEqual(len(data["brackets"]), 2)
        value = record()
        value["before"]["references"]["ref"] = data
        code, text, error = self.replay(json.dumps(value))
        self.assertEqual((code, error), (0, ""))
        self.assertIn("可用于比较", text)

    def test_interrupted_stages_stay_readable(self):
        """<summary>仅发布前样本、后样本未取参照和日志尚未保存三种情况都能读回。</summary>"""
        for after in (None, {"sample": record()["after"]["sample"]}, {**record()["after"], "events": None}):
            value = record()
            if after is None:
                del value["after"]
            else:
                value["after"] = after
            code, text, error = self.replay(json.dumps(value))
            self.assertEqual((code, error), (0, ""))
            self.assertIn("无效", text)
            self.assertNotIn("可用于比较", text)

    def test_missing_reference_is_distinct_from_a_failed_query(self):
        """<summary>正常超时有原始记录。已发布的整组参照不能丢失其中一台。</summary>"""
        value = record()
        value["servers"].append("silent")
        for part in ("before", "after"):
            value[part]["references"]["silent"] = {
                "address": "192.0.2.8", "queries": [{"error": "超时"}], "brackets": [],
            }
        code, text, error = self.replay(json.dumps(value))
        self.assertEqual((code, error), (0, ""))
        self.assertIn("可用于比较", text)
        del value["after"]["references"]["silent"]
        self.assert_invalid(json.dumps(value))

    def test_declared_error_must_fit_the_wire_format(self):
        """<summary>最高精度指数仍可读。伪造一致但无法由报文产生的巨数不能让格式化崩溃。</summary>"""
        value = record()
        ref = value["after"]["references"]["ref"]
        entry = ref["brackets"][0]
        maximum = rounds.parse_reply(reply(precision=127, delay=-(1 << 31), dispersion=0xffffffff), COOKIE)
        for amount in (maximum["declared_error"], 10**400):
            ref["queries"][1]["declared_error"] = amount
            entry["high_with_error"] = entry["high"] + amount
            if amount == maximum["declared_error"]:
                code, text, error = self.replay(json.dumps(value))
                self.assertEqual((code, error), (0, ""))
                self.assertIn("可用于比较", text)
            else:
                self.assert_invalid(json.dumps(value))

    def test_clock_faults_are_reported_with_their_original_measurements(self):
        """<summary>各处记录的时钟倒退要能读回诊断，普通墙钟回拨不代表单调时钟倒退。</summary>"""
        for edit in (
            lambda r: r["after"]["sample"].update(unbiased_end=1),
            lambda r: r["after"]["sample"].update(unbiased_precise=1),
            lambda r: r["watch"].append(sample(1, 100, 50, -0.1)),
            lambda r: r["after"]["references"]["ref"]["queries"][1].update(local_received=0),
            lambda r: r["before"]["references"].update(ref=reference(window(0, 99, 100))),
        ):
            with self.subTest(line=edit.__code__.co_firstlineno):
                value = record()
                edit(value)
                code, text, error = self.replay(json.dumps(value))
                self.assertEqual((code, error), (0, ""))
                self.assertIn("倒退", text)
                self.assertIn("候选误差", text)
                self.assertNotIn("可用于比较", text)
        value = record()
        value["before"]["sample"]["wall"] = ticks(100)
        self.assertIn("可用于比较", self.replay(json.dumps(value))[1])

    def test_clock_regression_keeps_negative_interval(self):
        """<summary>真实候选读数倒退时保留数值并标记异常，普通少计仍须按算例输出。</summary>"""
        value = record()
        code, text, error = self.replay(json.dumps(value))
        self.assertEqual((code, error), (0, ""))
        self.assertIn("[-0.5400, -0.4800]", text)
        self.assertIn("可用于比较", text)
        value["before"]["references"]["ref"] = reference(window(91, 0, 0.02))
        code, text, error = self.replay(json.dumps(value))
        self.assertEqual((code, error), (0, ""))
        self.assertIn("候选时钟倒退", text)
        self.assertIn("[-91.5400, -91.4800]", text)
        self.assertNotIn("可用于比较", text)

    def test_bad_command_arguments_fail_before_platform_setup(self):
        """<summary>计划数和等待时长必须在请求系统权限或创建轮次之前验证。</summary>"""
        for flag, value in (("--planned", "0"), ("--planned", "-2"), ("--control-seconds", "-1"),
                            ("--control-seconds", "nan"), ("--control-seconds", "inf"),
                            ("--control-seconds", "1e100")):
            with self.subTest(flag=flag, value=value), contextlib.ExitStack() as stack:
                for stream in ("stdout", "stderr"):
                    stack.enter_context(mock.patch.object(
                        rounds.sys, stream, io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
                    ))
                stack.enter_context(mock.patch.object(rounds.sys, "platform", "win32"))
                constructor = stack.enter_context(mock.patch.object(
                    rounds, "Windows", side_effect=AssertionError("不应读取系统设置")
                ))
                with self.assertRaises(SystemExit) as caught:
                    rounds.main(["run", "--mode", "control", flag, value])
                self.assertEqual(caught.exception.code, 2)
                constructor.assert_not_called()


class RecordTests(unittest.TestCase):
    """<summary>原始记录往返一致，无效轮次也占用序号。</summary>"""

    def test_failed_first_write_does_not_publish_empty_record(self):
        """<summary>首次同步失败时，不能把空文件留给报告或误计为已挂起一轮。</summary>"""
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            with mock.patch.object(rounds.os, "fsync", side_effect=OSError("模拟同步失败")):
                with self.assertRaisesRegex(OSError, "模拟同步失败"):
                    rounds.start_record(directory, record())
            self.assertEqual(list(directory.glob("*.json")), [])
            self.assertEqual(rounds.round_number(directory, "s3"), 1)
            path = rounds.start_record(directory, record())
            self.assertEqual(rounds.load(path)["round"], 1)
            self.assertEqual(list(directory.iterdir()), [path])

    def test_incomplete_reservation_never_publishes_or_overwrites_a_round(self):
        """<summary>模拟进程在占号后中断，下一轮须跳过未完成的预留并且保留现场。</summary>"""
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            pending = directory / "round-000001-s3.pending"
            pending.touch()
            path = rounds.start_record(directory, record())
            self.assertEqual(rounds.load(path)["round"], 2)
            self.assertTrue(pending.exists())
            self.assertEqual(list(directory.glob("*.json")), [path])

    def test_reserving_same_number_preserves_prior_round(self):
        """<summary>同时取得相同序号的两次取样不得复用文件或覆盖原始记录。</summary>"""
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            first, second = record(), record()
            path = rounds.start_record(directory, first)
            another = rounds.start_record(directory, second)
            self.assertNotEqual(path, another)
            self.assertEqual(rounds.load(path), first)
            self.assertEqual(rounds.load(another)["round"], 2)
            self.assertEqual(rounds.round_number(directory, "s3"), 3)

    def test_round_trip_and_numbering(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            self.assertEqual(rounds.round_number(directory, "s3"), 1)
            value = record()
            del value["after"]
            rounds.save(directory / "a-s3.json", copy.deepcopy(value))
            self.assertEqual(rounds.load(directory / "a-s3.json"), value)
            self.assertEqual(rounds.round_number(directory, "s3"), 2)
            self.assertEqual(rounds.round_number(directory, "s4"), 1)
            (directory / "b.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(rounds.RoundError):
                rounds.load(directory / "b.json")


class SleepingWindows(FakeWindows):
    """挂起时墙钟与 interrupt 跳过 90 秒，unbiased 不变；参照比本机多走半秒。"""

    def __init__(self, away, state):
        super().__init__(away)
        self.state, self.skipped, self.away_when_suspended = state, 0, None

    def sample(self):
        awake = time.monotonic_ns() // 100
        skipped = self.skipped
        return {
            "unbiased_precise": awake, "interrupt_precise": awake + skipped, "unbiased_end": awake,
            "wall": awake + skipped, "tick64": awake + skipped, "qpc": awake,
        }

    def candidate(self):
        return self.sample()["interrupt_precise"]

    def suspend(self, _mode):
        time.sleep(0.05)
        self.away_when_suspended = self.away
        self.skipped = ticks(90)

    def environment(self):
        return record()["environment"]

    def events(self, _since):
        return [{"id": 42, "source": "Kernel-Power", "time": "t", "TargetState": self.state}]

    def references(self, addresses, clock):
        now = clock()
        true = now + (ticks(0.5) if self.skipped else 0)
        bracket = {
            "candidate": now, "low": true - 1000, "high": true + 1000,
            "low_with_error": true - 2000, "high_with_error": true + 2000,
        }
        return {n: reference(bracket, a) for n, a in addresses.items()}


class WatcherTests(unittest.TestCase):
    """<summary>用确定的时钟跳变核对首次取样、结束交接和异常传播。</summary>"""

    def test_first_read_cannot_be_delayed_until_after_resume(self):
        """<summary>工作线程直到恢复后才获调度时，首次跳变仍有前后两份样本。</summary>"""
        windows = SleepingWindows(0, "4")
        watcher = rounds.Watcher(windows.sample)
        windows.skipped = ticks(90)
        watcher.start()
        samples = watcher.finish()
        self.assertFalse(watcher.is_alive())
        first = rounds.first_after_resume(samples)
        self.assertIsNotNone(first)
        self.assertTrue(first["signalled"])

    def test_sampling_error_prevents_positive_report(self):
        """<summary>工作线程读钟失败时保留失败类型，补齐其他证据也不能判作有效。</summary>"""
        read = mock.Mock(side_effect=[sample(0, 100, 50), OSError("读钟失败")])
        watcher = rounds.Watcher(read)
        watcher.start()
        watcher.finish()
        self.assertFalse(watcher.is_alive())
        self.assertEqual(watcher.error, "OSError")
        value = record()
        value["watch_error"] = watcher.error
        self.assertIn("连续取样失败", rounds.report(value, "synthetic"))

    def test_sampling_stops_at_the_record_limit(self):
        """<summary>取满首个跳变的前后样本后应主动退出，不再继续读钟。</summary>"""
        windows = SleepingWindows(0, "4")
        read = mock.Mock(side_effect=windows.sample)
        watcher = rounds.Watcher(read)
        windows.skipped = ticks(90)
        with mock.patch.object(watcher.stopping, "wait", side_effect=[False] * watcher.KEEP + [True]):
            watcher.run()
        self.assertIsNone(watcher.error)
        self.assertEqual(len(watcher.kept), 1 + watcher.KEEP)
        self.assertEqual(read.call_count, len(watcher.kept))


class WholeRoundTests(unittest.TestCase):
    """<summary>以模拟挂起走完一轮，核对记录、判定与设置恢复。</summary>"""

    def run_mode(self, mode, state, answer="y", windows=None):
        """<summary>仅在临时目录中模拟电源状态、网络和设置，不会调用真实挂起。</summary>"""
        if windows is None:
            windows = SleepingWindows(1, state)
        pause = time.sleep
        with tempfile.TemporaryDirectory() as name, contextlib.ExitStack() as stack:
            for target, attribute, value in (
                (rounds, "Windows", lambda: windows),
                (rounds, "references", windows.references),
                (rounds, "resolve", lambda servers: dict.fromkeys(servers, "-")),
                (rounds.sys, "platform", "win32"),
                (rounds.time, "sleep", lambda seconds: pause(min(seconds, 0.02))),
                (rounds.sys, "stdout", io.TextIOWrapper(io.BytesIO(), encoding="utf-8")),
                (rounds.sys, "stderr", io.TextIOWrapper(io.BytesIO(), encoding="utf-8")),
            ):
                stack.enter_context(mock.patch.object(target, attribute, value))
            stack.enter_context(mock.patch("builtins.input", lambda _prompt: answer))
            flags = ["--disable-away-mode"] if mode == "s3" else []
            code = rounds.main(["--directory", name, "run", "--mode", mode, *flags])
            files = sorted(Path(name).iterdir())
            return windows, code, [rounds.load(f) for f in files]

    def test_both_modes(self):
        for mode, state, away in (("s3", "4", 0), ("s4", "5", 1)):
            with self.subTest(mode):
                windows, code, records = self.run_mode(mode, state)
                self.assertEqual(code, 0)
                self.assertEqual((windows.away_when_suspended, windows.away), (away, 1))
                self.assertEqual(len(records), 1)
                for value in rounds.evaluate(records[0])["results"].values():
                    self.assertLessEqual(value["error"][0], ticks(-0.5))
                    self.assertGreaterEqual(value["error"][1], ticks(-0.5))
                self.assertTrue(rounds.first_after_resume(records[0]["watch"])["signalled"])

    def test_wrong_state_and_refusal(self):
        self.assertEqual(self.run_mode("s4", "4")[1], 1)
        windows, code, records = self.run_mode("s4", "5", "")
        self.assertEqual((windows.skipped, code, records), (0, 2, []))

    def test_interrupted_start_stops_watcher_and_restores_settings(self):
        """<summary>线程已启动但主线程刚好收到中断时，完成取样交接后再恢复设置。</summary>"""
        real_start, started = rounds.Watcher.start, []

        def interrupted(watcher):
            """<summary>模拟启动返回的瞬间收到操作员中断。</summary>"""
            real_start(watcher)
            started.append(watcher)
            raise KeyboardInterrupt

        windows = SleepingWindows(1, "4")
        try:
            with mock.patch.object(rounds.Watcher, "start", interrupted), self.assertRaises(KeyboardInterrupt):
                self.run_mode("s3", "4", windows=windows)
            self.assertFalse(started[0].is_alive())
            self.assertEqual((windows.skipped, windows.away, windows.writes), (0, 1, [0, 1]))
        finally:
            for watcher in started:
                watcher.finish()

    def test_watch_failure_is_saved_and_restores_settings(self):
        """<summary>只让连续采样线程失效。其他采样均完成，必须保留无效轮次且恢复设置。</summary>"""
        class BrokenWatch(SleepingWindows):
            """<summary>主线程继续读到原有合成时钟。</summary>"""

            def sample(self):
                """<summary>在实际工作线程抛出模拟读钟异常。</summary>"""
                if isinstance(rounds.threading.current_thread(), rounds.Watcher):
                    raise OSError("读钟失败")
                return super().sample()

        windows, code, records = self.run_mode("s3", "4", windows=BrokenWatch(1, "4"))
        self.assertEqual((code, windows.away, windows.writes), (1, 1, [0, 1]))
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["watch_error"], "OSError")
        self.assertEqual(len(rounds.evaluate(records[0])["problems"]), 1)


if __name__ == "__main__":
    unittest.main()
