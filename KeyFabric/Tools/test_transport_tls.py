"""<summary>使用合成依赖图验证传输特性检查器，不修改任何 SDK。</summary>"""

import io
import subprocess
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import check_transport_tls as checker


DEFAULT = "0|keynexus-transport v0.0.0 (/synthetic folder/app)|default\n"
HOST = DEFAULT.replace("|default", "|control,default") + "1|keynexus-host v0.0.0|control\n"
SCOUT = "0|keyscout-transport v0.0.0|\n1|keyscout-core v0.0.0|\n"
TLS = (
    "1|rustls v0.23.48|ring,std\n1|rcgen v0.13.2|crypto,ring,zeroize\n"
    "1|ring v0.17.14|alloc,default\n1|zeroize v1.9.2|alloc,default\n"
)
DEV = TLS.replace("ring,std", "ring,std,tls12")


class TransportChecks(unittest.TestCase):
    """<summary>区分运行依赖、开发依赖、默认关闭和没有端点的平台。</summary>"""

    def test_production_and_dev_are_not_interchangeable(self):
        """<summary>仅含测试依赖的图需要旧协议特性，重复标记不能干扰判断。</summary>"""
        for target in checker.ENDPOINTS:
            for package, root, control in [(checker.NEXUS, HOST, True), (checker.SCOUT, SCOUT, False)]:
                for dev, dependencies in [(True, DEV), (False, TLS)]:
                    tree = root + dependencies + "1|ring v0.17.14|alloc,default (*)\n"
                    self.assertEqual(checker.validate(tree, package, target, control, dev), "")
                    self.assertTrue(checker.validate(tree, package, target, control, not dev))

    def test_default_and_non_endpoint_isolation(self):
        """<summary>默认关闭外控；非端点不保留正式 TLS 依赖，但仍能编译拒绝用例。</summary>"""
        target = checker.NON_ENDPOINT
        self.assertEqual(checker.validate(DEFAULT, checker.NEXUS, target, False, False), "")
        self.assertTrue(checker.validate(DEFAULT + TLS, checker.NEXUS, target, False, False))
        for package, root, control in [(checker.NEXUS, HOST, True), (checker.SCOUT, SCOUT, False)]:
            self.assertEqual(checker.validate(root, package, target, control, False), "")
            self.assertTrue(checker.validate(root + TLS, package, target, control, False))
            self.assertEqual(checker.validate(root + DEV, package, target, control, True), "")

    def test_missing_ambiguous_and_unexpected_features_fail(self):
        """<summary>不能忽略空结果、错误根包、残缺记录、额外版本或失去私钥清理。</summary>"""
        for tree in [
            "", HOST, SCOUT + TLS, HOST + TLS + "incomplete",
            HOST.replace("|control\n", "|\n") + TLS,
            HOST + TLS.replace("crypto,ring,zeroize", "crypto,ring"),
            HOST + TLS.replace("ring,std", "ring,std,default"),
            HOST + TLS + "1|rustls v0.23.49|ring,std\n",
            HOST + TLS + "1|rustls v0.23.48|ring,std,tls12\n",
            HOST + TLS + DEFAULT,
            HOST + TLS + "3|zeroize v1.9.2|alloc,default\n",
        ]:
            self.assertTrue(checker.validate(tree, checker.NEXUS, checker.ENDPOINTS[0], True, False))

    def test_non_endpoint_nexus_preserves_only_transitive_zeroize(self):
        """<summary>宿主仍需传递的 zeroize，但非端点传输包不得直接引入。</summary>"""
        tree = (
            "0|keynexus-transport v0.0.0|control,default\n"
            "1|keynexus-host v0.0.0|control\n"
            "2|zeroize v1.9.2|alloc,default\n"
        )
        target = checker.NON_ENDPOINT
        self.assertEqual(checker.validate(tree, checker.NEXUS, target, True, False), "")
        direct = tree + "1|zeroize v1.9.2|alloc,default (*)\n"
        self.assertEqual(
            checker.validate(direct, checker.NEXUS, target, True, False),
            "unexpected direct zeroize dependency",
        )

    def test_time_parsing_is_rejected_in_every_resolved_copy(self):
        """<summary>传输图允许不带解析的 time；任一版本或特性组合启用解析时拒绝。</summary>"""
        without_parsing = "1|time v0.3.45|alloc,std\n"
        for package, root, control in [(checker.NEXUS, HOST, True), (checker.SCOUT, SCOUT, False)]:
            for dev, dependencies in [(False, TLS), (True, DEV)]:
                tree = root + dependencies + without_parsing
                target = checker.ENDPOINTS[0]
                self.assertEqual(checker.validate(tree, package, target, control, dev), "")
                for extra in ("1|time v0.3.45|alloc,parsing,std\n", "1|time v0.3.46|parsing\n"):
                    self.assertEqual(
                        checker.validate(tree + extra, package, target, control, dev),
                        "unexpected time parsing feature",
                    )
        self.assertEqual(
            checker.validate(
                SCOUT + "1|time v0.3.45|parsing\n", checker.SCOUT, checker.NON_ENDPOINT, False, False,
            ),
            "unexpected time parsing feature",
        )

    def test_failed_cargo_does_not_disclose_diagnostics_or_skip_cases(self):
        """<summary>解析失败、超时和不可用均使整轮失败，诊断不携带命令原文。</summary>"""
        for failure in [
            FileNotFoundError("synthetic-path"), subprocess.TimeoutExpired("synthetic-path", 60),
            subprocess.CalledProcessError(1, "synthetic-path", stderr="synthetic-message"),
        ]:
            output = io.StringIO()
            with patch("sys.argv", ["check_transport_tls.py"]), redirect_stdout(output):
                with patch.object(checker, "dependency_tree", side_effect=failure) as run:
                    self.assertEqual(checker.main(), 1)
                    self.assertEqual(run.call_count, 10)
            self.assertIn("0/10", output.getvalue())
            self.assertNotIn("synthetic", output.getvalue())


if __name__ == "__main__":
    unittest.main()
