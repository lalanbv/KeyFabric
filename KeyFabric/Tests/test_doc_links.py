"""<summary>验证文档链接检查器在镜像和受限输出编码下的行为。</summary>"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECKER = Path(__file__).resolve().parents[1] / "Tools" / "check_doc_links.py"


class DocLinkTests(unittest.TestCase):
    """<summary>通过命令行检查退出码、诊断内容和统计结果。</summary>"""

    def test_mirror_diagnostics_with_cp1252(self):
        """<summary>模拟 Windows 重定向输出，确保首条错误不会截断后续诊断。</summary>"""
        shared = "https://github.com/lalanbv/KeyFabric/blob/main/shared.md"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sdk").mkdir()
            (root / "shared.md").write_text("# 持久化与恢复\n", encoding="utf-8")
            (root / "sdk" / "说明.md").write_text(
                "[越界](../shared.md#持久化与恢复)\n"
                f"[主库]({shared}#持久化与恢复)\n"
                f"[错误锚点]({shared}#缺失)\n"
                "[错误路径](缺失.md)\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "-f", "."], cwd=root, check=True)
            result = subprocess.run(
                [sys.executable, "-B", str(CHECKER), "--mirror", "sdk", "."],
                cwd=root,
                env={**os.environ, "PYTHONIOENCODING": "cp1252:strict"},
                capture_output=True,
                encoding="utf-8",
            )

        self.assertEqual(result.stderr, "")
        self.assertEqual(result.returncode, 1)
        self.assertIn("sdk/说明.md:1 → ../shared.md#持久化与恢复（在镜像中失效", result.stdout)
        self.assertIn(f"sdk/说明.md:3 → {shared}#缺失（锚点不存在）", result.stdout)
        self.assertIn("sdk/说明.md:4 → 缺失.md（目标不存在）", result.stdout)
        self.assertIn("Docs (sdk mirror): 1/4 links resolved", result.stdout)


if __name__ == "__main__":
    unittest.main()
