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

    def check_docs(self, files: dict[str, str], *args: str) -> subprocess.CompletedProcess:
        """<summary>在独立仓库中以受限输出编码运行检查器。</summary>"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, content in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "-f", "."], cwd=root, check=True)
            result = subprocess.run(
                [sys.executable, "-B", str(CHECKER), *args, "."],
                cwd=root,
                env={**os.environ, "PYTHONIOENCODING": "cp1252:strict"},
                capture_output=True,
                encoding="utf-8",
            )

        self.assertEqual(result.stderr, "")
        return result

    def test_mirror_diagnostics_with_cp1252(self):
        """<summary>模拟 Windows 重定向输出，确保首条错误不会截断后续诊断。</summary>"""
        shared = "https://github.com/lalanbv/KeyFabric/blob/main/shared.md"
        result = self.check_docs({
            "shared.md": "# 持久化与恢复\n",
            "sdk/说明.md": (
                "[越界](../shared.md#持久化与恢复)\n"
                f"[主库]({shared}#持久化与恢复)\n"
                f"[错误锚点]({shared}#缺失)\n"
                "[错误路径](缺失.md)\n"
            ),
        }, "--mirror", "sdk")
        self.assertEqual(result.returncode, 1)
        self.assertIn("sdk/说明.md:1 → ../shared.md#持久化与恢复（在镜像中失效", result.stdout)
        self.assertIn(f"sdk/说明.md:3 → {shared}#缺失（锚点不存在）", result.stdout)
        self.assertIn("sdk/说明.md:4 → 缺失.md（目标不存在）", result.stdout)
        self.assertIn("Docs (sdk mirror): 1/4 links resolved", result.stdout)

    def test_literal_mirror_directory(self):
        """<summary>目录名中的方括号不是通配符，根与子目录都须检查。</summary>"""
        result = self.check_docs({
            "sdk[1]/index.md": "[说明](docs/说明.md#目录)\n",
            "sdk[1]/docs/说明.md": "# 目录\n[失效](missing.md)\n",
            "sdk1/other.md": "[无关](other-missing.md)\n",
        }, "--mirror", "sdk[1]")
        self.assertEqual(result.returncode, 1)
        self.assertIn("sdk[1]/docs/说明.md:2 → missing.md", result.stdout)
        self.assertNotIn("other-missing.md", result.stdout)
        self.assertIn("1/2 links resolved", result.stdout)

    def test_matching_fence_and_real_links(self):
        """<summary>短围栏、异种围栏和带正文的行都不能提前结束代码示例。</summary>"""
        result = self.check_docs({
            "guide.md": (
                "````md\n```\n[示例](sample.md)\n~~~\n````text\n# 示例\n`````\n"
                "[真实](#示例)\n# 说明\n[有效](#说明)\n"
            ),
        })
        self.assertEqual(result.returncode, 1)
        self.assertIn("guide.md:8 → #示例（锚点不存在）", result.stdout)
        self.assertNotIn("sample.md", result.stdout)
        self.assertIn("1/2 links resolved", result.stdout)

    def test_heading_suffix_collisions(self):
        """<summary>显式后缀和自动后缀相撞时，每个标题仍有唯一锚点。</summary>"""
        result = self.check_docs({
            "index.md": (
                "# A\n# A-1\n# A\n# B\n# B\n# B-1\n"
                "[第三项](#a-2) [第六项](#b-1-1) [不存在](#a-3)\n"
            ),
        })
        self.assertEqual(result.returncode, 1)
        self.assertIn("index.md:7 → #a-3（锚点不存在）", result.stdout)
        self.assertIn("2/3 links resolved", result.stdout)


if __name__ == "__main__":
    unittest.main()
