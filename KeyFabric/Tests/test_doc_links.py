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

    def test_markdown_extension_case_in_repository_and_mirror(self):
        """<summary>扩展名大小写不影响来源枚举，路径与诊断保留原始大小写。</summary>"""
        files = {
            "sdk/README.MD": "[有效](docs/说明.mD#目标)\n[越界](../shared.md)\n",
            "sdk/docs/说明.mD": "# 目标\n[失效](missing.md)\n",
            "sdk/notes.Md": "[错误锚点](docs/说明.mD#缺失)\n",
            "sdk/notes.md.txt": "[无关](other.md)\n",
            "shared.md": "# 主库\n",
        }
        for args, expected in [((), "2/4"), (("--mirror", "sdk"), "1/4")]:
            with self.subTest(args=args):
                result = self.check_docs(files, *args)
                self.assertEqual(result.returncode, 1)
                self.assertIn("sdk/docs/说明.mD:2 → missing.md", result.stdout)
                self.assertIn("sdk/notes.Md:1 → docs/说明.mD#缺失（锚点不存在）", result.stdout)
                self.assertEqual("sdk/README.MD:2 → ../shared.md" in result.stdout, bool(args))
                self.assertNotIn("other.md", result.stdout)
                self.assertIn(f"{expected} links resolved", result.stdout)

    def test_top_level_fence_indentation(self):
        """<summary>过度缩进的标记既不能吞掉正文，也不能让围栏中的示例参与检查。</summary>"""
        for marker in ("```", "~~~"):
            for indent in ("    ", "\t", "  \t"):
                with self.subTest(marker=marker, indent=indent):
                    result = self.check_docs({
                        "guide.md": (
                            f"{indent}{marker}text\n{indent}[缩进示例](indented.md)\n\n[正文](missing.md)\n\n"
                            f"   {marker}\n{indent}{marker}\n[示例](sample.md)\n{marker}\n"
                            "# 标题\n[有效](#标题)\n"
                        ),
                    })
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("guide.md:4 → missing.md", result.stdout)
                    self.assertNotIn("sample.md", result.stdout)
                    self.assertNotIn("indented.md", result.stdout)
                    self.assertIn("1/2 links resolved", result.stdout)

    def test_indented_example_does_not_consume_next_fence(self):
        """<summary>缩进示例结束后的首个正文行可能是另一段完整围栏。</summary>"""
        result = self.check_docs({
            "index.md": (
                "    ```md\n    [缩进](indented.md)\n\n"
                "  ~~~text\n[示例](sample.md)\n ~~~\n"
                "[正文](missing.md)\n"
            ),
        })
        self.assertEqual(result.returncode, 1)
        self.assertIn("index.md:7 → missing.md", result.stdout)
        self.assertIn("0/1 links resolved", result.stdout)

    def test_list_fence_indentation_is_relative_to_the_item(self):
        """<summary>列表内的开闭围栏各自相对正文起点缩进，空行与示例中的列表不改变起点。</summary>"""
        result = self.check_docs({
            "guide.md": (
                "- item\n\n  ```md\n  [示例](first.md)\n    ```\n\n"
                "# 恢复\n[正文](#恢复)\n[缺失](one.md)\n\n"
                "- item\n    ~~~\n  [示例](second.md)\n  ~~~\n\n"
                "10. item\n    - nested\n      ```\n      - inner\n      [示例](third.md)\n"
                "         ```\n    [正文](two.md)\n\n"
                "- ```md\n  [示例](fourth.md)\n  ```\n\n[正文](three.md)\n"
            ),
        })
        self.assertEqual(result.returncode, 1)
        self.assertIn("guide.md:9 → one.md", result.stdout)
        self.assertIn("guide.md:22 → two.md", result.stdout)
        self.assertIn("guide.md:28 → three.md", result.stdout)
        self.assertIn("1/4 links resolved", result.stdout)

    def test_thematic_break_is_not_a_list(self):
        """<summary>水平分隔线优先于列表标记，不能把后续顶层围栏变成列表内围栏。</summary>"""
        for separator in ("- - -", "* * *", "  ** *  *  ", "*\t*\t*", "-  --"):
            with self.subTest(separator=separator):
                result = self.check_docs({
                    "index.md": (
                        f"{separator}\n\n  ```md\n[示例](sample.md)\n  ```\n\n"
                        "# Real\n[正文](#real) [缺失](missing.md)\n"
                    ),
                })
                self.assertEqual(result.returncode, 1)
                self.assertIn("index.md:8 → missing.md", result.stdout)
                self.assertNotIn("sample.md", result.stdout)
                self.assertIn("1/2 links resolved", result.stdout)

    def test_thematic_break_inside_a_list_item(self):
        """<summary>列表起始行内的分隔线不应产生额外列表层级。</summary>"""
        for marker in ("- * * *", "+ - --", "* - - -"):
            with self.subTest(marker=marker):
                result = self.check_docs({
                    "index.md": (
                        f"{marker}\n\n    ```md\n  [示例](sample.md)\n"
                        "    ```\n\n  [正文](missing.md)\n"
                    ),
                })
                self.assertEqual(result.returncode, 1)
                self.assertIn("index.md:7 → missing.md", result.stdout)
                self.assertNotIn("sample.md", result.stdout)
                self.assertIn("0/1 links resolved", result.stdout)

    def test_indented_example_contains_literal_closing_markers(self):
        """<summary>缩进代码中的字面围栏不结束代码；只在退回正文列时恢复检查。</summary>"""
        result = self.check_docs({
            "index.md": (
                "    ```md\n    ```\n    [示例](first.md)\n\n"
                "    [仍为示例](second.md)\n\n[正文](missing.md)\n"
            ),
        })
        self.assertEqual(result.returncode, 1)
        self.assertIn("index.md:7 → missing.md", result.stdout)
        self.assertIn("0/1 links resolved", result.stdout)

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
