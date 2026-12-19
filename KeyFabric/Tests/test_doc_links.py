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

    def test_query_is_not_part_of_the_path(self):
        """<summary>查询不影响同仓绝对链接、相对链接和镜像边界的判定，外部链接仍然忽略。</summary>"""
        main = "https://github.com/lalanbv/KeyFabric/blob/main"
        files = {
            "sdk/guide.md": "# 标题\n",
            "sdk/a?b.md" if os.name != "nt" else "sdk/a b.md": "# 甲\n",
            "sdk/index.md": (
                f"[同仓缺失]({main}/missing.md?plain=1#heading)\n"
                f"[同仓有效]({main}/sdk/guide.md?plain=1#标题)\n"
                "[相对有效](guide.md?plain=1#标题)\n"
                "[相对锚点](guide.md?plain=1#缺失)\n"
                "[本页](?plain=1#缺失)\n"
                "[查询含斜杠](guide.md?from=../../x/..#标题)\n"
                "[外部](https://example.com/missing.md?plain=1)\n"
                "[别的分支](https://github.com/lalanbv/KeyFabric/blob/dev/missing.md?plain=1)\n"
                f"[编码]({'a%3Fb.md' if os.name != 'nt' else 'a%20b.md'}?plain=1#甲)\n"
                "[编码的缺失](guide.md%3Fplain=1)\n"
            ),
        }
        for args in ((), ("--mirror", "sdk")):
            with self.subTest(args=args):
                result = self.check_docs(files, *args)
                self.assertEqual(result.returncode, 1)
                for line, reason in ((1, "目标不存在"), (4, "锚点不存在"), (5, "锚点不存在"), (10, "目标不存在")):
                    self.assertRegex(result.stdout, rf"sdk/index\.md:{line} → .*（{reason}）")
                self.assertIn("4/8 links resolved", result.stdout)

    def test_mirror_boundary_ignores_the_query_only(self):
        """<summary>越界又返回的路径仍被拒绝，查询里的路径段不计入层级。</summary>"""
        result = self.check_docs({
            "sdk/guide.md": "# 标题\n",
            "sdk/docs/index.md": (
                "[有效](../guide.md?x=/../../..#标题)\n"
                "[越界又返回](../../sdk/guide.md?plain=1)\n"
                "[查询不能补层级](../../shared.md?x=a/b/c)\n"
            ),
            "shared.md": "# 主库\n",
        }, "--mirror", "sdk")
        self.assertEqual(result.returncode, 1)
        for line in (2, 3):
            self.assertRegex(result.stdout, rf"sdk/docs/index\.md:{line} → .*在镜像中失效")
        self.assertIn("1/3 links resolved", result.stdout)

    def test_code_spans_pair_equal_backtick_runs(self):
        """<summary>只有等长反引号包住的内容是代码，同一行的真实链接不能漏检。</summary>"""
        code = (
            "`[示例](sample.md)`",
            "``[示例](sample.md)``",
            "`` ` [示例](sample.md) ` ``",
            "``` `` [示例](sample.md) ```",
            "`\\` [正文](#标题) `[示例](sample.md)`",
        )
        real = (
            "`[正文](missing.md)",
            "``[正文](missing.md)`",
            "`a` [正文](missing.md) `b`",
            "``a`b`` [正文](missing.md) ``c``",
            "``未闭合 `a` [正文](missing.md) `b`",
            "\\`[正文](missing.md)\\`",
            "[`名称`](missing.md)",
            "[``a`b``](missing.md)",
        )
        # 每行单独识别，放在同一文件中检查。
        result = self.check_docs({"index.md": "# 标题\n" + "\n".join(code) + "\n"})
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("1/1 links resolved", result.stdout)
        result = self.check_docs({"index.md": "\n".join(real) + "\n"})
        self.assertEqual(result.returncode, 1)
        for number, text in enumerate(real, 1):
            self.assertIn(f"index.md:{number} → missing.md", result.stdout, text)
        self.assertIn(f"0/{len(real)} links resolved", result.stdout)
        result = self.check_docs({"index.md": "[甲]`代码`(sample.md)\n"})
        self.assertIn("0/0 links resolved", result.stdout)


if __name__ == "__main__":
    unittest.main()
