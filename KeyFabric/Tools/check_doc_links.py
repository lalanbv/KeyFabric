"""检查仓库内 Markdown 链接的目标文件与标题锚点。

覆盖：
- 相对链接（含 `#锚点`）与同文件锚点；
- 指向本仓库 `main` 的 GitHub 绝对链接（SDK 文档在镜像中须使用此形式）。

锚点按 GitHub 规则生成：取标题的渲染文本，转小写，删除字母、数字、
标记、连接符标点、空格和连字符以外的字符，空格换成连字符，重名依次加 -1、-2。

用法：python -B KeyFabric/Tools/check_doc_links.py [仓库根目录]
有失效链接时以非零状态退出，并逐条列出「文件:行 → 目标」。仅用标准库。
"""

import re
import subprocess
import sys
import unicodedata
from pathlib import Path
from urllib.parse import unquote

REPO_URL = re.compile(r"^https://github\.com/lalanbv/KeyFabric/(?:blob|tree)/main/([^#?]*)(?:#(.*))?$")
LINK = re.compile(r"(?<!!)\[(?:[^\[\]]|\[[^\]]*\])*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
FENCE = re.compile(r"^\s*(```|~~~)")


def tracked_markdown(root: Path) -> list[Path]:
    out = subprocess.run(["git", "-C", str(root), "ls-files", "*.md"], check=True, capture_output=True, text=True).stdout
    return [root / line for line in out.splitlines() if line]


def strip_inline(text: str) -> str:
    """近似 GitHub 渲染后的标题文本：去掉链接地址、代码反引号、强调标记和 HTML 标签。"""
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = text.replace("`", "")
    text = re.sub(r"(\*\*|__|\*|_)(?=\S)(.+?)(?<=\S)\1", r"\2", text)
    return text


def slug(text: str) -> str:
    kept = []
    for ch in strip_inline(text).lower():
        cat = unicodedata.category(ch)
        if ch in (" ", "-") or cat[0] in ("L", "M", "N") or cat == "Pc":
            kept.append(ch)
    return "".join(kept).replace(" ", "-")


def lines_outside_fences(path: Path):
    in_fence = False
    for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if not in_fence:
            yield no, line


def anchors_of(path: Path, cache: dict) -> set[str]:
    if path not in cache:
        seen: dict[str, int] = {}
        result = set()
        for _, line in lines_outside_fences(path):
            m = HEADING.match(line)
            if not m:
                continue
            base = slug(m.group(2))
            n = seen.get(base, 0)
            seen[base] = n + 1
            result.add(base if n == 0 else f"{base}-{n}")
        cache[path] = result
    return cache[path]


def links_in(path: Path):
    for no, line in lines_outside_fences(path):
        code_free = re.sub(r"`[^`]*`", "", line)
        for m in LINK.finditer(code_free):
            yield no, m.group(1)


def resolve(root: Path, src: Path, target: str):
    """返回 (目标文件或目录, 锚点)；外部链接返回 None。"""
    m = REPO_URL.match(target)
    if m:
        return root / unquote(m.group(1)), unquote(m.group(2)) if m.group(2) else None
    if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I):
        return None
    path_part, _, anchor = target.partition("#")
    dest = src if not path_part else (src.parent / unquote(path_part))
    return dest, unquote(anchor) if anchor else None


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    cache: dict = {}
    checked = 0
    broken = []
    for md in tracked_markdown(root):
        for no, target in links_in(md):
            r = resolve(root, md, target)
            if r is None:
                continue
            dest, anchor = r
            checked += 1
            rel = md.relative_to(root).as_posix()
            if not dest.exists():
                broken.append(f"{rel}:{no} → {target}（目标不存在）")
            elif anchor is not None and dest.is_file() and dest.suffix.lower() == ".md":
                if anchor.lower() not in anchors_of(dest.resolve(), cache):
                    broken.append(f"{rel}:{no} → {target}（锚点不存在）")
    for b in broken:
        print(b)
    print(f"Docs: {checked - len(broken)}/{checked} links resolved")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
