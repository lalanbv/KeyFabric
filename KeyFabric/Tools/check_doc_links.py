"""检查仓库内 Markdown 链接的目标文件与标题锚点。

覆盖已跟踪的 `.md` 文件（扩展名不区分大小写）：
- 相对链接（含 `#锚点`）与同文件锚点；
- 指向本仓库 `main` 的 GitHub 绝对链接（SDK 文档在镜像中须使用此形式）。

`--mirror <子树>` 只检查该子树内的 Markdown，并把子树当作镜像仓库的根：
相对链接解析到子树之外即判为失效（镜像检出中不存在该文件），离开子树的
链接须改用上述绝对链接。绝对链接仍按本仓库核对。

链接先按字面拆成路径、查询与片段，再解码：查询不参与核对，文件名中的问号须写成 %3F。
行内代码按行识别，等长反引号配对，未配对的按正文处理；跨行的行内代码不支持。

锚点按 GitHub 规则生成：取标题的渲染文本，转小写，删除字母、数字、
标记、连接符标点、空格和连字符以外的字符，空格换成连字符，重名依次加 -1、-2。

用法：python -B KeyFabric/Tools/check_doc_links.py [--mirror 子树] [仓库根目录]
有失效链接时以非零状态退出，并逐条列出「文件:行 → 目标」。仅用标准库。
"""

import os
import re
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Iterator
from urllib.parse import unquote

REPO_URL = re.compile(r"^https://github\.com/lalanbv/KeyFabric/(?:blob|tree)/main/([^?#]*)(?:\?[^#]*)?(?:#(.*))?$")
LINK = re.compile(r"(?<!!)\[(?:[^\[\]]|\[[^\]]*\])*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
# 依次为转义字符、等长反引号包住的行内代码、未配对的反引号串。
CODE_SPAN = re.compile(r"\\.|(`+)(?!`).+?(?<!`)\1(?!`)|`+")
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
FENCE = re.compile(r"(`{3,}|~{3,})")
LIST_ITEM = re.compile(r"(?:[-+*]|[0-9]{1,9}[.)])( +|$)")
THEMATIC_BREAK = re.compile(r"(?:-(?: *-){2,}|\*(?: *\*){2,}) *$")
MARKDOWN_SUFFIXES = (b".md", b".mD", b".Md", b".MD")


def tracked_markdown(root: Path, scope: str = ".") -> list[Path]:
    """<summary>按字面路径枚举指定范围内及更深层级的已跟踪 Markdown 文件。</summary>

    <remarks>使用 NUL 分隔原始路径，避免 Git 转义中文文件名。按目录字面量递归匹配零层或多层目录。</remarks>
    """
    out = subprocess.run(
        ["git", "-C", str(root), "--literal-pathspecs", "ls-files", "-z", "--", scope],
        check=True,
        capture_output=True,
    ).stdout
    return [root / os.fsdecode(name) for name in out.split(b"\0") if name.endswith(MARKDOWN_SUFFIXES)]


def configure_standard_streams() -> None:
    """<summary>把诊断输出切换为 UTF-8 并保留不可编码字符。</summary>

    <remarks>Windows 重定向输出可能使用 cp1252，不能编码箭头或中文。内存文本流无需重设编码。</remarks>
    """
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")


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


def item_content(line: str, column: int, margins: list[int]) -> int:
    """<summary>分隔线优先于列表。按列表正文列维护相对缩进；标记后超过四个空格时只取一个作为分隔。</summary>"""
    while column < margins[-1]:
        margins.pop()
    # 只在同种标记组成的行尾尝试匹配分隔线，避免逐层重复扫描长列表前缀。
    rule_start = min(len(line.rstrip(" -\n")), len(line.rstrip(" *\n")))
    while column < margins[-1] + 4:
        if column >= rule_start and THEMATIC_BREAK.match(line, column):
            break
        item = LIST_ITEM.match(line, column)
        if not item:
            break
        padding = len(item.group(1))
        margins.append(item.start(1) + (padding if 1 <= padding <= 4 else 1))
        column = item.end()
    return column


def lines_outside_fences(path: Path) -> Iterator[tuple[int, str]]:
    """<summary>逐行读取正文，保留原始行号，不缓存整篇文档。</summary>

    <remarks>开闭围栏各自最多相对所在列表缩进三列。示例内不更新列表层级；
    离开容器的首行重新判定。结束围栏必须同种、至少等长且没有正文，短围栏可以出现在示例中。
    超出三列的缩进示例中，围栏只是示例文本，不能代替退格结束缩进区间。</remarks>
    """
    margins = [0]
    fence = ""
    indentation = 0
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            expanded = line.expandtabs(4)
            column = len(expanded) - len(expanded.lstrip(" "))
            if indentation and column >= indentation:
                continue
            indentation = 0
            if fence and column >= margins[-1]:
                match = FENCE.match(expanded, column)
                if (
                    match
                    and column < margins[-1] + 4
                    and match.group(1).startswith(fence)
                    and not expanded[match.end():].strip()
                ):
                    fence = ""
                continue
            fence = ""
            column = item_content(expanded, column, margins)
            match = FENCE.match(expanded, column)
            if match and column >= margins[-1] + 4:
                indentation = margins[-1] + 4
            elif match and (match.group(1)[0] == "~" or "`" not in expanded[match.end():]):
                fence = match.group(1)
            else:
                yield line_number, line.rstrip("\n")


def anchors_of(path: Path, cache: dict[Path, set[str]]) -> set[str]:
    """<summary>生成 GitHub 兼容的标题锚点集合。</summary>

    <remarks>显式标题和自动编号共用已占用集合；每个基础名从上次编号继续，避免重复扫描。</remarks>
    """
    if path not in cache:
        suffixes: dict[str, int] = {}
        result = set()
        for _, line in lines_outside_fences(path):
            match = HEADING.match(line)
            if not match:
                continue
            base = slug(match.group(2))
            anchor = base
            if anchor in result:
                suffix = suffixes.get(base, 0)
                while anchor in result:
                    suffix += 1
                    anchor = f"{base}-{suffix}"
                suffixes[base] = suffix
            result.add(anchor)
        cache[path] = result
    return cache[path]


def links_in(path: Path) -> Iterator[tuple[int, str]]:
    """<summary>枚举正文链接，跳过行内代码。</summary>"""
    for line_number, line in lines_outside_fences(path):
        # 留一个空格，避免代码两侧的文字拼成新的链接。
        code_free = CODE_SPAN.sub(lambda span: " " if span.group(1) else span.group(), line)
        for match in LINK.finditer(code_free):
            yield line_number, match.group(1)


def split_target(target: str) -> tuple[str, str]:
    """<summary>把相对链接拆成未解码的路径与片段，去掉查询。</summary>"""
    path_part, _, fragment = target.partition("#")
    return path_part.partition("?")[0], fragment


def resolve(root: Path, src: Path, target: str):
    """返回 (目标文件或目录, 锚点)；外部链接返回 None。"""
    m = REPO_URL.match(target)
    if m:
        return root / unquote(m.group(1)), unquote(m.group(2)) if m.group(2) else None
    if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I):
        return None
    path_part, anchor = split_target(target)
    if path_part.startswith("/"):
        # GitHub 把以 / 开头的链接解析到仓库根，而非文件系统根。
        dest = root / unquote(path_part.lstrip("/"))
    else:
        dest = src if not path_part else (src.parent / unquote(path_part))
    return dest, unquote(anchor) if anchor else None


def outside(dest: Path, mirror: Path) -> bool:
    try:
        dest.resolve().relative_to(mirror)
    except ValueError:
        return True
    return False


def leaves_mirror(src: Path, target: str, mirror: Path) -> bool:
    """按链接字面判断：路径任一步越过子树根即在镜像中失效，即使之后又回到子树内。"""
    path_part = unquote(split_target(target)[0])
    if not path_part:
        return False
    if path_part.startswith("/"):
        return True
    base = src.parent.resolve().relative_to(mirror).as_posix()
    depth = 0 if base == "." else len(base.split("/"))
    for part in path_part.split("/"):
        if part == "..":
            depth -= 1
            if depth < 0:
                return True
        elif part not in ("", "."):
            depth += 1
    return False


def main() -> int:
    """<summary>检查 Markdown 链接并返回 CI 退出码。</summary>"""
    args = sys.argv[1:]
    scope = None
    if args[:1] == ["--mirror"]:
        if len(args) < 2:
            print("--mirror 缺少子树路径", file=sys.stderr)
            return 2
        scope, args = args[1].strip("/") or ".", args[2:]
    if len(args) > 1 or (args and args[0].startswith("-")):
        print("用法：check_doc_links.py [--mirror 子树] [仓库根目录]", file=sys.stderr)
        return 2
    root = Path(args[0] if args else ".").resolve()
    mirror = None
    if scope is not None:
        mirror = (root / scope).resolve()
        if not mirror.is_dir() or outside(mirror, root):
            print(f"子树不存在或不在仓库内：{scope}", file=sys.stderr)
            return 2
    cache: dict = {}
    checked = 0
    broken = 0
    for md in tracked_markdown(root, scope or "."):
        rel = md.relative_to(root).as_posix()
        for no, target in links_in(md):
            resolved = resolve(root, md, target)
            if resolved is None:
                continue
            dest, anchor = resolved
            checked += 1
            if mirror is not None and not REPO_URL.match(target) and leaves_mirror(md, target, mirror):
                reason = f"在镜像中失效：目标在 {scope} 之外，须用绝对链接"
            elif not dest.exists():
                reason = "目标不存在"
            elif (
                anchor is not None
                and dest.suffix.lower() == ".md"
                and dest.is_file()
                and anchor.lower() not in anchors_of(dest.resolve(), cache)
            ):
                reason = "锚点不存在"
            else:
                continue
            print(f"{rel}:{no} → {target}（{reason}）")
            broken += 1
    label = f"Docs ({scope} mirror)" if scope else "Docs"
    print(f"{label}: {checked - broken}/{checked} links resolved")
    return 1 if broken else 0


if __name__ == "__main__":
    configure_standard_streams()
    sys.exit(main())
