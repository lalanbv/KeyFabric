"""检查仓库内 Markdown 链接的目标文件与标题锚点。

覆盖：
- 相对链接（含 `#锚点`）与同文件锚点；
- 指向本仓库 `main` 的 GitHub 绝对链接（SDK 文档在镜像中须使用此形式）。

`--mirror <子树>` 只检查该子树内的 Markdown，并把子树当作镜像仓库的根：
相对链接解析到子树之外即判为失效（镜像检出中不存在该文件），离开子树的
链接须改用上述绝对链接。绝对链接仍按本仓库核对。

锚点按 GitHub 规则生成：取标题的渲染文本，转小写，删除字母、数字、
标记、连接符标点、空格和连字符以外的字符，空格换成连字符，重名依次加 -1、-2。

用法：python -B KeyFabric/Tools/check_doc_links.py [--mirror 子树] [仓库根目录]
有失效链接时以非零状态退出，并逐条列出「文件:行 → 目标」。仅用标准库。
"""

import posixpath
import os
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


def tracked_markdown(root: Path, scope: str = ".") -> list[Path]:
    """<summary>枚举指定范围内的已跟踪 Markdown 文件。</summary>

    <remarks>使用 NUL 分隔的 Git 输出，避免 Windows 默认对中文路径加引号。</remarks>
    """
    out = subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "ls-files",
            "-z",
            "--",
            f":(glob){scope}/**/*.md",
            f":(glob){scope}/*.md",
        ]
        if scope != "."
        else ["git", "-C", str(root), "ls-files", "-z", "--", ":(glob)**/*.md", ":(glob)*.md"],
        check=True,
        capture_output=True,
        text=False,
    ).stdout
    return [root / os.fsdecode(name) for name in out.split(b"\0") if name]


def configure_standard_streams() -> None:
    """<summary>把诊断输出切换为 UTF-8 并保留不可编码字符。</summary>

    <remarks>GitHub Windows 运行器可能把重定向的 stdout 绑定到 cp1252。这里不吞掉
    UnicodeEncodeError，而是先输出诊断本身；如果流不支持 reconfigure，则退回只降低
    错误处理的严格度，保证链接检查结果始终完整。</remarks>
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            try:
                stream.errors = "backslashreplace"
            except (AttributeError, ValueError, OSError):
                pass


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
    path_part = unquote(target.partition("#")[0])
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
    configure_standard_streams()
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
    broken = []
    for md in tracked_markdown(root, scope or "."):
        for no, target in links_in(md):
            r = resolve(root, md, target)
            if r is None:
                continue
            dest, anchor = r
            checked += 1
            rel = md.relative_to(root).as_posix()
            if mirror is not None and not REPO_URL.match(target) and leaves_mirror(md, target, mirror):
                broken.append(f"{rel}:{no} → {target}（在镜像中失效：目标在 {scope} 之外，须用绝对链接）")
            elif not dest.exists():
                broken.append(f"{rel}:{no} → {target}（目标不存在）")
            elif anchor is not None and dest.is_file() and dest.suffix.lower() == ".md":
                if anchor.lower() not in anchors_of(dest.resolve(), cache):
                    broken.append(f"{rel}:{no} → {target}（锚点不存在）")
    for b in broken:
        print(b)
    label = f"Docs ({scope} mirror)" if scope else "Docs"
    print(f"{label}: {checked - len(broken)}/{checked} links resolved")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
