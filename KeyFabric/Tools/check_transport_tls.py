"""<summary>离线核对两个传输包在正式和测试构建中的 TLS 特性。</summary>"""

import argparse
import re
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ENDPOINTS = ("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu")
NON_ENDPOINT = "aarch64-apple-darwin"
NEXUS = "keynexus-transport"
SCOUT = "keyscout-transport"
PACKAGES = {NEXUS: "KeyNexus", SCOUT: "KeyScout"}


def dependency_tree(package: str, target: str, control: bool, dev: bool) -> str:
    """<summary>分别在对应 SDK 根目录运行，只读取锁定依赖，不下载或构建代码。</summary>"""
    command = [
        "cargo", "tree", "--manifest-path", "Cargo.toml", "--locked", "--offline",
        "--color", "never", "--target", target, "-p", package,
        "--edges", "normal,build,dev" if dev else "normal,build",
        "--prefix", "depth", "--format", "|{p}|{f}",
    ]
    if control:
        command.extend(["--features", "control"])
    result = subprocess.run(
        command, cwd=ROOT / PACKAGES[package], capture_output=True, check=True,
        encoding="utf-8", timeout=60,
    )
    return result.stdout


def validate(tree: str, package: str, target: str, control: bool, dev: bool) -> str:
    """<summary>确认根包、依赖深度和解析完整性；逐份检查特性并区分直接与传递依赖。</summary>"""
    rows = {}
    direct = set()
    previous_depth = 0
    for line in tree.splitlines():
        raw_depth, marker, record = line.removesuffix(" (*)").partition("|")
        description, separator, features = record.rpartition("|")
        match = re.fullmatch(r"([\w-]+) v\d+\.\d+\.\d+[\w.+-]*(?: \(.+\))?", description)
        if not marker or not separator or not match or not re.fullmatch(r"[0-9]+", raw_depth):
            return "invalid Cargo tree"
        try:
            depth = int(raw_depth)
        except ValueError:
            return "invalid Cargo tree"
        if not (1 <= depth <= previous_depth + 1 if rows else depth == 0):
            return "invalid Cargo tree depth"
        previous_depth = depth
        name = match.group(1)
        if not rows and name != package:
            return "wrong root package"
        if depth == 1:
            direct.add(name)
        enabled = frozenset(features.split(",")) if features else frozenset()
        rows.setdefault(name, set()).add((description, enabled))

    if len(rows.get(package, ())) != 1:
        return "missing or ambiguous root"
    _, root_features = next(iter(rows[package]))
    if ("control" in root_features) != control:
        return "unexpected control feature"
    if any("parsing" in enabled for _, enabled in rows.get("time", ())):
        return "unexpected time parsing feature"
    if package == NEXUS and not control:
        return "unexpected default dependency" if len(rows) != 1 else ""
    delegate = "keynexus-host" if package == NEXUS else "keyscout-core"
    if len(rows.get(delegate, ())) != 1:
        return "missing or ambiguous SDK dependency"
    if control and "control" not in next(iter(rows[delegate]))[1]:
        return "missing host control feature"
    if target == NON_ENDPOINT and not dev:
        if {"rustls", "rcgen", "ring"} & rows.keys():
            return "unexpected TLS dependency"
        if package == NEXUS and "zeroize" in direct:
            return "unexpected direct zeroize dependency"
        return ""

    required = {
        "rustls": {"ring", "std", "tls12"} if dev else {"ring", "std"},
        "rcgen": {"crypto", "ring", "zeroize"},
    }
    for name in ("rustls", "rcgen", "ring", "zeroize"):
        if len(rows.get(name, ())) != 1:
            return f"missing or ambiguous {name}"
        _, enabled = next(iter(rows[name]))
        if name in required and enabled != required[name]:
            return f"unexpected {name} features"
    return ""


def main() -> int:
    """<summary>每个目标独立跑五项；仅输出固定检查标签，不转发路径、依赖树和原始错误。</summary>"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--include-non-endpoint", action="store_true", help="另核对 macOS arm64")
    args = parser.parse_args()
    targets = ENDPOINTS + ((NON_ENDPOINT,) if args.include_non_endpoint else ())
    cases = (
        (NEXUS, False, False), (NEXUS, True, False), (NEXUS, True, True),
        (SCOUT, False, False), (SCOUT, False, True),
    )
    passed = 0
    for target in targets:
        for package, control, dev in cases:
            try:
                tree = dependency_tree(package, target, control, dev)
                reason = validate(tree, package, target, control, dev)
            except (OSError, subprocess.SubprocessError, UnicodeError):
                reason = "Cargo tree unavailable"
            mode = "control" if control else "default"
            scope = "with-dev" if dev else "normal+build"
            print(target, package, mode, scope, f"FAIL: {reason}" if reason else "OK")
            passed += not reason
    total = len(targets) * len(cases)
    print(f"TLS dependency checks: {passed}/{total}")
    return 0 if passed == total and total else 1


if __name__ == "__main__":
    raise SystemExit(main())
