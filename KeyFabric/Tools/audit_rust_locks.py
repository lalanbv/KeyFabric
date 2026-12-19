"""<summary>用指定的 RustSec 公告库快照审计当前 Git 提交中的全部 Cargo.lock。</summary>"""

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def git_output(root: Path, *arguments: str) -> bytes:
    """<summary>读取 Git 元数据和对象，保留原始字节以免转义路径或改变锁文件内容。</summary>"""
    return subprocess.run(["git", "-C", str(root), *arguments], check=True, stdout=subprocess.PIPE).stdout


def database_snapshot(database: Path) -> tuple[str, str]:
    """<summary>拒绝混入已修改、未跟踪或被忽略内容的公告库，返回可追溯的提交。</summary>"""
    top = Path(os.fsdecode(git_output(database, "rev-parse", "--show-toplevel").rstrip(b"\n")))
    if top.resolve() != database:
        raise ValueError("--db 必须指向公告库根目录")
    if git_output(database, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored"):
        raise ValueError("公告库必须是干净的 Git 快照（含未跟踪及忽略项）")
    commit, date = git_output(database, "show", "-s", "--format=%H%n%cI", "HEAD").decode("ascii").splitlines()
    return commit, date


def audit_locks(root: Path, database: Path) -> int:
    """<summary>扫描固定提交中的普通锁文件，汇总所有结果；缺失范围或任何拒绝、失败均返回非零。</summary>

    <remarks>按 Git blob 取内容，不读取暂存区或工作区，也不跟随锁文件符号链接。</remarks>
    """
    source = git_output(root, "rev-parse", "--verify", "HEAD^{commit}").strip().decode("ascii")
    snapshot = database_snapshot(database)
    entries = git_output(root, "ls-tree", "--full-tree", "-rz", source)
    locks = []
    for entry in entries.split(b"\0"):
        header, _, name = entry.partition(b"\t")
        if name.rsplit(b"/", 1)[-1] == b"Cargo.lock":
            mode, _, object_id = header.split()
            locks.append((mode, object_id.decode("ascii"), os.fsdecode(name)))
    if not locks:
        raise ValueError(f"源提交 {source} 未找到任何 Cargo.lock")

    print(f"Source: {source}\nRustSec database: {snapshot[0]} ({snapshot[1]})", flush=True)
    failed = 0
    rejected = 0
    with tempfile.TemporaryDirectory(prefix="keyfabric-rustsec-") as isolated:
        options = {"cwd": isolated, "env": {**os.environ, "CARGO_HOME": isolated}}
        subprocess.run(["cargo-audit", "audit", "--version"], check=True, **options)
        for mode, object_id, name in locks:
            print(f"\nCargo.lock: {name!r}", flush=True)
            if mode not in (b"100644", b"100755"):
                print("拒绝审计非普通 Git 文件", flush=True)
                rejected += 1
                continue
            contents = git_output(root, "cat-file", "blob", object_id)
            result = subprocess.run(
                ["cargo-audit", "audit", "--db", str(database), "--no-fetch", "--no-yanked", "--color", "never",
                 "--file", "-"],
                input=contents,
                **options,
            )
            if result.returncode != 0:
                failed += 1
    if database_snapshot(database) != snapshot:
        raise ValueError("公告库在审计期间发生变动，结果无效")
    passed = len(locks) - failed - rejected
    print(f"RustSec lockfiles: {len(locks)} total, {passed} passed, {failed} nonzero, {rejected} rejected")
    return int(bool(failed or rejected))


def main() -> int:
    """<summary>解析公告库路径并运行离线审计；配置或工具错误也返回非零。</summary>"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True, help="干净的 RustSec 公告库根目录")
    config = parser.parse_args()
    try:
        return audit_locks(Path.cwd(), config.db.resolve(strict=True))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"RustSec 审计未完成：{error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
