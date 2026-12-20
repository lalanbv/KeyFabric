"""<summary>用指定的 RustSec 公告库快照审计当前 Git 提交中的全部 Cargo.lock。</summary>"""

import argparse
import io
import os
import subprocess
import sys
import tempfile
from pathlib import Path


REQUIRED_LOCKFILES = (
    "KeyFabric/KeyNexus/Cargo.lock",
    "KeyFabric/KeyNexus/Tests/runtime/Cargo.lock",
    "KeyFabric/KeyNexus/Tests/sdk-check/Cargo.lock",
    "KeyFabric/KeyScout/Cargo.lock",
    "KeyFabric/Tests/contract/Cargo.lock",
    "KeyFabric/Tests/interop/Cargo.lock",
    "KeyFabric/Tests/model/local-slot/Cargo.lock",
    "KeyFabric/Tests/model/loom/Cargo.lock",
    "KeyFabric/Tests/platform/Cargo.lock",
)


def git_output(root: Path, *arguments: str, input_bytes=None) -> bytes:
    """<summary>读取 Git 元数据和对象，保留原始字节以免转义路径或改变锁文件内容。</summary>

    <remarks>隔离调用者的 Git 环境，避免 hook 等场景的仓库设置覆盖明确指定的目录。</remarks>
    """
    env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="")
    return subprocess.run(
        ["git", "--no-replace-objects", "-C", str(root), *arguments],
        check=True, input=input_bytes, stdout=subprocess.PIPE,
        env=env,
    ).stdout


def database_snapshot(database: Path) -> tuple[str, str]:
    """<summary>拒绝混入已修改、未跟踪或被忽略内容的公告库，返回可追溯的提交。</summary>"""
    top = Path(os.fsdecode(git_output(database, "rev-parse", "--show-toplevel").rstrip(b"\n")))
    if top.resolve() != database:
        raise ValueError("--db 必须指向公告库根目录")
    if git_output(database, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored"):
        raise ValueError("公告库必须是干净的 Git 快照（含未跟踪及忽略项）")
    commit, date = git_output(database, "show", "-s", "--format=%H%n%cI", "HEAD").decode("ascii").splitlines()
    return commit, date


def materialize_database(database: Path, commit: str, destination: Path) -> None:
    """<summary>直接从固定 Git 树重建公告库，不依赖检出范围、转换规则或本地文件内容。</summary>"""
    entries = git_output(database, "ls-tree", "--full-tree", "-rtz", commit)
    destination.mkdir()
    files = []
    have_crate_advisory = False
    for entry in entries.rstrip(b"\0").split(b"\0"):
        if not entry:
            continue
        header, _, name = entry.partition(b"\t")
        mode, _, object_id = header.split()
        parts = os.fsdecode(name).split("/")
        if any(part in ("", ".", "..") or "\\" in part or ":" in part for part in parts):
            raise ValueError(f"公告库包含不支持的路径：{name!r}")
        target = destination.joinpath(*parts)
        if mode == b"040000":
            target.mkdir()
        elif mode in (b"100644", b"100755"):
            files.append((object_id, target))
            if len(parts) == 3 and parts[0] == "crates" and parts[-1].startswith("RUSTSEC-") and target.suffix == ".md":
                have_crate_advisory = True
        else:
            raise ValueError(f"公告库包含不支持的 Git 文件：{name!r}")
    if not have_crate_advisory or not (destination / "rust").is_dir():
        raise ValueError("公告库缺少受支持的 RustSec 公告布局")

    requests = b"".join(object_id + b"\n" for object_id, _ in files)
    blobs = io.BytesIO(git_output(database, "cat-file", "--batch", input_bytes=requests))
    for object_id, target in files:
        header = blobs.readline().split()
        if len(header) != 3 or header[:2] != [object_id, b"blob"]:
            raise ValueError(f"公告库无法读取 Git blob：{object_id!r}")
        size = int(header[2])
        contents = blobs.read(size)
        if len(contents) != size or blobs.read(1) != b"\n":
            raise ValueError(f"公告库 Git blob 数据不完整：{object_id!r}")
        with target.open("xb") as output:
            output.write(contents)
    if blobs.read(1):
        raise ValueError("公告库返回了多余的 Git blob 数据")


def audit_locks(root: Path, database: Path, *, required_lockfiles=REQUIRED_LOCKFILES) -> int:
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
    missing = set(required_lockfiles).difference(name for _, _, name in locks)
    if missing:
        paths = ", ".join(ascii(name) for name in sorted(missing))
        raise ValueError(f"源提交 {source} 缺少必需的 Cargo.lock：{paths}")

    print(f"Source: {source}\nRustSec database: {snapshot[0]} ({snapshot[1]})", flush=True)
    failed = 0
    rejected = 0
    with tempfile.TemporaryDirectory(prefix="keyfabric-rustsec-") as isolated:
        advisory_files = Path(isolated) / "advisories"
        materialize_database(database, snapshot[0], advisory_files)
        options = {"cwd": isolated, "env": {**os.environ, "CARGO_HOME": isolated}}
        subprocess.run(["cargo-audit", "audit", "--version"], check=True, **options)
        for mode, object_id, name in locks:
            print(f"\nCargo.lock: {name!a}", flush=True)
            if mode not in (b"100644", b"100755"):
                print("拒绝审计非普通 Git 文件", flush=True)
                rejected += 1
                continue
            contents = git_output(root, "cat-file", "blob", object_id)
            result = subprocess.run(
                ["cargo-audit", "audit", "--db", str(advisory_files), "--no-fetch", "--no-yanked", "--color", "never",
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
