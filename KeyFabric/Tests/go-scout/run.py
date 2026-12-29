#!/usr/bin/env python3
"""构建 keyscout-ffi 动态库与宿主测试程序，再用 Go 程序对照。需要 Rust、Go 与 gcc。

    python -B KeyFabric/Tests/go-scout/run.py

构建结果放在临时目录，运行后删除。Linux 上使用私有的 XDG_RUNTIME_DIR。Windows 上另以
CGO_ENABLED=0 构建并运行一次。
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCOUT = ROOT / "KeyScout" / "Cargo.toml"
INTEROP = ROOT / "Tests" / "interop" / "Cargo.toml"
HEADER_DIR = ROOT / "KeyScout" / "crates" / "keyscout-ffi" / "include"
LIBRARY = "keyscout_ffi.dll" if os.name == "nt" else "libkeyscout_ffi.so"


def artifacts(command):
    """运行 cargo，返回它报告的各项产物。"""
    done = subprocess.run(
        ["cargo", *command, "--locked", "--message-format=json-render-diagnostics"],
        stdout=subprocess.PIPE,
        check=True,
        encoding="utf-8",
    )
    messages = map(json.loads, done.stdout.splitlines())
    return [message for message in messages if message["reason"] == "compiler-artifact"]


def only(found, what):
    if len(found) != 1:
        sys.exit(f"{what}：找到 {len(found)} 个")
    return Path(found[0])


def build(work, env, cgo):
    """检查并构建 Go 程序，返回它的路径。动态库与它在同一目录。"""
    program = work / f"go-scout-cgo{cgo}{'.exe' if os.name == 'nt' else ''}"
    env = env | {"CGO_ENABLED": cgo}
    subprocess.run(["go", "vet", "."], cwd=HERE, env=env, check=True)
    subprocess.run(["go", "build", "-o", str(program), "."], cwd=HERE, env=env, check=True)
    return program


def build_library():
    return only(
        [
            name
            for item in artifacts(["build", "--manifest-path", str(SCOUT), "-p", "keyscout-ffi"])
            for name in item["filenames"]
            if Path(name).name == LIBRARY
        ],
        "动态库",
    )


def build_host():
    return only(
        [
            item["executable"]
            for item in artifacts(
                ["test", "--no-run", "--manifest-path", str(INTEROP)]
                + ["--test", "scout_host_transport"]
            )
            if item["executable"] and item["target"]["name"] == "scout_host_transport"
        ],
        "宿主测试程序",
    )


def main():
    library, host = build_library(), build_host()
    for tool in ("go", "gcc"):
        if shutil.which(tool) is None:
            sys.exit(f"找不到 {tool}")

    with tempfile.TemporaryDirectory(prefix="kfgo-") as name:
        work = Path(name)
        # 目录里只放动态库，链接器才不会选中同名的静态库。
        shutil.copy2(library, work / LIBRARY)
        # Go 只识别整个参数外的引号。
        env = os.environ | {
            "CGO_CFLAGS": f'"-I{HEADER_DIR.as_posix()}"',
            "CGO_LDFLAGS": f'"-L{work.as_posix()}"',
            "GOFLAGS": "-mod=readonly",
            "GOTOOLCHAIN": "local",
        }
        unformatted = subprocess.run(
            ["gofmt", "-l", "."], cwd=HERE, check=True, capture_output=True, encoding="utf-8"
        ).stdout.split()
        if os.name != "nt" and unformatted:
            sys.exit(f"gofmt：{unformatted}")
        programs = [build(work, env, "1")]
        if os.name == "nt":
            programs.append(build(work, env, "0"))
        if os.name != "nt":
            run_dir = work / "run"
            run_dir.mkdir(mode=0o700)
            env |= {"XDG_RUNTIME_DIR": str(run_dir), "LD_LIBRARY_PATH": str(work)}
        sys.stdout.flush()
        for program in programs:
            done = subprocess.run([str(program), str(host)], env=env, timeout=120)
            if done.returncode:
                sys.exit(done.returncode)


if __name__ == "__main__":
    main()
