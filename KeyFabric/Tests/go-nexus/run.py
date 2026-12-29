#!/usr/bin/env python3
"""构建两个 SDK 的动态库，再用 Go 宿主对照。需要 Rust、Go 与 gcc。

    python -B KeyFabric/Tests/go-nexus/run.py

构建结果放在临时目录，运行后删除。Windows 上另以 CGO_ENABLED=0 构建并运行一次。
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
WINDOWS = os.name == "nt"


def include(sdk, package):
    return ROOT / sdk / "crates" / package / "include"


def library(sdk, package):
    """构建一个动态库，返回 cargo 报告的路径。"""
    name = package.replace("-", "_")
    name = f"{name}.dll" if WINDOWS else f"lib{name}.so"
    done = subprocess.run(
        ["cargo", "build", "--manifest-path", str(ROOT / sdk / "Cargo.toml"), "-p", package]
        + ["--locked", "--message-format=json-render-diagnostics"],
        stdout=subprocess.PIPE,
        check=True,
        encoding="utf-8",
    )
    found = [
        path
        for message in map(json.loads, done.stdout.splitlines())
        if message["reason"] == "compiler-artifact"
        for path in message["filenames"]
        if Path(path).name == name
    ]
    if len(found) != 1:
        sys.exit(f"{name}：找到 {len(found)} 个")
    return Path(found[0])


def main():
    for tool in ("go", "gcc"):
        if shutil.which(tool) is None:
            sys.exit(f"找不到 {tool}")
    libraries = [library("KeyNexus", "keynexus-ffi"), library("KeyScout", "keyscout-ffi")]
    headers = [include("KeyNexus", "keynexus-ffi"), include("KeyScout", "keyscout-ffi")]

    with tempfile.TemporaryDirectory(prefix="kfgo-") as name:
        work = Path(name)
        # 目录里只放动态库，链接器才不会选中同名的静态库。
        for path in libraries:
            shutil.copy2(path, work)
        # Go 只识别整个参数外的引号。
        env = os.environ | {
            "CGO_CFLAGS": " ".join(f'"-I{path.as_posix()}"' for path in headers),
            "CGO_LDFLAGS": f'"-L{work.as_posix()}"',
            "GOFLAGS": "-mod=readonly",
            "GOTOOLCHAIN": "local",
        }
        if not WINDOWS:
            env["LD_LIBRARY_PATH"] = str(work)
            unformatted = subprocess.run(
                ["gofmt", "-l", "."], cwd=HERE, check=True, capture_output=True, encoding="utf-8"
            ).stdout.split()
            if unformatted:
                sys.exit(f"gofmt：{unformatted}")
        for cgo in ("1", "0") if WINDOWS else ("1",):
            program = work / f"go-nexus-cgo{cgo}{'.exe' if WINDOWS else ''}"
            env["CGO_ENABLED"] = cgo
            subprocess.run(["go", "vet", "."], cwd=HERE, env=env, check=True)
            subprocess.run(["go", "build", "-o", str(program), "."], cwd=HERE, env=env, check=True)
            done = subprocess.run([str(program)], env=env, timeout=120)
            if done.returncode:
                sys.exit(done.returncode)


if __name__ == "__main__":
    main()
