#!/usr/bin/env python3
"""把 KeyScout 控制器编译进固定提交的 magpie 源码，用合成配置与合成 Key 试一遍。

    python -B KeyFabric/Tests/magpie-pilot/run.py

需要 Rust、gcc、git 与 magpie go.mod 要求的 Go。会从 GitHub 下载 magpie 的源码，从 Go 模块代理
下载它的依赖。源码、构建结果与 magpie 的配置都在临时目录，运行后删除。不改动本用户的 magpie。
"""

import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCOUT = HERE.parent / "go-scout"
UPSTREAM = "https://github.com/yetone/magpie"
COMMIT = "7bd28cd9a6fa1233b3228c48c83625528b6298b3"
WINDOWS = os.name == "nt"
EXE = ".exe" if WINDOWS else ""
PROVIDER = "kf-pilot"
KEYS = ["kf-magpie-synthetic-1", "kf-magpie-synthetic-2"]
# 用户选的是排在后面的一把，不是 magpie 默认使用的第一把。
CHOSEN = KEYS[1]


def load_go_scout():
    spec = importlib.util.spec_from_file_location("go_scout_run", SCOUT / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fetch(tree):
    """取得固定提交的源码。git 按内容核对提交号。"""

    def git(*args):
        done = subprocess.run(
            ["git", "-c", "core.longpaths=true", "-C", str(tree), *args],
            check=True,
            stdout=subprocess.PIPE,
            encoding="utf-8",
        )
        return done.stdout.strip()

    tree.mkdir()
    git("init", "-q")
    git("fetch", "-q", "--depth", "1", UPSTREAM, COMMIT)
    git("checkout", "-q", "--detach", "FETCH_HEAD")
    if git("rev-parse", "HEAD") != COMMIT:
        sys.exit("取到的不是固定的提交")
    return git


def isolated(home):
    """magpie 的全部目录都在 home 之内，代理指向不通的本机端口，因此不访问外部网络。"""
    dead = "http://127.0.0.1:9"
    folders = {
        "HOME": home,
        "USERPROFILE": home,
        "XDG_CONFIG_HOME": home / ".config",
        "XDG_CACHE_HOME": home / ".cache",
        "XDG_DATA_HOME": home / ".local" / "share",
        "XDG_STATE_HOME": home / ".local" / "state",
        "XDG_RUNTIME_DIR": home / "run",
        "APPDATA": home / "AppData" / "Roaming",
        "LOCALAPPDATA": home / "AppData" / "Local",
    }
    for path in folders.values():
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    env = os.environ | {name: str(path) for name, path in folders.items()}
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        env |= {name: dead, name.lower(): dead}
    return env | {"NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}


def snapshot(home):
    """配置目录中每个文件的摘要。"""
    config = home / ".config" / "magpie"
    return {
        path.relative_to(config).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(config.rglob("*"))
        if path.is_file()
    }


def changed(before, after):
    return {name for name in before.keys() | after.keys() if before.get(name) != after.get(name)}


def main():
    for tool in ("cargo", "gcc", "git", "go"):
        if shutil.which(tool) is None:
            sys.exit(f"找不到 {tool}")
    scout = load_go_scout()
    library, host = scout.build_library(), scout.build_host()

    with tempfile.TemporaryDirectory(prefix="kfmp-", ignore_cleanup_errors=True) as name:
        work = Path(name).resolve()
        tree, home, output = work / "src", work / "home", work / "out"
        git = fetch(tree)
        output.mkdir()
        shutil.copy2(library, output)
        go = os.environ | {"GOFLAGS": "-mod=readonly", "GOTOOLCHAIN": "local"}

        def build(package, program, **env):
            tags = "nogui,grpcnotrace"
            command = ["go", "build", "-trimpath", "-tags", tags, "-o", str(program), package]
            subprocess.run(command, cwd=tree, env=go | env, check=True)

        # 原样的 magpie，与发行的命令行版本一样不用 cgo。
        magpie = output / f"magpie{EXE}"
        build(".", magpie, CGO_ENABLED="0")

        env = isolated(home)

        def ask(*args, text=None):
            done = subprocess.run(
                [str(magpie), *args],
                env=env,
                input=text,
                stdout=subprocess.PIPE,
                encoding="utf-8",
                timeout=60,
            )
            if done.returncode:
                sys.exit(f"magpie {' '.join(args)}：退出码 {done.returncode}")
            return done.stdout

        def look():
            return ask("provider", "keys", PROVIDER).split(), ask("provider", "show", PROVIDER)

        ask("provider", "add", PROVIDER, "url=http://127.0.0.1:9/v1", "models=synthetic")
        ask("provider", "keys", PROVIDER, "add", "-", text="\n".join(KEYS))
        look()
        # magpie 自己每次运行都会改写的文件不计入比较。
        settled = snapshot(home)
        shown = look()
        before = snapshot(home)
        own = changed(settled, before)
        if shown[0] != KEYS or "providers.json" not in before or "providers.json" in own:
            sys.exit("magpie 的合成配置不符合预期")

        # 只新增一个目录，不改动 magpie 的任何文件。
        package = tree / "cmd" / "keyscout-pilot"
        package.mkdir(parents=True)
        shared = [SCOUT / file for file in ("main.go", "cgo.go", "nocgo_windows.go")]
        for file in shared + sorted(HERE.glob("*.go")):
            shutil.copy2(file, package)
        pilot = output / f"keyscout-pilot{EXE}"
        # Windows 版 magpie 不用 cgo。Linux 上不经 cgo 装载动态库需要第三方包，因此用 cgo。
        build(
            "./cmd/keyscout-pilot",
            pilot,
            CGO_ENABLED="0" if WINDOWS else "1",
            CGO_CFLAGS=f'"-I{scout.HEADER_DIR.as_posix()}"',
            CGO_LDFLAGS=f'"-L{output.as_posix()}"',
        )
        if git("status", "--porcelain", "--untracked-files=normal") != "?? cmd/":
            sys.exit("magpie 的源码有改动")

        choice = {
            "KFPILOT_PROVIDER": PROVIDER,
            # magpie 以 SHA-256 的前 5 字节指代一把 Key。
            "KFPILOT_KEY": hashlib.sha256(CHOSEN.encode()).hexdigest()[:10],
            "LD_LIBRARY_PATH": str(output),
        }
        sys.stdout.flush()
        done = subprocess.run([str(pilot), str(host)], env=env | choice, timeout=120)
        if done.returncode:
            sys.exit(done.returncode)

        touched = changed(before, snapshot(home)) - own
        if touched:
            sys.exit(f"试点改动了 magpie 的配置目录：{sorted(touched)}")
        if look() != shown:
            sys.exit("试点之后 magpie 的显示不同")
        print(f"magpie {COMMIT[:7]} 的源码、配置与命令行输出不变（magpie 自行改写：{sorted(own)}）")


if __name__ == "__main__":
    # Windows 上重定向后的默认编码可能写不出中文。
    sys.stdout.reconfigure(encoding="utf-8")
    main()
