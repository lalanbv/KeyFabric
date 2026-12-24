"""<summary>用临时整数记录验证跨进程交接的快照边界。仅作设计对照，不接入实际宿主。</summary>"""

from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import tempfile
from typing import NamedTuple

# 需要读取 SQLite 原始错误码，不能仅凭本地化错误文本判断是否为范围占用。
if sys.version_info < (3, 11):
    sys.exit("交接对照需要 Python 3.11 或更新版本")


class State(NamedTuple):
    """<summary>用一个范围、一项批准和完整待办编号表示可观察的非秘密状态。</summary>"""

    epoch: int
    clean: int
    approved: int
    pending: tuple[int, ...]


OLD = State(1, 1, 1, ())
INTERRUPTED = State(2, 0, 0, (101,))
# 每行依次为前一写者退出后的真实状态、是否允许沿用批准、下一代运行标记。
# 分开改变三个条件，防止一个正确的阻断掩盖另一个漏检。
CASES = {
    "rollback": (OLD, True, State(2, 0, 1, ())),
    "commit": (INTERRUPTED, False, State(3, 0, 0, (101,))),
    "unclean": (State(2, 0, 1, ()), False, State(3, 0, 0, ())),
    "revoked": (State(2, 1, 0, ()), False, State(3, 0, 0, ())),
    "pending": (State(2, 1, 1, (101,)), False, State(3, 0, 0, (101,))),
}


class CheckFailed(RuntimeError):
    """<summary>只携带可公开的固定判据名称，其他异常不透传其参数。</summary>"""


def require(ok, reason):
    """<summary>优化模式下也必须执行的判据，不输出路径或数据库内容。</summary>"""
    if not ok:
        raise CheckFailed(reason)


@contextmanager
def metadata(root):
    """<summary>每条元数据连接分别设置并检查日志和同步选项。关闭连接不隐式提交。</summary>"""
    with closing(sqlite3.connect(root / "metadata.db", isolation_level=None, timeout=2)) as db:
        require(db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",), "WAL")
        for name, value in (("synchronous", 2), ("fullfsync", 1), ("wal_autocheckpoint", 0)):
            db.execute(f"PRAGMA {name}={value}")
            require(db.execute(f"PRAGMA {name}").fetchone() == (value,), name)
        yield db


@contextmanager
def owner(root):
    """<summary>另一临时库的写事务只模拟合作进程的单写者权限，不改变元数据连接的快照。</summary>"""
    with closing(sqlite3.connect(root / "owner.db", isolation_level=None, timeout=0)) as lock:
        lock.execute("BEGIN IMMEDIATE")
        yield
        lock.execute("ROLLBACK")


def read(db):
    """<summary>调用者持有读或写事务，在同一快照中核对唯一标记和完整待办列表。</summary>"""
    require(db.in_transaction, "缺少判定事务")
    (marker,) = db.execute("SELECT epoch, clean, approved FROM marker")
    pending = tuple(row[0] for row in db.execute("SELECT task FROM pending ORDER BY task"))
    return State(*marker, pending)


def worker():
    """<summary>子进程只在父进程新建的工作目录内操作。两类提交结果均无业务回执。</summary>"""
    # 不接收外部数据库路径。先核对本轮临时目录标识，避免直接启动内部模式误建数据库。
    require(not sys.stdin.isatty(), "内部模式需要父进程")
    token, mode = sys.stdin.buffer.read(64).decode("ascii").split()
    require(len(token) == 32 and all(c in "0123456789abcdef" for c in token), "无效实验标识")
    root = Path.cwd() / token
    require(root.is_dir() and not root.is_symlink(), "无效实验目录")
    for name in ("owner.db", "metadata.db"):
        require((root / name).is_file() and not (root / name).is_symlink(), "缺少实验库")
    if mode == "contender":
        try:
            with owner(root):
                raise CheckFailed("竞争者取得写权")
        except sqlite3.OperationalError as error:
            require(error.sqlite_errorcode == sqlite3.SQLITE_BUSY, "未确认范围占用")
        return 37
    require(mode in CASES, "未知退出时点")
    with owner(root), metadata(root) as db:
        db.execute("BEGIN IMMEDIATE")
        require(read(db) == OLD, "写入前状态不符")
        db.execute(
            "UPDATE marker SET epoch=2, clean=?, approved=?",
            (int(mode in ("revoked", "pending")), int(mode in ("unclean", "pending"))),
        )
        if mode in ("rollback", "commit", "pending"):
            db.execute("INSERT INTO pending VALUES(101)")
        expected = INTERRUPTED if mode == "rollback" else CASES[mode][0]
        require(read(db) == expected, "退出前事务内容不符")
        if mode != "rollback":
            db.execute("COMMIT")
        # 专用子进程模拟客户端突然退出。故意不执行连接清理，父进程必须重新判定。
        os._exit(47)


def run_worker(root, mode):
    """<summary>同步等待一个子进程。超时由 run 终止并回收，任何非预期退出或输出均作废。</summary>"""
    command = [sys.executable, "-I", "-B"]
    if sys.flags.optimize:
        command.append("-O" if sys.flags.optimize == 1 else "-OO")
    command.extend([str(Path(__file__).resolve()), "--worker"])
    child = subprocess.run(
        command,
        cwd=root.parent,
        input=f"{root.name} {mode}".encode("ascii"),
        capture_output=True,
        timeout=10,
    )
    code = 37 if mode == "contender" else 47
    require(child.returncode == code and not child.stdout and not child.stderr, "子进程结果异常")


def handoff(mode):
    """<summary>先建立旧读快照。另一个进程退场后，比较持锁旧读、新事务及独立连接。</summary>"""
    expected, allowed, following = CASES[mode]
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch) / os.urandom(16).hex()
        root.mkdir()
        with owner(root), metadata(root) as db:
            db.executescript(
                "BEGIN IMMEDIATE;"
                "CREATE TABLE marker(epoch INTEGER, clean INTEGER, approved INTEGER);"
                "INSERT INTO marker VALUES(1,1,1);"
                "CREATE TABLE pending(task INTEGER PRIMARY KEY);"
                "COMMIT;"
            )
            run_worker(root, "contender")
        with metadata(root) as reader:
            reader.execute("BEGIN")
            require(read(reader) == OLD, "未建立旧快照")
            run_worker(root, mode)
            with owner(root):
                # 负对照只供核对，不能把旧读结果用于启动。先丢弃旧事务，再建立判定事务。
                stale = read(reader)
                require(stale == OLD, "旧读对照失效")
                reader.execute("ROLLBACK")
                reader.execute("BEGIN IMMEDIATE")
                current = read(reader)
                with metadata(root) as independent:
                    independent.execute("BEGIN")
                    require(read(independent) == current == expected, "接手状态不一致")
                resume = bool(current.clean and current.approved and not current.pending)
                require(resume == allowed, "使用过期批准")
                reader.execute(
                    "UPDATE marker SET epoch=epoch+1, clean=0, approved=?", (int(resume),)
                )
                require(read(reader) == following, "新代标记或待办不符")
                reader.execute("COMMIT")
        # 返回写权后另开连接核对已提交标记，避免把进程内可见当作成功。
        with owner(root), metadata(root) as final:
            final.execute("BEGIN")
            require(read(final) == following, "再次交接结果不一致")
        return {"mode": mode, "held": stale, "current": current, "resume": resume, "next": following}


def main():
    """<summary>全部场景通过才发布整组结果。内部模式不提供数据库或命令参数。</summary>"""
    if sys.argv[1:] == ["--worker"]:
        return worker()
    require(len(sys.argv) == 1, "不接受参数")
    reports = [handoff(mode) for mode in CASES]
    result = {
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "os": platform.system(),
        "arch": platform.machine(),
        "cases": reports,
    }
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.TimeoutExpired:
        sys.exit("交接对照超时，结果作废")
    except CheckFailed as error:
        sys.exit(f"交接对照失败，结果作废（{error}）")
    except (OSError, RuntimeError, sqlite3.Error, ValueError) as error:
        sys.exit(f"交接对照失败，结果作废（{type(error).__name__}）")
