"""<summary>用本地 Git 夹具验证离线审计的范围、证据和失败传播。</summary>"""

import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Tools"))
from audit_rust_locks import REQUIRED_LOCKFILES, audit_locks, database_snapshot


class RustSecLockAuditTests(unittest.TestCase):
    """<summary>隔离 Git 仓库并替换运行审计器的子进程，无需网络或 Rust 工具链。</summary>"""

    def setUp(self):
        """<summary>构造独立的源仓库和公告库。</summary>"""
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name, "source").resolve()
        self.database = Path(workspace.name, "database").resolve()
        for directory in (self.root, self.database):
            directory.mkdir()
            self.git(directory, "init", "-q")
        self.crate_advisory = Path("crates/fixture/RUSTSEC-0000-0000.md")
        self.rust_advisory = Path("rust/fixture/RUSTSEC-0000-0001.md")
        for relative in (self.crate_advisory, self.rust_advisory):
            advisory = self.database / relative
            advisory.parent.mkdir(parents=True)
            advisory.write_bytes(b"snapshot\n")
        self.commit(self.database)

    def git(self, root: Path, *arguments: str):
        """<summary>执行夹具仓库命令，返回标准输出。</summary>"""
        return subprocess.check_output(["git", "-C", str(root), *arguments]).strip()

    def commit(self, root: Path):
        """<summary>使用独立身份固定夹具提交。</summary>"""
        self.git(root, "add", "--all")
        self.commit_index(root)

    def commit_index(self, root: Path):
        """<summary>固定已暂存的内容，保留夹具主动设置的文件模式。</summary>"""
        self.git(root, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")

    def test_scans_committed_bytes_and_continues_after_nonzero(self):
        """<summary>从旧快照扫描所有锁文件，不碰暂存修改或未跟踪文件，也不吞掉非零退出。</summary>"""
        nested = self.root / "子 项目"
        nested.mkdir()
        (self.root / "Cargo.lock").write_bytes(b"fixture-vulnerable")
        (nested / "Cargo.lock").write_bytes(b"fixture-clean")
        self.commit(self.root)
        source = self.git(self.root, "rev-parse", "HEAD").decode("ascii")
        snapshot = self.git(self.database, "rev-parse", "HEAD").decode("ascii")
        (self.root / "Cargo.lock").write_bytes(b"fixture-replaced")
        self.git(self.root, "add", "Cargo.lock")
        (self.root / "other").mkdir()
        (self.root / "other" / "Cargo.lock").write_bytes(b"fixture-untracked")
        inputs = []
        snapshots = []
        run = subprocess.run

        def run_fixture(command, **options):
            """<summary>模拟 cargo-audit 退出，Git 命令仍读取真实对象。</summary>"""
            if command[0] != "cargo-audit":
                self.assertEqual(options["env"]["GIT_NO_LAZY_FETCH"], "1")
                self.assertEqual(options["env"]["GIT_ALLOW_PROTOCOL"], "")
                return run(command, **options)
            self.assertNotEqual(Path(options["cwd"]).resolve(), self.root)
            self.assertEqual(options["env"]["CARGO_HOME"], options["cwd"])
            if command[-1] == "--version":
                return subprocess.CompletedProcess(command, 0)
            self.assertEqual(command[-2:], ["--file", "-"])
            self.assertIn("--no-fetch", command)
            self.assertNotIn("--ignore", command)
            advisory_files = Path(command[command.index("--db") + 1])
            self.assertNotEqual(advisory_files, self.database)
            self.assertEqual(advisory_files.parent, Path(options["cwd"]))
            for relative in (self.crate_advisory, self.rust_advisory):
                self.assertEqual((advisory_files / relative).read_bytes(), b"snapshot\n")
            snapshots.append(advisory_files)
            inputs.append(options["input"])
            return subprocess.CompletedProcess(command, int(options["input"] == b"fixture-vulnerable"))

        report = io.StringIO()
        with patch("audit_rust_locks.subprocess.run", side_effect=run_fixture), redirect_stdout(report):
            self.assertEqual(audit_locks(self.root, self.database, required_lockfiles=("Cargo.lock",)), 1)
        self.assertEqual(inputs, [b"fixture-vulnerable", b"fixture-clean"])
        self.assertEqual(len(set(snapshots)), 1)
        self.assertIn(source, report.getvalue())
        self.assertIn(snapshot, report.getvalue())
        self.assertIn(ascii("子 项目/Cargo.lock"), report.getvalue())
        report.getvalue().encode("ascii")
        self.assertIn("2 total, 1 passed, 1 nonzero, 0 rejected", report.getvalue())

    def test_no_committed_lockfiles_is_not_a_pass(self):
        """<summary>无锁文件提交不得生成空的成功报告。</summary>"""
        (self.root / "README").write_text("no inputs", encoding="utf-8")
        self.commit(self.root)
        with self.assertRaisesRegex(ValueError, "未找到任何 Cargo.lock"):
            audit_locks(self.root, self.database)

    def test_missing_required_lockfile_is_not_a_pass(self):
        """<summary>必需锁文件仅在工作区存在时，不能由其他已提交的锁文件顶替。</summary>"""
        missing = "KeyFabric/KeyScout/Cargo.lock"
        self.assertIn(missing, REQUIRED_LOCKFILES)
        for relative in REQUIRED_LOCKFILES:
            if relative != missing:
                lockfile = self.root / relative
                lockfile.parent.mkdir(parents=True, exist_ok=True)
                lockfile.write_bytes(b"fixture")
        self.commit(self.root)
        (self.root / missing).parent.mkdir(parents=True, exist_ok=True)
        (self.root / missing).write_bytes(b"uncommitted")
        report = io.StringIO()
        with redirect_stdout(report), self.assertRaisesRegex(ValueError, "缺少必需的 Cargo.lock") as result:
            audit_locks(self.root, self.database)
        self.assertIn(missing, str(result.exception))
        self.assertNotIn("RustSec lockfiles:", report.getvalue())

    def test_symlink_lockfile_is_rejected(self):
        """<summary>拒绝 Git 符号链接，不跟随工作区文件或把链接目标交给审计器。</summary>"""
        (self.root / "Cargo.lock").write_bytes(b"outside.lock")
        link_blob = self.git(self.root, "hash-object", "-w", "Cargo.lock").decode("ascii")
        self.git(self.root, "update-index", "--add", "--cacheinfo", f"120000,{link_blob},Cargo.lock")
        self.commit_index(self.root)
        run = subprocess.run

        def run_fixture(command, **options):
            """<summary>除版本检查外，不允许把符号链接交给审计器。</summary>"""
            if command[0] != "cargo-audit":
                return run(command, **options)
            self.assertEqual(command, ["cargo-audit", "audit", "--version"])
            return subprocess.CompletedProcess(command, 0)

        report = io.StringIO()
        with patch("audit_rust_locks.subprocess.run", side_effect=run_fixture), redirect_stdout(report):
            self.assertEqual(audit_locks(self.root, self.database, required_lockfiles=("Cargo.lock",)), 1)
        self.assertIn("1 total, 0 passed, 0 nonzero, 1 rejected", report.getvalue())

    def test_untracked_advisories_invalidate_database_snapshot(self):
        """<summary>拒绝无法由报告中的提交重建的本地公告。</summary>"""
        (self.root / "Cargo.lock").write_bytes(b"fixture")
        self.commit(self.root)
        (self.database / "untracked.md").write_text("not in snapshot", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "干净的 Git 快照"):
            audit_locks(self.root, self.database)

    def test_database_snapshot_ignores_git_hook_environment(self):
        """<summary>从 Git hook 调用时仍以指定目录定位公告库，而不是沿用源仓库。</summary>"""
        (self.root / "Cargo.lock").write_bytes(b"fixture")
        self.commit(self.root)
        expected = self.git(self.database, "show", "-s", "--format=%H%n%cI", "HEAD").decode("ascii").splitlines()
        with patch.dict(os.environ, {
            "GIT_DIR": str(self.root / ".git"),
            "GIT_WORK_TREE": str(self.root),
            "GIT_INDEX_FILE": str(self.root / ".git" / "index"),
        }):
            self.assertEqual(database_snapshot(self.database), tuple(expected))

    def test_missing_advisory_layout_is_not_a_pass(self):
        """<summary>缺少公告布局时在调用审计器之前失败。</summary>"""
        (self.root / "Cargo.lock").write_bytes(b"fixture")
        self.commit(self.root)
        self.git(self.database, "rm", self.crate_advisory.as_posix())
        self.commit_index(self.database)
        report = io.StringIO()
        with redirect_stdout(report), self.assertRaisesRegex(ValueError, "缺少受支持的 RustSec 公告布局"):
            audit_locks(self.root, self.database, required_lockfiles=("Cargo.lock",))
        self.assertNotIn("RustSec lockfiles:", report.getvalue())

    def test_missing_local_advisory_blob_is_not_a_pass(self):
        """<summary>公告对象在本地不可用时停止，不调用审计器。</summary>"""
        (self.root / "Cargo.lock").write_bytes(b"fixture")
        self.commit(self.root)
        run = subprocess.run

        def run_fixture(command, **options):
            """<summary>在无传输的 Git 子进程中模拟本地对象缺失。</summary>"""
            self.assertEqual(command[0], "git")
            if command[-2:] == ["cat-file", "--batch"]:
                self.assertEqual(options["env"]["GIT_NO_LAZY_FETCH"], "1")
                self.assertEqual(options["env"]["GIT_ALLOW_PROTOCOL"], "")
                first = options["input"].splitlines()[0]
                return subprocess.CompletedProcess(command, 0, stdout=first + b" missing\n")
            return run(command, **options)

        report = io.StringIO()
        with patch("audit_rust_locks.subprocess.run", side_effect=run_fixture), redirect_stdout(report):
            with self.assertRaisesRegex(ValueError, "公告库无法读取 Git blob"):
                audit_locks(self.root, self.database, required_lockfiles=("Cargo.lock",))
        self.assertNotIn("RustSec lockfiles:", report.getvalue())


if __name__ == "__main__":
    unittest.main()
