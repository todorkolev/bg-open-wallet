#!/usr/bin/env python3
"""Temp-repository tests for operational manager repository primitives."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from automation.manager import repository  # noqa: E402


class ManagerRepositoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.repo = Path(self.temporary.name).resolve()
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Manager Repository Test")
        self.git("config", "user.email", "manager-repository@example.invalid")
        records = self.repo / "records"
        records.mkdir()
        (records / "state.json").write_text('{"state":"PLANNED"}\n', encoding="utf-8")
        (records / "executable.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (records / "executable.sh").chmod(0o755)
        self.git("add", "records")
        self.git("commit", "-q", "-m", "test: add committed records")
        self.commit = self.git("rev-parse", "HEAD")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def git(self, *arguments: str, cwd: Path | None = None) -> str:
        result = subprocess.run(
            ["git", *arguments],
            cwd=cwd or self.repo,
            env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"},
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode:
            self.fail(
                f"git {' '.join(arguments)} failed ({result.returncode}): "
                f"{result.stderr or result.stdout}"
            )
        return result.stdout.strip()

    def test_reads_and_lists_regular_files_from_exact_commit(self) -> None:
        self.assertEqual(repository.validate_repository_root(self.repo), self.repo)
        self.assertEqual(repository.current_commit(self.repo, self.commit), self.commit)
        self.assertEqual(repository.current_commit(self.repo, "HEAD"), self.commit)
        with self.assertRaisesRegex(repository.RepositoryError, "full lowercase"):
            repository.current_commit(self.repo, "main")
        self.assertEqual(
            repository.read_commit_file(self.repo, self.commit, "records/state.json"),
            b'{"state":"PLANNED"}\n',
        )
        self.assertEqual(
            repository.list_commit_files(self.repo, self.commit, "records"),
            ("records/executable.sh", "records/state.json"),
        )
        with self.assertRaisesRegex(repository.RepositoryError, "exact Git top level"):
            repository.validate_repository_root(self.repo / "records")
        with self.assertRaisesRegex(repository.RepositoryError, "non-canonical repository path"):
            repository.read_commit_file(self.repo, self.commit, "../state.json")

    def test_dirty_working_copy_and_untracked_files_are_ignored(self) -> None:
        (self.repo / "records/state.json").write_text(
            '{"state":"FORGED"}\n', encoding="utf-8"
        )
        (self.repo / "records/untracked.json").write_text("{}\n", encoding="utf-8")

        self.assertEqual(
            repository.read_commit_text(self.repo, self.commit, "records/state.json"),
            '{"state":"PLANNED"}\n',
        )
        self.assertNotIn(
            "records/untracked.json",
            repository.list_commit_files(self.repo, self.commit, "records"),
        )

    def test_generic_git_boundary_rejects_output_capable_porcelain(self) -> None:
        output = self.repo / "forged-output.txt"

        with self.assertRaisesRegex(repository.RepositoryError, "read-only boundary"):
            repository.git(
                self.repo,
                ["show", f"--output={output}", "HEAD"],
            )
        with self.assertRaisesRegex(repository.RepositoryError, "read-only boundary"):
            repository.git(
                self.repo,
                ["diff", f"--output={output}", "HEAD^", "HEAD"],
            )

        self.assertFalse(output.exists())

    def test_generic_git_boundary_rejects_process_capable_options(self) -> None:
        with self.assertRaisesRegex(repository.RepositoryError, "read-only boundary"):
            repository.git(
                self.repo,
                ["cat-file", "--filters", "HEAD:records/state.json"],
            )
        with self.assertRaisesRegex(repository.RepositoryError, "read-only boundary"):
            repository.git(
                self.repo,
                ["ls-remote", "--upload-pack=forged-helper", "origin"],
            )

    def test_symlink_is_rejected_for_direct_read_and_listing(self) -> None:
        link = self.repo / "records/linked.json"
        try:
            link.symlink_to("state.json")
        except OSError as exc:
            self.skipTest(f"symlink creation is unavailable: {exc}")
        self.git("add", "records/linked.json")
        self.git("commit", "-q", "-m", "test: add symlink record")
        linked_commit = self.git("rev-parse", "HEAD")

        with self.assertRaisesRegex(repository.RepositoryError, "not a regular blob"):
            repository.read_commit_file(
                self.repo, linked_commit, "records/linked.json"
            )
        with self.assertRaisesRegex(repository.RepositoryError, "not a regular blob"):
            repository.list_commit_files(self.repo, linked_commit, "records")

    def test_gitlink_is_rejected_from_listing(self) -> None:
        nested = self.repo / "records/nested-repository"
        nested.mkdir()
        self.git("init", "-q", "-b", "main", cwd=nested)
        self.git("config", "user.name", "Nested Repository Test", cwd=nested)
        self.git(
            "config",
            "user.email",
            "nested-repository@example.invalid",
            cwd=nested,
        )
        (nested / "record.txt").write_text("nested\n", encoding="utf-8")
        self.git("add", "record.txt", cwd=nested)
        self.git("commit", "-q", "-m", "test: nested commit", cwd=nested)
        self.git("add", "records/nested-repository")
        self.git("commit", "-q", "-m", "test: add gitlink")
        gitlink_commit = self.git("rev-parse", "HEAD")

        with self.assertRaisesRegex(repository.RepositoryError, "not a regular blob"):
            repository.list_commit_files(self.repo, gitlink_commit, "records")

    def test_duplicate_manager_lock_is_nonblocking_and_os_held(self) -> None:
        lock_file = self.repo / ".git/bgow-manager.lock"
        self.assertFalse(lock_file.exists())
        first = repository.acquire_manager_lock(self.repo)
        self.addCleanup(first.release)
        self.assertTrue(first.held)
        second = repository.ManagerLock(self.repo)
        with self.assertRaisesRegex(
            repository.DuplicateManagerError, "another manager holds"
        ):
            second.acquire()
        self.assertFalse(second.held)

        first.release()
        with second:
            self.assertTrue(second.held)
        self.assertFalse(second.held)
        self.assertFalse(lock_file.exists())

    def test_duplicate_manager_is_rejected_across_processes(self) -> None:
        first = repository.acquire_manager_lock(self.repo)
        self.addCleanup(first.release)
        script = (
            "from pathlib import Path; "
            "from automation.manager.repository import acquire_manager_lock; "
            "acquire_manager_lock(Path(__import__('sys').argv[1]))"
        )

        result = subprocess.run(
            [sys.executable, "-c", script, str(self.repo)],
            cwd=ROOT,
            env={**os.environ, "PYTHONPATH": str(ROOT)},
            check=False,
            capture_output=True,
            text=True,
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("another manager holds", result.stderr)

    def test_atomic_replacement_fsyncs_file_and_parent_directory(self) -> None:
        target = self.repo / "state.json"
        target.write_bytes(b"old\n")
        original_inode = target.stat().st_ino
        real_replace = os.replace
        real_fsync = os.fsync

        with mock.patch.object(
            repository.os, "replace", wraps=real_replace
        ) as replace_call, mock.patch.object(
            repository.os, "fsync", wraps=real_fsync
        ) as fsync_call:
            repository.atomic_write_bytes(target, b"new complete value\n")

        self.assertEqual(target.read_bytes(), b"new complete value\n")
        self.assertNotEqual(target.stat().st_ino, original_inode)
        self.assertEqual(replace_call.call_count, 1)
        temporary, replaced_target = replace_call.call_args.args
        self.assertEqual(Path(temporary).parent, target.parent)
        self.assertEqual(Path(replaced_target), target)
        self.assertGreaterEqual(fsync_call.call_count, 2)
        self.assertEqual(list(target.parent.glob(f".{target.name}.*.tmp")), [])

    def test_hostile_git_environment_and_replace_refs_are_ignored(self) -> None:
        (self.repo / "records/state.json").write_text(
            '{"state":"REPLACEMENT"}\n', encoding="utf-8"
        )
        self.git("commit", "-q", "-am", "test: replacement commit")
        replacement_commit = self.git("rev-parse", "HEAD")
        self.git("replace", self.commit, replacement_commit)
        self.assertIn(
            "REPLACEMENT",
            self.git("show", f"{self.commit}:records/state.json"),
        )

        with tempfile.TemporaryDirectory() as foreign_directory:
            foreign = Path(foreign_directory).resolve()
            self.git("init", "-q", "-b", "main", cwd=foreign)
            hostile = {
                "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(foreign / ".git/objects"),
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": "core.worktree",
                "GIT_CONFIG_VALUE_0": str(foreign),
                "GIT_DIR": str(foreign / ".git"),
                "GIT_GRAFT_FILE": str(foreign / "grafts"),
                "GIT_OBJECT_DIRECTORY": str(foreign / ".git/objects"),
                "GIT_REPLACE_REF_BASE": "refs/hostile/replace/",
                "GIT_WORK_TREE": str(foreign),
            }
            with mock.patch.dict(os.environ, hostile, clear=False):
                self.assertEqual(
                    repository.read_commit_file(
                        self.repo, self.commit, "records/state.json"
                    ),
                    b'{"state":"PLANNED"}\n',
                )

    def test_queries_checkout_and_exact_bare_remote_branch_heads(self) -> None:
        origin = self.repo / ".test-origin.git"
        self.git("init", "--bare", "-q", str(origin))
        self.git("remote", "add", "origin", str(origin))
        self.git("push", "-q", "origin", "main:main")

        (self.repo / "local-only.txt").write_text("not pushed\n", encoding="utf-8")
        self.git("add", "local-only.txt")
        self.git("commit", "-q", "-m", "test: local commit")
        local_commit = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", local_commit)

        self.assertEqual(repository.current_branch_name(self.repo), "main")
        self.assertEqual(repository.current_branch_head(self.repo), local_commit)
        self.assertEqual(
            repository.remote_branch_head(self.repo, "origin", "main"),
            self.commit,
        )

    def test_remote_recovery_rejects_network_and_helper_transports(self) -> None:
        self.git("remote", "add", "origin", "ext::unselected-helper")

        with self.assertRaisesRegex(
            repository.RepositoryError, "canonical absolute local paths"
        ):
            repository.remote_branch_head(self.repo, "origin", "main")

    def test_partial_or_promisor_repository_is_rejected_before_blob_reads(self) -> None:
        self.git("config", "remote.origin.promisor", "true")

        with self.assertRaisesRegex(repository.RepositoryError, "partial/promisor"):
            repository.read_commit_file(
                self.repo, self.commit, "records/state.json"
            )


if __name__ == "__main__":
    unittest.main()
