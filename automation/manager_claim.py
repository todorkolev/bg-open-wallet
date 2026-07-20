#!/usr/bin/env python3
"""Atomic cooperative single-manager claim for one local Git repository.

The claim is deliberately small: it prevents two well-behaved manager sessions
from owning the repository in worktrees that share a Git common directory. It
is bound to one exact run, branch and acquisition commit, but it is
not identity authentication, a hostile-process boundary, or mutation authority.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any


RUN_ID_RE = re.compile(r"^BGOW-RUN-[0-9]{3,}$")
OWNER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{7,127}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
CLAIM_KEYS = {"schema_version", "run_id", "branch", "acquired_head", "owner"}


class ManagerClaimError(ValueError):
    """The cooperative claim cannot be safely acquired, read, or released."""


def _git_environment() -> dict[str, str]:
    blocked = {
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_CONFIG",
        "GIT_DIR",
        "GIT_EXEC_PATH",
        "GIT_GRAFT_FILE",
        "GIT_INDEX_FILE",
        "GIT_NAMESPACE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_REPLACE_REF_BASE",
        "GIT_SHALLOW_FILE",
        "GIT_WORK_TREE",
    }
    environment = {
        key: value
        for key, value in os.environ.items()
        if key not in blocked and not key.startswith("GIT_CONFIG_")
    }
    environment.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_GRAFT_FILE": os.devnull,
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "LC_ALL": "C",
        }
    )
    return environment


def _git(repo: Path, *arguments: str) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), *arguments],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=_git_environment(),
        )
    except OSError as exc:
        raise ManagerClaimError(f"Git is unavailable: {exc}") from exc
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise ManagerClaimError(f"git {' '.join(arguments)} failed: {detail}")
    return result.stdout.strip()


def _repository(repo: Path | str) -> tuple[Path, Path, str, str]:
    root = Path(repo).resolve()
    top = _git(root, "rev-parse", "--show-toplevel")
    if Path(top).resolve() != root:
        raise ManagerClaimError(f"{root}: expected exact Git worktree root")
    common_text = _git(root, "rev-parse", "--path-format=absolute", "--git-common-dir")
    common = Path(common_text)
    if not common.is_absolute():
        raise ManagerClaimError("Git common directory did not resolve to an absolute path")
    common = common.resolve()
    if not common.is_dir():
        raise ManagerClaimError("Git common directory is unavailable")
    branch = _git(root, "symbolic-ref", "--quiet", "--short", "HEAD")
    if not branch or any(ord(character) < 32 or ord(character) == 127 for character in branch):
        raise ManagerClaimError("manager claim requires a named branch")
    head = _git(root, "rev-parse", "--verify", "HEAD^{commit}")
    if SHA_RE.fullmatch(head) is None:
        raise ManagerClaimError("HEAD did not resolve to one full commit SHA")
    return root, common, branch, head


def _validate_inputs(run_id: str, owner: str) -> None:
    if RUN_ID_RE.fullmatch(run_id) is None:
        raise ManagerClaimError("run_id must match BGOW-RUN-NNN")
    if OWNER_RE.fullmatch(owner) is None:
        raise ManagerClaimError(
            "owner must be an opaque 8-128 character identifier using letters, digits, . _ : @ or -"
        )


def _claim_directory(common: Path) -> Path:
    directory = common / "bgow-manager-claims"
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        metadata = directory.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise ManagerClaimError("manager claim directory is not a real directory")
    except OSError as exc:
        raise ManagerClaimError(f"cannot create manager claim directory: {exc}") from exc
    metadata = directory.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise ManagerClaimError("manager claim directory is not a real directory")
    return directory


def _strict_json_object(raw: bytes, label: str) -> dict[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ManagerClaimError(f"{label}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    def reject_constant(token: str) -> object:
        raise ManagerClaimError(f"{label}: non-finite JSON number {token!r}")

    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ManagerClaimError(f"{label}: malformed claim: {exc}") from exc
    if not isinstance(value, dict):
        raise ManagerClaimError(f"{label}: top-level value must be an object")
    return value


def _strict_claim(raw: bytes, label: str) -> dict[str, Any]:
    value = _strict_json_object(raw, label)
    if set(value) != CLAIM_KEYS:
        raise ManagerClaimError(f"{label}: claim has missing or unexpected fields")
    if value.get("schema_version") != 1:
        raise ManagerClaimError(f"{label}: unsupported schema_version")
    if not isinstance(value.get("run_id"), str) or RUN_ID_RE.fullmatch(value["run_id"]) is None:
        raise ManagerClaimError(f"{label}: invalid run_id")
    if not isinstance(value.get("owner"), str) or OWNER_RE.fullmatch(value["owner"]) is None:
        raise ManagerClaimError(f"{label}: invalid owner")
    if not isinstance(value.get("branch"), str) or not value["branch"]:
        raise ManagerClaimError(f"{label}: invalid branch")
    if not isinstance(value.get("acquired_head"), str) or SHA_RE.fullmatch(value["acquired_head"]) is None:
        raise ManagerClaimError(f"{label}: invalid acquired_head")
    return value


def _validate_run_binding(root: Path, run_id: str, branch: str, head: str) -> None:
    path = f"backlog/runs/{run_id}.md"
    try:
        raw = _git(root, "show", f"{head}:{path}").encode("utf-8")
    except ManagerClaimError as exc:
        raise ManagerClaimError(f"manager claim requires committed run {path}") from exc
    if not raw.startswith(b"---\n") or b"\n---\n" not in raw[4:]:
        raise ManagerClaimError(f"{path}: missing JSON front matter")
    front_matter = raw[4:].split(b"\n---\n", 1)[0]
    value = _strict_json_object(front_matter, path)
    manifest = value.get("manifest")
    if value.get("kind") != "run" or not isinstance(manifest, dict):
        raise ManagerClaimError(f"{path}: invalid run record structure")
    if manifest.get("run_id") != run_id:
        raise ManagerClaimError(f"{path}: run_id does not match its path")
    if manifest.get("campaign_branch") != branch:
        raise ManagerClaimError(
            f"{path}: campaign_branch {manifest.get('campaign_branch')!r} "
            f"does not match current branch {branch!r}"
        )


def _open_directory(directory: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(directory, flags)
    except OSError as exc:
        raise ManagerClaimError(f"cannot open manager claim directory: {exc}") from exc


def _lock_directory(directory_fd: int) -> None:
    """Serialize claim-file replacement without waiting for another operation."""

    try:
        fcntl.flock(directory_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (BlockingIOError, OSError) as exc:
        raise ManagerClaimError("another manager-claim operation is already in progress") from exc


def _require_repository_unchanged(
    root: Path,
    common: Path,
    branch: str,
    head: str,
) -> None:
    _observed_root, observed_common, observed_branch, observed_head = _repository(root)
    if (
        observed_common != common
        or observed_branch != branch
        or observed_head != head
    ):
        raise ManagerClaimError(
            "repository branch or HEAD changed during manager-claim operation"
        )


def _read_claim(directory_fd: int, filename: str) -> dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        file_fd = os.open(filename, flags, dir_fd=directory_fd)
    except FileNotFoundError as exc:
        raise ManagerClaimError("manager claim does not exist") from exc
    except OSError as exc:
        raise ManagerClaimError(f"cannot open manager claim: {exc}") from exc
    try:
        metadata = os.fstat(file_fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise ManagerClaimError("manager claim is not a regular file")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(file_fd, 4096)
            if not chunk:
                break
            total += len(chunk)
            if total > 4096:
                raise ManagerClaimError("manager claim exceeds 4096 bytes")
            chunks.append(chunk)
    finally:
        os.close(file_fd)
    return _strict_claim(b"".join(chunks), filename)


def acquire_claim(repo: Path | str, run_id: str, owner: str) -> dict[str, Any]:
    """Atomically acquire one cooperative claim or fail without waiting."""

    _validate_inputs(run_id, owner)
    root, common, branch, head = _repository(repo)
    _validate_run_binding(root, run_id, branch, head)
    directory = _claim_directory(common)
    filename = "active.json"
    value = {
        "schema_version": 1,
        "run_id": run_id,
        "branch": branch,
        "acquired_head": head,
        "owner": owner,
    }
    payload = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    directory_fd = _open_directory(directory)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        _lock_directory(directory_fd)
        try:
            file_fd = os.open(filename, flags, 0o600, dir_fd=directory_fd)
        except FileExistsError as exc:
            existing = _read_claim(directory_fd, filename)
            raise ManagerClaimError(
                "manager claim already exists for "
                f"owner={existing['owner']!r}, branch={existing['branch']!r}, "
                f"acquired_head={existing['acquired_head']}"
            ) from exc
        except OSError as exc:
            raise ManagerClaimError(f"cannot create manager claim: {exc}") from exc
        try:
            offset = 0
            while offset < len(payload):
                offset += os.write(file_fd, payload[offset:])
            os.fsync(file_fd)
        finally:
            os.close(file_fd)
        try:
            _require_repository_unchanged(root, common, branch, head)
        except ManagerClaimError:
            os.unlink(filename, dir_fd=directory_fd)
            os.fsync(directory_fd)
            raise
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return _report("CLAIMED", value, current_head=head)


def inspect_claim(repo: Path | str, run_id: str) -> dict[str, Any]:
    """Read one exact claim and compare it with the current branch."""

    if RUN_ID_RE.fullmatch(run_id) is None:
        raise ManagerClaimError("run_id must match BGOW-RUN-NNN")
    root, common, branch, head = _repository(repo)
    _validate_run_binding(root, run_id, branch, head)
    directory = _claim_directory(common)
    directory_fd = _open_directory(directory)
    try:
        _lock_directory(directory_fd)
        value = _read_claim(directory_fd, "active.json")
        _require_repository_unchanged(root, common, branch, head)
    finally:
        os.close(directory_fd)
    if value["run_id"] != run_id or value["branch"] != branch:
        raise ManagerClaimError("manager claim does not match the current run/branch")
    return _report("HELD", value, current_head=head)


def release_claim(repo: Path | str, run_id: str, owner: str) -> dict[str, Any]:
    """Release only the exact cooperative owner claim on the current branch."""

    _validate_inputs(run_id, owner)
    root, common, branch, head = _repository(repo)
    _validate_run_binding(root, run_id, branch, head)
    directory = _claim_directory(common)
    filename = "active.json"
    directory_fd = _open_directory(directory)
    try:
        _lock_directory(directory_fd)
        value = _read_claim(directory_fd, filename)
        if value["run_id"] != run_id or value["branch"] != branch or value["owner"] != owner:
            raise ManagerClaimError("manager claim owner/run/branch does not match")
        _require_repository_unchanged(root, common, branch, head)
        try:
            os.unlink(filename, dir_fd=directory_fd)
            os.fsync(directory_fd)
        except OSError as exc:
            raise ManagerClaimError(f"cannot release manager claim: {exc}") from exc
    finally:
        os.close(directory_fd)
    return _report("RELEASED", value, current_head=head)


def _report(status: str, claim: dict[str, Any], *, current_head: str) -> dict[str, Any]:
    return {
        "status": status,
        "run_id": claim["run_id"],
        "branch": claim["branch"],
        "acquired_head": claim["acquired_head"],
        "current_head": current_head,
        "owner": claim["owner"],
        "cooperative_exclusion_only": True,
        "identity_authenticated": False,
        "activation_authorized": False,
        "state_mutation_authorized": False,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Cooperative single-manager claim")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    subparsers = parser.add_subparsers(dest="command", required=True)
    acquire = subparsers.add_parser("acquire")
    acquire.add_argument("run_id")
    acquire.add_argument("--owner", required=True)
    inspect = subparsers.add_parser("check")
    inspect.add_argument("run_id")
    release = subparsers.add_parser("release")
    release.add_argument("run_id")
    release.add_argument("--owner", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "acquire":
            report = acquire_claim(args.repo, args.run_id, args.owner)
        elif args.command == "check":
            report = inspect_claim(args.repo, args.run_id)
        else:
            report = release_claim(args.repo, args.run_id, args.owner)
    except ManagerClaimError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
