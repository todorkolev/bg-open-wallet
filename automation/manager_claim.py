#!/usr/bin/env python3
"""Short renewable cooperative lease for the single campaign manager."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from backlog_state import BacklogError, load_backlog
from git_safe import GitError, git_text


TASK_RE = re.compile(r"^BGOW-[0-9]{3,}$")
OPAQUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{7,127}$")
CLAIM_KEYS = {
    "schema_version",
    "campaign_task",
    "branch",
    "acquired_head",
    "owner",
    "token",
    "expires_at",
}


class ClaimError(ValueError):
    """The cooperative manager lease is unavailable or malformed."""


def _git(repo: Path, *args: str) -> str:
    try:
        return git_text(repo, *args)
    except GitError as exc:
        raise ClaimError(str(exc)) from exc


def _repository(repo: Path | str) -> tuple[Path, Path, str, str]:
    root = Path(repo).resolve()
    if Path(_git(root, "rev-parse", "--show-toplevel")).resolve() != root:
        raise ClaimError(f"{root}: expected the exact Git worktree root")
    common = Path(_git(root, "rev-parse", "--path-format=absolute", "--git-common-dir")).resolve()
    branch = _git(root, "symbolic-ref", "--quiet", "--short", "HEAD")
    head = _git(root, "rev-parse", "--verify", "HEAD^{commit}")
    return root, common, branch, head


def _validate_binding(root: Path, head: str, campaign_task: str) -> None:
    if TASK_RE.fullmatch(campaign_task) is None:
        raise ClaimError("campaign task must match BGOW-NNN")
    try:
        backlog = load_backlog(root, ref=head)
    except BacklogError as exc:
        raise ClaimError(str(exc)) from exc
    if backlog.campaign is None or backlog.campaign.id != campaign_task:
        raise ClaimError("claim must bind the committed task labelled campaign")


def _validate_opaque(owner: str, token: str) -> None:
    if OPAQUE_RE.fullmatch(owner) is None or OPAQUE_RE.fullmatch(token) is None:
        raise ClaimError("owner and token must be opaque 8-128 character identifiers")


def _directory(common: Path) -> Path:
    path = common / "bgow-manager-claim"
    path.mkdir(mode=0o700, exist_ok=True)
    metadata = path.lstat()
    if path.is_symlink() or not stat.S_ISDIR(metadata.st_mode):
        raise ClaimError("manager claim path is not a real directory")
    return path


def _strict_json(raw: str) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in items:
            if key in value:
                raise ClaimError(f"duplicate claim key {key!r}")
            value[key] = item
        return value

    try:
        value = json.loads(raw, object_pairs_hook=pairs)
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise ClaimError(f"malformed manager claim: {exc}") from exc
    if not isinstance(value, dict) or set(value) != CLAIM_KEYS:
        raise ClaimError("manager claim has missing or unexpected fields")
    if value.get("schema_version") != 1:
        raise ClaimError("unsupported manager claim version")
    if not isinstance(value.get("expires_at"), int):
        raise ClaimError("manager claim expiry must be an integer epoch second")
    if not all(isinstance(value.get(key), str) for key in CLAIM_KEYS - {"schema_version", "expires_at"}):
        raise ClaimError("manager claim string fields are malformed")
    _validate_opaque(value["owner"], value["token"])
    if TASK_RE.fullmatch(value["campaign_task"]) is None:
        raise ClaimError("manager claim campaign task is malformed")
    return value


def _read(path: Path) -> dict[str, Any] | None:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return None
    if path.is_symlink() or not stat.S_ISREG(metadata.st_mode):
        raise ClaimError("manager claim is not a regular file")
    if metadata.st_size > 4096:
        raise ClaimError("manager claim is too large")
    return _strict_json(path.read_text(encoding="utf-8"))


def _write(directory: Path, value: dict[str, Any]) -> None:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n"
    descriptor, temporary = tempfile.mkstemp(prefix="claim.", dir=directory)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, directory / "active.json")
        directory_fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _operate(
    action: str,
    repo: Path | str,
    campaign_task: str | None,
    owner: str | None,
    token: str | None,
    lease_seconds: int,
    *,
    now: int | None = None,
) -> dict[str, Any]:
    root, common, branch, head = _repository(repo)
    directory = _directory(common)
    lock_path = directory / "operation.lock"
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (BlockingIOError, OSError) as exc:
        os.close(lock_fd)
        raise ClaimError("another manager-claim operation is in progress") from exc
    try:
        instant = int(time.time()) if now is None else now
        path = directory / "active.json"
        current = _read(path)
        if action == "status":
            return {
                "active": bool(current and current["expires_at"] > instant),
                "claim": current,
                "now": instant,
                "cooperative_only": True,
            }
        if campaign_task is None or owner is None or token is None:
            raise ClaimError("campaign task, owner and token are required")
        _validate_opaque(owner, token)
        _validate_binding(root, head, campaign_task)
        if not 30 <= lease_seconds <= 3600:
            raise ClaimError("lease seconds must be between 30 and 3600")
        same = bool(
            current
            and current["campaign_task"] == campaign_task
            and current["branch"] == branch
            and current["owner"] == owner
            and current["token"] == token
        )
        active = bool(current and current["expires_at"] > instant)
        if action == "acquire":
            if active and not same:
                raise ClaimError("another manager holds the repository lease")
            value = {
                "schema_version": 1,
                "campaign_task": campaign_task,
                "branch": branch,
                "acquired_head": head,
                "owner": owner,
                "token": token,
                "expires_at": instant + lease_seconds,
            }
            _write(directory, value)
            return {"acquired": True, "claim": value, "cooperative_only": True}
        if not same:
            raise ClaimError("manager lease is owned by another session")
        if action in {"check", "renew"} and not active:
            raise ClaimError("manager lease expired; acquire it again before any mutation")
        if action == "renew":
            assert current is not None
            current["expires_at"] = instant + lease_seconds
            _write(directory, current)
            return {"renewed": True, "claim": current, "cooperative_only": True}
        if action == "check":
            return {"valid": True, "claim": current, "cooperative_only": True}
        if action == "release":
            path.unlink()
            return {"released": True, "cooperative_only": True}
        raise ClaimError(f"unsupported action {action}")
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)
    status = subparsers.add_parser("status")
    status.add_argument("--repo", default=".")
    for name in ("acquire", "check", "renew", "release"):
        command = subparsers.add_parser(name)
        command.add_argument("campaign_task")
        command.add_argument("--owner", required=True)
        command.add_argument("--token", required=True)
        command.add_argument("--lease-seconds", type=int, default=600)
        command.add_argument("--repo", default=".")
    args = parser.parse_args(argv)
    try:
        result = _operate(
            args.action,
            args.repo,
            getattr(args, "campaign_task", None),
            getattr(args, "owner", None),
            getattr(args, "token", None),
            getattr(args, "lease_seconds", 600),
        )
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0
    except (BacklogError, ClaimError, OSError, ValueError) as exc:
        print(f"manager-claim: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
