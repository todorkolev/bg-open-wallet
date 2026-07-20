#!/usr/bin/env python3
"""Small hardened wrapper for read-only Git queries used by automation."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path


class GitError(ValueError):
    """A Git query failed or returned data the caller cannot trust."""


def git_env() -> dict[str, str]:
    """Return an environment that cannot redirect Git to caller-selected state."""

    blocked = {
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_ATTR_NOSYSTEM",
        "GIT_CEILING_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_SYSTEM",
        "GIT_DIFF_OPTS",
        "GIT_DIR",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        "GIT_EXEC_PATH",
        "GIT_EXTERNAL_DIFF",
        "GIT_GRAFT_FILE",
        "GIT_INDEX_FILE",
        "GIT_NAMESPACE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_PREFIX",
        "GIT_REPLACE_REF_BASE",
        "GIT_SHALLOW_FILE",
        "GIT_WORK_TREE",
    }
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in blocked and not key.startswith("GIT_CONFIG_")
    }
    env.update(
        {
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_GRAFT_FILE": os.devnull,
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "LC_ALL": "C",
        }
    )
    return env


def run_git(
    repo: Path | str,
    *args: str,
    check: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    """Run Git without honoring caller-supplied repository/config overrides."""

    root = Path(repo).resolve()
    result = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(root), *args],
        check=False,
        capture_output=True,
        env=git_env(),
    )
    if check and result.returncode:
        detail = (result.stderr or result.stdout).decode("utf-8", errors="replace").strip()
        raise GitError(f"git {' '.join(args)} failed: {detail}")
    return result


def git_bytes(repo: Path | str, *args: str) -> bytes:
    return run_git(repo, *args).stdout


def git_text(repo: Path | str, *args: str) -> str:
    try:
        return git_bytes(repo, *args).decode("utf-8").strip()
    except UnicodeError as exc:
        raise GitError(f"git {' '.join(args)} returned non-UTF-8 output") from exc
