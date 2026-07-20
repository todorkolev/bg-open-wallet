"""Hardened, read-oriented Git and local durability primitives.

The operational manager must derive facts from exact Git objects rather than
from a possibly dirty checkout.  This module provides that narrow boundary and
the local single-manager/atomic-file primitives needed by higher layers.  It
does not implement lifecycle transitions, commits, pushes, dispatch, or any
activation path.
"""

from __future__ import annotations

import errno
import fcntl
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Iterable, Sequence


SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REMOTE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_REGULAR_FILE_MODES = frozenset({"100644", "100755"})
class RepositoryError(RuntimeError):
    """A repository fact is unavailable, ambiguous, or unsafe to consume."""


class DuplicateManagerError(RepositoryError):
    """Another process already holds the repository's manager lock."""


def _sanitized_environment() -> dict[str, str]:
    """Return an environment that cannot redirect Git's repository inputs."""

    # Drop every Git variable, including future variables unknown to this
    # implementation.  Add back only fail-closed controls needed by read-only
    # commands.  In particular this removes GIT_DIR, object/alternate paths,
    # config injection, namespaces, replace-ref bases, grafts, and pathspec
    # mode supplied by the caller.
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    environment.update(
        {
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_GRAFT_FILE": os.devnull,
            "GIT_LITERAL_PATHSPECS": "1",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "GCM_INTERACTIVE": "never",
            "LANG": "C",
            "LC_ALL": "C",
        }
    )
    return environment


def _accepted_codes(allowed: Iterable[int] | None) -> frozenset[int]:
    if allowed is None:
        return frozenset({0})
    try:
        accepted = frozenset(allowed)
    except TypeError as exc:
        raise RepositoryError("allowed Git exit codes must be an iterable of integers") from exc
    if not accepted or any(type(value) is not int or value < 0 for value in accepted):
        raise RepositoryError("allowed Git exit codes must be non-negative integers")
    return accepted


def _ensure_read_only_arguments(arguments: Sequence[str]) -> tuple[str, ...]:
    if (
        not isinstance(arguments, (list, tuple))
        or not arguments
        or any(
            not isinstance(argument, str)
            or not argument
            or "\x00" in argument
            for argument in arguments
        )
    ):
        raise RepositoryError("Git arguments must be a non-empty string sequence")
    normalized = tuple(arguments)
    command = normalized[0]
    safe = False
    if command == "cat-file":
        safe = (
            len(normalized) == 3
            and normalized[1] in {"blob", "-e", "-t"}
            and not normalized[2].startswith("-")
        )
    elif command == "ls-tree":
        safe = (
            len(normalized) == 6
            and normalized[1:3] == ("-z", "--full-tree")
            and not normalized[3].startswith("-")
            and normalized[4] == "--"
            and not normalized[5].startswith("-")
        ) or (
            len(normalized) in {5, 7}
            and normalized[1:4] == ("-r", "-z", "--full-tree")
            and not normalized[4].startswith("-")
            and (
                len(normalized) == 5
                or (
                    normalized[5] == "--"
                    and not normalized[6].startswith("-")
                )
            )
        )
    elif command == "merge-base":
        safe = (
            len(normalized) == 4
            and normalized[1] == "--is-ancestor"
            and all(not item.startswith("-") for item in normalized[2:])
        )
    elif command == "rev-parse":
        safe = normalized in {
            ("rev-parse", "--git-common-dir"),
            ("rev-parse", "--show-toplevel"),
        } or (
            len(normalized) == 3
            and normalized[1] == "--verify"
            and not normalized[2].startswith("-")
        )
    elif command == "symbolic-ref":
        safe = normalized == ("symbolic-ref", "--quiet", "--short", "HEAD")
    elif command == "remote":
        safe = len(normalized) == 1 or (
            len(normalized) == 4
            and normalized[1:3] == ("get-url", "--all")
            and REMOTE_RE.fullmatch(normalized[3]) is not None
        )
    elif command == "config":
        safe = normalized == (
            "config",
            "--local",
            "--get-regexp",
            r"^(extensions\.partialclone|remote\..*\.(promisor|partialclonefilter))$",
        )
    elif command == "ls-remote":
        safe = False
    if safe:
        return normalized
    raise RepositoryError(f"Git command is outside the read-only boundary: {command!r}")


def _run_git(
    root: Path,
    arguments: Sequence[str],
    *,
    allowed: Iterable[int] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    normalized = _ensure_read_only_arguments(arguments)
    accepted = _accepted_codes(allowed)
    try:
        result = subprocess.run(
            ["git", *normalized],
            cwd=root,
            env=_sanitized_environment(),
            check=False,
            capture_output=True,
        )
    except OSError as exc:
        raise RepositoryError(f"cannot execute read-only Git query: {exc}") from exc
    if result.returncode not in accepted:
        detail = (result.stderr or result.stdout).decode("utf-8", errors="replace").strip()
        suffix = f": {detail}" if detail else ""
        raise RepositoryError(
            f"git {' '.join(normalized)} failed with exit {result.returncode}{suffix}"
        )
    return result


def _decode_line(value: bytes, label: str) -> str:
    try:
        decoded = value.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise RepositoryError(f"{label} is not canonical UTF-8") from exc
    if not decoded or "\n" in decoded or "\r" in decoded:
        raise RepositoryError(f"{label} must be exactly one non-empty line")
    return decoded


def _git_common_dir(root: Path) -> Path:
    raw = _decode_line(
        _run_git(root, ["rev-parse", "--git-common-dir"]).stdout,
        "Git common directory",
    )
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        common_dir = candidate.resolve(strict=True)
    except OSError as exc:
        raise RepositoryError(f"Git common directory is unavailable: {exc}") from exc
    if not common_dir.is_dir():
        raise RepositoryError("Git common directory is not a directory")
    return common_dir


def _reject_object_indirection(root: Path, common_dir: Path) -> None:
    objects = common_dir / "objects"
    try:
        objects_status = objects.lstat()
    except OSError as exc:
        raise RepositoryError(f"Git object directory is unavailable: {exc}") from exc
    if not stat.S_ISDIR(objects_status.st_mode) or stat.S_ISLNK(objects_status.st_mode):
        raise RepositoryError("Git object directory must be a real directory")

    # GIT_ALTERNATE_OBJECT_DIRECTORIES is removed from the environment above;
    # repository-local alternates must also be absent.  Otherwise an exact SHA
    # could resolve from an object database outside this repository's durable
    # Git state.
    for name in ("alternates", "http-alternates"):
        alternate = objects / "info" / name
        try:
            alternate.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise RepositoryError(f"cannot inspect Git alternate configuration: {exc}") from exc
        raise RepositoryError(
            f"Git alternate object configuration is forbidden: {alternate}"
        )

    partial = _run_git(
        root,
        [
            "config",
            "--local",
            "--get-regexp",
            r"^(extensions\.partialclone|remote\..*\.(promisor|partialclonefilter))$",
        ],
        allowed={0, 1},
    )
    if partial.returncode == 0 and partial.stdout.strip():
        raise RepositoryError(
            "partial/promisor repositories are forbidden at the committed-read boundary"
        )


def validate_repository_root(repo: Path | str) -> Path:
    """Return the exact resolved worktree top level or fail closed."""

    try:
        root = Path(repo).resolve(strict=True)
    except (OSError, TypeError) as exc:
        raise RepositoryError(f"repository root is unavailable: {exc}") from exc
    if not root.is_dir():
        raise RepositoryError("repository root must be a directory")
    reported_raw = _decode_line(
        _run_git(root, ["rev-parse", "--show-toplevel"]).stdout,
        "Git top level",
    )
    try:
        reported = Path(reported_raw).resolve(strict=True)
    except OSError as exc:
        raise RepositoryError(f"reported Git top level is unavailable: {exc}") from exc
    if reported != root:
        raise RepositoryError(
            f"repository root must be the exact Git top level: {root} != {reported}"
        )
    _reject_object_indirection(root, _git_common_dir(root))
    return root


def git(
    repo: Path | str,
    arguments: Sequence[str],
    allowed: Iterable[int] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run one allowlisted read-only Git query in a sanitized environment."""

    return _run_git(validate_repository_root(repo), arguments, allowed=allowed)


def _full_sha(value: str, label: str) -> str:
    if not isinstance(value, str) or SHA_RE.fullmatch(value) is None:
        raise RepositoryError(f"{label} must be one full lowercase 40-hex SHA")
    return value


def resolve_commit(repo: Path | str, commit: str) -> str:
    """Resolve literal ``HEAD`` or require one exact full commit SHA.

    ``HEAD`` is the sole symbolic input because a recovery composer may pin the
    current checkout before reading it.  Branch names, remote-tracking refs,
    ancestry expressions, abbreviated IDs, and other caller-selected revisions
    are deliberately rejected.
    """

    if commit == "HEAD":
        revision = "HEAD"
        expected: str | None = None
    else:
        revision = _full_sha(commit, "commit")
        expected = revision
    result = git(
        repo,
        ["rev-parse", "--verify", f"{revision}^{{commit}}"],
        allowed={0, 1, 128},
    )
    if result.returncode != 0:
        raise RepositoryError(f"commit does not exist as a commit object: {revision}")
    resolved = _decode_line(result.stdout, "resolved commit")
    _full_sha(resolved, "resolved commit")
    if expected is not None and resolved != expected:
        raise RepositoryError(f"commit did not resolve to itself: {expected}")
    return resolved


def current_commit(repo: Path | str, commit: str) -> str:
    """Resolve a bounded commit input to an exact locally available SHA."""

    return resolve_commit(repo, commit)


def _canonical_repo_path(value: str, *, allow_empty: bool = False) -> str:
    if allow_empty and value == "":
        return value
    if (
        not isinstance(value, str)
        or not value
        or value.startswith(("/", "~"))
        or value.endswith("/")
        or "\\" in value
        or "\x00" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise RepositoryError(f"non-canonical repository path: {value!r}")
    parts = value.split("/")
    if any(
        not part
        or part in {".", ".."}
        or any(token in part for token in ("*", "?", "[", "]"))
        for part in parts
    ):
        raise RepositoryError(f"non-canonical repository path: {value!r}")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise RepositoryError(f"repository path is not canonical UTF-8: {value!r}") from exc
    return value


def _tree_entries(raw: bytes) -> tuple[tuple[str, str, str, str], ...]:
    entries: list[tuple[str, str, str, str]] = []
    records = raw.split(b"\x00")
    if records and records[-1] == b"":
        records.pop()
    for record in records:
        try:
            metadata, raw_path = record.split(b"\t", 1)
            raw_mode, raw_kind, raw_object = metadata.split(b" ", 2)
            mode = raw_mode.decode("ascii")
            kind = raw_kind.decode("ascii")
            object_id = raw_object.decode("ascii")
            path = raw_path.decode("utf-8")
        except (UnicodeDecodeError, ValueError) as exc:
            raise RepositoryError("Git tree output is malformed or non-UTF-8") from exc
        _full_sha(object_id, "tree object")
        _canonical_repo_path(path)
        entries.append((mode, kind, object_id, path))
    return tuple(entries)


def _require_regular_entry(mode: str, kind: str, path: str) -> None:
    if mode not in _REGULAR_FILE_MODES or kind != "blob":
        raise RepositoryError(
            f"Git path is not a regular blob: {path} (mode={mode}, type={kind})"
        )


def read_commit_file(repo: Path | str, commit: str, path: str) -> bytes:
    """Read a regular file from an exact commit, ignoring the working tree."""

    exact_commit = resolve_commit(repo, commit)
    safe_path = _canonical_repo_path(path)
    result = git(
        repo,
        ["ls-tree", "-z", "--full-tree", exact_commit, "--", safe_path],
    )
    entries = _tree_entries(result.stdout)
    if not entries:
        raise RepositoryError(f"missing Git path at exact commit: {safe_path}")
    if len(entries) != 1 or entries[0][3] != safe_path:
        raise RepositoryError(f"Git path did not resolve exactly once: {safe_path}")
    mode, kind, object_id, entry_path = entries[0]
    _require_regular_entry(mode, kind, entry_path)
    return git(repo, ["cat-file", "blob", object_id]).stdout


def read_commit_text(repo: Path | str, commit: str, path: str) -> str:
    """Read one exact committed regular file as strict UTF-8."""

    content = read_commit_file(repo, commit, path)
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RepositoryError(f"committed file is not UTF-8: {path}") from exc


def list_commit_files(
    repo: Path | str,
    commit: str,
    prefix: str,
) -> tuple[str, ...]:
    """List regular blobs below one canonical prefix at an exact commit.

    An empty prefix lists the entire tree.  Encountering a symlink, gitlink, or
    other non-regular entry below the prefix rejects the complete result rather
    than silently omitting it.
    """

    exact_commit = resolve_commit(repo, commit)
    safe_prefix = _canonical_repo_path(prefix, allow_empty=True)
    arguments = ["ls-tree", "-r", "-z", "--full-tree", exact_commit]
    if safe_prefix:
        arguments.extend(["--", safe_prefix])
    entries = _tree_entries(git(repo, arguments).stdout)
    paths: list[str] = []
    for mode, kind, _object_id, path in entries:
        if safe_prefix and path != safe_prefix and not path.startswith(safe_prefix + "/"):
            raise RepositoryError(
                f"Git listed a path outside the requested prefix: {path}"
            )
        _require_regular_entry(mode, kind, path)
        paths.append(path)
    if paths != sorted(paths) or len(paths) != len(set(paths)):
        raise RepositoryError("Git file listing is duplicate or non-canonical")
    return tuple(paths)


def _canonical_branch(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value == "@"
        or value.startswith(("/", "."))
        or value.endswith(("/", ".", ".lock"))
        or "//" in value
        or ".." in value
        or "@{" in value
        or "\\" in value
        or any(
            character in " ~^:?*["
            or ord(character) < 32
            or ord(character) == 127
            for character in value
        )
        or any(part.startswith(".") or part.endswith(".lock") for part in value.split("/"))
    ):
        raise RepositoryError(f"non-canonical branch name: {value!r}")
    return value


def current_branch_name(repo: Path | str) -> str:
    """Return the checkout's exact short branch name; reject detached HEAD."""

    result = git(
        repo,
        ["symbolic-ref", "--quiet", "--short", "HEAD"],
        allowed={0, 1},
    )
    if result.returncode != 0:
        raise RepositoryError("repository HEAD is detached")
    return _canonical_branch(_decode_line(result.stdout, "current branch"))


def current_branch_head(repo: Path | str) -> str:
    """Return the exact commit SHA at the checkout's canonical branch head."""

    branch = current_branch_name(repo)
    result = git(repo, ["rev-parse", "--verify", f"refs/heads/{branch}^{{commit}}"])
    return _full_sha(_decode_line(result.stdout, "current branch head"), "current branch head")


def _canonical_remote(value: str) -> str:
    if not isinstance(value, str) or REMOTE_RE.fullmatch(value) is None:
        raise RepositoryError(f"non-canonical remote name: {value!r}")
    return value


def _local_bare_remote(value: str) -> Path:
    """Resolve one canonical absolute local bare-repository path.

    Network and helper transports remain unavailable until credential/network
    policy is selected.  Requiring a canonical real directory also prevents
    local ``url.*.insteadOf`` and transport-helper configuration from reaching
    a subprocess boundary.
    """

    if not isinstance(value, str) or not value.startswith("/") or "\x00" in value:
        raise RepositoryError(
            "remote recovery currently permits only canonical absolute local paths"
        )
    lexical = Path(os.path.abspath(value))
    if str(lexical) != value:
        raise RepositoryError("local remote path is not canonical")
    try:
        resolved = lexical.resolve(strict=True)
    except OSError as exc:
        raise RepositoryError(f"local remote path is unavailable: {exc}") from exc
    if resolved != lexical or not resolved.is_dir():
        raise RepositoryError("local remote path must be a real non-symlink directory")
    for name in ("config", "objects", "refs"):
        path = resolved / name
        try:
            status = path.lstat()
        except OSError as exc:
            raise RepositoryError(f"local bare remote is malformed: {exc}") from exc
        expected = stat.S_ISREG if name == "config" else stat.S_ISDIR
        if stat.S_ISLNK(status.st_mode) or not expected(status.st_mode):
            raise RepositoryError(f"local bare remote has unsafe {name}")
    return resolved


def _read_local_bare_branch(remote: Path, branch: str) -> str:
    exact_ref = f"refs/heads/{branch}"
    loose = remote.joinpath(*exact_ref.split("/"))
    cursor = remote
    for part in exact_ref.split("/")[:-1]:
        cursor /= part
        try:
            status = cursor.lstat()
        except FileNotFoundError:
            break
        except OSError as exc:
            raise RepositoryError(f"cannot inspect local remote ref path: {exc}") from exc
        if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
            raise RepositoryError("local remote ref path contains an unsafe component")
    try:
        loose_status = loose.lstat()
    except FileNotFoundError:
        loose_status = None
    except OSError as exc:
        raise RepositoryError(f"cannot inspect local remote branch: {exc}") from exc
    if loose_status is not None:
        if stat.S_ISLNK(loose_status.st_mode) or not stat.S_ISREG(loose_status.st_mode):
            raise RepositoryError("local remote branch ref is not a regular file")
        try:
            return _full_sha(
                _decode_line(loose.read_bytes(), "local remote branch head"),
                "local remote branch head",
            )
        except OSError as exc:
            raise RepositoryError(f"cannot read local remote branch: {exc}") from exc

    packed = remote / "packed-refs"
    try:
        packed_status = packed.lstat()
    except FileNotFoundError as exc:
        raise RepositoryError(f"remote branch does not exist: {branch}") from exc
    except OSError as exc:
        raise RepositoryError(f"cannot inspect packed remote refs: {exc}") from exc
    if stat.S_ISLNK(packed_status.st_mode) or not stat.S_ISREG(packed_status.st_mode):
        raise RepositoryError("local remote packed-refs is not a regular file")
    try:
        lines = packed.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise RepositoryError(f"cannot read canonical packed remote refs: {exc}") from exc
    matches: list[str] = []
    for line in lines:
        if not line or line.startswith(("#", "^")):
            continue
        fields = line.split(" ")
        if len(fields) != 2:
            raise RepositoryError("local remote packed-refs is malformed")
        sha, ref = fields
        if ref == exact_ref:
            matches.append(_full_sha(sha, "local remote branch head"))
    if len(matches) != 1:
        raise RepositoryError(f"remote branch does not exist exactly once: {branch}")
    return matches[0]


def remote_branch_head(repo: Path | str, remote: str, branch: str) -> str:
    """Read an exact configured local bare remote ref, never a tracking ref.

    Network/helper transports are deliberately rejected while runtime,
    credential and network policy remain unselected.
    """

    safe_remote = _canonical_remote(remote)
    safe_branch = _canonical_branch(branch)
    remotes_raw = git(repo, ["remote"]).stdout
    try:
        remotes = tuple(
            line for line in remotes_raw.decode("utf-8").splitlines() if line
        )
    except UnicodeDecodeError as exc:
        raise RepositoryError("configured remote names are not UTF-8") from exc
    if safe_remote not in remotes or remotes.count(safe_remote) != 1:
        raise RepositoryError(f"remote is not configured exactly once: {safe_remote}")

    raw_urls = git(repo, ["remote", "get-url", "--all", safe_remote]).stdout
    try:
        urls = tuple(line for line in raw_urls.decode("utf-8").splitlines() if line)
    except UnicodeDecodeError as exc:
        raise RepositoryError("configured remote URLs are not UTF-8") from exc
    if (
        len(urls) != 1
        or not urls[0]
        or urls[0].startswith("-")
        or any(ord(character) < 32 or ord(character) == 127 for character in urls[0])
    ):
        raise RepositoryError(
            f"remote must resolve to exactly one canonical fetch URL: {safe_remote}"
        )
    remote_path = _local_bare_remote(urls[0])
    return _read_local_bare_branch(remote_path, safe_branch)


class ManagerLock:
    """One non-blocking OS-held lock on the shared Git common directory.

    Locking the already-existing common-directory descriptor avoids creating a
    disposable lock file while still coordinating every worktree that shares
    the same repository.  Git itself does not use ``flock`` on this directory.
    """

    def __init__(self, repo: Path | str) -> None:
        self.repo = validate_repository_root(repo)
        self.path = _git_common_dir(self.repo)
        self._descriptor: int | None = None

    @property
    def held(self) -> bool:
        return self._descriptor is not None

    def acquire(self) -> "ManagerLock":
        if self._descriptor is not None:
            raise RepositoryError("manager lock is already held by this object")
        flags = os.O_RDONLY
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_DIRECTORY"):
            flags |= os.O_DIRECTORY
        try:
            try:
                descriptor = os.open(self.path, flags)
            except OSError as exc:
                raise RepositoryError(f"cannot open manager lock: {exc}") from exc
            status = os.fstat(descriptor)
            if not stat.S_ISDIR(status.st_mode):
                raise RepositoryError("manager lock target is not a directory")
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in {errno.EACCES, errno.EAGAIN}:
                    raise DuplicateManagerError(
                        "another manager holds the repository lock"
                    ) from exc
                raise RepositoryError(f"cannot acquire manager lock: {exc}") from exc
        except Exception:
            if "descriptor" in locals():
                os.close(descriptor)
            raise
        self._descriptor = descriptor
        return self

    def release(self) -> None:
        descriptor = self._descriptor
        if descriptor is None:
            return
        self._descriptor = None
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)

    def __enter__(self) -> "ManagerLock":
        # ``acquire_manager_lock`` returns an already-held object so callers
        # can use either explicit release or a context manager without a
        # second flock attempt.
        return self if self.held else self.acquire()

    def __exit__(self, _exc_type: object, _exc: object, _traceback: object) -> None:
        self.release()


def acquire_manager_lock(repo: Path | str) -> ManagerLock:
    """Create and immediately acquire the repository's manager lock."""

    return ManagerLock(repo).acquire()


def atomic_write_bytes(path: Path | str, content: bytes, *, mode: int = 0o644) -> None:
    """Durably replace one regular file using a same-directory temporary file."""

    if not isinstance(content, bytes):
        raise RepositoryError("atomic write content must be bytes")
    if type(mode) is not int or mode < 0 or mode > 0o777:
        raise RepositoryError("atomic write mode must contain only permission bits")
    target_input = Path(path)
    if target_input.name in {"", ".", ".."}:
        raise RepositoryError("atomic write target must name one file")
    try:
        parent = target_input.parent.resolve(strict=True)
    except OSError as exc:
        raise RepositoryError(f"atomic write parent is unavailable: {exc}") from exc
    if not parent.is_dir():
        raise RepositoryError("atomic write parent must be a directory")
    target = parent / target_input.name
    try:
        target_status = target.lstat()
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise RepositoryError(f"cannot inspect atomic write target: {exc}") from exc
    else:
        if not stat.S_ISREG(target_status.st_mode) or stat.S_ISLNK(target_status.st_mode):
            raise RepositoryError("atomic write target must be absent or a regular file")

    descriptor: int | None = None
    temporary_path: Path | None = None
    replaced = False
    try:
        descriptor, raw_temporary = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=parent
        )
        temporary_path = Path(raw_temporary)
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            descriptor = None
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_path, target)
        replaced = True
        directory_flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            directory_flags |= os.O_DIRECTORY
        directory_descriptor = os.open(parent, directory_flags)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    except OSError as exc:
        durability = " after replacement" if replaced else ""
        raise RepositoryError(f"atomic write failed{durability}: {exc}") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if not replaced and temporary_path is not None:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass


def atomic_write_text(
    path: Path | str,
    content: str,
    *,
    mode: int = 0o644,
) -> None:
    """UTF-8 wrapper for :func:`atomic_write_bytes`."""

    if not isinstance(content, str):
        raise RepositoryError("atomic text write content must be a string")
    try:
        encoded = content.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise RepositoryError("atomic text write content is not UTF-8") from exc
    atomic_write_bytes(path, encoded, mode=mode)
