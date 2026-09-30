#!/usr/bin/env python3
"""Verify the repository-pinned Go module closure served to the sealed build.

The Go workspace resolves offline from a read-only module-proxy store. Like the
Maven store the volume is mutable outside the sealed run, so its whole tree is
checked here against repository-owned bytes before Go reads it: `go.work` names
the modules, each module's `go.sum` and the workspace `go.work.sum` name every
admitted `module version` pair and its exact `h1:` digest, and this verifier
requires the store to contain exactly the objects those checksums admit, each
one matching its recorded digest, except that the digest-less proxy ``.info``
of an admitted coordinate may be absent. A coordinate the checksums do not name
is a refusal, not a fetch: the sealed workload has no network at all.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import re
import sys
import zipfile
from pathlib import Path


MODULE_LINE = re.compile(r"^(?P<module>\S+) (?P<version>\S+?)(?P<gomod>/go\.mod)? (?P<hash>h1:\S+)$")
SAFE_MODULE = re.compile(r"^[A-Za-z0-9._~!/+-]+$")
SAFE_VERSION = re.compile(r"^v[A-Za-z0-9._+-]+$")
WORKSPACE_USE = re.compile(r"^[ \t]*(\./[^\s]+)[ \t]*$", re.MULTILINE)


class ProvisioningError(Exception):
    """A fail-closed Go dependency provisioning error."""


def fail(message: str) -> None:
    raise ProvisioningError(message)


def escaped(module: str) -> str:
    """Return the proxy path encoding Go uses for a module path."""

    return re.sub(r"[A-Z]", lambda match: "!" + match.group(0).lower(), module)


def hash1(entries: list[tuple[str, bytes]]) -> str:
    """Return the Go ``h1:`` digest of the named byte streams."""

    digest = hashlib.sha256()
    for name, data in sorted(entries):
        digest.update(f"{hashlib.sha256(data).hexdigest()}  {name}\n".encode("utf-8"))
    return "h1:" + base64.b64encode(digest.digest()).decode("ascii")


def workspace_modules(workspace: Path) -> list[Path]:
    """Return every module directory the root Go workspace uses."""

    try:
        text = (workspace / "go.work").read_text(encoding="utf-8")
    except OSError as error:
        fail(f"cannot read go.work: {error}")
    directories = []
    for relative in WORKSPACE_USE.findall(text):
        candidate = workspace / relative[2:]
        if not (candidate / "go.mod").is_file():
            fail(f"Go workspace module has no go.mod: {relative}")
        directories.append(candidate)
    if not directories:
        fail("go.work declares no module")
    return directories


def checksum_sources(workspace: Path) -> list[Path]:
    """Return every repository-owned checksum file, in a stable order."""

    sources = [directory / "go.sum" for directory in workspace_modules(workspace)]
    sources.append(workspace / "go.work.sum")
    return [path for path in sources if path.is_file()]


def admitted(workspace: Path) -> dict[tuple[str, str, str], str]:
    """Return every ``(module, version, kind)`` the checksum files admit."""

    rows: dict[tuple[str, str, str], str] = {}
    for path in checksum_sources(workspace):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line:
                continue
            match = MODULE_LINE.match(line)
            if match is None:
                fail(f"{path.name}:{number} is not a Go checksum record")
            module, version = match["module"], match["version"]
            if not SAFE_MODULE.match(module) or not SAFE_VERSION.match(version):
                fail(f"{path.name}:{number} names an unsafe coordinate: {module} {version}")
            key = (module, version, "mod" if match["gomod"] else "zip")
            previous = rows.setdefault(key, match["hash"])
            if previous != match["hash"]:
                fail(f"conflicting recorded digest for {module} {version}")
    if not rows:
        fail("the repository-owned Go checksum files admit no coordinate")
    return rows


def expected_objects(rows: dict[tuple[str, str, str], str]) -> dict[str, tuple[str, str, str] | None]:
    """Return every store path the admitted closure requires.

    ``.info`` carries no recorded digest of its own; it is admitted only for a
    coordinate whose ``go.mod`` digest is recorded, so it can never introduce a
    module the checksums do not already name. It is optional (``None``): Go
    reads it only for a version the build list selects, and the sealed run
    fails closed on availability if a selected version lacks it.
    """

    objects: dict[str, tuple[str, str, str] | None] = {}
    for module, version, kind in rows:
        prefix = f"{escaped(module)}/@v/{version}"
        objects[f"{prefix}.{kind}"] = (module, version, kind)
        if kind == "mod":
            objects[f"{prefix}.info"] = None
    return objects


def verify(workspace: Path, repository: Path) -> None:
    rows = admitted(workspace)
    objects = expected_objects(rows)
    present = {
        path.relative_to(repository).as_posix()
        for path in repository.rglob("*")
        if path.is_file() or path.is_symlink()
    }
    unexpected = sorted(present - set(objects))
    if unexpected:
        fail(f"the Go module store carries unadmitted objects: {unexpected[:5]}")
    optional = {relative for relative, row in objects.items() if row is None}
    missing = sorted(set(objects) - optional - present)
    if missing:
        fail(f"the Go module store is missing admitted objects: {missing[:5]}")
    for relative, row in sorted(objects.items()):
        path = repository / relative
        if row is None and not path.is_symlink() and not path.exists():
            continue
        if path.is_symlink() or not path.is_file():
            fail(f"the Go module store object is not a regular file: {relative}")
        if row is None:
            continue
        module, version, kind = row
        if kind == "mod":
            computed = hash1([("go.mod", path.read_bytes())])
        else:
            with zipfile.ZipFile(path) as archive:
                prefix = f"{module}@{version}/"
                for name in archive.namelist():
                    if not name.startswith(prefix):
                        fail(f"{relative} carries an entry outside {prefix}: {name}")
                computed = hash1([(name, archive.read(name)) for name in archive.namelist()])
        if computed != rows[row]:
            fail(f"recorded digest mismatch for {module} {version} ({kind}): {computed}")
    print(f"Go module store OK: {len(rows)} recorded digests over {len(objects)} objects.")


def manifest_digest(workspace: Path) -> None:
    digest = hashlib.sha256()
    for path in [workspace / "go.work", *checksum_sources(workspace)]:
        digest.update(path.relative_to(workspace).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    print(digest.hexdigest())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("manifest-digest", "verify"))
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--repository", type=Path)
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "manifest-digest":
            manifest_digest(arguments.workspace)
        else:
            if arguments.repository is None:
                fail("verify requires --repository")
            verify(arguments.workspace, arguments.repository)
    except (ProvisioningError, OSError, zipfile.BadZipFile) as error:
        print(f"Go dependency provisioning error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
