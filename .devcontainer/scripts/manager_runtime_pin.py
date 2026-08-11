#!/usr/bin/env python3
"""Parse and validate the repository-owned manager runtime pin."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path


PIN_FIELDS = {
    "Docker-Engine-Version",
    "Docker-Client-Git-Commit",
    "Docker-Server-Git-Commit",
    "Buildx-Version",
    "Buildx-Git-Commit",
    "Compose-Version",
    "Containerd-Version",
    "Containerd-Git-Commit",
    "Runc-Version",
    "Debian-Docker-Package-Version",
    "Debian-Containerd-Package-Version",
    "Debian-Buildx-Package-Version",
    "Debian-Compose-Package-Version",
    "Ubuntu-Docker-Package-Version",
    "Ubuntu-Containerd-Package-Version",
    "Ubuntu-Buildx-Package-Version",
    "Ubuntu-Compose-Package-Version",
}

RUNTIME_FIELDS = (
    "Docker-Engine-Version",
    "Docker-Client-Git-Commit",
    "Docker-Server-Git-Commit",
    "Buildx-Version",
    "Buildx-Git-Commit",
    "Compose-Version",
    "Containerd-Version",
    "Containerd-Git-Commit",
    "Runc-Version",
)

PACKAGE_COMPONENTS = ("Docker", "Containerd", "Buildx", "Compose")


class PinError(ValueError):
    """The manager runtime pin is missing, malformed, or inconsistent."""


def require_equal(actual: object, expected: object, field: str) -> None:
    if actual != expected:
        raise PinError(f"{field}: expected {expected!r}, observed {actual!r}")


def require_fullmatch(value: str, pattern: str, field: str) -> None:
    if re.fullmatch(pattern, value) is None:
        raise PinError(f"{field}: expected format {pattern!r}, observed {value!r}")


def load_pin(path: Path) -> tuple[dict[str, str], list[dict[str, str]]]:
    if path.is_symlink() or not path.is_file():
        raise PinError(f"missing or non-regular pin: {path}")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise PinError(f"cannot read pin {path}: {error}") from error

    metadata: dict[str, str] = {}
    stanzas: list[dict[str, str]] = []
    stanza: dict[str, str] = {}
    for line_number, line in enumerate(lines, start=1):
        match = re.fullmatch(r"# BGOW-([A-Za-z0-9-]+): (\S+)", line)
        if match:
            key, value = match.groups()
            if key in metadata:
                raise PinError(f"duplicate pin field {key} at line {line_number}")
            metadata[key] = value
            continue
        if line.startswith("# BGOW-"):
            raise PinError(f"malformed pin field at line {line_number}: {line!r}")
        if not line.strip():
            if stanza:
                stanzas.append(stanza)
                stanza = {}
            continue
        if line.startswith("#"):
            continue
        if ": " not in line:
            raise PinError(f"invalid APT preference at line {line_number}: {line!r}")
        key, value = line.split(": ", 1)
        if key in stanza:
            raise PinError(f"duplicate APT field {key} at line {line_number}")
        stanza[key] = value
    if stanza:
        stanzas.append(stanza)

    missing = sorted(PIN_FIELDS - set(metadata))
    extra = sorted(set(metadata) - PIN_FIELDS)
    if missing or extra:
        raise PinError(f"pin fields: missing {missing!r}, unexpected {extra!r}")
    return metadata, stanzas


def validate_structure(pin: dict[str, str], stanzas: list[dict[str, str]]) -> None:
    semver = r"[0-9]+\.[0-9]+\.[0-9]+"
    for field in (
        "Docker-Engine-Version",
        "Buildx-Version",
        "Compose-Version",
        "Containerd-Version",
    ):
        require_fullmatch(pin[field], semver, field)
    require_fullmatch(
        pin["Docker-Client-Git-Commit"], r"[0-9a-f]{7,40}", "Docker client commit"
    )
    require_fullmatch(
        pin["Docker-Server-Git-Commit"], r"[0-9a-f]{7,40}", "Docker server commit"
    )
    require_fullmatch(pin["Buildx-Git-Commit"], r"[0-9a-f]{40}", "Docker Buildx commit")
    require_fullmatch(
        pin["Containerd-Git-Commit"], r"[0-9a-f]{40}", "containerd commit"
    )
    require_fullmatch(pin["Runc-Version"], rf"v{semver}-0-g[0-9a-f]+", "runc")

    package_pattern = (
        r"(?:5:)?[0-9]+\.[0-9]+\.[0-9]+-1~"
        r"(?:debian\.12~bookworm|ubuntu\.24\.04~noble)"
    )
    for field in sorted(PIN_FIELDS - set(RUNTIME_FIELDS)):
        require_fullmatch(pin[field], package_pattern, field)

    observed_stanzas: dict[frozenset[str], str] = {}
    for stanza in stanzas:
        require_equal(
            set(stanza),
            {"Package", "Pin", "Pin-Priority"},
            "manager runtime APT preference fields",
        )
        require_fullmatch(stanza["Pin-Priority"], r"[0-9]+", "APT Pin-Priority")
        require_equal(stanza["Pin-Priority"], "1001", "APT Pin-Priority")
        if not stanza["Pin"].startswith("version "):
            raise PinError(
                f"APT Pin: expected a version selector, observed {stanza['Pin']!r}"
            )
        packages = frozenset(stanza["Package"].split())
        if packages in observed_stanzas:
            raise PinError(f"duplicate APT package stanza: {sorted(packages)!r}")
        observed_stanzas[packages] = stanza["Pin"].removeprefix("version ")

    expected_package_sets = {
        frozenset({"docker-ce", "docker-ce-cli"}),
        frozenset({"containerd.io"}),
        frozenset({"docker-buildx-plugin"}),
        frozenset({"docker-compose-plugin"}),
    }
    require_equal(set(observed_stanzas), expected_package_sets, "APT package stanzas")


def validate_consistency(pin: dict[str, str], stanzas: list[dict[str, str]]) -> None:
    package_prefixes = {
        "Docker": f"5:{pin['Docker-Engine-Version']}-1",
        "Containerd": f"{pin['Containerd-Version']}-1",
        "Buildx": f"{pin['Buildx-Version']}-1",
        "Compose": f"{pin['Compose-Version']}-1",
    }
    for component, prefix in package_prefixes.items():
        require_equal(
            pin[f"Debian-{component}-Package-Version"],
            f"{prefix}~debian.12~bookworm",
            f"Debian {component} package/version mapping",
        )
        require_equal(
            pin[f"Ubuntu-{component}-Package-Version"],
            f"{prefix}~ubuntu.24.04~noble",
            f"Ubuntu {component} package/version mapping",
        )

    observed_stanzas = {
        frozenset(stanza["Package"].split()): stanza["Pin"].removeprefix("version ")
        for stanza in stanzas
    }
    expected_stanzas = {
        frozenset({"docker-ce", "docker-ce-cli"}): pin[
            "Debian-Docker-Package-Version"
        ],
        frozenset({"containerd.io"}): pin["Debian-Containerd-Package-Version"],
        frozenset({"docker-buildx-plugin"}): pin[
            "Debian-Buildx-Package-Version"
        ],
        frozenset({"docker-compose-plugin"}): pin[
            "Debian-Compose-Package-Version"
        ],
    }
    require_equal(observed_stanzas, expected_stanzas, "APT package/version mappings")


def validate_devcontainer(pin: dict[str, str], path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise PinError(f"missing or non-regular devcontainer config: {path}")
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
        feature = config["features"][
            "ghcr.io/devcontainers/features/docker-in-docker:4.0.0"
        ]
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as error:
        raise PinError(f"cannot read Docker Feature version from {path}: {error}") from error
    require_equal(
        feature.get("version"),
        pin["Docker-Engine-Version"],
        "Docker Feature/manager runtime engine version",
    )


def parsed_pin(path: Path, *, consistent: bool) -> tuple[dict[str, str], list[dict[str, str]]]:
    pin, stanzas = load_pin(path)
    validate_structure(pin, stanzas)
    if consistent:
        validate_consistency(pin, stanzas)
    return pin, stanzas


def main() -> None:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser("validate")
    validate_parser.add_argument("pin", type=Path)
    validate_parser.add_argument("--devcontainer", type=Path)

    runtime_parser = subparsers.add_parser("runtime-values")
    runtime_parser.add_argument("pin", type=Path)

    package_parser = subparsers.add_parser("package-values")
    package_parser.add_argument("pin", type=Path)
    package_parser.add_argument("distribution", choices=("Debian", "Ubuntu"))

    args = parser.parse_args()
    try:
        if args.command == "runtime-values":
            pin, _ = parsed_pin(args.pin, consistent=False)
            for field in RUNTIME_FIELDS:
                print(pin[field])
            return

        pin, _ = parsed_pin(args.pin, consistent=True)
        if args.command == "validate":
            if args.devcontainer is not None:
                validate_devcontainer(pin, args.devcontainer)
            return
        for component in PACKAGE_COMPONENTS:
            print(pin[f"{args.distribution}-{component}-Package-Version"])
    except PinError as error:
        print(f"manager runtime pin error: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
