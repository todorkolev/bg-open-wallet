#!/usr/bin/env python3
"""Read-only command-line adapter for lifecycle and completion evaluation.

Inputs are strict JSON object files.  Duplicate keys, non-finite numbers,
non-object roots and files changed during evaluation are rejected.  This
adapter prints the pure oracle report and never writes campaign state.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence


try:
    from . import lifecycle_oracle
except ImportError:  # Direct execution from automation/bin/swarm.
    import lifecycle_oracle  # type: ignore[no-redef]


class LifecycleCliError(ValueError):
    """A command input cannot be replayed without ambiguity."""


@dataclass(frozen=True, slots=True)
class PinnedJsonObject:
    path: Path
    content: bytes
    value: dict[str, Any]


def strict_json_loads(text: str, label: str = "JSON") -> object:
    """Parse RFC-compatible JSON while rejecting duplicate object keys."""

    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        value: dict[str, object] = {}
        for key, item in pairs:
            if key in value:
                raise LifecycleCliError(f"{label}: duplicate JSON key {key!r}")
            value[key] = item
        return value

    def reject_constant(token: str) -> object:
        raise LifecycleCliError(
            f"{label}: non-finite JSON number {token!r} is forbidden"
        )

    try:
        return json.loads(
            text,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise LifecycleCliError(f"{label}: invalid JSON: {exc}") from exc


def _regular_file_bytes(path: Path) -> bytes:
    """Read one exact regular file without following a final symlink."""

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise LifecycleCliError(f"cannot open input {path}: {exc}") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise LifecycleCliError(f"input is not a regular file: {path}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise LifecycleCliError(f"cannot read input {path}: {exc}") from exc
    finally:
        os.close(descriptor)


def pin_json_object(path: Path) -> PinnedJsonObject:
    content = _regular_file_bytes(path)
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LifecycleCliError(f"{path}: input is not UTF-8") from exc
    value = strict_json_loads(text, str(path))
    if not isinstance(value, dict):
        raise LifecycleCliError(f"{path}: top-level JSON value must be an object")
    return PinnedJsonObject(path=path, content=content, value=value)


def _require_unchanged(inputs: Sequence[PinnedJsonObject]) -> None:
    for item in inputs:
        if _regular_file_bytes(item.path) != item.content:
            raise LifecycleCliError(f"input changed during evaluation: {item.path}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)

    transition = commands.add_parser(
        "transition",
        help="evaluate PREVIOUS -> PROPOSED using an exact FACTS object",
    )
    transition.add_argument("previous", type=Path, metavar="PREVIOUS_JSON")
    transition.add_argument("proposed", type=Path, metavar="PROPOSED_JSON")
    transition.add_argument("facts", type=Path, metavar="FACTS_JSON")

    completion = commands.add_parser(
        "completion",
        help="evaluate final closure for STATE using an exact FACTS object",
    )
    completion.add_argument("state", type=Path, metavar="STATE_JSON")
    completion.add_argument("facts", type=Path, metavar="FACTS_JSON")
    return parser


def _evaluate(args: argparse.Namespace) -> tuple[dict[str, Any], list[PinnedJsonObject]]:
    if args.operation == "transition":
        inputs = [
            pin_json_object(args.previous),
            pin_json_object(args.proposed),
            pin_json_object(args.facts),
        ]
        report = lifecycle_oracle.validate_transition(
            inputs[0].value,
            inputs[1].value,
            inputs[2].value,
        )
        return report, inputs
    if args.operation == "completion":
        inputs = [pin_json_object(args.state), pin_json_object(args.facts)]
        report = lifecycle_oracle.evaluate_completion(
            inputs[0].value,
            inputs[1].value,
        )
        return report, inputs
    raise LifecycleCliError(f"unsupported lifecycle operation: {args.operation}")


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report, inputs = _evaluate(args)
        _require_unchanged(inputs)
    except (LifecycleCliError, OSError, TypeError, ValueError) as exc:
        print(f"lifecycle-check: {exc}", file=sys.stderr)
        return 2
    print(
        json.dumps(
            report,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    )
    return 0 if report.get("status") == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "LifecycleCliError",
    "PinnedJsonObject",
    "build_parser",
    "main",
    "pin_json_object",
    "strict_json_loads",
]
