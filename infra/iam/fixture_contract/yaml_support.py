"""Bounded YAML handling without an undeclared Python package dependency."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import subprocess
from typing import Any, Mapping


def scalar(value: str) -> Any:
    """Decode the scalar forms used by the canonical anchor phrases."""

    value = value.strip()
    lowered = value.casefold()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if lowered in {"null", "~"}:
        return None
    if value and value[0] in {'"', "'"}:
        parsed = ast.literal_eval(value)
        if not isinstance(parsed, str):
            raise ValueError("quoted YAML anchor is not a string")
        return parsed
    try:
        return int(value)
    except ValueError:
        return value


def anchor_value(value: str) -> Any:
    """Decode one scalar or one single-entry inline mapping."""

    if ":" not in value:
        return scalar(value)
    key, item = value.split(":", 1)
    if not key.strip() or not item.strip():
        raise ValueError("canonical YAML anchor is not a complete mapping")
    return {key.strip(): scalar(item)}


def load_compose(payload: bytes | str | Path) -> Mapping[str, Any]:
    """Execute Docker Compose and immediately decode its normalized model."""

    if isinstance(payload, Path):
        command = ["docker", "compose", "-f", str(payload), "config", "--format", "json", "--no-interpolate", "--no-path-resolution"]
        completed = subprocess.run(command, check=True, capture_output=True)
    else:
        source = payload.encode() if isinstance(payload, str) else payload
        command = ["docker", "compose", "-f", "-", "config", "--format", "json", "--no-interpolate", "--no-path-resolution"]
        completed = subprocess.run(command, input=source, check=True, capture_output=True)
    parsed = json.loads(completed.stdout)
    if not isinstance(parsed, Mapping):
        raise TypeError("Compose top-level must be a mapping")
    return parsed


def dump_compose(value: Mapping[str, Any]) -> bytes:
    """JSON is a YAML 1.2 subset and is accepted by the Compose consumer."""

    return (json.dumps(value, indent=2, sort_keys=False) + "\n").encode()


def task_status_and_modified_files(document: str) -> tuple[str, tuple[str, ...]]:
    """Read only the two front-matter fields used by deferral admission."""

    parts = document.split("---", 2)
    if len(parts) != 3:
        raise ValueError("task front matter is absent")
    status = ""
    modified: list[str] = []
    in_modified = False
    for line in parts[1].splitlines():
        if line.startswith("status:"):
            status = str(scalar(line.split(":", 1)[1]))
            in_modified = False
        elif line == "modified_files:":
            in_modified = True
        elif in_modified and line.startswith("  - "):
            modified.append(str(scalar(line[4:])))
        elif line and not line.startswith((" ", "#")):
            in_modified = False
    return status, tuple(modified)
