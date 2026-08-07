"""Shared strict parsing helpers for the synthetic runtime gate."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import importlib.util
from pathlib import Path
import re
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parents[2]
PROFILE_PATH = ROOT / "baseline/test-profiles/onboarding-synthetic-v1.yaml"
VERSIONS_LOCK_PATH = ROOT / "baseline/versions.lock"
TRANSPORT_SCHEMA_PATH = ROOT / "packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json"
RUN_CONTEXT_SCHEMA_PATH = ROOT / "packages/contracts/generated/implementation-locks/synthetic-release-run-context-v1.schema.json"


def _load_release_canonical():
    path = ROOT / "scripts/release/canonical.py"
    spec = importlib.util.spec_from_file_location("bgow_release_canonical", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load the repository canonical serializer")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


canonical = _load_release_canonical()


class PolicyError(ValueError):
    """A named transport or admission control refused an observation."""

    def __init__(self, rule: str, detail: str):
        super().__init__(f"{rule}: {detail}")
        self.rule = rule


def load_profile(root: Path = ROOT) -> dict[str, Any]:
    value = yaml.safe_load(
        (root / "baseline/test-profiles/onboarding-synthetic-v1.yaml").read_text(
            encoding="utf-8"
        )
    )
    if not isinstance(value, dict):
        raise PolicyError("PROFILE", "machine profile is not an object")
    return value


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def instant(value: str, label: str) -> datetime:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z",
        value,
    ):
        raise PolicyError(label, "expected RFC3339 UTC seconds")
    try:
        result = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError as error:
        raise PolicyError(label, "invalid calendar instant") from error
    return result


def nested(value: dict[str, Any], path: str) -> Any:
    current: Any = value
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            raise KeyError(path)
        current = current[part]
    return current


def set_nested(value: dict[str, Any], path: str, replacement: Any) -> None:
    parts = path.split(".")
    current: dict[str, Any] = value
    for part in parts[:-1]:
        child = current.get(part)
        if not isinstance(child, dict):
            child = {}
            current[part] = child
        current = child
    current[parts[-1]] = replacement
