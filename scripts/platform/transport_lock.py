"""Closed G1 owner-lock validation without fabricating an accepted instance."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from .common import (
    ROOT,
    TRANSPORT_SCHEMA_PATH,
    VERSIONS_LOCK_PATH,
    PolicyError,
    canonical,
    sha256_file,
)


LOCK_PATH = Path("infra/platform/local/locks/synthetic-run-transport-v1.lock.json")
OWNER = "BGOW-001.05"
STATUS = "ACCEPTED_TRANSPORT_INPUT"
PLACEHOLDER = re.compile(r"(?:placeholder|unresolved|todo|tbd)", re.IGNORECASE)


def _schema(root: Path) -> dict[str, Any]:
    value = json.loads(
        (root / TRANSPORT_SCHEMA_PATH.relative_to(ROOT)).read_text(encoding="utf-8")
    )
    if not isinstance(value, dict):
        raise PolicyError("LOCK-SCHEMA", "schema is not an object")
    return value


def _leaf(name: str, value: Any, rule: dict[str, Any]) -> None:
    expected_type = rule.get("type")
    if expected_type == "integer" and type(value) is not int:
        raise PolicyError("LOCK-SCHEMA", f"{name} must be an integer")
    if expected_type == "string" and not isinstance(value, str):
        raise PolicyError("LOCK-SCHEMA", f"{name} must be a string")
    if "const" in rule and (value != rule["const"] or type(value) is not type(rule["const"])):
        raise PolicyError("LOCK-SCHEMA", f"{name} does not equal its schema constant")
    if "pattern" in rule and not re.fullmatch(rule["pattern"], value):
        raise PolicyError("LOCK-SCHEMA", f"{name} does not match its schema pattern")
    if isinstance(value, str) and (PLACEHOLDER.search(value) or value == "0" * 64):
        raise PolicyError("LOCK-PLACEHOLDER", f"{name} is unresolved or a placeholder")


def validate_transport_lock(
    raw: bytes,
    *,
    root: Path = ROOT,
    transport_root_der: bytes | None = None,
    transport_root_spki_der: bytes | None = None,
    edge_image_manifest: bytes | None = None,
    openssl_provider_module: bytes | None = None,
) -> dict[str, Any]:
    """Validate exact stored bytes and every binding in the closed G1 schema."""

    schema = _schema(root)
    if len(raw) > schema["x-bgow-maximum-bytes"]:
        raise PolicyError("LOCK-SIZE", "owner lock exceeds its schema byte limit")
    try:
        value = canonical.load_canonical(raw, "synthetic transport owner lock")
    except ValueError as error:
        raise PolicyError("LOCK-JCS", str(error)) from error
    if not isinstance(value, dict):
        raise PolicyError("LOCK-SCHEMA", "owner lock must be an object")
    required = set(schema["required"])
    if set(value) != required or required != set(schema["properties"]):
        raise PolicyError(
            "LOCK-SCHEMA",
            f"closed field set mismatch; missing={sorted(required-set(value))}, unknown={sorted(set(value)-required)}",
        )
    if value.get("owner_task") != OWNER:
        raise PolicyError("LOCK-OWNER", "owner_task is not BGOW-001.05")
    if value.get("status") != STATUS:
        raise PolicyError("LOCK-STATUS", "status is not ACCEPTED_TRANSPORT_INPUT")
    for name, rule in schema["properties"].items():
        _leaf(name, value[name], rule)
    expected_baseline = sha256_file(root / VERSIONS_LOCK_PATH.relative_to(ROOT))
    if value["baseline_versions_lock_sha256"] != expected_baseline:
        raise PolicyError("LOCK-BASELINE", "baseline/versions.lock digest mismatch")
    bindings = (
        ("transport_root_der_sha256", transport_root_der),
        ("transport_root_spki_sha256", transport_root_spki_der),
        ("edge_image_manifest_sha256", edge_image_manifest),
        ("openssl_provider_module_sha256", openssl_provider_module),
    )
    for field, exact_bytes in bindings:
        if exact_bytes is None:
            raise PolicyError("LOCK-BINDING", f"exact bytes for {field} are absent")
        if canonical.sha256_hex(exact_bytes) != value[field]:
            raise PolicyError("LOCK-BINDING", f"{field} does not bind the supplied exact bytes")
    return value


def validate_transport_lock_path(
    root: Path = ROOT, **bindings: bytes | None
) -> dict[str, Any]:
    path = root / LOCK_PATH
    if not path.is_file():
        raise PolicyError(
            "LOCK-MISSING",
            "no accepted transport lock exists; OPS-KEYS inputs are not yet available",
        )
    return validate_transport_lock(path.read_bytes(), root=root, **bindings)
