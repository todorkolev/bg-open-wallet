"""Independent CTR-003 schema/JCS oracle; it contains no adapter behaviour."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Mapping


ROOT = Path(os.environ["BGOW_REPOSITORY_ROOT"]) if "BGOW_REPOSITORY_ROOT" in os.environ else next(
    (parent for parent in Path(__file__).resolve().parents if (parent / "packages/contracts").is_dir()),
    Path("/workspace"),
)
ADAPTER_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_SCHEMA = ROOT / "packages/contracts/authentic-source/v1/contract.schema.json"


class Refusal(ValueError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Decision:
    accepted: bool
    refusal_reason: str | None = None


def jcs(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def contract_schema() -> dict[str, Any]:
    return json.loads(CONTRACT_SCHEMA.read_text(encoding="utf-8"))


def lookup_envelope() -> dict[str, Any]:
    return {
        "binding": {
            "canonical_contract_row_sha256": "63e855f8354019e3dd39ba07419c2ed2eed3ff4c2c66a2dc7e245c18ab02c9e6",
            "canonical_input_set_digest": "1df902a4e93e5d17f5e7e3a0cc16b367b8f2f9379f24901a965d6f66f4a45eef",
            "execution_overlay": "SYNTHETIC_E2E_V1",
            "profile_id": "onboarding-synthetic-v1",
            "profile_sha256": "40aee8895be1e7a95e21fc54318845d65e8bb6a0a670cff2d1e757e6925d17d0",
            "request_id": "REQUEST______________1",
            "run_id": "RUN__________________1",
            "source_base_commit": "35389c370e80fbff6039bb81f89ecd4d3b8ea74d",
        },
        "contract_id": "CTR-003",
        "message_id": "MESSAGE______________1",
        "message_type": "lookup_pid_source",
        "operation": "LOOKUP_PID_AUTHENTIC_SOURCE",
        "payload": {
            "authorization_digest": "a" * 64,
            "fresh_until": "2026-08-09T00:00:00Z",
            "purpose": "PID_ISSUANCE",
            "source_profile_id": "synthetic-registry-v1",
            "source_schema_version": "SYN-PID-SNAPSHOT-V1",
            "source_snapshot_digest": "b" * 64,
            "transaction_id": "TRANSACTION__________1",
        },
        "privacy_context": {"classification": "D3", "identifier_scope": "RUN_LOCAL", "telemetry": "PROHIBITED"},
        "production_claim": False,
        "protocol_version": "synthetic-authentic-source-v1",
        "schema_version": "1.0.0",
    }


def _type_matches(expected: str, value: Any) -> bool:
    return {
        "object": isinstance(value, dict),
        "array": isinstance(value, list),
        "string": isinstance(value, str),
        "boolean": isinstance(value, bool),
        "integer": isinstance(value, int) and not isinstance(value, bool),
        "null": value is None,
    }.get(expected, True)


def validate_schema(instance: Any, schema: Mapping[str, Any], path: str = "") -> None:
    if "oneOf" in schema:
        accepted = 0
        for branch in schema["oneOf"]:
            try:
                validate_schema(instance, branch, path)
                accepted += 1
            except Refusal:
                pass
        if accepted != 1:
            raise Refusal(f"CTR003_SCHEMA_ONE_OF:{path}:{accepted}")
        return
    if "type" in schema and not _type_matches(schema["type"], instance):
        raise Refusal(f"CTR003_SCHEMA_TYPE:{path or '/'}")
    if "const" in schema and instance != schema["const"]:
        raise Refusal(f"CTR003_SCHEMA_CONST:{path or '/'}")
    if "enum" in schema and instance not in schema["enum"]:
        raise Refusal(f"CTR003_SCHEMA_ENUM:{path or '/'}")
    if isinstance(instance, str):
        if "pattern" in schema and re.fullmatch(schema["pattern"], instance) is None:
            raise Refusal(f"CTR003_SCHEMA_PATTERN:{path or '/'}")
        if len(instance) < schema.get("minLength", 0) or len(instance) > schema.get("maxLength", 2**31):
            raise Refusal(f"CTR003_SCHEMA_LENGTH:{path or '/'}")
    if isinstance(instance, dict):
        required = set(schema.get("required", []))
        if required - set(instance):
            raise Refusal(f"CTR003_SCHEMA_REQUIRED:{path or '/'}")
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False and set(instance) - set(properties):
            raise Refusal(f"CTR003_SCHEMA_ADDITIONAL:{path or '/'}")
        for key, value in instance.items():
            if key in properties:
                validate_schema(value, properties[key], f"{path}/{key}")


if __name__ == "__main__":
    document = json.load(sys.stdin)
    validate_schema(document, contract_schema())
    print("CTR-003 schema valid")
