"""Fail-closed synthetic runtime admission before OPS-KEYS and BGOW-001.50."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from .common import ROOT, RUN_CONTEXT_SCHEMA_PATH, PolicyError, canonical, sha256_file
from .transport_lock import validate_transport_lock


FORBIDDEN_CONFIGURATION = frozenset(
    {
        "REAL_DATA",
        "PRODUCTION",
        "EXTERNAL_PROVIDER",
        "PRODUCTION_ROOT",
        "BACKUP",
        "FILE_KEY_FALLBACK",
        "PLAINTEXT_FALLBACK",
        "PUBLIC_DNS_FALLBACK",
        "PUBLIC_CA_FALLBACK",
    }
)


def validate_runtime_configuration(config: dict[str, Any]) -> None:
    if config.get("profile_id") != "onboarding-synthetic-v1":
        raise PolicyError("ADMISSION-CONFIG", "profile is not onboarding-synthetic-v1")
    if config.get("execution_overlay") != "SYNTHETIC_E2E_V1":
        raise PolicyError("ADMISSION-CONFIG", "execution overlay is not synthetic")
    if config.get("docker_engine_version") != "29.6.2":
        raise PolicyError("ADMISSION-ENGINE", "Docker Engine is not exactly 29.6.2")
    modes = config.get("modes")
    if not isinstance(modes, list):
        raise PolicyError("ADMISSION-CONFIG", "modes must be an explicit list")
    prohibited = sorted(set(modes) & FORBIDDEN_CONFIGURATION)
    if prohibited:
        raise PolicyError("ADMISSION-FORBIDDEN", f"forbidden configuration: {prohibited}")
    if config.get("data_class") != "SYNTHETIC_ONLY":
        raise PolicyError("ADMISSION-REAL-DATA", "only synthetic data is admitted")
    if config.get("fallbacks") != [] or config.get("backups") != []:
        raise PolicyError("ADMISSION-FALLBACK", "fallback and backup configuration is prohibited")


def fixture_contract() -> dict[str, Any]:
    """Rebuild the non-secret task fixture contract after loss."""

    return {
        "fixture_class": "NON_DEPLOYABLE_POLICY_ORACLE_ONLY",
        "active_admission": "PROHIBITED",
        "release_output": "PROHIBITED",
        "runtime_fallback": "PROHIBITED",
        "key_material": "ABSENT",
        "operational_custody_claim": "NONE",
        "owner_task": "BGOW-001.05",
        "validation_contract": "scripts/platform/admission.py:validate_non_deployable_fixture",
        "declared_paths": {
            "broker_observation": "infra/platform/local/fixtures/nondeployable/ops-keys-broker-observation.json",
            "edge_chain_observation": "infra/platform/local/fixtures/nondeployable/public-edge-chain.fixture.txt",
            "edge_token_observation": "infra/platform/local/fixtures/nondeployable/edge-token-observation.json",
        },
    }


def validate_non_deployable_fixture(fixture: dict[str, Any]) -> None:
    required = fixture_contract()
    if any(fixture.get(name) != expected for name, expected in required.items()):
        raise PolicyError("FIXTURE-BOUNDARY", "fixture may enter an active or deployable path")


def _validate_run_context(raw: bytes, *, root: Path) -> dict[str, Any]:
    schema = json.loads(
        (root / RUN_CONTEXT_SCHEMA_PATH.relative_to(ROOT)).read_text(encoding="utf-8")
    )
    if len(raw) > schema["x-bgow-maximum-bytes"]:
        raise PolicyError("RUN-CONTEXT", "run-context lock exceeds maximum bytes")
    try:
        value = canonical.load_canonical(raw, "accepted release run context")
    except ValueError as error:
        raise PolicyError("RUN-CONTEXT", str(error)) from error
    if not isinstance(value, dict) or set(value) != set(schema["required"]):
        raise PolicyError("RUN-CONTEXT", "run-context field set mismatch")
    for name, rule in schema["properties"].items():
        field = value.get(name)
        if rule.get("type") == "integer" and type(field) is not int:
            raise PolicyError("RUN-CONTEXT", f"{name} type mismatch")
        if rule.get("type") == "string" and not isinstance(field, str):
            raise PolicyError("RUN-CONTEXT", f"{name} type mismatch")
        if "const" in rule and field != rule["const"]:
            raise PolicyError("RUN-CONTEXT", f"{name} constant mismatch")
        if "pattern" in rule and not re.fullmatch(rule["pattern"], field):
            raise PolicyError("RUN-CONTEXT", f"{name} pattern mismatch")
        if isinstance(field, str) and field == "0" * 64:
            raise PolicyError("RUN-CONTEXT", f"{name} is a placeholder digest")
    expected_baseline = sha256_file(root / "baseline/versions.lock")
    if value["baseline_versions_lock_sha256"] != expected_baseline:
        raise PolicyError("RUN-CONTEXT", "baseline binding mismatch")
    return value


def require_real_custody(
    *,
    real_ops_keys_broker: bool,
    real_edge_token: bool,
    real_edge_pin_tmpfs_0600: bool,
    real_edge_read_sign_acl: bool,
) -> None:
    custody = {
        "real OPS-KEYS broker": real_ops_keys_broker,
        "real isolated edge token": real_edge_token,
        "real 0600 tmpfs edge PIN": real_edge_pin_tmpfs_0600,
        "real read/sign-only edge ACL": real_edge_read_sign_acl,
    }
    missing = [name for name, present in custody.items() if not present]
    if missing:
        raise PolicyError("ADMISSION-REAL-CUSTODY", f"missing {missing}")


def require_verified_bindings(
    *,
    signed_horizon_verified: bool,
    bootstrap_verified: bool,
    initial_projection_verified: bool,
    release_bindings_verified: bool,
) -> None:
    bindings = {
        "signed horizon": signed_horizon_verified,
        "bootstrap": bootstrap_verified,
        "initial projection": initial_projection_verified,
        "release bindings": release_bindings_verified,
    }
    missing = [name for name, present in bindings.items() if not present]
    if missing:
        raise PolicyError("ADMISSION-BINDING", f"unverified {missing}")


def require_active_admission(
    *,
    config: dict[str, Any],
    transport_lock_raw: bytes | None,
    run_context_raw: bytes | None,
    transport_bindings: dict[str, bytes | None],
    real_ops_keys_broker: bool,
    real_edge_token: bool,
    real_edge_pin_tmpfs_0600: bool,
    real_edge_read_sign_acl: bool,
    signed_horizon_verified: bool,
    bootstrap_verified: bool,
    initial_projection_verified: bool,
    release_bindings_verified: bool,
    fixture_input: bool = False,
    root: Path = ROOT,
) -> None:
    """Require every future real-admission input; this gate supplies none."""

    validate_runtime_configuration(config)
    if fixture_input:
        raise PolicyError("ADMISSION-FIXTURE", "non-deployable fixture cannot enter active admission")
    if transport_lock_raw is None:
        raise PolicyError("ADMISSION-TRANSPORT-LOCK", "accepted transport lock is absent")
    transport = validate_transport_lock(transport_lock_raw, root=root, **transport_bindings)
    if run_context_raw is None:
        raise PolicyError("ADMISSION-RUN-CONTEXT", "accepted release run context is absent")
    context = _validate_run_context(run_context_raw, root=root)
    if context["transport_lock_sha256"] != canonical.sha256_hex(transport_lock_raw):
        raise PolicyError("ADMISSION-RUN-CONTEXT", "run context does not bind the transport lock")
    if context["transport_tls_root_der_sha256"] != transport["transport_root_der_sha256"]:
        raise PolicyError("ADMISSION-RUN-CONTEXT", "run context does not bind the transport root")
    require_real_custody(
        real_ops_keys_broker=real_ops_keys_broker,
        real_edge_token=real_edge_token,
        real_edge_pin_tmpfs_0600=real_edge_pin_tmpfs_0600,
        real_edge_read_sign_acl=real_edge_read_sign_acl,
    )
    require_verified_bindings(
        signed_horizon_verified=signed_horizon_verified,
        bootstrap_verified=bootstrap_verified,
        initial_projection_verified=initial_projection_verified,
        release_bindings_verified=release_bindings_verified,
    )
