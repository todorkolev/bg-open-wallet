"""Run-scoped resolution and transport trust for synthetic client lanes.

The live run, device runtimes, and host namespace are deliberately inputs.  This
module implements their admission boundary without manufacturing any of them.
It also exposes the file-backed lifecycle and X.509 verifier that the offline
qualification suite can execute against real certificates and real filesystem
state.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
import base64
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import subprocess
import sys
from typing import Any, Callable, Mapping, Sequence

from .admission import _validate_run_context
from .common import ROOT, PolicyError, canonical, instant, load_profile


PROFILE_ID = "onboarding-synthetic-v1"
ZONE = "bg-open-wallet.test"
LEDGER_PATH = Path(
    "infra/platform/local/client-qualification/unresolved-qualification.tsv"
)
RUN_CONTEXT_PATH = Path(
    "infra/platform/local/locks/synthetic-release-run-context-v1.lock.json"
)
RECEIPT_PAYLOAD_TYPE = (
    "application/vnd.bg-open-wallet.client-qualification-receipt.v1+jcs"
)


class Lane(str, Enum):
    ANDROID = "ANDROID"
    IOS = "IOS"
    BROWSER = "BROWSER"
    BACKEND = "BACKEND"
    CLI = "CLI"


class TriggerKind(str, Enum):
    ARTIFACT = "ARTIFACT"
    EXECUTABLE_SET = "EXECUTABLE_SET"
    EXECUTION_EVIDENCE = "EXECUTION_EVIDENCE"


@dataclass(frozen=True)
class UnresolvedOracle:
    oracle: str
    criteria: frozenset[str]
    lanes: frozenset[Lane]
    state: str
    missing_input: str
    owner_task: str
    trigger_kind: TriggerKind
    trigger_target: str
    trigger_selector: str
    reason: str


@dataclass(frozen=True)
class ReceiptAuthority:
    algorithm: str
    public_x: int
    public_y: int


# Canon establishes no qualified client-lane receipt authority in this tree.
# Test-only authorities are passed to load_unresolved/probe_row explicitly.
RUNNER_RECEIPT_AUTHORITIES: Mapping[str, ReceiptAuthority] = {}


_HEADERS = (
    "oracle",
    "criteria",
    "lanes",
    "state",
    "missing_input",
    "owner_task",
    "trigger_kind",
    "trigger_target",
    "trigger_selector",
    "reason",
)
_ALL_LANES = frozenset(Lane)
_REQUIRED_ORACLES = frozenset(
    {
        "RUN_CONTEXT",
        "ANDROID_EMULATOR_TOOLS",
        "IOS_SIMULATOR_TOOLS",
        "COMPOSE_RESOLUTION_RUN",
        "HOST_SPLIT_RESOLVER_RUN",
        "ANDROID_RESOLUTION_TRUST_RUN",
        "IOS_RESOLUTION_TRUST_RUN",
        "BROWSER_RESOLUTION_TRUST_RUN",
        "BACKEND_RESOLUTION_TRUST_RUN",
        "CLI_RESOLUTION_TRUST_RUN",
        "ANDROID_SYSTEM_ASSOCIATION_RUN",
        "IOS_SYSTEM_ASSOCIATION_RUN",
    }
)
_ARTIFACT_TARGETS = {
    "ACCEPTED_RELEASE_RUN_CONTEXT": RUN_CONTEXT_PATH.as_posix(),
}
_EXECUTABLE_TARGETS = {
    "ANDROID_EMULATOR_REQUIRED_EXECUTABLES": "adb,emulator",
    "IOS_SIMULATOR_REQUIRED_EXECUTABLES": "xcrun",
}
_EVIDENCE_IDENTITIES = {
    "COMPOSE_RESOLUTION_RUN": "compose-resolution-run-receipt-v1",
    "HOST_SPLIT_RESOLVER_RUN": "host-split-resolver-run-receipt-v1",
    "ANDROID_RESOLUTION_TRUST_RUN": "android-resolution-trust-run-receipt-v1",
    "IOS_RESOLUTION_TRUST_RUN": "ios-resolution-trust-run-receipt-v1",
    "BROWSER_RESOLUTION_TRUST_RUN": "browser-resolution-trust-run-receipt-v1",
    "BACKEND_RESOLUTION_TRUST_RUN": "backend-resolution-trust-run-receipt-v1",
    "CLI_RESOLUTION_TRUST_RUN": "cli-resolution-trust-run-receipt-v1",
    "ANDROID_SYSTEM_ASSOCIATION_RUN": "android-system-association-run-receipt-v1",
    "IOS_SYSTEM_ASSOCIATION_RUN": "ios-system-association-run-receipt-v1",
}
_EVIDENCE_TARGETS = {
    selector: (
        "infra/platform/local/client-qualification/results/" + identity + ".dsse.json"
    )
    for selector, identity in _EVIDENCE_IDENTITIES.items()
}


def _task_exists(root: Path, task_id: str) -> bool:
    prefix = task_id.lower() + " - "
    return any(
        path.name.startswith(prefix) and path.suffix == ".md"
        for path in (root / "backlog/tasks").iterdir()
    )


def parse_unresolved_ledger(
    path: Path | None = None, *, root: Path = ROOT
) -> tuple[UnresolvedOracle, ...]:
    ledger = root / (path or LEDGER_PATH)
    lines = ledger.read_text(encoding="utf-8").splitlines()
    if not lines or tuple(lines[0].split("\t")) != _HEADERS:
        raise PolicyError("CLIENT-UNRESOLVED-HEADERS", "ledger headers drifted")
    if any(line.endswith((" ", "\t")) for line in lines):
        raise PolicyError(
            "CLIENT-UNRESOLVED-WHITESPACE", "ledger has trailing whitespace"
        )
    rows: list[UnresolvedOracle] = []
    for number, line in enumerate(lines[1:], start=2):
        if not line:
            continue
        cells = line.split("\t")
        if len(cells) != len(_HEADERS) or any(not cell for cell in cells):
            raise PolicyError(
                "CLIENT-UNRESOLVED-ROW", f"invalid row at line {number}"
            )
        value = dict(zip(_HEADERS, cells, strict=True))
        oracle = value["oracle"]
        if value["state"] != "UNRESOLVED_QUALIFICATION":
            raise PolicyError("CLIENT-UNRESOLVED-STATE", oracle)
        if value["owner_task"] != "BGOW-001.54" or not _task_exists(
            root, value["owner_task"]
        ):
            raise PolicyError("CLIENT-UNRESOLVED-OWNER", oracle)
        try:
            kind = TriggerKind(value["trigger_kind"])
            lanes = frozenset(Lane(item) for item in value["lanes"].split(","))
        except ValueError as error:
            raise PolicyError("CLIENT-UNRESOLVED-ENUM", oracle) from error
        target = value["trigger_target"]
        selector = value["trigger_selector"]
        expected = {
            TriggerKind.ARTIFACT: _ARTIFACT_TARGETS,
            TriggerKind.EXECUTABLE_SET: _EXECUTABLE_TARGETS,
            TriggerKind.EXECUTION_EVIDENCE: _EVIDENCE_TARGETS,
        }[kind].get(selector)
        if expected != target:
            raise PolicyError(
                "CLIENT-UNRESOLVED-TRIGGER-BINDING", f"{oracle}:{selector}"
            )
        rows.append(
            UnresolvedOracle(
                oracle=oracle,
                criteria=frozenset(value["criteria"].split(",")),
                lanes=lanes,
                state=value["state"],
                missing_input=value["missing_input"],
                owner_task=value["owner_task"],
                trigger_kind=kind,
                trigger_target=target,
                trigger_selector=selector,
                reason=value["reason"],
            )
        )
    identities = [row.oracle for row in rows]
    if len(identities) != len(set(identities)) or set(identities) != _REQUIRED_ORACLES:
        raise PolicyError(
            "CLIENT-UNRESOLVED-TOTAL", "required oracle set is missing or duplicated"
        )
    if rows[0].oracle != "RUN_CONTEXT" or rows[0].lanes != _ALL_LANES:
        raise PolicyError(
            "CLIENT-UNRESOLVED-RUN-CONTEXT", "run context must bind every lane"
        )
    return tuple(rows)


def _default_executable_lookup(name: str) -> bool:
    candidate = shutil.which(name)
    return candidate is not None and Path(candidate).is_file() and os.access(candidate, os.X_OK)


def _artifact_available(row: UnresolvedOracle, *, root: Path) -> bool:
    path = root / row.trigger_target
    if not path.is_file() or path.is_symlink():
        return False
    try:
        _validate_run_context(path.read_bytes(), root=root)
    except (OSError, PolicyError, ValueError):
        return False
    return True


def load_unresolved(
    path: Path | None = None,
    *,
    root: Path = ROOT,
    executable_lookup: Callable[[str], bool] = _default_executable_lookup,
    authorities: Mapping[str, ReceiptAuthority] = RUNNER_RECEIPT_AUTHORITIES,
    expected_run_id: str | None = None,
) -> tuple[UnresolvedOracle, ...]:
    rows = parse_unresolved_ledger(path, root=root)
    unresolved: list[UnresolvedOracle] = []
    for row in rows:
        available = False
        if row.trigger_kind is TriggerKind.ARTIFACT:
            available = _artifact_available(row, root=root)
        elif row.trigger_kind is TriggerKind.EXECUTABLE_SET:
            available = all(
                executable_lookup(name) for name in row.trigger_target.split(",")
            )
        else:
            try:
                probe_row(
                    row,
                    root=root,
                    authorities=authorities,
                    expected_run_id=expected_run_id,
                )
            except (OSError, PolicyError, ValueError):
                available = False
            else:
                available = True
        if not available:
            unresolved.append(row)
    return tuple(unresolved)


def claim_lane_pass(rows: Sequence[UnresolvedOracle], lane: Lane | str) -> None:
    selected = Lane(lane)
    blockers = [row for row in rows if selected in row.lanes]
    if blockers:
        raise PolicyError(
            f"CLIENT-PASS-{selected.value}-UNRESOLVED",
            f"{blockers[0].oracle}:{blockers[0].reason}",
        )


_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def _point_add(
    left: tuple[int, int] | None, right: tuple[int, int] | None
) -> tuple[int, int] | None:
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % _P256_P == 0:
        return None
    if left == right:
        slope = (3 * x1 * x1 + _P256_A) * pow(2 * y1, -1, _P256_P)
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, _P256_P)
    slope %= _P256_P
    x3 = (slope * slope - x1 - x2) % _P256_P
    return x3, (slope * (x1 - x3) - y1) % _P256_P


def _point_mul(
    scalar: int, point: tuple[int, int] | None
) -> tuple[int, int] | None:
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _verify_p256_p1363(authority: ReceiptAuthority, data: bytes, signature: bytes) -> bool:
    if authority.algorithm != "ECDSA_P256_SHA256_P1363" or len(signature) != 64:
        return False
    public = authority.public_x, authority.public_y
    if not (
        0 < public[0] < _P256_P
        and 0 < public[1] < _P256_P
        and (public[1] * public[1] - public[0] ** 3 - _P256_A * public[0] - _P256_B)
        % _P256_P
        == 0
    ):
        return False
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not (0 < r < _P256_N and 0 < s < _P256_N):
        return False
    digest = int.from_bytes(hashlib.sha256(data).digest(), "big")
    inverse = pow(s, -1, _P256_N)
    point = _point_add(
        _point_mul(digest * inverse % _P256_N, _P256_G),
        _point_mul(r * inverse % _P256_N, public),
    )
    return point is not None and point[0] % _P256_N == r


def _strict_base64(value: Any, reason: str) -> bytes:
    if not isinstance(value, str):
        raise PolicyError(reason, "value is not base64 text")
    try:
        decoded = base64.b64decode(value, validate=True)
    except ValueError as error:
        raise PolicyError(reason, "invalid base64") from error
    if base64.b64encode(decoded).decode("ascii") != value:
        raise PolicyError(reason, "noncanonical base64")
    return decoded


def probe_row(
    row: UnresolvedOracle,
    *,
    root: Path = ROOT,
    authorities: Mapping[str, ReceiptAuthority] = RUNNER_RECEIPT_AUTHORITIES,
    expected_run_id: str | None,
) -> dict[str, Any]:
    if row.trigger_kind is not TriggerKind.EXECUTION_EVIDENCE:
        raise PolicyError("CLIENT-RECEIPT-TRIGGER", row.oracle)
    if not authorities:
        raise PolicyError(
            "CLIENT-RECEIPT-NO-AUTHORITY",
            "execution-evidence no authority configured",
        )
    if expected_run_id is None:
        raise PolicyError("CLIENT-RECEIPT-RUN", "accepted run context is absent")
    path = root / row.trigger_target
    if not path.is_file() or path.is_symlink():
        raise PolicyError("CLIENT-RECEIPT-MISSING", row.trigger_target)
    raw = path.read_bytes()
    try:
        envelope = canonical.load_canonical(raw, "client execution receipt")
    except ValueError as error:
        raise PolicyError("CLIENT-RECEIPT-JCS", str(error)) from error
    if not isinstance(envelope, dict) or set(envelope) != {
        "payload",
        "payloadType",
        "signatures",
    }:
        raise PolicyError("CLIENT-RECEIPT-SHAPE", row.oracle)
    if envelope["payloadType"] != RECEIPT_PAYLOAD_TYPE:
        raise PolicyError("CLIENT-RECEIPT-PAYLOAD-TYPE", row.oracle)
    signatures = envelope["signatures"]
    if not isinstance(signatures, list) or len(signatures) != 1:
        raise PolicyError("CLIENT-RECEIPT-SIGNATURE-SHAPE", row.oracle)
    signature_row = signatures[0]
    if not isinstance(signature_row, dict) or set(signature_row) != {"keyid", "sig"}:
        raise PolicyError("CLIENT-RECEIPT-SIGNATURE-SHAPE", row.oracle)
    key_id = signature_row["keyid"]
    if not isinstance(key_id, str) or key_id not in authorities:
        raise PolicyError("CLIENT-RECEIPT-UNKNOWN-AUTHORITY", str(key_id))
    authority = authorities[key_id]
    if authority.algorithm != "ECDSA_P256_SHA256_P1363":
        raise PolicyError("CLIENT-RECEIPT-ALGORITHM", authority.algorithm)
    payload = _strict_base64(envelope["payload"], "CLIENT-RECEIPT-PAYLOAD")
    signature = _strict_base64(signature_row["sig"], "CLIENT-RECEIPT-SIGNATURE")
    type_bytes = RECEIPT_PAYLOAD_TYPE.encode("utf-8")
    pae = (
        b"DSSEv1 "
        + str(len(type_bytes)).encode("ascii")
        + b" "
        + type_bytes
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )
    if not _verify_p256_p1363(authority, pae, signature):
        raise PolicyError(
            "CLIENT-RECEIPT-SIGNATURE",
            "execution-evidence signature verification failed",
        )
    try:
        body = canonical.load_canonical(payload, "client execution receipt payload")
    except ValueError as error:
        raise PolicyError("CLIENT-RECEIPT-PAYLOAD-JCS", str(error)) from error
    expected = {
        "schema_version": 1,
        "profile_id": PROFILE_ID,
        "run_id": expected_run_id,
        "oracle": row.oracle,
        "operation": _EVIDENCE_IDENTITIES[row.trigger_selector],
        "outcome": "PASS",
    }
    if body != expected:
        raise PolicyError("CLIENT-RECEIPT-BINDING", row.oracle)
    return body


@dataclass(frozen=True)
class TrustInputs:
    run_id: str
    authenticated_run_id: str
    authority_set: tuple[str, ...]
    hostname: str
    root_der: bytes
    edge_der: bytes
    expected_root_sha256: str
    expected_edge_sha256: str
    validation_start: str
    validation_end: str
    bootstrap_verified: bool
    release_bindings_verified: bool
    extra_anchors_der: tuple[bytes, ...] = ()
    user_bypass_requested: bool = False


@dataclass(frozen=True)
class ValidatedTrust:
    run_id: str
    authority_set: tuple[str, ...]
    root_der: bytes
    edge_der: bytes
    root_sha256: str
    edge_sha256: str


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _require_no_symlink_under(path: Path, boundary: Path, error_code: str) -> None:
    resolved_boundary = boundary.resolve()
    current = resolved_boundary
    try:
        relative = path.relative_to(boundary)
    except ValueError as exc:
        raise PolicyError(error_code, str(path)) from exc
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise PolicyError(error_code, str(current))


def _safe_delete_tree(path: Path, boundary: Path) -> None:
    if boundary.is_symlink():
        raise PolicyError("CLIENT-REMOVE-BOUNDARY", str(boundary))
    _require_no_symlink_under(path, boundary, "CLIENT-REMOVE-BOUNDARY")
    resolved_boundary = boundary.resolve()
    resolved = path.resolve()
    if resolved == resolved_boundary or resolved_boundary not in resolved.parents:
        raise PolicyError("CLIENT-REMOVE-BOUNDARY", str(path))
    if not path.exists():
        return
    for child in sorted(path.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        if child.is_symlink() or child.is_file():
            child.unlink()
        elif child.is_dir():
            child.rmdir()
    path.rmdir()


def _openssl_verify(
    *,
    openssl: str,
    root_pem: Path,
    edge_pem: Path,
    hostname: str,
    at: datetime,
    hostname_error: str = "CLIENT-TRUST-HOSTNAME",
) -> None:
    command = [
        openssl,
        "verify",
        "-no-CAfile",
        "-no-CApath",
        "-no-CAstore",
        "-CAfile",
        str(root_pem),
        "-purpose",
        "sslserver",
        "-verify_hostname",
        hostname,
        "-verify_depth",
        "1",
        "-x509_strict",
        "-policy_check",
        "-check_ss_sig",
        "-attime",
        str(int(at.timestamp())),
        str(edge_pem),
    ]
    completed = subprocess.run(
        command,
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=20,
    )
    if completed.returncode == 0:
        return
    output = completed.stdout.strip()
    match = re.search(r"error ([0-9]+) at", output)
    code = int(match.group(1)) if match else None
    reasons = {
        7: "CLIENT-TRUST-SIGNATURE",
        9: "CLIENT-TRUST-NOT-YET-VALID",
        10: "CLIENT-TRUST-EXPIRED",
        26: "CLIENT-TRUST-EKU",
        62: hostname_error,
    }
    raise PolicyError(reasons.get(code, "CLIENT-TRUST-PATH"), output)


def validate_transport_trust(
    inputs: TrustInputs,
    *,
    scratch_root: Path,
    openssl: str = "openssl",
    profile: Mapping[str, Any] | None = None,
) -> ValidatedTrust:
    """Validate the exact root/edge/run/names before any HTTP callback exists."""

    expected_authorities = tuple(
        (profile or load_profile())["synthetic_transport"][
            "exact_https_dns_authorities"
        ]
    )
    if not inputs.bootstrap_verified:
        raise PolicyError("CLIENT-TRUST-BOOTSTRAP", "bootstrap is not verified")
    if not inputs.release_bindings_verified:
        raise PolicyError("CLIENT-TRUST-RELEASE-BINDING", "release binding is absent")
    if not inputs.run_id or inputs.run_id != inputs.authenticated_run_id:
        raise PolicyError("CLIENT-TRUST-RUN", "certificate trust is not scoped to one run")
    if inputs.authority_set != expected_authorities:
        raise PolicyError(
            "CLIENT-TRUST-AUTHORITY-SET", "authority set differs from machine profile"
        )
    if inputs.hostname not in expected_authorities:
        raise PolicyError("CLIENT-TRUST-HOSTNAME", "hostname is outside authority set")
    if inputs.extra_anchors_der:
        raise PolicyError("CLIENT-TRUST-EXTRA-ANCHOR", "only the transport root is allowed")
    if inputs.user_bypass_requested:
        raise PolicyError("CLIENT-TRUST-USER-BYPASS", "trust bypass is prohibited")
    root_digest = _sha256(inputs.root_der)
    if root_digest != inputs.expected_root_sha256:
        raise PolicyError("CLIENT-TRUST-ROOT-DIGEST", "transport root digest mismatch")
    edge_digest = _sha256(inputs.edge_der)
    if edge_digest != inputs.expected_edge_sha256:
        raise PolicyError("CLIENT-TRUST-EDGE-DIGEST", "transport edge digest mismatch")
    start = instant(inputs.validation_start, "CLIENT-TRUST-INTERVAL")
    end = instant(inputs.validation_end, "CLIENT-TRUST-INTERVAL")
    if start > end:
        raise PolicyError("CLIENT-TRUST-INTERVAL", "validation interval is reversed")
    executable = shutil.which(openssl) if "/" not in openssl else openssl
    if executable is None or not Path(executable).is_file():
        raise PolicyError("CLIENT-TRUST-OPENSSL", "required OpenSSL executable absent")
    scratch_root.mkdir(parents=True, exist_ok=True)
    if scratch_root.is_symlink():
        raise PolicyError("CLIENT-TRUST-SCRATCH", "scratch root is a symlink")
    work = scratch_root / ("trust-verify-" + secrets.token_hex(12))
    work.mkdir(mode=0o700)
    root_pem = work / "root.pem"
    edge_pem = work / "edge.pem"
    try:
        root_pem.write_text(ssl.DER_cert_to_PEM_cert(inputs.root_der), encoding="ascii")
        edge_pem.write_text(ssl.DER_cert_to_PEM_cert(inputs.edge_der), encoding="ascii")
        root_pem.chmod(0o400)
        edge_pem.chmod(0o400)
        # Target hostname owns the named hostname refusal.  The complete loop
        # then proves that the same direct path covers the exact authority set.
        _openssl_verify(
            openssl=str(executable),
            root_pem=root_pem,
            edge_pem=edge_pem,
            hostname=inputs.hostname,
            at=start,
        )
        for endpoint in (start, end):
            for authority in expected_authorities:
                _openssl_verify(
                    openssl=str(executable),
                    root_pem=root_pem,
                    edge_pem=edge_pem,
                    hostname=authority,
                    at=endpoint,
                    hostname_error="CLIENT-TRUST-AUTHORITY-SET",
                )
    finally:
        _safe_delete_tree(work, scratch_root)
    return ValidatedTrust(
        run_id=inputs.run_id,
        authority_set=expected_authorities,
        root_der=bytes(inputs.root_der),
        edge_der=bytes(inputs.edge_der),
        root_sha256=root_digest,
        edge_sha256=edge_digest,
    )


def validate_then_http(
    inputs: TrustInputs,
    request: Callable[[ValidatedTrust], Any],
    *,
    scratch_root: Path,
    openssl: str = "openssl",
    profile: Mapping[str, Any] | None = None,
) -> Any:
    validated = validate_transport_trust(
        inputs, scratch_root=scratch_root, openssl=openssl, profile=profile
    )
    return request(validated)


@dataclass(frozen=True)
class ResolverPlan:
    zone: str
    resolver: str
    eligible_zone_resolvers: tuple[str, ...]
    public_fallback: bool
    out_of_zone_resolution: str
    scope: str
    outside_scope_inventory: tuple[str, ...]


def resolution_route(
    query_name: str,
    plan: ResolverPlan,
    *,
    unchanged_out_of_zone_resolvers: tuple[str, ...],
) -> tuple[str, ...]:
    """Select only the split-zone route and preserve every other route byte-for-byte."""

    if (
        plan.zone != ZONE
        or plan.eligible_zone_resolvers != (plan.resolver,)
        or plan.public_fallback
        or plan.out_of_zone_resolution != "UNCHANGED"
        or plan.scope != "ISOLATED_RUN_AND_STATIC_PUBLICATION_ONLY"
        or plan.outside_scope_inventory
    ):
        raise PolicyError("CLIENT-RESOLUTION-PLAN", "split resolver plan is not exact")
    if not isinstance(query_name, str) or not query_name or query_name != query_name.lower():
        raise PolicyError("CLIENT-RESOLUTION-NAME", "query name is not canonical lowercase")
    normalized = query_name[:-1] if query_name.endswith(".") else query_name
    if normalized == plan.zone or normalized.endswith("." + plan.zone):
        return (plan.resolver,)
    return unchanged_out_of_zone_resolvers


_GLOBAL_TRUST_ROOTS = tuple(
    Path(path)
    for path in (
        "/etc",
        "/usr",
        "/Library",
        "/System",
        "/Applications",
        "C:/Windows",
        "C:/Program Files",
    )
)


class ScopedClientInstaller:
    """Materialize and remove only caller-owned, run-scoped filesystem state."""

    def __init__(self, sandbox_root: Path):
        self.sandbox_root = sandbox_root.resolve()
        for forbidden in _GLOBAL_TRUST_ROOTS:
            resolved = forbidden.resolve()
            if self.sandbox_root == resolved or resolved in self.sandbox_root.parents:
                raise PolicyError(
                    "CLIENT-INSTALL-GLOBAL", "global trust/resolver root is prohibited"
                )
        if sandbox_root.is_symlink():
            raise PolicyError("CLIENT-INSTALL-SYMLINK", str(sandbox_root))
        sandbox_root.mkdir(parents=True, exist_ok=True, mode=0o700)

    def install(
        self, trust: ValidatedTrust, plan: ResolverPlan
    ) -> tuple[Path, ...]:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", trust.run_id):
            raise PolicyError("CLIENT-INSTALL-RUN", "unsafe run identifier")
        if (
            plan.zone != ZONE
            or plan.eligible_zone_resolvers != (plan.resolver,)
            or plan.public_fallback
            or plan.out_of_zone_resolution != "UNCHANGED"
            or plan.scope != "ISOLATED_RUN_AND_STATIC_PUBLICATION_ONLY"
            or plan.outside_scope_inventory
        ):
            raise PolicyError("CLIENT-INSTALL-RESOLVER", "resolver plan is not exact")
        if trust.authority_set != tuple(
            load_profile()["synthetic_transport"]["exact_https_dns_authorities"]
        ):
            raise PolicyError("CLIENT-INSTALL-TRUST", "validated authority set drifted")
        state_root = self.sandbox_root / "bgow-client-state"
        if state_root.is_symlink():
            raise PolicyError("CLIENT-INSTALL-SYMLINK", str(state_root))
        run_root = state_root / trust.run_id
        _require_no_symlink_under(run_root, self.sandbox_root, "CLIENT-INSTALL-SYMLINK")
        if run_root.exists():
            raise PolicyError("CLIENT-INSTALL-EXISTS", str(run_root))
        written: list[Path] = []
        for lane in Lane:
            lane_root = run_root / lane.value.lower()
            lane_root.mkdir(parents=True, mode=0o700)
            resolver_path = lane_root / "split-resolver.json"
            resolver_path.write_bytes(
                canonical.canonicalize(
                    {
                        "eligible_zone_resolvers": [plan.resolver],
                        "out_of_zone_resolution": plan.out_of_zone_resolution,
                        "profile_id": PROFILE_ID,
                        "public_fallback": False,
                        "run_id": trust.run_id,
                        "scope": plan.scope,
                        "zone": plan.zone,
                    }
                )
            )
            resolver_path.chmod(0o444)
            anchor = lane_root / "transport-root.der"
            anchor.write_bytes(trust.root_der)
            anchor.chmod(0o444)
            written.extend((resolver_path, anchor))
            if lane is Lane.BROWSER:
                profile_dir = lane_root / "fresh-browser-profile"
                profile_dir.mkdir(mode=0o700)
                marker = profile_dir / "server-auth-root.sha256"
                marker.write_text(trust.root_sha256, encoding="ascii")
                marker.chmod(0o444)
                written.append(marker)
            if lane in {Lane.BACKEND, Lane.CLI}:
                bundle = lane_root / "read-only-ca-bundle.pem"
                bundle.write_text(ssl.DER_cert_to_PEM_cert(trust.root_der), encoding="ascii")
                bundle.chmod(0o444)
                written.append(bundle)
            if lane in {Lane.ANDROID, Lane.IOS}:
                association = lane_root / "system-association-os-trust" / "transport-root.der"
                association.parent.mkdir(mode=0o700)
                association.write_bytes(trust.root_der)
                association.chmod(0o444)
                written.append(association)
        manifest = run_root / "installed-paths.json"
        manifest.write_bytes(
            canonical.canonicalize(
                {
                    "paths": sorted(
                        path.relative_to(run_root).as_posix() for path in written
                    ),
                    "profile_id": PROFILE_ID,
                    "root_sha256": trust.root_sha256,
                    "run_id": trust.run_id,
                }
            )
        )
        manifest.chmod(0o444)
        written.append(manifest)
        return tuple(written)

    def remove(self, run_id: str) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", run_id):
            raise PolicyError("CLIENT-REMOVE-RUN", "unsafe run identifier")
        state_root = self.sandbox_root / "bgow-client-state"
        if state_root.is_symlink():
            raise PolicyError("CLIENT-REMOVE-BOUNDARY", str(state_root))
        run_root = state_root / run_id
        _safe_delete_tree(run_root, self.sandbox_root)
        if run_root.exists():
            raise PolicyError("CLIENT-REMOVE-RESIDUE", str(run_root))
        if state_root.is_dir() and not state_root.is_symlink() and not any(state_root.iterdir()):
            state_root.rmdir()


def default_resolver_plan(address: str = "192.0.2.53") -> ResolverPlan:
    return ResolverPlan(
        zone=ZONE,
        resolver=address,
        eligible_zone_resolvers=(address,),
        public_fallback=False,
        out_of_zone_resolution="UNCHANGED",
        scope="ISOLATED_RUN_AND_STATIC_PUBLICATION_ONLY",
        outside_scope_inventory=(),
    )


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments or arguments[0] not in {"verify-unresolved", "claim-pass"}:
        print(
            "usage: python -m scripts.platform.client_qualification "
            "verify-unresolved|claim-pass LANE",
            file=sys.stderr,
        )
        return 2
    try:
        rows = load_unresolved()
        if arguments[0] == "verify-unresolved":
            for row in rows:
                print(
                    "\t".join(
                        (
                            row.oracle,
                            row.trigger_kind.value,
                            row.missing_input,
                            row.reason,
                        )
                    )
                )
            print(f"CLIENT_QUALIFICATION_UNRESOLVED_ENFORCED:{len(rows)}")
            return 0
        if len(arguments) != 2:
            return 2
        claim_lane_pass(rows, arguments[1])
        print(f"CLIENT_QUALIFICATION_PASS_ADMITTED:{arguments[1]}")
        return 0
    except (PolicyError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
