#!/usr/bin/env python3
"""Disposable connected OPS-KEYS/SPIRE run; private state lives on tmpfs."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import time
import urllib.error
import urllib.request
from image_classes import required_image

from docker_absent import absent

from seal_initializer import run_with_tty


BROKER_IMAGE = required_image("BGOW_BROKER_IMAGE")
SPIRE_IMAGE = required_image("BGOW_SPIRE_IMAGE")
INIT_IMAGE = required_image("BGOW_SEAL_INIT_IMAGE")
OPENBAO_IMAGE = required_image("BGOW_OPENBAO_IMAGE")
GRADLE_IMAGE = "docker.io/library/gradle@sha256:03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6"
AGENT_IMAGE = "ghcr.io/spiffe/spire-agent@sha256:41b0dcd8b258a69db9e2768292a060766fb76fd866e4bc925849981ea1b825ff"
SPIFFE_ROOT = "spiffe://bg-open-wallet.test"
AGENT_CONFIG = Path(__file__).resolve().parent.parent / "iam/spire/agent.conf"


def broker_token_label(run: str, domain: str) -> str:
    readable = run + "-" + domain
    return readable if len(readable) <= 32 else "bgow" + hashlib.sha256(readable.encode("ascii")).hexdigest()[:28]


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=90)
    if check and result.returncode:
        raise RuntimeError(f"docker {args[0]} exit {result.returncode}: {result.stderr[-500:]}")
    return result


def private_file(path: Path, value: bytes) -> None:
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(value)


# baseline monotonic_signed_chain_contract.expires_at_rule: EXACTLY issued_at + 24 h for every chain object.
CHAIN_VALIDITY_SECONDS = 24 * 3600
# The broker has no default profile: every container is started with an explicit BGOW_PROFILE_ID. Every focus runs
# the parent E2E selection except `full_selected`, which main() switches to the FULL selection.
PROFILE_ID = "onboarding-synthetic-v1"
EXECUTION_OVERLAY = "SYNTHETIC_E2E_V1"
FULL_PROFILE_ID = "synthetic-full-v1"
FULL_EXECUTION_OVERLAY = "SYNTHETIC_FULL_V1"
# The seven keys the FULL selection adds (key id, own domain, owner, purpose): an independent expectation,
# not read from the catalogue delta the broker loads.
FULL_SELECTED_ROWS = (
    ("membership-credential-signer", "membership-issuer", "SVC-ATTEST", "DEMO_MEMBERSHIP_SD_JWT_VC_SIGNING"),
    ("membership-status-signer", "membership-status", "SVC-STATUS", "DEMO_MEMBERSHIP_STATUS_LIST_SIGNING"),
    ("provider-status-signer", "provider-status", "SVC-STATUS", "PROVIDER_LIFECYCLE_STATUS_LIST_SIGNING"),
    ("browser-intermediary-request-signer", "browser-intermediary-request", "SVC-RPREG",
     "BROWSER_INTERMEDIARY_REMOTE_JAR_REQUEST_SIGNING"),
    ("membership-rp-a-request-signer", "membership-rp-a-request", "SVC-VERIFIER",
     "MEMBERSHIP_RP_A_REMOTE_JAR_REQUEST_SIGNING"),
    ("membership-rp-b-request-signer", "membership-rp-b-request", "SVC-VERIFIER",
     "MEMBERSHIP_RP_B_REMOTE_JAR_REQUEST_SIGNING"),
    ("payment-rp-request-signer", "payment-rp-request", "ADP-SCA", "TS12_PAYMENT_RP_REMOTE_JAR_REQUEST_SIGNING"),
)
# Domains each focus uses; the manager prepares every one of them in a single pre-run window.
FOCUS_DOMAINS = {
    "core": ("supply-chain-tooling",),
    "extended": ("supply-chain-tooling", "witness-release-operator"),
    "openbao": ("supply-chain-tooling",),
    "partition_escape": ("supply-chain-tooling",),
    "client_closure": ("supply-chain-tooling",),
    "typed_ops": ("supply-chain-tooling", "pid-provider-abca", "evidence"),
    "witness_partition": ("witness-release-operator", "witness-independent-review", "witness-audit"),
    "agreement": ("verifier-response",),
    "envelope": ("wallet-data",),
    # One parent domain (its key must still sign under the FULL selection) and the seven added FULL domains.
    "full_selected": ("supply-chain-tooling", *(row[1] for row in FULL_SELECTED_ROWS)),
    # BGOW-001.169: every domain that issues or holds one of the seventeen pre-run certificates.
    "run_certificates": ("wallet-provider", "pid-issuer", "attestation-issuer", "status-trust", "wia-status", "ka-status",
                         "pid-status", "poa-status", "rp-access", "verifier-request", "device-signing"),
}
# The op 29 plan as this drive expects it (subject -> issuing root, a root issues itself): an independent expectation
# the brokers check (a wrong issuer domain is refused), not read from RunCertificatePlan.
RUN_CERTIFICATE_ISSUERS = {
    "wp-wua-root-ca": "wp-wua-root-ca", "pid-mdoc-iaca": "pid-mdoc-iaca", "pid-jwt-root-ca": "pid-jwt-root-ca",
    "poa-mdoc-iaca": "poa-mdoc-iaca", "status-root-ca": "status-root-ca", "rp-access-ca": "rp-access-ca",
    "device-signing-ca": "device-signing-ca", "wp-ka-signer": "wp-wua-root-ca", "wp-wia-signer": "wp-wua-root-ca",
    "pid-mdoc-document-signer": "pid-mdoc-iaca", "pid-sd-jwt-signer": "pid-jwt-root-ca",
    "poa-mdoc-document-signer": "poa-mdoc-iaca", "ka-status-signer": "status-root-ca", "pid-status-signer": "status-root-ca",
    "poa-status-signer": "status-root-ca", "wia-status-signer": "status-root-ca", "verifier-request-signer": "rp-access-ca",
}
# Canonical 9 active trust root templates from baseline/test-profiles/onboarding-synthetic-v1.yaml.
CANONICAL_TRUST_ROOT_TEMPLATES: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ("PID_MDOC", "ROOT_PID_MDOC_IACA_CERTIFICATE", "pid-mdoc-iaca", ("VERIFY_PID_MDOC_ISSUER_AUTH",)),
    ("PID_SD_JWT", "ROOT_PID_SD_JWT_CA_CERTIFICATE", "pid-jwt-root-ca", ("VERIFY_PID_SD_JWT_VC",)),
    ("PROOF_OF_AGE_MDOC", "ROOT_PROOF_OF_AGE_MDOC_IACA_CERTIFICATE", "poa-mdoc-iaca",
     ("VERIFY_PROOF_OF_AGE_MDOC_ISSUER_AUTH",)),
    ("RP_ACCESS", "ROOT_RP_ACCESS_CA_CERTIFICATE", "rp-access-ca",
     ("VERIFY_PROXIMITY_READERAUTH_ACCESS_CERTIFICATE", "VERIFY_REMOTE_JAR_ACCESS_CERTIFICATE")),
    ("SPIFFE_WORKLOAD", "ROOT_SPIFFE_WORKLOAD_CA_CERTIFICATE", "spire-upstream-ca", ("VERIFY_SPIFFE_X509_SVID",)),
    ("SYNTHETIC_DEVICE_SIGNING", "ROOT_SYNTHETIC_DEVICE_SIGNING_CA_CERTIFICATE", "device-signing-ca",
     ("VERIFY_SYNTHETIC_DEVICE_SIGNING_CERTIFICATE",)),
    ("TOKEN_STATUS_LISTS", "ROOT_TOKEN_STATUS_LIST_CA_CERTIFICATE", "status-root-ca",
     ("VERIFY_KA_STATUS_LIST_JWT", "VERIFY_PID_STATUS_LIST_JWT",
      "VERIFY_PROOF_OF_AGE_STATUS_LIST_JWT", "VERIFY_WIA_STATUS_LIST_JWT")),
    ("TRANSPORT_TLS", "ROOT_SYNTHETIC_TRANSPORT_TLS_CA_CERTIFICATE", "transport-tls-root-ca",
     ("VERIFY_SYNTHETIC_HTTPS_SERVER",)),
    ("WIA_KA", "ROOT_WIA_KA_SYNTHETIC_TRUST_CERTIFICATE", "wp-wua-root-ca", ("VERIFY_KA_JWT", "VERIFY_WIA_JWT")),
)
CANONICAL_KEY_ARTIFACT_IDS: dict[str, tuple[str, ...]] = {
    "android-synthetic-apk-signer": ("RELEASE_ANDROID_SYNTHETIC_APK",),
    "audit-dsse-signer": ("EVIDENCE_OPERATIONAL_AUDIT_DSSE",),
    "device-signing-ca": ("ROOT_SYNTHETIC_DEVICE_SIGNING_CA_CERTIFICATE", "STATUS_SYNTHETIC_DEVICE_SIGNING_CRL"),
    "evidence-dsse-signer": ("EVIDENCE_IMPLEMENTATION_INDEX_DSSE", "EVIDENCE_SYNTHETIC_RESULT_DSSE"),
    "ka-status-signer": ("STATUS_KA_TOKEN_STATUS_LIST_JWT",),
    "pid-activation-receipt-signer": ("CONTROL_PID_PAIR_ACTIVATION_RECEIPT",),
    "pid-jwt-root-ca": ("ROOT_PID_SD_JWT_CA_CERTIFICATE",),
    "pid-mdoc-document-signer": ("CREDENTIAL_PID_MDOC_ISSUER_AUTH",),
    "pid-mdoc-iaca": ("ROOT_PID_MDOC_IACA_CERTIFICATE",),
    "pid-poa-grant-signer": ("CONTROL_PROOF_OF_AGE_DERIVATION_GRANT",),
    "pid-provider-realm-signer": ("CONTROL_PROOF_OF_AGE_REPLENISHMENT_ACCESS_TOKEN", "IDENTITY_PID_PROVIDER_OIDC_TOKEN"),
    "pid-sd-jwt-signer": ("CREDENTIAL_PID_SD_JWT_VC",),
    "pid-status-signer": ("STATUS_PID_PAIR_SNAPSHOT", "STATUS_PID_TOKEN_STATUS_LIST_JWT"),
    "poa-mdoc-document-signer": ("CREDENTIAL_PROOF_OF_AGE_MDOC_ISSUER_AUTH",),
    "poa-mdoc-iaca": ("ROOT_PROOF_OF_AGE_MDOC_IACA_CERTIFICATE",),
    "poa-status-signer": (
        "CONTROL_PROOF_OF_AGE_GENERATION_RETIREMENT_AUTHORIZATION_RECEIPT",
        "STATUS_PROOF_OF_AGE_TOKEN_STATUS_LIST_JWT",
    ),
    "release-manifest-signer": ("RELEASE_SIGNED_MANIFEST",),
    "release-provenance-signer": ("RELEASE_EVIDENCE_INDEX_BINDING_DSSE", "RELEASE_SBOM_AND_PROVENANCE_DSSE"),
    "rp-access-ca": ("ROOT_RP_ACCESS_CA_CERTIFICATE", "STATUS_RP_ACCESS_CRL"),
    "rp-projection-signer": ("PROJECTION_RP_REGISTRY",),
    "spire-upstream-ca": ("ROOT_SPIFFE_WORKLOAD_CA_CERTIFICATE",),
    "status-root-ca": ("ROOT_TOKEN_STATUS_LIST_CA_CERTIFICATE",),
    "supply-chain-tool-signer": ("RELEASE_SUPPLY_CHAIN_TOOL_IMAGE",),
    "synthetic-run-bootstrap-signer": ("TRUST_SYNTHETIC_RUN_BOOTSTRAP",),
    "transparency-log-c2sp-note-signer": ("RELEASE_EXTERNAL_C2SP_CHECKPOINT_NOTE",),
    "transparency-log-signer": ("RELEASE_TRANSPARENCY_CHECKPOINT",),
    "transport-tls-edge-signer": ("CREDENTIAL_SYNTHETIC_TRANSPORT_TLS_EDGE_CERTIFICATE",),
    "transport-tls-root-ca": ("ROOT_SYNTHETIC_TRANSPORT_TLS_CA_CERTIFICATE",),
    "trust-projection-signer": ("PROJECTION_TRUST",),
    "trusted-time-signer": ("CONTROL_TRUSTED_TIME_REFRESH_PROOF", "TRUSTED_TIME_SIGNED_ANCHOR"),
    "verifier-request-signer": ("CONTROL_REMOTE_VERIFIER_JAR_REQUEST",),
    "wallet-provider-realm-signer": ("IDENTITY_WALLET_PROVIDER_OIDC_TOKEN",),
    "wia-status-signer": ("STATUS_WIA_TOKEN_STATUS_LIST_JWT",),
    "witness-audit": ("RELEASE_WITNESS_AUDIT_COSIGNATURE",),
    "witness-audit-c2sp": ("RELEASE_EXTERNAL_WITNESS_AUDIT_C2SP_COSIGNATURE",),
    "witness-independent-review": ("RELEASE_WITNESS_INDEPENDENT_REVIEW_COSIGNATURE",),
    "witness-independent-review-c2sp": ("RELEASE_EXTERNAL_WITNESS_INDEPENDENT_REVIEW_C2SP_COSIGNATURE",),
    "witness-release-operator": ("RELEASE_WITNESS_OPERATOR_COSIGNATURE",),
    "witness-release-operator-c2sp": ("RELEASE_EXTERNAL_WITNESS_OPERATOR_C2SP_COSIGNATURE",),
    "workforce-realm-signer": ("IDENTITY_WORKFORCE_OIDC_TOKEN",),
    "wp-ka-signer": ("CREDENTIAL_KA_JWT",),
    "wp-wia-signer": ("CREDENTIAL_WIA_JWT",),
    "wp-wua-root-ca": ("ROOT_WIA_KA_SYNTHETIC_TRUST_CERTIFICATE",),
    "browser-intermediary-request-signer": ("CONTROL_REMOTE_BROWSER_INTERMEDIARY_JAR_REQUEST",),
    "membership-credential-signer": ("CREDENTIAL_DEMO_MEMBERSHIP_SD_JWT_VC",),
    "membership-rp-a-request-signer": ("CONTROL_REMOTE_MEMBERSHIP_RP_A_JAR_REQUEST",),
    "membership-rp-b-request-signer": ("CONTROL_REMOTE_MEMBERSHIP_RP_B_JAR_REQUEST",),
    "membership-status-signer": ("STATUS_DEMO_MEMBERSHIP_TOKEN_STATUS_LIST_JWT",),
    "payment-rp-request-signer": ("CONTROL_REMOTE_PAYMENT_RP_JAR_REQUEST",),
    "provider-status-signer": ("STATUS_PROVIDER_LIFECYCLE_TOKEN_STATUS_LIST_JWT",),
}
ASYMMETRIC_KEY_CLASSES = frozenset({"synthetic_ca_p256", "online_signer_p256", "online_c2sp_cosigner_ed25519"})


def load_canonical_asymmetric_catalogue(
    directory: Path,
    execution_overlay: str,
) -> list[dict[str, str]]:
    """Returns every asymmetric static key row required in bootstrap key_history for the selected overlay."""
    base = json.loads((directory / "catalogue.json").read_text(encoding="utf-8"))
    rows = [row for row in base["key_catalog"] if row["key_class"] in ASYMMETRIC_KEY_CLASSES]
    if execution_overlay == FULL_EXECUTION_OVERLAY:
        delta = json.loads((directory / "catalogue-full-v1.json").read_text(encoding="utf-8"))
        rows.extend(row for row in delta["key_catalog_additions"] if row["key_class"] in ASYMMETRIC_KEY_CLASSES)
    return sorted(rows, key=lambda row: row["key_id"])


def build_canonical_bootstrap_payload(
    *,
    profile_id: str,
    execution_overlay: str,
    run_id: str,
    generated: int,
    run_start: int,
    expires: int,
    bootstrap_spki: bytes,
    trust_spki: bytes,
    time_spki: bytes,
    genesis: dict[str, str],
    issued: dict[str, tuple[bytes, bytes]],
    catalogue_dir: Path,
    placeholder_spki,
    window_for_der,
) -> tuple[dict[str, object], list[dict[str, object]]]:
    """Builds a canonical synthetic-run-trust-bootstrap payload matching RunBootstrapJws and BootstrapVerifier."""
    catalogue_rows = load_canonical_asymmetric_catalogue(catalogue_dir, execution_overlay)
    trust_version = "trust-projection-signer." + b64url(hashlib.sha256(trust_spki).digest())
    default_valid_from = iso_second(generated - 3600)
    default_valid_until = iso_second(expires + 31 * 86400)

    spki_by_key: dict[str, bytes] = {
        "synthetic-run-bootstrap-signer": bootstrap_spki,
        "trust-projection-signer": trust_spki,
        "trusted-time-signer": time_spki,
    }
    der_by_key: dict[str, str] = {}
    window_by_key: dict[str, tuple[str, str]] = {}
    for subject, (der, spki) in issued.items():
        spki_by_key[subject] = spki
        der_by_key[subject] = sha256_hex(der)
        window_by_key[subject] = window_for_der(der)

    for row in catalogue_rows:
        key_id = row["key_id"]
        if key_id not in spki_by_key:
            spki_by_key[key_id] = placeholder_spki(key_id, row["key_class"])

    roots: list[dict[str, object]] = []
    root_meta_by_key: dict[str, tuple[str, str, str, str]] = {}
    for domain_id, root_artifact_id, root_key_id, purposes in CANONICAL_TRUST_ROOT_TEMPLATES:
        spki = spki_by_key[root_key_id]
        spki_digest = sha256_hex(spki)
        der_digest = der_by_key.get(root_key_id, sha256_hex(("task-local-root-der:" + domain_id).encode("ascii")))
        valid_from, valid_until = window_by_key.get(root_key_id, (default_valid_from, default_valid_until))
        roots.append({
            "trust_domain_id": domain_id,
            "root_artifact_id": root_artifact_id,
            "root_logical_key_id": root_key_id,
            "root_key_version_id": root_key_id + "." + b64url(bytes.fromhex(spki_digest)),
            "root_der_sha256": der_digest,
            "root_spki_sha256": spki_digest,
            "purposes": list(purposes),
            "status": "CURRENT",
            "valid_from": valid_from,
            "valid_until": valid_until,
        })
        root_meta_by_key[root_key_id] = (root_artifact_id, der_digest, valid_from, valid_until)

    key_history: list[dict[str, object]] = []
    for row in catalogue_rows:
        logical = row["key_id"]
        key_class = row["key_class"]
        spki = spki_by_key[logical]
        digest_bytes = hashlib.sha256(spki).digest()
        is_ed25519 = key_class == "online_c2sp_cosigner_ed25519"
        if is_ed25519:
            jwk: dict[str, str] = {"kty": "OKP", "crv": "Ed25519", "x": b64url(spki[-32:])}
            algorithm = "ED25519"
        else:
            jwk = {"kty": "EC", "crv": "P-256", "x": b64url(spki[-64:-32]), "y": b64url(spki[-32:])}
            algorithm = "ES256"

        if logical in root_meta_by_key:
            _, cert_der_sha256, valid_from, valid_until = root_meta_by_key[logical]
        else:
            cert_der_sha256 = der_by_key.get(logical, "NONE")
            valid_from, valid_until = window_by_key.get(logical, (default_valid_from, default_valid_until))
        artifact_ids = list(CANONICAL_KEY_ARTIFACT_IDS[logical])

        key_history.append({
            "logical_key_id": logical,
            "key_version_id": logical + "." + b64url(digest_bytes),
            "artifact_ids": sorted(artifact_ids),
            "purpose": row["purpose"],
            "algorithm": algorithm,
            "public_jwk": jwk,
            "spki_sha256": digest_bytes.hex(),
            "certificate_der_sha256": cert_der_sha256,
            "valid_from": valid_from,
            "valid_until": valid_until,
            "signing_not_before": valid_from,
            "signing_not_after": valid_until,
            "state": "CURRENT",
            "activation_sequence": 1,
        })

    payload_body: dict[str, object] = {
        "schema_version": 1,
        "profile_id": profile_id,
        "execution_overlay": execution_overlay,
        "run_id": run_id,
        "generated_at": iso_second(generated),
        "run_start": iso_second(run_start),
        "expires_at": iso_second(expires),
        "bootstrap_signer_spki_sha256": sha256_hex(bootstrap_spki),
        "initial_trust_projection_signer_key_version_id": trust_version,
        "trust_roots": roots,
        "key_history": key_history,
        "initial_monotonic_chain_genesis_digests": genesis,
    }
    return payload_body, roots


# Task-local stand-ins for the six registry-fixture strings BGOW-001.86 supplies (NON_LIVE_CONTRACT_ONLY inputs).
RP_BINDING_FIXTURE = ("rp-syn-egov-login", "urn:bgow:synthetic:service:egov-login", "egov-login-online",
                      "IDENTITY_LOGIN", "2026-10", "ab" * 32)


def frame_utf(value: str) -> bytes:
    encoded = value.encode("ascii")
    return struct.pack(">H", len(encoded)) + encoded


def frame_bounded(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def read_frame_utf(frame: bytes, offset: int) -> tuple[str, int]:
    count = struct.unpack_from(">H", frame, offset)[0]
    return frame[offset + 2:offset + 2 + count].decode("ascii"), offset + 2 + count


def read_frame_bounded(frame: bytes, offset: int) -> tuple[bytes, int]:
    count = struct.unpack_from(">I", frame, offset)[0]
    return frame[offset + 4:offset + 4 + count], offset + 4 + count


def iso_second(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def sha256_hex(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def tamper_signature(compact: str) -> str:
    """Change the first signature character: still canonical base64url, but a wrong signature."""
    head, signature = compact.rsplit(".", 1)
    return head + "." + ("B" if signature[0] == "A" else "A") + signature[1:]


P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def der_to_jose(der: bytes) -> bytes:
    """ECDSA DER (a SEQUENCE of two INTEGERs) as the fixed r||s of a JWS, low-S like the broker's own conversion."""
    offset = 2 if der[1] < 0x80 else 2 + (der[1] & 0x7F)
    parts = []
    for _ in range(2):
        if der[offset] != 0x02:
            raise RuntimeError("malformed ECDSA signature")
        length = der[offset + 1]
        parts.append(int.from_bytes(der[offset + 2:offset + 2 + length], "big"))
        offset += 2 + length
    r, s = parts
    return r.to_bytes(32, "big") + (P256_ORDER - s if s > P256_ORDER // 2 else s).to_bytes(32, "big")


def der_items(element: bytes) -> list[bytes]:
    """The TLVs inside one definite-length DER element."""
    def header(buffer: bytes, at: int) -> tuple[int, int]:
        first = buffer[at + 1]
        if first < 0x80:
            return 2, first
        return 2 + (first & 0x7F), int.from_bytes(buffer[at + 2:at + 2 + (first & 0x7F)], "big")
    size, length = header(element, 0)
    body, items, at = element[size:size + length], [], 0
    while at < len(body):
        item_size, item_length = header(body, at)
        items.append(body[at:at + item_size + item_length])
        at += item_size + item_length
    return items


def certificate_window(der: bytes) -> tuple[str, str]:
    """notBefore and notAfter of a certificate (UTCTime) as RFC 3339 seconds."""
    times = der_items(der_items(der_items(der)[0])[4])
    return tuple(datetime.strptime(item[2:].decode("ascii"), "%y%m%d%H%M%SZ").strftime("%Y-%m-%dT%H:%M:%SZ")
                 for item in times)


def sleep_until(epoch: float) -> None:
    delay = epoch - time.time()
    if delay > 0:
        time.sleep(delay)




class ConnectedRun:
    def __init__(self) -> None:
        self.run = "b151" + secrets.token_hex(4)  # SoftHSM token labels are at most 32 bytes.
        self.root = Path("/dev/shm") / self.run
        self.secrets = self.root / "secrets"
        self.operator_keys = self.root / "operator-keys"
        self.spire_secrets = self.root / "spire-secrets"  # least privilege: the SPIRE server needs the bootstrap root only
        self.state = self.root / "state"
        self.server_data = self.root / "spire-data"
        self.server_socket = self.root / "spire-socket"
        self.agent_socket = self.root / "server-agent"
        self.volume = "bgow-" + self.run + "-workload-identity"
        self.volumes = [self.volume]
        self.seal_volume = "bgow-" + self.run + "-seal"
        self.seal_secrets = self.root / "seal-secrets"
        self.openbao_data = self.root / "openbao-data"
        self.openbao_token: str | None = None
        self.openbao_address: str | None = None
        self.network = self.run + "-net"
        self.containers: list[str] = []
        self.agents: dict[str, Path] = {}
        self.brokers: dict[str, tuple[str, bytes]] = {}
        self.manager: Path | None = None
        self.time_chain: dict[str, object] = {}
        self.classes: Path | None = None
        self.certificate_tests: dict[str, str] = {}

    def prepare(self) -> None:
        for directory in (self.root, self.secrets, self.operator_keys, self.spire_secrets, self.state, self.server_data, self.server_socket,
                          self.agent_socket):
            directory.mkdir(mode=0o700)
        approval_pins: dict[str, dict[str, object]] = {}
        approval_roles = {"maker": ["MAKER"], "checker": ["CHECKER"], "custodian": ["KEY_CUSTODIAN"]}
        for subject in ("maker", "checker", "custodian"):
            key_pem = self.operator_keys / f"operator-{subject}.pem"
            key_der = self.operator_keys / f"operator-{subject}.pkcs8.der"
            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_pem)],
                           capture_output=True, check=True, timeout=30)
            subprocess.run(["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", str(key_pem), "-outform", "DER", "-out", str(key_der)],
                           capture_output=True, check=True, timeout=30)
            spki = subprocess.run(["openssl", "ec", "-in", str(key_pem), "-pubout", "-outform", "DER"],
                                  capture_output=True, check=True, timeout=30).stdout
            key_pem.unlink()
            key_der.chmod(0o600)
            approval_pins[subject] = {"spki": base64.b64encode(spki).decode("ascii"), "roles": approval_roles[subject]}
        private_file(self.secrets / "operator-approval-keys.json",
                     (json.dumps(approval_pins, sort_keys=True) + "\n").encode("ascii"))
        (self.secrets / "operator-approval-keys.json").chmod(0o400)
        private_file(self.state / "bootstrap.cred", (
            f"{self.run}\nSYNTHETIC_E2E_V1\nspire-keymanager\n{int(time.time()) + 3600}\n"
            f"{secrets.token_hex(32)}\n"
        ).encode("ascii"))
        private_file(self.secrets / "bootstrap.pass", secrets.token_hex(16).encode("ascii"))
        command = [
            "openssl", "req", "-new", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(self.secrets / "bootstrap.key"),
            "-out", str(self.secrets / "bootstrap-root.pem"),
            "-days", "1", "-subj", "/CN=bootstrap.ops-keys",
            "-addext", "subjectAltName=DNS:bootstrap.ops-keys",
        ]
        subprocess.run(command, capture_output=True, check=True, timeout=30)
        subprocess.run([
            "openssl", "pkcs12", "-export", "-inkey", str(self.secrets / "bootstrap.key"),
            "-in", str(self.secrets / "bootstrap-root.pem"), "-out", str(self.secrets / "bootstrap.p12"),
            "-passout", "file:" + str(self.secrets / "bootstrap.pass"),
        ], capture_output=True, check=True, timeout=30)
        (self.secrets / "bootstrap.key").unlink()
        shutil.copyfile(self.secrets / "bootstrap-root.pem", self.spire_secrets / "bootstrap-root.pem")
        for path in (*self.secrets.iterdir(), *self.spire_secrets.iterdir()):
            path.chmod(0o600)
        docker("volume", "create", self.volume)
        docker("network", "create", "--internal", self.network)

    def initialize_workload_token(self, pin: bytes) -> None:
        private_file(self.secrets / "token.pin", pin)
        command = [
            "docker", "run", "--rm", "-i", "-t", "--network", "none", "--read-only",
            "--user", "1000:1000", "--mount", f"type=volume,src={self.volume},dst=/var/lib/softhsm/tokens",
            "--entrypoint", "/usr/bin/softhsm2-util", INIT_IMAGE,
            "--init-token", "--free", "--label", broker_token_label(self.run, "workload-identity"),
        ]
        run_with_tty(command, pin, 4)

    def start_openbao(self) -> None:
        self.openbao_data.mkdir(mode=0o700)
        self.volumes.append(self.seal_volume)
        initialized = subprocess.run([
            "python3", str(Path(__file__).resolve().parent / "seal_initializer.py"),
            "--run-id", self.run, "--volume", self.seal_volume,
            "--secret-dir", str(self.seal_secrets),
        ], env={**os.environ, "BGOW_SEAL_INIT_IMAGE": INIT_IMAGE}, capture_output=True, timeout=120)
        if initialized.returncode:
            detail = initialized.stderr.decode("utf-8", "replace").strip()[-400:]
            raise RuntimeError(f"pinned seal initializer failed before OpenBao startup: {detail}")
        config = self.root / "openbao.hcl"
        config.write_text(
            'plugin_directory = "/opt/bgow/plugins"\n'
            'plugin "kms" "pkcs11" {\n  command = "openbao-plugin-kms-pkcs11"\n'
            '  sha256sum = "55245882727535579e710672f0eae1bcdddc846006db857baaa6e09e33d40faf"\n}\n'
            f'seal "pkcs11" {{\n  lib = "/usr/lib/softhsm/libsofthsm2.so"\n'
            f'  token_label = "{broker_token_label(self.run, "openbao-seal")}"\n'
            '  pin = "file:///run/secrets/openbao-seal-pin"\n'
            '  key_label = "syn-openbao-seal"\n  mechanism = "0x1087"\n}\n'
            'storage "raft" {\n  path = "/bao/data"\n  node_id = "nonseal-pin-drive"\n}\n'
            'listener "tcp" {\n  address = "0.0.0.0:8200"\n  tls_disable = 1\n}\n'
            'api_addr = "http://127.0.0.1:8200"\n'
            'cluster_addr = "https://127.0.0.1:8201"\n', encoding="ascii",
        )
        config.chmod(0o600)
        name = self.run + "-openbao"
        docker(
            "run", "-d", "--name", name, "--network", self.network,
            "--network-alias", "openbao", "--read-only", "--user", "1000:1000",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--mount", f"type=volume,src={self.seal_volume},dst=/opt/bgow/seal-tokens",
            "--mount", f"type=bind,src={self.openbao_data},dst=/bao/data",
            "--mount", f"type=bind,src={config},dst=/etc/openbao/openbao.hcl,readonly",
            "--mount", f"type=bind,src={self.seal_secrets},dst=/run/secrets,readonly",
            "--mount", f"type=bind,src={Path(__file__).resolve().parent / 'softhsm-openbao.conf'},dst=/opt/bgow/softhsm2.conf,readonly",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16777216,uid=1000,gid=1000",
            "-e", "SOFTHSM2_CONF=/opt/bgow/softhsm2.conf", OPENBAO_IMAGE,
        )
        self.containers.append(name)
        for _ in range(60):
            status = docker(
                "exec", "-e", "BAO_ADDR=http://127.0.0.1:8200", name,
                "bao", "status", "-format=json", check=False,
            )
            if status.returncode in (0, 2):
                observed = json.loads(status.stdout)
                if observed.get("initialized") is False and observed.get("type") == "pkcs11":
                    break
            if not self.running(name):
                raise RuntimeError("pinned OpenBao failed before initialization")
            time.sleep(0.2)
        else:
            raise RuntimeError("pinned OpenBao did not expose the PKCS#11 seal")
        result = docker(
            "exec", "-e", "BAO_ADDR=http://127.0.0.1:8200", name,
            "bao", "operator", "init", "-format=json", "-recovery-shares=1", "-recovery-threshold=1",
        )
        initialized_state = json.loads(result.stdout)
        self.openbao_token = initialized_state.get("root_token")
        del initialized_state, result
        if not self.openbao_token:
            raise RuntimeError("pinned OpenBao returned no in-memory bootstrap token")
        network = json.loads(docker("inspect", name, "--format", "{{json .NetworkSettings.Networks}}").stdout)
        self.openbao_address = network[self.network]["IPAddress"]
        for _ in range(40):
            status = docker(
                "exec", "-e", "BAO_ADDR=http://127.0.0.1:8200", name,
                "bao", "status", "-format=json", check=False,
            )
            if status.returncode == 0:
                observed = json.loads(status.stdout)
                if observed.get("initialized") is True and observed.get("sealed") is False:
                    break
            time.sleep(0.2)
        else:
            raise RuntimeError("pinned OpenBao failed to auto-unseal")
        self.openbao_request("POST", "sys/mounts/bgow", {"type": "kv", "options": {"version": "2"}})

    def openbao_request(self, method: str, path: str, body: dict[str, object] | None = None) -> dict[str, object]:
        if not self.openbao_token or not self.openbao_address:
            raise RuntimeError("OpenBao is not initialized")
        request = urllib.request.Request(
            f"http://{self.openbao_address}:8200/v1/{path}",
            data=None if body is None else json.dumps(body).encode("ascii"),
            headers={"X-Vault-Token": self.openbao_token, "Content-Type": "application/json"},
            method=method,
        )
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=10) as response:
                content = response.read()
        except Exception as failure:
            raise RuntimeError(f"OpenBao {path} request failed") from failure
        return json.loads(content) if content else {}

    def issue_nonseal_pin(self, domain: str) -> bytes:
        if not domain.replace("-", "").isalnum():
            raise RuntimeError("invalid non-seal domain")
        generated = self.openbao_request("POST", "sys/tools/random/32", {"format": "hex"})
        value = generated.get("data", {}).get("random_bytes", "")
        if not isinstance(value, str) or len(value) != 64:
            raise RuntimeError("OpenBao did not generate a 256-bit non-seal PIN")
        pin = bytes.fromhex(value).hex().encode("ascii")
        self.openbao_request("POST", "bgow/data/" + domain, {
            "data": {"pin": pin.decode("ascii"), "run_id": self.run, "domain": domain},
        })
        stored = self.openbao_request("GET", "bgow/data/" + domain)
        if stored.get("data", {}).get("data") != {
            "pin": pin.decode("ascii"), "run_id": self.run, "domain": domain,
        }:
            raise RuntimeError("OpenBao did not seal the exact run/domain non-seal PIN")
        return pin

    def assert_no_general_signing_route(self) -> None:
        response = self.openbao_request("GET", "sys/mounts")
        mounts = response.get("data", response)
        if not isinstance(mounts, dict) or "sys/" not in mounts or "bgow/" not in mounts:
            raise RuntimeError("OpenBao mount inventory shape mismatch")
        if any(
            "pkcs11" in path.lower() or details.get("type") in {"transit", "openbao-plugin-kms-pkcs11"}
            for path, details in mounts.items() if isinstance(details, dict)
        ):
            raise RuntimeError("OpenBao exposed a general PKCS#11 signing mount")
        request = urllib.request.Request(
            f"http://{self.openbao_address}:8200/v1/transit/sign/syn-openbao-seal",
            data=b'{"input":"dGVzdA=="}',
            headers={"X-Vault-Token": self.openbao_token, "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=10):
                raise RuntimeError("OpenBao admitted a general signing route")
        except urllib.error.HTTPError as failure:
            if failure.code != 404:
                raise RuntimeError("OpenBao general signing route refusal was not absence") from failure

    def start_bootstrap_broker(self) -> str:
        name = self.run + "-broker-bootstrap"
        command = [
            "run", "-d", "--name", name, "--network", self.network,
            "--network-alias", "broker-bootstrap", "--read-only", "--user", "1000:1000",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--mount", f"type=volume,src={self.volume},dst=/var/lib/softhsm/tokens",
            "--mount", f"type=bind,src={self.secrets},dst=/run/secrets,readonly",
            "--mount", f"type=bind,src={self.state},dst=/run/state",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16777216,uid=1000,gid=1000",
        ]
        settings = {
            "BGOW_PROFILE_ID": PROFILE_ID,
            "BGOW_RUN_ID": self.run,
            "BGOW_BROKER_DOMAIN": "workload-identity",
            "BGOW_BROKER_STATE_DIR": "/run/state",
            "BGOW_BROKER_MODE": "spire-bootstrap",
            "BGOW_TOKEN_PIN_FILE": "/run/secrets/token.pin",
            "BGOW_BOOTSTRAP_CREDENTIAL_FILE": "/run/state/bootstrap.cred",
            "BGOW_BOOTSTRAP_TLS_KEYSTORE": "/run/secrets/bootstrap.p12",
            "BGOW_BOOTSTRAP_TLS_PASSWORD_FILE": "/run/secrets/bootstrap.pass",
        }
        for key, value in settings.items():
            command += ["-e", f"{key}={value}"]
        docker(*command, BROKER_IMAGE)
        self.containers.append(name)
        return name

    def start_spire_server(self) -> str:
        name = self.run + "-spire-server"
        command = [
            "run", "-d", "--name", name, "--network", self.network,
            "--network-alias", "spire-server", "--read-only", "--user", "1000:1000",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--mount", f"type=bind,src={self.spire_secrets},dst=/run/secrets,readonly",
            "--mount", f"type=bind,src={self.state},dst=/run/state",
            "--mount", f"type=bind,src={self.server_data},dst=/var/lib/spire/server",
            "--mount", f"type=bind,src={self.server_socket},dst=/run/spire/server",
            "--mount", f"type=bind,src={self.agent_socket},dst=/run/spire/agent",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16777216,uid=1000,gid=1000",
        ]
        settings = {
            "BGOW_BOOTSTRAP_CREDENTIAL_FILE": "/run/state/bootstrap.cred",
            "BGOW_BOOTSTRAP_RETIRED_MARKER": "/run/state/bootstrap-retired",
            "BGOW_BOOTSTRAP_TLS_ROOT": "/run/secrets/bootstrap-root.pem",
            "BGOW_CA_BOOTSTRAP_ADDRESS": "broker-bootstrap:9443",
            "BGOW_CA_NORMAL_ADDRESS": "broker-normal:9443",
            "BGOW_SPIFFE_SOCKET": "unix:///run/spire/agent/agent.sock",
        }
        for key, value in settings.items():
            command += ["-e", f"{key}={value}"]
        docker(*command, SPIRE_IMAGE)
        self.containers.append(name)
        return name

    def running(self, name: str) -> bool:
        return docker("inspect", name, "--format", "{{.State.Running}}").stdout.strip() == "true"

    def server_cli(self, *args: str) -> str:
        return docker(
            "exec", self.run + "-spire-server", "/opt/spire/bin/spire-server", *args,
            "-socketPath", "/run/spire/server/server.sock",
        ).stdout

    def start_agent(self, role: str, workload_id: str) -> Path:
        if role in self.agents:
            return self.agents[role]
        self.agents[role] = self._start_agent(role, workload_id)
        return self.agents[role]

    def _start_agent(self, role: str, workload_id: str) -> Path:
        directory = self.root / (role + "-agent")
        data = self.root / (role + "-agent-data")
        directory.mkdir(mode=0o700, exist_ok=True)
        data.mkdir(mode=0o700)
        node_id = SPIFFE_ROOT + "/node/" + role
        token = json.loads(self.server_cli("token", "generate", "-spiffeID", node_id, "-output", "json"))["value"]
        private_file(directory / "join-token", token.encode("ascii"))
        bundle = self.server_cli("bundle", "show", "-format", "pem")
        private_file(directory / "bundle.pem", bundle.encode("ascii"))
        self.server_cli(
            "entry", "create", "-parentID", node_id, "-spiffeID", workload_id,
            "-selector", "unix:uid:1000",
        )
        name = self.run + "-" + role + "-agent"
        pid_namespace = ["--pid", "container:" + self.run + "-spire-server"] if role == "server" else []
        docker(
            "run", "-d", "--name", name, "--network", self.network,
            "--read-only", "--user", "1000:1000", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            *pid_namespace,
            "--mount", f"type=bind,src={directory},dst=/run/spire/agent",
            "--mount", f"type=bind,src={data},dst=/var/lib/spire/agent",
            "--mount", f"type=bind,src={AGENT_CONFIG},dst=/opt/bgow/spire/agent.conf,readonly",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16777216,uid=1000,gid=1000",
            "--entrypoint", "/opt/spire/bin/spire-agent", AGENT_IMAGE,
            "run", "-config", "/opt/bgow/spire/agent.conf", "-joinTokenFile", "/run/spire/agent/join-token",
        )
        self.containers.append(name)
        for _ in range(30):
            if (directory / "agent.sock").exists() and self.running(name):
                break
            time.sleep(0.2)
        else:
            raise RuntimeError(f"{role} agent failed: {self.sanitized_log_tail(name)}")
        (directory / "join-token").unlink()
        for _ in range(30):
            result = docker(
                "exec", name, "/opt/spire/bin/spire-agent", "api", "fetch", "x509",
                "-socketPath", "/run/spire/agent/agent.sock", "-write", "/run/spire/agent",
                check=False,
            )
            if result.returncode == 0:
                fetched = result.stdout
                break
            if "no identity issued" not in result.stderr:
                raise RuntimeError(f"{role} Workload API fetch failed: {result.stderr[-400:]}")
            time.sleep(0.2)
        else:
            raise RuntimeError(f"{role} Workload API did not issue its SVID")
        if "Received 1 svid" not in fetched or workload_id not in fetched:
            raise RuntimeError(f"{role} agent did not issue its exact workload SVID")
        return directory

    def retire_bootstrap(self, broker_agent: Path) -> None:
        credential = self.state / "bootstrap.cred"
        fields = credential.read_text("ascii").strip().splitlines()
        if len(fields) != 5:
            raise RuntimeError("bootstrap credential shape")

        def der(path: Path) -> bytes:
            pem = path.read_text("ascii")
            first = pem.split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----"
            return ssl.PEM_cert_to_DER_cert(first)

        def frame(value: bytes) -> bytes:
            return struct.pack(">I", len(value)) + value

        decision = self.bootstrap_call(
            fields, 5,
            frame(der(broker_agent / "bundle.0.pem"))
            + bytes((1,)) + frame(der(broker_agent / "svid.0.pem")),
        )
        if decision != b"\x00" or credential.exists() or not (self.state / "bootstrap-retired").is_file():
            raise RuntimeError("bootstrap retirement did not destroy credential and publish marker")
        for _ in range(20):
            if not self.running(self.run + "-broker-bootstrap"):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("bootstrap endpoint remained available after retirement")

    def bootstrap_call(self, fields: list[str], operation: int, body: bytes) -> bytes:
        network = json.loads(docker(
            "inspect", self.run + "-broker-bootstrap", "--format", "{{json .NetworkSettings.Networks}}",
        ).stdout)
        address = network[self.network]["IPAddress"]

        def utf(value: str) -> bytes:
            encoded = value.encode("ascii")
            return struct.pack(">H", len(encoded)) + encoded

        context = ssl.create_default_context(cafile=str(self.secrets / "bootstrap-root.pem"))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        with socket.create_connection((address, 9443), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname="bootstrap.ops-keys") as connection:
                request = (
                    struct.pack(">I", 0x42474341)
                    + b"".join(map(utf, (fields[0], fields[1], fields[2], fields[4])))
                    + bytes((operation,)) + body
                )
                connection.sendall(request)
                return connection.recv(1)

    def bootstrap_refusal_controls(self) -> dict[str, str]:
        credential = self.state / "bootstrap.cred"
        original = credential.read_text("ascii")
        fields = original.strip().splitlines()
        key_id = (self.state / "spire-key-id").read_text("ascii")
        encoded_key = struct.pack(">H", len(key_id)) + key_id.encode("ascii")
        if self.bootstrap_call(fields, 2, encoded_key) != b"\x00":
            raise RuntimeError("valid bootstrap CA lookup control failed")
        results = {"valid_ca_lookup": "PASS"}
        wrong = fields.copy()
        wrong[4] = ("0" if fields[4][0] != "0" else "1") + fields[4][1:]
        if self.bootstrap_call(wrong, 2, encoded_key) != b"\x01":
            raise RuntimeError("wrong bootstrap credential accepted")
        results["wrong_credential_refused"] = "PASS"
        missing = self.state / "bootstrap.cred.held"
        credential.rename(missing)
        try:
            if self.bootstrap_call(fields, 2, encoded_key) != b"\x01":
                raise RuntimeError("missing bootstrap credential accepted")
        finally:
            missing.rename(credential)
        results["missing_credential_refused"] = "PASS"
        revoked = fields.copy()
        revoked[4] = wrong[4]
        credential.write_text("\n".join(revoked) + "\n", encoding="ascii")
        try:
            if self.bootstrap_call(fields, 2, encoded_key) != b"\x01":
                raise RuntimeError("revoked bootstrap credential accepted")
        finally:
            credential.write_text(original, encoding="ascii")
        results["revoked_credential_refused"] = "PASS"
        expired = fields.copy()
        expired[3] = "1"
        credential.write_text("\n".join(expired) + "\n", encoding="ascii")
        try:
            if self.bootstrap_call(fields, 2, encoded_key) != b"\x01":
                raise RuntimeError("expired bootstrap credential accepted")
        finally:
            credential.write_text(original, encoding="ascii")
        results["expired_credential_refused"] = "PASS"
        if self.bootstrap_call(fields, 2, encoded_key) != b"\x00":
            raise RuntimeError("restored bootstrap control failed")
        results["restored_ca_lookup"] = "PASS"
        return results

    def retired_credential_refusal(self) -> None:
        if (self.state / "bootstrap.cred").exists() or not (self.state / "bootstrap-retired").is_file():
            raise RuntimeError("retired bootstrap state is inconsistent")
        command = [
            "run", "--rm", "--network", "none", "--read-only", "--user", "1000:1000",
            "--mount", f"type=volume,src={self.volume},dst=/var/lib/softhsm/tokens",
            "--mount", f"type=bind,src={self.secrets},dst=/run/secrets,readonly",
            "--mount", f"type=bind,src={self.state},dst=/run/state",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16777216,uid=1000,gid=1000",
        ]
        settings = {
            "BGOW_PROFILE_ID": PROFILE_ID,
            "BGOW_RUN_ID": self.run,
            "BGOW_BROKER_DOMAIN": "workload-identity",
            "BGOW_BROKER_STATE_DIR": "/run/state",
            "BGOW_BROKER_MODE": "spire-bootstrap",
            "BGOW_TOKEN_PIN_FILE": "/run/secrets/token.pin",
            "BGOW_BOOTSTRAP_CREDENTIAL_FILE": "/run/state/bootstrap.cred",
            "BGOW_BOOTSTRAP_TLS_KEYSTORE": "/run/secrets/bootstrap.p12",
            "BGOW_BOOTSTRAP_TLS_PASSWORD_FILE": "/run/secrets/bootstrap.pass",
        }
        for key, value in settings.items():
            command += ["-e", f"{key}={value}"]
        result = docker(*command, BROKER_IMAGE, check=False)
        if result.returncode == 0 or "bootstrap.cred" not in result.stderr:
            raise RuntimeError("retired bootstrap endpoint restarted or failed outside credential check")
        (self.secrets / "bootstrap.p12").unlink()
        (self.secrets / "bootstrap.pass").unlink()
        if (self.state / "bootstrap.cred").exists():
            raise RuntimeError("bootstrap credential survived retirement")

    def start_normal_broker(self, broker_agent: Path) -> str:
        private_file(broker_agent / "broker.pass", secrets.token_hex(16).encode("ascii"))
        subprocess.run([
            "openssl", "pkcs12", "-export", "-inkey", str(broker_agent / "svid.0.key"),
            "-in", str(broker_agent / "svid.0.pem"),
            "-certfile", str(broker_agent / "bundle.0.pem"),
            "-out", str(broker_agent / "broker.p12"),
            "-passout", "file:" + str(broker_agent / "broker.pass"),
        ], capture_output=True, check=True, timeout=30)
        subprocess.run([
            "openssl", "x509", "-in", str(broker_agent / "bundle.0.pem"),
            "-outform", "DER", "-out", str(broker_agent / "trust-root.der"),
        ], capture_output=True, check=True, timeout=30)
        for path in (broker_agent / "broker.p12", broker_agent / "trust-root.der"):
            path.chmod(0o600)
        name = self.run + "-broker-normal"
        command = [
            "run", "-d", "--name", name, "--network", self.network,
            "--network-alias", "broker-normal", "--read-only", "--user", "1000:1000",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--mount", f"type=volume,src={self.volume},dst=/var/lib/softhsm/tokens",
            "--mount", f"type=bind,src={self.secrets},dst=/run/secrets,readonly",
            "--mount", f"type=bind,src={self.state},dst=/run/state",
            "--mount", f"type=bind,src={broker_agent},dst=/run/agent,readonly",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16777216,uid=1000,gid=1000",
        ]
        settings = {
            "BGOW_PROFILE_ID": PROFILE_ID,
            "BGOW_RUN_ID": self.run,
            "BGOW_BROKER_DOMAIN": "workload-identity",
            "BGOW_BROKER_STATE_DIR": "/run/state",
            "BGOW_BROKER_MODE": "normal",
            "BGOW_TOKEN_PIN_FILE": "/run/secrets/token.pin",
            "BGOW_TRUST_ROOT_DER": "/run/agent/trust-root.der",
            "BGOW_TLS_KEYSTORE": "/run/agent/broker.p12",
            "BGOW_TLS_PASSWORD_FILE": "/run/agent/broker.pass",
            "BGOW_OPERATOR_APPROVAL_KEYS_FILE": "/run/secrets/operator-approval-keys.json",
        }
        for key, value in settings.items():
            command += ["-e", f"{key}={value}"]
        docker(*command, BROKER_IMAGE)
        self.containers.append(name)
        time.sleep(1)
        if not self.running(name):
            raise RuntimeError("normal broker failed: " + self.sanitized_log_tail(name))
        self.brokers["workload-identity"] = (name, b"")
        return name

    def normal_ca_sign_control(self) -> None:
        minted = self.server_cli(
            "x509", "mint", "-spiffeID", SPIFFE_ROOT + "/ops-iam/normal-ca-probe",
            "-ttl", "60s",
        )
        if "BEGIN CERTIFICATE" not in minted:
            raise RuntimeError("post-retirement SPIRE CA did not sign through mTLS")

    def start_domain_broker(self, domain: str, broker_agent: Path) -> tuple[str, bytes]:
        volume = "bgow-" + self.run + "-" + domain
        docker("volume", "create", volume)
        self.volumes.append(volume)
        pin = self.issue_nonseal_pin(domain)
        domain_secrets = self.root / (domain + "-secrets")
        domain_secrets.mkdir(mode=0o700)
        private_file(domain_secrets / "token.pin", pin)
        shutil.copyfile(self.secrets / "operator-approval-keys.json", domain_secrets / "operator-approval-keys.json")
        (domain_secrets / "operator-approval-keys.json").chmod(0o400)
        run_with_tty([
            "docker", "run", "--rm", "-i", "-t", "--network", "none", "--read-only",
            "--user", "1000:1000",
            "--mount", f"type=volume,src={volume},dst=/var/lib/softhsm/tokens",
            "--entrypoint", "/usr/bin/softhsm2-util", INIT_IMAGE,
            "--init-token", "--free", "--label", broker_token_label(self.run, domain),
        ], pin, 4)
        name = self.run + "-broker-" + domain
        command = [
            "run", "-d", "--name", name, "--network", self.network,
            "--network-alias", "broker-" + domain, "--read-only", "--user", "1000:1000",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--mount", f"type=volume,src={volume},dst=/var/lib/softhsm/tokens",
            "--mount", f"type=bind,src={domain_secrets},dst=/run/secrets,readonly",
            "--mount", f"type=bind,src={self.state},dst=/run/state",
            "--mount", f"type=bind,src={broker_agent},dst=/run/agent,readonly",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16777216,uid=1000,gid=1000",
        ]
        settings = {
            "BGOW_PROFILE_ID": PROFILE_ID,
            "BGOW_RUN_ID": self.run,
            "BGOW_BROKER_DOMAIN": domain,
            "BGOW_BROKER_STATE_DIR": "/run/state",
            "BGOW_BROKER_MODE": "normal",
            "BGOW_TOKEN_PIN_FILE": "/run/secrets/token.pin",
            "BGOW_TRUST_ROOT_DER": "/run/agent/trust-root.der",
            "BGOW_TLS_KEYSTORE": "/run/agent/broker.p12",
            "BGOW_TLS_PASSWORD_FILE": "/run/agent/broker.pass",
            "BGOW_OPERATOR_APPROVAL_KEYS_FILE": "/run/secrets/operator-approval-keys.json",
        }
        for key, value in settings.items():
            command += ["-e", f"{key}={value}"]
        docker(*command, BROKER_IMAGE)
        self.containers.append(name)
        time.sleep(1)
        if not self.running(name):
            raise RuntimeError(f"{domain} broker failed: {self.sanitized_log_tail(name)}")
        return name, pin

    def manager_operation(self, broker: str, operation: int, body: bytes) -> bytes:
        """One typed call as the authenticated ops-platform manager over normal-SPIFFE mTLS."""
        assert self.manager is not None
        decision, payload = self.remote_operation(broker, self.manager, operation, body)
        if decision != 0:
            reason, _ = read_frame_utf(payload, 0)
            raise RuntimeError(f"manager operation {operation} refused: {reason}")
        return payload

    def manager_refusal(self, broker: str, caller: Path, operation: int, body: bytes) -> str:
        decision, payload = self.remote_operation(broker, caller, operation, body)
        if decision != 1:
            raise RuntimeError(f"operation {operation} was not refused")
        return read_frame_utf(payload, 0)[0]

    def public_only_key(self, name: str, key_class: str = "online_signer_p256") -> bytes:
        """A placeholder public row for a key that never signs here; its private half is destroyed at once."""
        key = self.root / (name + ".key.pem")
        if key_class == "online_c2sp_cosigner_ed25519":
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)],
                           capture_output=True, check=True, timeout=30)
            spki = subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
                                  capture_output=True, check=True, timeout=30).stdout
        else:
            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)],
                           capture_output=True, check=True, timeout=30)
            spki = subprocess.run(["openssl", "ec", "-in", str(key), "-pubout", "-outform", "DER"],
                                  capture_output=True, check=True, timeout=30).stdout
        key.unlink()
        return spki

    def activate_run(self, domains: tuple[str, ...], broker_agent: Path) -> dict[str, object]:
        """Prospective triple, one-use bootstrap JWS, verified horizon and a signed time anchor.

        The horizon and roots are TASK-LOCAL manager inputs (NON_LIVE_CONTRACT_ONLY): the canonical
        signed genesis and time producer are BGOW-001.86 / .134 and are not simulated as live producer
        results. The sequence-zero time anchor is signed by the REAL trusted-time token key through the
        manager's pre-verification genesis route (op 26); no software private key signs anything here.
        """
        self.manager = self.start_agent("platform", SPIFFE_ROOT + "/ops-platform")
        target_domains = tuple(dict.fromkeys(
            ("workload-identity", *domains) if "workload-identity" in self.brokers else domains
        ))
        order = ("trust-bootstrap", "trusted-time", *target_domains)
        accepting = ("trusted-time", *target_domains)
        for domain in order:
            if domain not in self.brokers:
                self.brokers[domain] = self.start_domain_broker(domain, broker_agent)
        outsider = self.start_agent("unrelated", SPIFFE_ROOT + "/unrelated")
        owner = self.start_agent("status", SPIFFE_ROOT + "/svc-status") if self.classes else None
        here = Path(__file__).resolve().parent
        # Pre-generate placeholder public keys before fixing generated_at so keygen never consumes pre-run window.
        trust_spki = self.public_only_key("task-local-trust")
        placeholder_cache: dict[str, bytes] = {}
        for row in load_canonical_asymmetric_catalogue(here, EXECUTION_OVERLAY):
            key_id = row["key_id"]
            if key_id not in {"synthetic-run-bootstrap-signer", "trust-projection-signer", "trusted-time-signer"}:
                placeholder_cache[key_id] = self.public_only_key("task-local-" + key_id, row["key_class"])
        # The pre-run window must hold one prepare and one bind call per broker: a run of more than five brokers
        # (the FULL-selected focus has ten) gets three more seconds per broker; every other focus keeps 30 s. The
        # certificate focus also builds and issues seventeen certificates inside it (30 s more).
        generated = int(time.time()) + 30 + 3 * max(0, len(order) - 5) + (30 if self.classes else 0)
        run_start = generated + 12
        expires = run_start + 25 * 3600
        lock = sha256_hex((here / "catalogue.json").read_bytes() +
                          ((here / "catalogue-full-v1.json").read_bytes() if PROFILE_ID == FULL_PROFILE_ID else b""))
        prepare = (frame_utf(PROFILE_ID) + frame_utf(EXECUTION_OVERLAY) + frame_utf(self.run)
                   + frame_utf(iso_second(generated)) + frame_utf(iso_second(run_start))
                   + frame_utf(iso_second(expires)) + frame_utf(lock))
        probe = self.brokers[domains[0]][0]
        # An identity that is not the manager cannot open the run; no state advances.
        refusal = self.manager_refusal(probe, outsider, 13, prepare)
        if refusal != "WRONG_IDENTITY":
            raise RuntimeError("non-manager prospective preparation was not refused as WRONG_IDENTITY")
        # The other selection's (valid) run triple never opens a run on this broker: the profile is its build/deployment selection.
        selected = frame_utf(PROFILE_ID) + frame_utf(EXECUTION_OVERLAY)
        other = (frame_utf(FULL_PROFILE_ID) + frame_utf(FULL_EXECUTION_OVERLAY) if PROFILE_ID != FULL_PROFILE_ID
                 else frame_utf("onboarding-synthetic-v1") + frame_utf("SYNTHETIC_E2E_V1"))
        if self.manager_refusal(probe, self.manager, 13, other + prepare[len(selected):]) != "UNVERIFIED_RUN_HORIZON":
            raise RuntimeError("a run of the other profile was not refused by the selected broker")
        for domain in order:
            self.manager_operation(self.brokers[domain][0], 13, prepare)
        issued = self.issue_run_certificates(generated, run_start, expires, outsider, owner) if owner else {}
        payload = self.manager_operation(self.brokers["trust-bootstrap"][0], 18,
                                         frame_utf("synthetic-run-bootstrap-signer"))
        bootstrap_version, offset = read_frame_utf(payload, 0)
        bootstrap_spki, _ = read_frame_bounded(payload, offset)
        payload = self.manager_operation(self.brokers["trusted-time"][0], 18, frame_utf("trusted-time-signer"))
        time_version, offset = read_frame_utf(payload, 0)
        time_spki, _ = read_frame_bounded(payload, offset)

        genesis_payload = canonical_json({
            "profile_id": PROFILE_ID, "run_id": self.run, "sequence": 0,
            "issued_at": iso_second(run_start), "expires_at": iso_second(run_start + CHAIN_VALIDITY_SECONDS),
            "previous_digest": "0" * 64})
        # The validity is decided by this signature alone: any other length is refused without burning the route.
        for wrong in (3600, CHAIN_VALIDITY_SECONDS - 1, CHAIN_VALIDITY_SECONDS + 1, 31 * 86400):
            invalid = canonical_json({**json.loads(genesis_payload), "expires_at": iso_second(run_start + wrong)})
            if self.manager_refusal(self.brokers["trusted-time"][0], self.manager, 26,
                                    frame_utf("TRUSTED_TIME_SIGNED_ANCHOR") + frame_bounded(invalid)) != "INVALID_GENESIS_OBJECT":
                raise RuntimeError("a genesis validity other than exactly issued_at + 24 h was signed")
        # An identity that is not the manager cannot obtain a genesis signature.
        if self.manager_refusal(self.brokers["trusted-time"][0], outsider, 26,
                                frame_utf("TRUSTED_TIME_SIGNED_ANCHOR") + frame_bounded(genesis_payload)) != "WRONG_IDENTITY":
            raise RuntimeError("non-manager genesis signature was not refused as WRONG_IDENTITY")
        answer = self.manager_operation(self.brokers["trusted-time"][0], 26,
                                        frame_utf("TRUSTED_TIME_SIGNED_ANCHOR") + frame_bounded(genesis_payload))
        anchor0 = read_frame_bounded(answer, 0)[0].decode("ascii")
        self.time_chain = {"kid": time_version, "anchor0": anchor0, "run_start": run_start}
        if self.manager_refusal(self.brokers["trusted-time"][0], self.manager, 26,
                                frame_utf("TRUSTED_TIME_SIGNED_ANCHOR") + frame_bounded(genesis_payload)) != "TEMPORAL_REPLAY":
            raise RuntimeError("genesis signature was not one-use")
        genesis = {"PROJECTION_RP_REGISTRY": sha256_hex(b"task-local-rp-zero"),
                   "STATUS_PID_PAIR_SNAPSHOT": sha256_hex(b"task-local-pid-zero"),
                   "TRUSTED_TIME_SIGNED_ANCHOR": sha256_hex(anchor0.encode("ascii"))}
        payload_body, roots = build_canonical_bootstrap_payload(
            profile_id=PROFILE_ID,
            execution_overlay=EXECUTION_OVERLAY,
            run_id=self.run,
            generated=generated,
            run_start=run_start,
            expires=expires,
            bootstrap_spki=bootstrap_spki,
            trust_spki=trust_spki,
            time_spki=time_spki,
            genesis=genesis,
            issued=issued,
            catalogue_dir=here,
            placeholder_spki=lambda key_id, key_class: placeholder_cache[key_id],
            window_for_der=certificate_window,
        )
        payload_bytes = canonical_json(payload_body)
        bind = (frame_utf(bootstrap_version) + frame_bounded(bootstrap_spki)
                + frame_utf(sha256_hex(canonical_json(roots))) + frame_utf(lock)
                + b"".join(frame_utf(genesis[name]) for name in (
                    "PROJECTION_RP_REGISTRY", "STATUS_PID_PAIR_SNAPSHOT", "TRUSTED_TIME_SIGNED_ANCHOR")))
        for domain in order:
            self.manager_operation(self.brokers[domain][0], 14, bind)
        if issued:
            status = self.brokers["status-trust"][0]
            if self.manager_refusal(status, self.manager, 29, frame_utf("wia-status-signer") + frame_bounded(issued[
                    "wia-status-signer"][1]) + frame_bounded(der_items(issued["wia-status-signer"][0])[0])) != "TEMPORAL_REPLAY":
                raise RuntimeError("op 29 was open after op 14")
            self.certificate_tests["op29_refused_after_op14"] = "PASS"
            self.require_ordinary_ca_closed(status, owner, "bound")
        tests: dict[str, str] = {"run_of_the_other_profile_refused_by_the_selected_broker": "PASS"}
        # Ordinary private use is refused before the horizon is verified, without state advance.
        if domains[0] == "supply-chain-tooling":
            decision, reason, _ = self.remote_sign(
                probe, self.manager, "supply-chain-tool-signer", "TRUSTED_SUPPLY_CHAIN_TOOL_IMAGE_SIGNING",
                "supply-chain-tooling", b"before-verified-horizon")
            if decision != 1 or reason != b"UNVERIFIED_RUN_HORIZON":
                raise RuntimeError("ordinary private use ran before a verified horizon")
            tests["ordinary_private_use_refused_before_verified_horizon"] = "PASS"
        sleep_until(generated + 0.05)
        compact = self.manager_operation(self.brokers["trust-bootstrap"][0], 15, frame_bounded(payload_bytes))
        jws, _ = read_frame_bounded(compact, 0)
        jws_text = jws.decode("ascii")
        # A second use of the one-use bootstrap signer is refused.
        repeat = self.manager_refusal(self.brokers["trust-bootstrap"][0], self.manager, 15, frame_bounded(payload_bytes))
        if repeat != "MISSED_EXACT_TIME":
            raise RuntimeError("one-use bootstrap signer was not single use")
        if issued:
            self.require_ordinary_ca_closed(self.brokers["status-trust"][0], owner, "after_bootstrap_signed")
        tampered = tamper_signature(jws_text)
        if self.manager_refusal(probe, self.manager, 17, frame_bounded(tampered.encode("ascii"))) != "UNVERIFIED_RUN_HORIZON":
            raise RuntimeError("tampered bootstrap JWS was accepted")
        tests["tampered_bootstrap_jws_and_repeated_one_use_signature_refused"] = "PASS"
        for domain in accepting:
            self.manager_operation(self.brokers[domain][0], 17, frame_bounded(jws))
        if issued:
            # Op 17 of each issuing broker compared its own issuance (digests and windows) with the real rows.
            self.certificate_tests["op14_15_17_completed_with_the_real_certificate_rows"] = "PASS"
            if self.manager_refusal(self.brokers["rp-access"][0], self.manager, 29, frame_utf("rp-access-ca")
                                    + frame_bounded(issued["rp-access-ca"][1])
                                    + frame_bounded(der_items(issued["rp-access-ca"][0])[0])) != "TEMPORAL_REPLAY":
                raise RuntimeError("op 29 was open after the verified run")
            self.certificate_tests["op29_refused_after_verified_run"] = "PASS"
        sleep_until(generated + 1.05)
        self.manager_operation(self.brokers["trust-bootstrap"][0], 16, frame_bounded(jws))
        tests["bootstrap_private_object_retired_after_verified_jws"] = "PASS"
        if domains[0] == "supply-chain-tooling":
            decision, reason, _ = self.remote_sign(
                probe, self.manager, "supply-chain-tool-signer", "TRUSTED_SUPPLY_CHAIN_TOOL_IMAGE_SIGNING",
                "supply-chain-tooling", b"verified-but-no-authenticated-time")
            if decision != 1 or reason != b"UNAUTHENTICATED_TIME":
                raise RuntimeError("private use ran without an authenticated time anchor")
            tests["ordinary_private_use_refused_without_authenticated_time"] = "PASS"
        sleep_until(run_start + 0.05)
        forged = tamper_signature(anchor0)
        if self.manager_refusal(probe, self.manager, 25, frame_bounded(forged.encode("ascii"))) != "UNVERIFIED_RUN_HORIZON":
            raise RuntimeError("forged time anchor was accepted")
        for domain in accepting:
            self.manager_operation(self.brokers[domain][0], 25, frame_bounded(anchor0.encode("ascii")))
        tests["forged_time_anchor_refused_and_signed_anchor_seeds_time"] = "PASS"
        tests["real_token_genesis_anchor_one_use_manager_only_and_seeded"] = "PASS"
        tests["real_token_genesis_exact_24h_validity_only"] = "PASS"
        tests["authenticated_manager_prerun_jws_horizon_ordinary_ops_enabled"] = "PASS"
        if issued:
            self.certificate_oracle(issued, run_start, expires)
            tests.update(self.certificate_tests)
        return {"tests": tests, "run_certificates": {subject: {"certificate_der_sha256": sha256_hex(der),
                                                               "spki_sha256": sha256_hex(spki)}
                                                     for subject, (der, spki) in issued.items()}, "generated_at": iso_second(generated), "run_start": iso_second(run_start),
                "expires_at": iso_second(expires),
                "input_labels": "task-local manager horizon/JWS inputs and time key; NON_LIVE_CONTRACT_ONLY, "
                                "not the .86 canonical genesis or a live provider result"}

    def issue_run_certificates(self, generated: int, run_start: int, expires: int, outsider: Path,
                               owner: Path) -> dict[str, tuple[bytes, bytes]]:
        """Op 29 inside the preparation gap: the manager builds the seventeen TBS (JDK-only OwnerLockProducer mode over the
        op 18 SPKIs) and each issuing broker's token key signs its own once; refusals first, without state change."""
        assert self.classes is not None
        domains = {row["key_id"]: row["domain"] for row in
                   json.loads((Path(__file__).resolve().parent / "catalogue.json").read_text())["key_catalog"]}
        work = self.root / "run-certificates"
        (work / "spki").mkdir(parents=True)
        (work / "tbs").mkdir()
        spkis: dict[str, bytes] = {}
        for subject in RUN_CERTIFICATE_ISSUERS:
            payload = self.manager_operation(self.brokers[domains[subject]][0], 18, frame_utf(subject))
            spkis[subject] = read_frame_bounded(payload, read_frame_utf(payload, 0)[1])[0]
            (work / "spki" / (subject + ".spki")).write_bytes(spkis[subject])
        (work / "rp-binding.txt").write_text("\n".join(RP_BINDING_FIXTURE) + "\n")
        docker("run", "--rm", "--network", "none", "--read-only", "--user", "1000:1000", "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges",
               "--mount", f"type=bind,src={self.classes / 'main'},dst=/opt/probe/main,readonly",
               "--mount", f"type=bind,src={work},dst=/work", "--entrypoint", "java", BROKER_IMAGE,
               "-cp", "/opt/probe/main:/opt/bgow/lib/kotlin-stdlib.jar", "bg.openwallet.infra.keys.OwnerLockProducerKt",
               "certificates", PROFILE_ID, EXECUTION_OVERLAY, self.run, iso_second(generated), iso_second(run_start),
               iso_second(expires), "/work/spki", "/work/rp-binding.txt", "/work/tbs")
        tbs = {subject: (work / "tbs" / (subject + ".tbs")).read_bytes() for subject in RUN_CERTIFICATE_ISSUERS}

        def broker(subject: str) -> str:
            return self.brokers[domains[RUN_CERTIFICATE_ISSUERS[subject]]][0]

        def request(subject: str, spki: bytes | None = None, body: bytes | None = None) -> bytes:
            return (frame_utf(subject) + frame_bounded(spkis[subject] if spki is None else spki)
                    + frame_bounded(tbs[subject] if body is None else body))

        status = broker("status-root-ca")
        expected = {
            "op29_outsider_and_service_owner_refused": (
                (status, outsider, request("status-root-ca"), "WRONG_IDENTITY"),
                (status, owner, request("status-root-ca"), "WRONG_IDENTITY")),
            "op29_spire_transport_and_unplanned_subjects_refused": tuple(
                (status, self.manager, frame_utf(subject) + request("status-root-ca")[len(frame_utf("status-root-ca")):],
                 "WRONG_OPERATION") for subject in ("spire-upstream-ca", "transport-tls-root-ca", "trust-projection-signer")),
            "op29_root_through_another_domains_broker_refused": (
                (status, self.manager, request("wp-wua-root-ca"), "WRONG_DOMAIN"),),
            "op29_changed_tbs_refused": (
                (status, self.manager, request("status-root-ca", body=tbs["status-root-ca"] + b"\0"), "WRONG_OPERATION"),
                (status, self.manager, request("ka-status-signer", spki=spkis["status-root-ca"]), "WRONG_OPERATION")),
        }
        for name, attempts in expected.items():
            for target, caller, body, reason in attempts:
                if self.manager_refusal(target, caller, 29, body) != reason:
                    raise RuntimeError(f"{name}: not refused as {reason}")
            self.certificate_tests[name] = "PASS"
        self.require_ordinary_ca_closed(status, owner, "prepared")
        issued: dict[str, tuple[bytes, bytes]] = {}
        for subject in RUN_CERTIFICATE_ISSUERS:
            der = read_frame_bounded(self.manager_operation(broker(subject), 29, request(subject)), 0)[0]
            if der_items(der)[0] != tbs[subject]:
                raise RuntimeError(f"{subject}: the issued certificate does not carry the requested TBS")
            issued[subject] = (der, spkis[subject])
        if self.manager_refusal(broker("verifier-request-signer"), self.manager, 29,
                                request("verifier-request-signer")) != "TEMPORAL_REPLAY":
            raise RuntimeError("op 29 issued one subject twice")
        if len(set(spkis.values())) != len(RUN_CERTIFICATE_ISSUERS):
            raise RuntimeError("the seventeen issued SPKIs are not pairwise distinct")
        self.certificate_tests["seventeen_real_token_certificates_issued_once_before_generated_at"] = "PASS"
        self.certificate_tests["seventeen_issued_spkis_pairwise_distinct"] = "PASS"
        return issued

    def require_ordinary_ca_closed(self, status: str, owner: Path, moment: str) -> None:
        """Op 1 with a CA key by its owner SVID is refused before the verified run (requireOrdinaryPrivateUse)."""
        decision, reason, _ = self.remote_sign(status, owner, "status-root-ca", "TOKEN_STATUS_LIST_SYNTHETIC_TRUST_ROOT",
                                               "status-trust", b"ordinary CA use before the verified run")
        if (decision, reason) != (1, b"UNVERIFIED_RUN_HORIZON"):
            raise RuntimeError(f"ordinary CA signing was not refused {moment}")
        self.certificate_tests[f"ordinary_ca_signing_by_owner_refused_{moment}"] = "PASS"

    def certificate_oracle(self, issued: dict[str, tuple[bytes, bytes]], run_start: int, expires: int) -> None:
        """The independent canonical oracle over the seventeen real certificates (CanonCertificateOracle, test classes)."""
        assert self.classes is not None
        directory = self.root / "run-certificates" / "oracle"
        directory.mkdir()
        for subject, (der, spki) in issued.items():
            (directory / (subject + ".der")).write_bytes(der)
            (directory / (subject + ".spki")).write_bytes(spki)
        (directory / "rp-binding.txt").write_text("\n".join(RP_BINDING_FIXTURE) + "\n")
        result = docker("run", "--rm", "--network", "none", "--read-only", "--user", "1000:1000", "--cap-drop", "ALL",
                        "--security-opt", "no-new-privileges",
                        "--mount", f"type=bind,src={self.classes / 'main'},dst=/opt/probe/main,readonly",
                        "--mount", f"type=bind,src={self.classes / 'test'},dst=/opt/probe/test,readonly",
                        "--mount", f"type=bind,src={Path(__file__).resolve().parents[2]},dst=/workspace,readonly",
                        "--mount", f"type=bind,src={directory},dst=/certificates,readonly",
                        "--entrypoint", "java", BROKER_IMAGE,
                        "-cp", "/opt/probe/test:/opt/probe/main:/opt/bgow/lib/kotlin-stdlib.jar",
                        "bg.openwallet.infra.keys.CanonCertificateOracleKt", "/workspace", "/certificates", PROFILE_ID,
                        self.run, iso_second(run_start), iso_second(expires), check=False)
        if result.returncode or "CANON_CERTIFICATE_ORACLE=PASS 17" not in result.stdout:
            raise RuntimeError("the canonical oracle refused the issued certificates: " + result.stderr[-400:])
        self.certificate_tests["seventeen_real_certificates_pass_the_independent_canonical_oracle"] = "PASS"

    def restart_recovery_control(self) -> None:
        """A trusted-time broker container restarted mid-run reloads its run keys from the token (BrokerMain's
        resume path), has no time until a chain re-seeds it, and then signs and catches up again."""
        chain = self.time_chain
        name = self.brokers["trusted-time"][0]
        trust = self.start_agent("trust", SPIFFE_ROOT + "/svc-trust")
        purpose = "TRUSTED_TIME_ANCHOR_AND_LIVE_REFRESH_PROOF_SIGNING"

        def sign(message: bytes) -> tuple[int, bytes, bytes]:
            return self.remote_sign(name, trust, "trusted-time-signer", purpose, "trusted-time", message)

        issued = chain["run_start"] + 1
        signing_input = (b64url(canonical_json({"alg": "ES256", "kid": chain["kid"],
                                                "typ": "application/vnd.bg-open-wallet.trusted-time-anchor.v1+jws"}))
                         + "." + b64url(canonical_json({
                             "profile_id": PROFILE_ID, "run_id": self.run, "sequence": 1,
                             "issued_at": iso_second(issued), "expires_at": iso_second(issued + CHAIN_VALIDITY_SECONDS),
                             "previous_digest": sha256_hex(chain["anchor0"].encode("ascii"))})))
        decision, signature, _ = sign(signing_input.encode("ascii"))
        if decision != 0:
            raise RuntimeError("the live trusted-time key did not sign its successor before the restart")
        link = signing_input + "." + b64url(der_to_jose(signature))
        docker("restart", name)
        deadline = time.time() + 30
        while True:
            try:
                decision, reason, _ = sign(b"after-container-restart")
                break
            except (OSError, RuntimeError):
                if time.time() > deadline:
                    raise RuntimeError("the restarted trusted-time broker did not serve again")
                time.sleep(1)
        if (decision, reason) != (1, b"UNAUTHENTICATED_TIME"):
            raise RuntimeError(f"restarted broker did not reload its keys without a time seed: {decision} {reason!r}")
        self.manager_operation(name, 27, struct.pack(">I", 1) + frame_bounded(link.encode("ascii")))
        if sign(b"after-catch-up")[0] != 0:
            raise RuntimeError("the restarted broker did not sign after its chain catch-up")

    def full_selected_controls(self) -> dict[str, str]:
        """FULL-selected start: the parent rows plus exactly the seven added keys, each in its own token,
        domain and PIN, all signing through the typed mTLS API and enumerated by the live token inventory."""
        here = Path(__file__).resolve().parent
        parent_rows = json.loads((here / "catalogue.json").read_text())["key_catalog"]
        delta_rows = json.loads((here / "catalogue-full-v1.json").read_text())["key_catalog_additions"]
        if (len(parent_rows) != 45 or sorted((r["key_id"], r["domain"], r["service_owner"], r["purpose"])
                                             for r in delta_rows) != sorted(FULL_SELECTED_ROWS)):
            raise RuntimeError("the FULL selection's delta is not the independent seven-row expectation")
        selected = parent_rows + delta_rows
        message = b"BGOW-001.151 FULL-selected catalogue control"
        pins: set[bytes] = set()
        public_keys: set[bytes] = set()
        agents: dict[str, Path] = {}
        for key_id, domain, owner, purpose in FULL_SELECTED_ROWS:
            broker_name, pin = self.brokers[domain]
            agents.setdefault(owner, self.start_agent(owner.lower(), SPIFFE_ROOT + "/" + owner.lower()))
            mounts = json.loads(docker("inspect", broker_name, "--format", "{{json .Mounts}}").stdout)
            volumes = {entry.get("Name") for entry in mounts if entry.get("Type") == "volume"}
            secret_sources = {entry.get("Source") for entry in mounts if entry.get("Destination") == "/run/secrets"}
            if volumes != {"bgow-" + self.run + "-" + domain} or secret_sources != {str(self.root / (domain + "-secrets"))}:
                raise RuntimeError("FULL broker token/PIN mount partition mismatch")
            expected = [row for row in selected if row["domain"] == domain]
            if [row["key_id"] for row in expected] != [key_id]:
                raise RuntimeError("the selected catalogue does not hold exactly one key in the FULL domain")
            inventory = run_with_tty([
                "docker", "run", "--rm", "-i", "-t", "--network", "none", "--read-only",
                "--user", "1000:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--mount", f"type=volume,src=bgow-{self.run}-{domain},dst=/var/lib/softhsm/tokens",
                "--mount", f"type=bind,src={here / 'softhsm-broker.conf'},dst=/opt/bgow/softhsm2.conf,readonly",
                "-e", "SOFTHSM2_CONF=/opt/bgow/softhsm2.conf",
                "--entrypoint", "/usr/bin/pkcs11-tool", INIT_IMAGE,
                "--module", "/usr/lib/softhsm/libsofthsm2.so", "--token-label",
                broker_token_label(self.run, domain), "--login", "--list-objects",
            ], pin, 1).replace(pin, b"<redacted-pin>")
            if (inventory.count(b"Private Key Object") != 1 or inventory.count(b"Public Key Object") != 1 or
                    b"label:" + key_id.encode("ascii") not in inventory.replace(b" ", b"")):
                raise RuntimeError("actual SoftHSM FULL object inventory differs from the selected catalogue")
            decision, signature, spki = self.remote_sign(broker_name, agents[owner], key_id, purpose, domain, message)
            if decision != 0:
                raise RuntimeError(f"FULL key {key_id} was refused: " + signature.decode("ascii"))
            self.verify_p256(message, signature, spki)
            pins.add(pin)
            public_keys.add(spki)
        if len(pins) != 7 or len(public_keys) != 7:
            raise RuntimeError("a FULL token PIN or public key is shared between domains")
        tests = {
            "full_selected_start_loads_parent_plus_seven_rows_in_seven_tokens": "PASS",
            "full_selected_catalogue_matches_live_token_object_inventory": "PASS",
            "full_selected_seven_keys_sign_through_typed_mtls_with_distinct_pins_and_public_keys": "PASS",
        }
        credential = next(row for row in FULL_SELECTED_ROWS if row[0] == "membership-credential-signer")
        status = next(row for row in FULL_SELECTED_ROWS if row[0] == "membership-status-signer")
        provider = next(row for row in FULL_SELECTED_ROWS if row[0] == "provider-status-signer")
        refusals = (
            (self.brokers[credential[1]][0], agents["SVC-VERIFIER"], credential, credential[3], credential[1], b"WRONG_IDENTITY"),
            (self.brokers[status[1]][0], agents["SVC-STATUS"], status, provider[3], status[1], b"WRONG_PURPOSE"),
            (self.brokers[status[1]][0], agents["SVC-STATUS"], provider, provider[3], status[1], b"UNKNOWN_KEY"),
        )
        for broker_name, caller, row, purpose, domain, reason in refusals:
            decision, observed, _ = self.remote_sign(broker_name, caller, row[0], purpose, domain, message)
            if decision != 1 or observed != reason:
                raise RuntimeError(f"FULL refusal {reason!r} did not fail closed: {decision} {observed!r}")
        tests["full_selected_wrong_identity_purpose_and_cross_token_refused"] = "PASS"
        decision, signature, spki = self.remote_sign(
            self.brokers["supply-chain-tooling"][0], self.manager, "supply-chain-tool-signer",
            "TRUSTED_SUPPLY_CHAIN_TOOL_IMAGE_SIGNING", "supply-chain-tooling", message)
        if decision != 0:
            raise RuntimeError("the parent supply-chain key did not sign under the FULL selection")
        self.verify_p256(message, signature, spki)
        tests["full_selected_parent_key_still_signs"] = "PASS"
        return tests

    def remote_sign(self, broker: str, caller: Path, key_id: str, purpose: str, domain: str, message: bytes) -> tuple[int, bytes, bytes]:
        network = json.loads(docker("inspect", broker, "--format", "{{json .NetworkSettings.Networks}}").stdout)
        address = network[self.network]["IPAddress"]
        context = ssl.create_default_context(cafile=str(caller / "bundle.0.pem"))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.check_hostname = False
        context.load_cert_chain(str(caller / "svid.0.pem"), str(caller / "svid.0.key"))

        def utf(value: str) -> bytes:
            encoded = value.encode("ascii")
            return struct.pack(">H", len(encoded)) + encoded

        def bounded(value: bytes) -> bytes:
            return struct.pack(">I", len(value)) + value

        with socket.create_connection((address, 8443), timeout=5) as raw:
            with context.wrap_socket(raw) as connection:
                if ("URI", SPIFFE_ROOT + "/ops-keys") not in connection.getpeercert().get("subjectAltName", ()):
                    raise RuntimeError("remote broker presented the wrong SPIFFE identity")
                connection.sendall(
                    struct.pack(">I", 0x42474B31) + bytes((1,))
                    + utf(key_id) + utf(purpose) + utf(domain) + bounded(message)
                )
                response = bytearray()
                while True:
                    chunk = connection.recv(65536)
                    if not chunk:
                        break
                    response.extend(chunk)
        if not response:
            raise RuntimeError("remote broker produced no response")
        decision = response[0]
        offset = 1

        def read_utf() -> str:
            nonlocal offset
            count = struct.unpack_from(">H", response, offset)[0]
            offset += 2
            value = bytes(response[offset:offset + count]).decode("ascii")
            offset += count
            return value

        def read_bounded() -> bytes:
            nonlocal offset
            count = struct.unpack_from(">I", response, offset)[0]
            offset += 4
            value = bytes(response[offset:offset + count])
            offset += count
            return value

        if decision == 1:
            reason = read_utf().encode("ascii")
            if offset != len(response):
                raise RuntimeError("remote broker refusal frame mismatch")
            return 1, reason, b""
        if decision != 0:
            raise RuntimeError("remote broker protocol decision")
        version = read_utf()
        signature = read_bounded()
        spki = read_bounded()
        if not version.startswith(key_id + ".") or offset != len(response):
            raise RuntimeError("remote broker key version or frame mismatch")
        return 0, signature, spki

    def remote_operation(self, broker: str, caller: Path, operation: int, body: bytes) -> tuple[int, bytes]:
        """Send one typed RPC frame over the caller's real SPIFFE mTLS connection."""
        network = json.loads(docker("inspect", broker, "--format", "{{json .NetworkSettings.Networks}}").stdout)
        address = network[self.network]["IPAddress"]
        context = ssl.create_default_context(cafile=str(caller / "bundle.0.pem"))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.check_hostname = False
        context.load_cert_chain(str(caller / "svid.0.pem"), str(caller / "svid.0.key"))
        with socket.create_connection((address, 8443), timeout=5) as raw:
            with context.wrap_socket(raw) as connection:
                if ("URI", SPIFFE_ROOT + "/ops-keys") not in connection.getpeercert().get("subjectAltName", ()):
                    raise RuntimeError("remote broker presented the wrong SPIFFE identity")
                connection.sendall(struct.pack(">IB", 0x42474B31, operation) + body)
                response = bytearray()
                while chunk := connection.recv(65536):
                    response.extend(chunk)
        if not response or response[0] not in (0, 1):
            raise RuntimeError("remote broker produced no typed decision")
        return response[0], bytes(response[1:])

    def connected_mac_decrypt_controls(self, broker_agent: Path) -> dict[str, str]:
        """Exercise token HMAC and AEAD through distinct domain brokers and mTLS clients."""
        def utf(value: str) -> bytes:
            encoded = value.encode("ascii")
            return struct.pack(">H", len(encoded)) + encoded

        def bounded(value: bytes) -> bytes:
            return struct.pack(">I", len(value)) + value

        def read_utf(frame: bytes, offset: int) -> tuple[str, int]:
            if offset + 2 > len(frame):
                raise RuntimeError("truncated broker UTF frame")
            length = struct.unpack_from(">H", frame, offset)[0]
            offset += 2
            if offset + length > len(frame):
                raise RuntimeError("truncated broker UTF value")
            return frame[offset:offset + length].decode("ascii"), offset + length

        def read_bounded(frame: bytes, offset: int) -> tuple[bytes, int]:
            if offset + 4 > len(frame):
                raise RuntimeError("truncated broker bounded frame")
            length = struct.unpack_from(">I", frame, offset)[0]
            offset += 4
            if length > 16 * 1024 * 1024 or offset + length > len(frame):
                raise RuntimeError("invalid broker bounded value")
            return frame[offset:offset + length], offset + length

        mac_broker, _ = self.brokers["pid-provider-abca"]
        mac_caller = self.start_agent("pid-provider-mac", SPIFFE_ROOT + "/svc-pid")
        mac_key = "pid-provider-abca-mac"
        mac_purpose = "ABCA_CLIENT_STATUS_ASSOCIATION_REFERENCE"
        message = b"BGOW-001.151 connected token MAC"
        mac_body = utf(mac_key) + utf(mac_purpose) + utf("pid-provider-abca") + bounded(message)
        decision, payload = self.remote_operation(mac_broker, mac_caller, 2, mac_body)
        mac, consumed = read_bounded(payload, 0) if decision == 0 else (b"", 0)
        if decision != 0 or len(mac) != 32 or consumed != len(payload):
            raise RuntimeError("token-backed remote MAC did not return a bounded SHA-256 MAC")
        decision, refusal = self.remote_operation(mac_broker, mac_caller, 2,
            utf(mac_key) + utf("WRONG_PURPOSE") + utf("pid-provider-abca") + bounded(message))
        reason, consumed = read_utf(refusal, 0) if decision == 1 else ("", 0)
        if decision != 1 or reason != "WRONG_PURPOSE" or consumed != len(refusal):
            raise RuntimeError("remote MAC wrong-purpose refusal failed")

        # CTR-036 macLookup (opcode 28): the lookup form of mac; before any rotation exactly the current tag.
        decision, payload = self.remote_operation(mac_broker, mac_caller, 28, mac_body)
        tags = []
        if decision == 0 and payload:
            offset = 1
            for _ in range(payload[0]):
                tag, offset = read_bounded(payload, offset)
                tags.append(tag)
            if offset != len(payload):
                tags = []
        if decision != 0 or tags != [mac]:
            raise RuntimeError("token-backed remote MAC lookup did not return exactly the current MAC")
        decision, refusal = self.remote_operation(mac_broker, mac_caller, 28,
            utf(mac_key) + utf("WRONG_PURPOSE") + utf("pid-provider-abca") + bounded(message))
        reason, consumed = read_utf(refusal, 0) if decision == 1 else ("", 0)
        if decision != 1 or reason != "WRONG_PURPOSE" or consumed != len(refusal):
            raise RuntimeError("remote MAC lookup wrong-purpose refusal failed")

        evidence_broker, _ = self.brokers["evidence"]
        evidence_caller = self.start_agent("evidence-crypto", SPIFFE_ROOT + "/ops-evidence")
        key_id = "syn-evidence-object-connected_1"
        purpose = "SYNTHETIC_EVIDENCE_OBJECT_ENCRYPTION_AND_CRYPTO_ERASURE"
        domain = "evidence"
        aad = b"BGOW-001.151 evidence aad"
        plaintext = b"BGOW-001.151 connected token AEAD"
        digest = hashlib.sha256(plaintext).hexdigest()
        decision, payload = self.remote_operation(evidence_broker, evidence_caller, 3,
            utf(key_id) + utf(purpose) + utf(domain) + bounded(aad) + bounded(plaintext)
            + utf(digest) + struct.pack(">q", 1024))
        if decision != 0:
            raise RuntimeError("token-backed remote wrap was refused")
        offset = 0
        returned_key, offset = read_utf(payload, offset)
        version, offset = read_utf(payload, offset)
        nonce, offset = read_bounded(payload, offset)
        ciphertext, offset = read_bounded(payload, offset)
        wrapping_nonce, offset = read_bounded(payload, offset)
        wrapped_dek, offset = read_bounded(payload, offset)
        if (offset != len(payload) or returned_key != key_id or not version.startswith(key_id + ".")
                or len(nonce) != 12 or len(ciphertext) != len(plaintext) + 16
                or wrapping_nonce or wrapped_dek):
            raise RuntimeError("remote wrapped object exposed a DEK or had wrong framing")
        wrapped = (utf(returned_key) + utf(version) + bounded(nonce) + bounded(ciphertext)
                   + bounded(wrapping_nonce) + bounded(wrapped_dek))
        unwrap_body = wrapped + utf(purpose) + utf(domain) + bounded(aad) + struct.pack(">q", 1024)
        decision, payload = self.remote_operation(evidence_broker, evidence_caller, 4, unwrap_body)
        recovered, consumed = read_bounded(payload, 0) if decision == 0 else (b"", 0)
        if decision != 0 or consumed != len(payload) or recovered != plaintext:
            raise RuntimeError("remote token decrypt did not recover authenticated plaintext")
        altered = bytearray(ciphertext)
        altered[-1] ^= 1
        tampered = (utf(returned_key) + utf(version) + bounded(nonce) + bounded(altered)
                    + bounded(wrapping_nonce) + bounded(wrapped_dek))
        decision, refusal = self.remote_operation(evidence_broker, evidence_caller, 4,
            tampered + utf(purpose) + utf(domain) + bounded(aad) + struct.pack(">q", 1024))
        reason, consumed = read_utf(refusal, 0) if decision == 1 else ("", 0)
        if decision != 1 or reason != "AUTHENTICATION_FAILED" or consumed != len(refusal):
            raise RuntimeError("remote token decrypt accepted a changed GCM tag")
        wrap_body = (utf(key_id) + utf(purpose) + utf(domain) + bounded(aad) + bounded(plaintext)
                     + utf(digest) + struct.pack(">q", 1024))
        decision, refusal = self.remote_operation(evidence_broker, evidence_caller, 3, wrap_body)
        reason, consumed = read_utf(refusal, 0) if decision == 1 else ("", 0)
        if decision != 1 or reason != "KEY_REUSE" or consumed != len(refusal):
            raise RuntimeError("same record key admitted a second AES-GCM encryption/nonce")
        decision, payload = self.remote_operation(evidence_broker, evidence_caller, 5,
            utf(key_id) + utf(purpose) + utf(domain))
        if decision != 0 or payload != b"\x01":
            raise RuntimeError("record key crypto-erasure was not confirmed")
        decision, refusal = self.remote_operation(evidence_broker, evidence_caller, 4, unwrap_body)
        reason, consumed = read_utf(refusal, 0) if decision == 1 else ("", 0)
        if decision != 1 or reason != "NON_CURRENT_KEY_STATUS" or consumed != len(refusal):
            raise RuntimeError("record key decrypted after crypto-erasure")
        return {
            "normal_svid_mtls_token_mac": "PASS",
            "remote_mac_wrong_purpose_refused": "PASS",
            "normal_svid_mtls_token_decrypt": "PASS",
            "remote_decrypt_changed_tag_refused": "PASS",
            "same_record_key_nonce_reuse_refused": "PASS",
            "post_crypto_erasure_record_decrypt_refused": "PASS",
        }

    def verify_p256(self, message: bytes, signature: bytes, spki: bytes) -> None:
        proof = self.root / ("signature-proof-" + hashlib.sha256(spki).hexdigest()[:12])
        proof.mkdir(mode=0o700)
        (proof / "message").write_bytes(message)
        (proof / "signature").write_bytes(signature)
        (proof / "public.der").write_bytes(spki)
        subprocess.run([
            "openssl", "pkey", "-pubin", "-inform", "DER", "-in", str(proof / "public.der"),
            "-out", str(proof / "public.pem"),
        ], capture_output=True, check=True, timeout=10)
        result = subprocess.run([
            "openssl", "dgst", "-sha256", "-verify", str(proof / "public.pem"),
            "-signature", str(proof / "signature"), str(proof / "message"),
        ], capture_output=True, text=True, timeout=10)
        if result.returncode or "Verified OK" not in result.stdout:
            raise RuntimeError("remote P-256 signature did not verify")

    def verify_ed25519(self, message: bytes, signature: bytes, spki: bytes) -> None:
        proof = self.root / ("eddsa-proof-" + hashlib.sha256(spki).hexdigest()[:12])
        proof.mkdir(mode=0o700)
        (proof / "message").write_bytes(message)
        (proof / "signature").write_bytes(signature)
        (proof / "public.der").write_bytes(spki)
        subprocess.run([
            "openssl", "pkey", "-pubin", "-inform", "DER", "-in", str(proof / "public.der"),
            "-out", str(proof / "public.pem"),
        ], capture_output=True, check=True, timeout=10)
        result = subprocess.run([
            "openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(proof / "public.pem"),
            "-sigfile", str(proof / "signature"), "-rawin", "-in", str(proof / "message"),
        ], capture_output=True, text=True, timeout=10)
        if result.returncode or "Signature Verified Successfully" not in result.stdout:
            raise RuntimeError("remote CKM_EDDSA signature did not verify")

    def real_client_only_sign(self, caller: Path, broker_alias: str = "broker-supply-chain-tooling", mode: str | None = None) -> None:
        source = Path(__file__).resolve().parent
        output = self.root / "client-only-classes"
        output.mkdir(mode=0o700)
        sources = [
            "/source/src/main/kotlin/bg/openwallet/infra/keys/" + name
            for name in ("OpaqueKeyOperations.kt", "WorkloadSvid.kt", "BrokerRpc.kt")
        ]
        sources.append("/source/src/test/kotlin/bg/openwallet/infra/keys/LiveRemoteClientSmoke.kt")
        docker(
            "run", "--rm", "--network", "none", "--read-only", "--user", "1000:1000",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--mount", f"type=bind,src={source},dst=/source,readonly",
            "--mount", f"type=bind,src={output},dst=/out",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=67108864,uid=1000,gid=1000",
            "--entrypoint", "/bin/sh", GRADLE_IMAGE,
            "-ec", 'javac -d /out /source/src/main/java/bg/openwallet/infra/keys/BrokerEnvironment.java; exec java "$@"',
            "compile-client", "-cp", "/opt/gradle/lib/*", "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
            "-Werror", "-no-stdlib", "-no-reflect",
            "-classpath", "/out:/opt/gradle/lib/kotlin-stdlib-2.3.20.jar",
            "-d", "/out", "-jvm-target", "25", *sources,
        )
        if list(output.rglob("TypedKeyBroker.class")) or list(output.rglob("SoftHsmToken.class")):
            raise RuntimeError("client-only closure contains key material")
        private_file(caller / "client.pass", secrets.token_hex(16).encode("ascii"))
        subprocess.run([
            "openssl", "pkcs12", "-export", "-inkey", str(caller / "svid.0.key"),
            "-in", str(caller / "svid.0.pem"), "-certfile", str(caller / "bundle.0.pem"),
            "-out", str(caller / "client.p12"), "-passout", "file:" + str(caller / "client.pass"),
        ], capture_output=True, check=True, timeout=30)
        (caller / "client.p12").chmod(0o600)
        if mode == "envelope":
            private_file(caller / "run.id", (self.run + "\n").encode("ascii"))
            for subject in ("maker", "checker", "custodian"):
                dst = caller / f"operator-{subject}.pkcs8.der"
                shutil.copyfile(self.operator_keys / f"operator-{subject}.pkcs8.der", dst)
                dst.chmod(0o600)
        result = docker(
            "run", "--rm", "--network", self.network, "--read-only", "--user", "1000:1000",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--mount", f"type=bind,src={output},dst=/opt/bgow/classes,readonly",
            "--mount", f"type=bind,src={caller},dst=/run/identity,readonly",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=16777216,uid=1000,gid=1000",
            "--entrypoint", "/opt/java/openjdk/bin/java", GRADLE_IMAGE,
            "-cp", "/opt/bgow/classes:/opt/gradle/lib/kotlin-stdlib-2.3.20.jar",
            "bg.openwallet.infra.keys.LiveRemoteClientSmokeKt",
            broker_alias, "/run/identity", *([mode] if mode else []),
        )
        marker = {
            "agreement": "LIVE_CLIENT_ONLY_MTLS_JOSE_AGREEMENT=PASS",
            "envelope": "LIVE_CLIENT_ONLY_MTLS_AEAD30_ENVELOPE=PASS",
        }.get(mode, "LIVE_CLIENT_ONLY_MTLS_SIGN=PASS")
        if marker not in result.stdout:
            raise RuntimeError("real client-only mTLS opaque operation did not pass")
        if mode == "envelope" and "LIVE_CLIENT_ONLY_EXPORT_OPCODE_REFUSED=PASS" not in result.stdout:
            raise RuntimeError("real client-only export opcode was not refused")
        if mode is None:
            hostile = docker(
                "run", "--rm", "--network", "none", "--read-only", "--user", "1000:1000",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--mount", f"type=bind,src={output},dst=/opt/bgow/classes,readonly",
                "--entrypoint", "/opt/java/openjdk/bin/java", GRADLE_IMAGE,
                "-cp", "/opt/bgow/classes:/opt/gradle/lib/kotlin-stdlib-2.3.20.jar",
                "bg.openwallet.infra.keys.LiveRemoteClientSmokeKt",
                "unused.invalid:8443", "/run/identity", "hostile-wrapper",
            )
            if "LIVE_HOSTILE_WRAPPER_PKCS11_TOKEN_PIN_REFUSED=PASS" not in hostile.stdout:
                raise RuntimeError("client-only hostile wrapper reached a token, module, PIN or private caller")
            shipped = docker(
                "run", "--rm", "--network", "none", "--read-only", "--user", "1000:1000",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--mount", f"type=bind,src={output},dst=/opt/client,readonly",
                "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16777216,uid=1000,gid=1000",
                "--entrypoint", "/opt/java/openjdk/bin/java", BROKER_IMAGE,
                "-cp", "/opt/client:/opt/bgow/lib/kotlin-stdlib.jar",
                "bg.openwallet.infra.keys.LiveRemoteClientSmokeKt",
                "unused.invalid:8443", "/run/identity", "hostile-wrapper-shipped-image",
            )
            if "LIVE_HOSTILE_WRAPPER_SHIPPED_IMAGE_MODULE_PRESENT_TOKEN_PIN_UNREACHABLE=PASS" not in shipped.stdout:
                raise RuntimeError("client closure reached a token, PIN or module surface of the shipped image")

    def sanitized_log_tail(self, name: str) -> str:
        logs = docker("logs", name, check=False)
        text = logs.stdout + logs.stderr
        secrets_to_redact = [self.secrets, self.seal_secrets, self.state]
        secrets_to_redact.extend(self.root.glob("*-secrets"))
        for directory in secrets_to_redact:
            if directory.exists():
                for path in directory.iterdir():
                    if path.is_file() and (path.suffix in {".pin", ".cred", ".pass"} or path.name == "openbao-seal-pin"):
                        for line in path.read_text("ascii").splitlines():
                            if len(line) >= 16:
                                text = text.replace(line, "<redacted>")
        if self.openbao_token:
            text = text.replace(self.openbao_token, "<redacted>")
        return text[-2400:]

    def cleanup(self) -> dict[str, object]:
        removed: dict[str, bool] = {}
        for name in reversed(self.containers):
            docker("rm", "-f", name, check=False)
            removed["container:" + name] = absent(docker("inspect", name, check=False))
        docker("network", "rm", self.network, check=False)
        removed["network:" + self.network] = absent(docker("network", "inspect", self.network, check=False))
        for volume in reversed(self.volumes):
            docker("volume", "rm", volume, check=False)
            removed["volume:" + volume] = absent(docker("volume", "inspect", volume, check=False))
        shutil.rmtree(self.root, ignore_errors=True)
        self.openbao_token = None
        removed["private-state:" + str(self.root)] = not self.root.exists()
        return {"surfaces": removed, "result": "PASS" if all(removed.values()) else "FAIL"}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--keep-probe", action="store_true")
    parser.add_argument("--focus", choices=("core", "extended", "openbao", "openbao_route", "witness_partition", "client_closure", "typed_ops", "agreement", "partition_escape", "envelope", "full_selected", "run_certificates"), default="core")
    parser.add_argument("--classes", type=Path, help="exact candidate classes (main, test) for the run_certificates focus")
    args = parser.parse_args()
    global PROFILE_ID, EXECUTION_OVERLAY
    if args.focus == "full_selected":
        PROFILE_ID, EXECUTION_OVERLAY = FULL_PROFILE_ID, FULL_EXECUTION_OVERLAY
    run = ConnectedRun()
    if args.focus == "run_certificates":
        run.classes = args.classes.resolve(strict=True)
    report: dict[str, object] = {"run_id": run.run, "tests": {}, "result": "FAIL"}
    try:
        run.prepare()
        run.start_openbao()
        if args.focus == "openbao_route":
            run.assert_no_general_signing_route()
            report["tests"]["openbao_seal_plugin_has_no_general_signing_route"] = "PASS"
            report["result"] = "PASS"
            return
        run.initialize_workload_token(run.issue_nonseal_pin("workload-identity"))
        if args.focus == "openbao":
            report["tests"]["openbao_sealed_nonseal_pin_for_workload_broker"] = "PASS"
        broker = run.start_bootstrap_broker()
        time.sleep(1)
        if not run.running(broker):
            raise RuntimeError("bootstrap broker failed: " + run.sanitized_log_tail(broker))
        if args.focus == "core":
            report["tests"]["bootstrap_broker_token"] = "PASS"
        server = run.start_spire_server()
        time.sleep(3)
        if not run.running(server):
            raise RuntimeError("SPIRE server failed: " + run.sanitized_log_tail(server))
        if args.focus == "core":
            report["tests"]["pinned_spire_keymanager_ca"] = "PASS"
        broker_agent = run.start_agent("broker", SPIFFE_ROOT + "/ops-keys")
        if args.focus == "core":
            report["tests"]["first_broker_svid"] = "PASS"
            report["tests"].update(run.bootstrap_refusal_controls())
        run.start_agent("server", SPIFFE_ROOT + "/ops-iam/spire-keymanager")
        if args.focus == "core":
            report["tests"]["server_svid"] = "PASS"
        # Mint pre-activation manager/probe SVIDs before retiring bootstrap so activate_run can bind
        # the run horizon and live time anchor on workload-identity before normal CA signing is used.
        run.start_agent("platform", SPIFFE_ROOT + "/ops-platform")
        run.start_agent("unrelated", SPIFFE_ROOT + "/unrelated")
        if run.classes:
            run.start_agent("status", SPIFFE_ROOT + "/svc-status")
        run.retire_bootstrap(broker_agent)
        if args.focus == "core":
            report["tests"]["bootstrap_credential_retired"] = "PASS"
            run.retired_credential_refusal()
            report["tests"]["reused_credential_refused"] = "PASS"
            report["tests"]["bootstrap_tls_private_destroyed"] = "PASS"
        else:
            (run.secrets / "bootstrap.p12").unlink()
            (run.secrets / "bootstrap.pass").unlink()
        run.start_normal_broker(broker_agent)
        if args.focus == "core":
            report["tests"]["normal_broker_token"] = "PASS"
        elif args.focus == "openbao":
            report["tests"]["openbao_issued_workload_pin_booted_normal_broker"] = "PASS"
        activation = run.activate_run(FOCUS_DOMAINS[args.focus], broker_agent)
        report["tests"].update(activation["tests"])
        if args.focus == "core":
            run.normal_ca_sign_control()
            report["tests"]["post_retirement_spire_mtls_ca"] = "PASS"
            run.restart_recovery_control()
            report["tests"]["broker_container_restart_reloads_run_keys_then_catches_up_time"] = "PASS"
        report["task_local_run_inputs"] = {key: activation[key] for key in
                                           ("generated_at", "run_start", "expires_at", "input_labels")}
        if args.focus == "run_certificates":
            report["run_certificates"] = activation["run_certificates"]
            report["result"] = "PASS"
            return
        if args.focus == "witness_partition":
            witnesses = (
                ("release-operator", "witness-release-operator"),
                ("independent-review", "witness-independent-review"),
                ("audit", "witness-audit"),
            )
            pins: set[bytes] = set()
            public_keys: set[bytes] = set()
            brokers: dict[str, str] = {}
            agents: dict[str, Path] = {}
            message = ("BGOW-001.151 timestamped witness inventory|" +
                       datetime.now(timezone.utc).isoformat()).encode("ascii")
            catalogue_rows = json.loads((Path(__file__).resolve().parent / "catalogue.json").read_text())["key_catalog"]
            for role, domain in witnesses:
                broker_name, pin = run.brokers[domain]
                brokers[domain] = broker_name
                pins.add(pin)
                agents[domain] = run.start_agent(role, SPIFFE_ROOT + "/witness/" + role)
                mounts = json.loads(docker("inspect", broker_name, "--format", "{{json .Mounts}}").stdout)
                volumes = {entry.get("Name") for entry in mounts if entry.get("Type") == "volume"}
                secret_sources = {entry.get("Source") for entry in mounts if entry.get("Destination") == "/run/secrets"}
                if volumes != {"bgow-" + run.run + "-" + domain} or secret_sources != {str(run.root / (domain + "-secrets"))}:
                    raise RuntimeError("witness broker token/PIN mount partition mismatch")
                expected_rows = [row for row in catalogue_rows if row["domain"] == domain]
                if ({row["key_id"] for row in expected_rows} != {domain, domain + "-c2sp"} or
                        next(row for row in expected_rows if row["key_id"] == domain + "-c2sp")["key_class"]
                        != "online_c2sp_cosigner_ed25519"):
                    raise RuntimeError("C2SP catalogue key ID/class inventory mismatch")
                inventory = run_with_tty([
                    "docker", "run", "--rm", "-i", "-t", "--network", "none", "--read-only",
                    "--user", "1000:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                    "--mount", f"type=volume,src=bgow-{run.run}-{domain},dst=/var/lib/softhsm/tokens",
                    "--mount", f"type=bind,src={Path(__file__).resolve().parent / 'softhsm-broker.conf'},dst=/opt/bgow/softhsm2.conf,readonly",
                    "-e", "SOFTHSM2_CONF=/opt/bgow/softhsm2.conf",
                    "--entrypoint", "/usr/bin/pkcs11-tool", INIT_IMAGE,
                    "--module", "/usr/lib/softhsm/libsofthsm2.so", "--token-label",
                    broker_token_label(run.run, domain), "--login", "--list-objects",
                ], pin, 1).replace(pin, b"<redacted-pin>")
                if (inventory.count(b"Private Key Object") != 2 or inventory.count(b"Public Key Object") != 2 or
                        any((b"label:" + row["key_id"].encode("ascii")) not in inventory.replace(b" ", b"")
                            for row in expected_rows)):
                    raise RuntimeError("actual SoftHSM witness object inventory differs from catalogue")
                decision, signature, spki = run.remote_sign(
                    broker_name, agents[domain], domain,
                    "RELEASE_CHECKPOINT_COSIGNING", domain, message,
                )
                if decision != 0:
                    raise RuntimeError("witness project CKM_ECDSA operation was refused")
                run.verify_p256(message, signature, spki)
                public_keys.add(spki)
                decision, signature, spki = run.remote_sign(
                    broker_name, agents[domain], domain + "-c2sp",
                    "RELEASE_EXTERNAL_C2SP_TIMESTAMPED_WITNESS_COSIGNING", domain, message,
                )
                if decision != 0:
                    raise RuntimeError("witness CKM_EDDSA operation was refused")
                run.verify_ed25519(message, signature, spki)
                public_keys.add(spki)
            if len(pins) != 3 or len(public_keys) != 6:
                raise RuntimeError("witness PIN or project/external public key reused")
            report["tests"]["three_witness_token_pin_and_public_key_partitions"] = "PASS"
            report["tests"]["six_distinct_project_and_external_witness_keys"] = "PASS"
            report["tests"]["witness_catalogue_matches_live_token_object_inventory"] = "PASS"
            report["tests"]["c2sp_class_id_version_timestamp_signing_inventory"] = "PASS"
            release, audit = "witness-release-operator", "witness-audit"
            decision, reason, _ = run.remote_sign(
                brokers[release], agents[release], audit + "-c2sp",
                "RELEASE_EXTERNAL_C2SP_TIMESTAMPED_WITNESS_COSIGNING", release, message,
            )
            if decision != 1 or reason != b"UNKNOWN_KEY":
                raise RuntimeError("cross-witness token key was reachable")
            decision, reason, _ = run.remote_sign(
                brokers[release], agents[release], audit,
                "RELEASE_CHECKPOINT_COSIGNING", release, message,
            )
            if decision != 1 or reason != b"UNKNOWN_KEY":
                raise RuntimeError("cross-witness project key was reachable")
            decision, reason, _ = run.remote_sign(
                brokers[release], agents[release], release + "-c2sp",
                "RELEASE_CHECKPOINT_COSIGNING", release, message,
            )
            if decision != 1 or reason != b"WRONG_PURPOSE":
                raise RuntimeError("external witness key served the project purpose")
            decision, reason, _ = run.remote_sign(
                brokers[audit], agents[release], audit + "-c2sp",
                "RELEASE_EXTERNAL_C2SP_TIMESTAMPED_WITNESS_COSIGNING", audit, message,
            )
            if decision != 1 or reason != b"WRONG_IDENTITY":
                raise RuntimeError("cross-witness identity was accepted")
            report["tests"]["cross_witness_key_and_identity_refused"] = "PASS"
            report["tests"]["witness_project_external_purpose_refused"] = "PASS"
            report["result"] = "PASS"
            return
        if args.focus == "full_selected":
            report["tests"].update(run.full_selected_controls())
            report["selection"] = {"profile_id": PROFILE_ID, "execution_overlay": EXECUTION_OVERLAY}
            report["result"] = "PASS"
            return
        if args.focus == "agreement":
            run.brokers["verifier-response"]
            verifier = run.start_agent("verifier", SPIFFE_ROOT + "/svc-verifier")
            run.real_client_only_sign(verifier, "broker-verifier-response", "agreement")
            report["tests"]["client_only_mtls_token_jose_agreement_and_final_cas"] = "PASS"
            report["result"] = "PASS"
            return
        if args.focus == "envelope":
            run.brokers["wallet-data"]
            wallet = run.start_agent("wallet", SPIFFE_ROOT + "/svc-wp")
            run.real_client_only_sign(wallet, "broker-wallet-data", "envelope")
            report["tests"]["client_only_mtls_token_aead30_envelope_and_refusals"] = "PASS"
            report["tests"]["client_only_export_opcode_refused"] = "PASS"
            report["result"] = "PASS"
            return
        supply_broker, _ = run.brokers["supply-chain-tooling"]
        if args.focus == "partition_escape":
            seal_label = broker_token_label(run.run, "openbao-seal")
            workload_label = broker_token_label(run.run, "workload-identity")
            supply_label = broker_token_label(run.run, "supply-chain-tooling")
            def exact_visible_token(output: str, expected: str, forbidden: tuple[str, ...]) -> None:
                if expected not in output or any(label in output for label in forbidden):
                    raise RuntimeError("provider process reached a foreign token partition")
            seal_inventory = docker("exec", run.run + "-openbao", "/usr/bin/softhsm2-util", "--show-slots")
            exact_visible_token(seal_inventory.stdout, seal_label, (workload_label, supply_label))
            workload_inventory = docker("exec", run.run + "-broker-normal", "/usr/bin/softhsm2-util", "--show-slots")
            exact_visible_token(workload_inventory.stdout, workload_label, (seal_label, supply_label))
            supply_inventory = docker("exec", supply_broker, "/usr/bin/softhsm2-util", "--show-slots")
            exact_visible_token(supply_inventory.stdout, supply_label, (seal_label, workload_label))
            initializer_inventory = docker(
                "run", "--rm", "--network", "none", "--read-only", "--user", "1000:1000",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--mount", f"type=volume,src={run.seal_volume},dst=/var/lib/softhsm/tokens",
                "--entrypoint", "/usr/bin/softhsm2-util", INIT_IMAGE, "--show-slots",
            )
            exact_visible_token(initializer_inventory.stdout, seal_label, (workload_label, supply_label))
            refused_initializer = subprocess.run([
                "python3", str(Path(__file__).resolve().parent / "seal_initializer.py"),
                "--run-id", run.run, "--volume", "bgow-" + run.run + "-supply-chain-tooling",
                "--secret-dir", str(run.root / "forbidden-initializer"),
            ], capture_output=True, timeout=20)
            if refused_initializer.returncode == 0 or (run.root / "forbidden-initializer").exists():
                raise RuntimeError("seal initializer admitted non-seal broker token volume")
            run.assert_no_general_signing_route()
            report["tests"].update({
                "seal_plugin_only_seal_token_visible": "PASS",
                "workload_broker_only_workload_token_visible": "PASS",
                "supply_broker_only_supply_token_visible": "PASS",
                "initializer_only_seal_token_visible": "PASS",
                "initializer_nonseal_volume_refused": "PASS",
                "seal_plugin_no_general_sign_route": "PASS",
            })
            report["result"] = "PASS"
            return
        if args.focus == "core":
            report["tests"]["isolated_supply_chain_token"] = "PASS"
        caller = run.start_agent("platform", SPIFFE_ROOT + "/ops-platform")
        if args.focus == "typed_ops":
            report["tests"].update(run.connected_mac_decrypt_controls(broker_agent))
            report["result"] = "PASS"
            return
        if args.focus == "client_closure":
            run.real_client_only_sign(caller)
            report["tests"]["client_only_image_real_mtls_opaque_sign"] = "PASS"
            report["tests"]["hostile_wrapper_module_token_pin_access_refused"] = "PASS"
            report["tests"]["shipped_image_hostile_wrapper_module_present_token_pin_unreachable"] = "PASS"
            report["result"] = "PASS"
            return
        message = b"BGOW-001.151 connected opaque signing control"
        key_id = "supply-chain-tool-signer"
        purpose = "TRUSTED_SUPPLY_CHAIN_TOOL_IMAGE_SIGNING"
        domain = "supply-chain-tooling"
        if args.focus == "core":
            unrelated = run.start_agent("unrelated", SPIFFE_ROOT + "/unrelated")
            decision, signature, spki = run.remote_sign(supply_broker, caller, key_id, purpose, domain, message)
            if decision != 0:
                raise RuntimeError("authorized workload opaque signing was refused: " + signature.decode("ascii"))
            run.verify_p256(message, signature, spki)
            report["tests"]["normal_svid_mtls_opaque_sign"] = "PASS"
            binding = json.loads((Path(__file__).resolve().parent / "catalogue.json").read_text())["supply_chain_binding"]
            if binding != {"artefact_id": "RELEASE_SUPPLY_CHAIN_TOOL_IMAGE",
                           "key_id": key_id, "operation": "SIGN"}:
                raise RuntimeError("running broker's exact supply-chain artefact/key binding drifted")
            report["tests"]["distinct_logical_and_version_key_ids"] = "PASS"
            report["tests"]["exact_supply_chain_artefact_key_binding_inventory"] = "PASS"
            decision, reason, _ = run.remote_sign(supply_broker, unrelated, key_id, purpose, domain, message)
            if decision != 1 or reason != b"WRONG_IDENTITY":
                raise RuntimeError("wrong workload was not refused by verified SPIFFE identity")
            report["tests"]["wrong_workload_refused"] = "PASS"
        elif args.focus == "extended":
            refusals = (
                (key_id, "WRONG_PURPOSE", domain, b"WRONG_PURPOSE", "wrong_purpose_refused"),
                (key_id, purpose, "workload-identity", b"WRONG_DOMAIN", "wrong_domain_refused"),
                ("witness-release-operator-c2sp", purpose, domain, b"UNKNOWN_KEY", "cross_token_key_refused"),
            )
            for requested_key, requested_purpose, requested_domain, expected, label in refusals:
                decision, reason, _ = run.remote_sign(
                    supply_broker, caller, requested_key, requested_purpose, requested_domain, message,
                )
                if decision != 1 or reason != expected:
                    raise RuntimeError(label + " did not fail closed with exact refusal")
                report["tests"][label] = "PASS"
            witness_broker, _ = run.brokers["witness-release-operator"]
            witness = run.start_agent("witness", SPIFFE_ROOT + "/witness/release-operator")
            decision, signature, spki = run.remote_sign(
                witness_broker, witness, "witness-release-operator-c2sp",
                "RELEASE_EXTERNAL_C2SP_TIMESTAMPED_WITNESS_COSIGNING",
                "witness-release-operator", message,
            )
            if decision != 0:
                raise RuntimeError("authorized CKM_EDDSA signing was refused: " + signature.decode("ascii"))
            run.verify_ed25519(message, signature, spki)
            report["tests"]["ckm_eddsa_mtls_sign_verify"] = "PASS"
        else:
            decision, signature, spki = run.remote_sign(supply_broker, caller, key_id, purpose, domain, message)
            if decision != 0:
                raise RuntimeError("OpenBao-PIN domain broker could not sign")
            run.verify_p256(message, signature, spki)
            report["tests"]["openbao_issued_supply_pin_booted_domain_broker"] = "PASS"

            def mounts(name: str) -> list[dict[str, object]]:
                return json.loads(docker("inspect", name, "--format", "{{json .Mounts}}").stdout)

            openbao_mounts = mounts(run.run + "-openbao")
            workload_mounts = mounts(run.run + "-broker-normal")
            supply_mounts = mounts(supply_broker)
            for observed, expected_volume, expected_secret in (
                (openbao_mounts, run.seal_volume, run.seal_secrets),
                (workload_mounts, run.volume, run.secrets),
                (supply_mounts, "bgow-" + run.run + "-supply-chain-tooling", run.root / "supply-chain-tooling-secrets"),
            ):
                volumes = {entry.get("Name") for entry in observed if entry.get("Type") == "volume"}
                secrets_mounts = {entry.get("Source") for entry in observed if entry.get("Destination") == "/run/secrets"}
                if volumes != {expected_volume} or secrets_mounts != {str(expected_secret)}:
                    raise RuntimeError("OpenBao/broker token or PIN mount partition mismatch")
            report["tests"]["openbao_broker_seal_and_domain_mount_partition"] = "PASS"
            # The SPIRE server (plugin) reads the bootstrap root only: no token PIN, p12 or password is visible to it.
            spire_mounts = mounts(server)
            spire_secret_sources = {entry.get("Source") for entry in spire_mounts if entry.get("Destination") == "/run/secrets"}
            if (spire_secret_sources != {str(run.spire_secrets)} or
                    sorted(path.name for path in run.spire_secrets.iterdir()) != ["bootstrap-root.pem"] or
                    any(entry.get("Type") == "volume" for entry in spire_mounts)):
                raise RuntimeError("the SPIRE server can see more than the bootstrap root")
            report["tests"]["spire_server_least_privilege_secret_mount"] = "PASS"
        report["result"] = "PASS"
        report["server_container"] = server
        report["network"] = run.network
        report["tmpfs_root"] = str(run.root)
    except Exception as failure:
        report["failure"] = str(failure)
        for name in run.containers:
            report["logs_" + name.split("-")[-1]] = run.sanitized_log_tail(name)
        raise
    finally:
        if not args.keep_probe or report["result"] != "PASS":
            report["teardown"] = run.cleanup()
            if report["teardown"]["result"] != "PASS":
                report["result"] = "FAIL"
            if args.focus == "full_selected":
                # The teardown declaration for BGOW-001.148/.128: each FULL domain's token volume and broker
                # container must be a checked surface, and none may survive.
                declared = sorted([f"volume:bgow-{run.run}-{row[1]}" for row in FULL_SELECTED_ROWS] +
                                  [f"container:{run.run}-broker-{row[1]}" for row in FULL_SELECTED_ROWS])
                report["teardown_declaration"] = declared
                if any(report["teardown"]["surfaces"].get(surface) is not True for surface in declared):
                    report["result"] = "FAIL"
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        args.evidence.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        if report["result"] == "FAIL" and "failure" not in report:
            raise RuntimeError("connected run teardown left a token, broker or state surface")


if __name__ == "__main__":
    main()
