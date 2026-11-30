"""Closed owner-lock validation: exact transport bytes, and both accepted locks with their pins and receipts."""

from __future__ import annotations

import base64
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

# Owner order: the transport lock is accepted first; the key-provider lock binds its exact bytes and follows it.
ROOT_SIDECAR_PATH = Path("infra/platform/local/locks/transport-root.der")
TRANSPORT_RECEIPTS_PATH = Path("infra/platform/local/locks/synthetic-run-transport-v1.receipts.json")
PROVIDER_LOCK_PATH = Path("infra/key-management/locks/synthetic-key-provider-v1.lock.json")
PROVIDER_RECEIPTS_PATH = Path("infra/key-management/locks/synthetic-key-provider-v1.receipts.json")
PROVIDER_SCHEMA_PATH = Path("packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json")
# The CURRENT accepted upstream producer set (BGOW-001.168 C4, superseding BGOW-001.151 C14), immutable here, and
# the one CoreDNS 1.14.6 image BGOW-001.85 pulled by digest. A lock digest that differs from these is refused.
PRODUCER_SET = {
    "task": "BGOW-001.168",
    "candidate": "b63c69996995dc5f048394177279e4980d3b1bb8",
    "manifest_file_sha256": "11b68d26bca9114ade2ded3cd5259d6b6b687ddee579ac49e289706f272a5fba",
    "registry_result_sha256": "da262f8622694a44bfabfd6b29c48854a032c84c290b621a78c719c981893091",
    "supersedes_broker_image_manifest_digest": "sha256:f9b7fc90539d922d1fddf03f1de89a75b0a41b15bc22fc6d0172ab164c579896",
}
PINNED_IMAGES = {
    "edge": "oci-transport-tls-edge@sha256:5b3ea4a0861d53c287b45dd57dff6b85fc03c34b47080feffe86cd4ae13b4922",
    "coredns": "docker.io/coredns/coredns@sha256:900f9c109f7a33545d3c811516e8376df9019147b750f5ce3e254468769176ea",
    "openbao": "oci-openbao-seal@sha256:f15a8dd27a960f2c1da5553a96e8dc60d1a16b54fc47131ce8552d9d9993f939",
    "seal_init": "oci-seal-init@sha256:e69444c55dd16f7b0c8912c25fafd9729356d6320bc21f7c5052e5f2a426cc0f",
}
# Measured in the pinned edge image; the Dockerfile builds it from the checksum-pinned pkcs11-provider v1.0 source.
OPENSSL_PROVIDER_MODULE_SHA256 = "fb1f1b513819aa03a184b875ee044301de8aa9c11b3dc0056911e18f02bc585a"
# Each pulled base image, read from its exact repository pin, with the unresolved-ledger row its receipt resolves.
BASE_PINS = {
    "nginx": ("infra/key-management/Dockerfile.edge", r"docker\.io/library/nginx@sha256:[0-9a-f]{64}", "NGINX_EDGE_IMAGE_PULL_RUN"),
    "openbao": ("infra/key-management/Dockerfile.openbao", r"ghcr\.io/openbao/openbao@sha256:[0-9a-f]{64}", "OPENBAO_IMAGE_PULL_RUN"),
    "debian": ("infra/key-management/Dockerfile.seal-init", r"docker\.io/library/debian@sha256:[0-9a-f]{64}", None),
}


def _schema(root: Path, path: Path = TRANSPORT_SCHEMA_PATH.relative_to(ROOT)) -> dict[str, Any]:
    value = json.loads((root / path).read_text(encoding="utf-8"))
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

    value = _envelope(raw, root, TRANSPORT_SCHEMA_PATH.relative_to(ROOT), OWNER, STATUS)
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


def _envelope(raw: bytes, root: Path, schema_path: Path, owner: str, status: str) -> dict[str, Any]:
    schema = _schema(root, schema_path)
    if len(raw) > schema["x-bgow-maximum-bytes"]:
        raise PolicyError("LOCK-SIZE", "owner lock exceeds its schema byte limit")
    try:
        value = canonical.load_canonical(raw, "owner lock")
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
    if value.get("owner_task") != owner:
        raise PolicyError("LOCK-OWNER", f"owner_task is not {owner}")
    if value.get("status") != status:
        raise PolicyError("LOCK-STATUS", f"status is not {status}")
    for name, rule in schema["properties"].items():
        _leaf(name, value[name], rule)
    expected_baseline = sha256_file(root / VERSIONS_LOCK_PATH.relative_to(ROOT))
    if value["baseline_versions_lock_sha256"] != expected_baseline:
        raise PolicyError("LOCK-BASELINE", "baseline/versions.lock digest mismatch")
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


def certificate_spki(der: bytes) -> bytes:
    """The exact SubjectPublicKeyInfo DER of one X.509 certificate (the seventh tbsCertificate field with a version)."""

    def tlv(offset: int, end: int) -> tuple[int, int, int]:
        if offset + 2 > end:
            raise PolicyError("LOCK-BINDING", "transport root is not DER")
        tag, length, start = der[offset], der[offset + 1], offset + 2
        if length & 0x80:
            count = length & 0x7F
            if count == 0 or start + count > end or der[start] == 0:
                raise PolicyError("LOCK-BINDING", "transport root is not DER")
            length, start = int.from_bytes(der[start:start + count], "big"), start + count
            if length < 0x80:
                raise PolicyError("LOCK-BINDING", "transport root is not DER")
        if start + length > end:
            raise PolicyError("LOCK-BINDING", "transport root is not DER")
        return tag, start, start + length

    tag, body, end = tlv(0, len(der))
    if tag != 0x30 or end != len(der):
        raise PolicyError("LOCK-BINDING", "transport root is not one DER certificate")
    tbs_tag, offset, tbs_end = tlv(body, end)
    if tbs_tag != 0x30:
        raise PolicyError("LOCK-BINDING", "transport root has invalid tbsCertificate")
    fields = []
    while offset < tbs_end:
        field = tlv(offset, tbs_end)
        fields.append((offset, field))
        offset = field[2]
    if len(fields) < 7 or fields[0][1][0] != 0xA0 or fields[6][1][0] != 0x30:
        raise PolicyError("LOCK-BINDING", "transport root has no v3 SubjectPublicKeyInfo")
    return der[fields[6][0]:fields[6][1][2]]


def _receipts(root: Path, path: Path, schema: str, lock_raw: bytes) -> dict[str, Any]:
    if not (root / path).is_file():
        raise PolicyError("LOCK-RECEIPT", f"{path} is absent")
    try:
        value = canonical.load_canonical((root / path).read_bytes(), "owner lock receipts")
    except ValueError as error:
        raise PolicyError("LOCK-RECEIPT", str(error)) from error
    if not isinstance(value, dict) or value.get("schema") != schema:
        raise PolicyError("LOCK-RECEIPT", f"{path} is not {schema}")
    if value.get("lock_sha256") != canonical.sha256_hex(lock_raw):
        raise PolicyError("LOCK-RECEIPT", f"{path} does not bind this exact lock")
    return value


def _pulled(root: Path, base: str, receipt: Any) -> None:
    """A base image's pull receipt: exact repository pin, by-digest pull argv and exit 0."""

    dockerfile, pattern, row = BASE_PINS[base]
    pins = set(re.findall(pattern, (root / dockerfile).read_text(encoding="utf-8")))
    if len(pins) != 1:
        raise PolicyError("LOCK-PIN", f"{dockerfile} has no single {base} pin")
    reference = pins.pop()
    if (not isinstance(receipt, dict) or receipt.get("reference") != reference or receipt.get("exit") != 0 or
            receipt.get("row") != row or not str(receipt.get("argv", "")).endswith("docker pull " + reference) or
            not re.fullmatch(r"[0-9a-f]{64}", str(receipt.get("stdout_sha256", "")))):
        raise PolicyError("LOCK-RECEIPT", f"no exact pull receipt for the pinned {base} image {reference}")


def _image(receipt: Any, name: str, digest: str) -> dict[str, Any]:
    reference = PINNED_IMAGES[name]
    if "sha256:" + digest != reference.rsplit("@", 1)[1]:
        raise PolicyError("LOCK-PIN", f"{name} digest differs from the pinned image {reference}")
    if not isinstance(receipt, dict) or receipt.get("reference") != reference:
        raise PolicyError("LOCK-RECEIPT", f"no receipt for the pinned {name} image")
    return receipt


def validate_accepted_owner_locks(root: Path = ROOT) -> dict[str, dict[str, Any]]:
    """Admit the committed transport lock, then the key-provider lock that binds it, against pins and receipts."""

    transport_path, provider_path = root / LOCK_PATH, root / PROVIDER_LOCK_PATH
    if provider_path.is_file() and not transport_path.is_file():
        raise PolicyError("LOCK-ORDER", "a key-provider lock exists without the transport lock it must follow")
    if not transport_path.is_file() or not (root / ROOT_SIDECAR_PATH).is_file():
        raise PolicyError("LOCK-MISSING", "the accepted transport lock or its transport-root.der sidecar is absent")
    transport_raw = transport_path.read_bytes()
    transport = _envelope(transport_raw, root, TRANSPORT_SCHEMA_PATH.relative_to(ROOT), OWNER, STATUS)
    receipts = _receipts(root, TRANSPORT_RECEIPTS_PATH, "bgow.synthetic-run-transport-receipts.v1", transport_raw)
    images = receipts.get("images") if isinstance(receipts.get("images"), dict) else {}
    edge = _image(images.get("edge"), "edge", transport["edge_image_manifest_sha256"])
    _pulled(root, "nginx", edge.get("base_pull"))
    coredns = _image(images.get("coredns"), "coredns", transport["coredns_image_manifest_sha256"])
    pull = coredns.get("pull")
    if (not isinstance(pull, dict) or pull.get("exit") != 0 or str(pull.get("argv", "")).split()[-1:] != [coredns["reference"]] or
            coredns.get("source_tag") != "docker.io/coredns/coredns:1.14.6" or coredns.get("version") != "CoreDNS-1.14.6" or
            not re.fullmatch(r"[0-9a-f]{64}", str(coredns.get("official_release_binary_sha256", ""))) or
            coredns.get("official_release_binary_sha256") != coredns.get("image_binary_sha256")):
        raise PolicyError("LOCK-RECEIPT", "no exact official CoreDNS 1.14.6 pull receipt")
    if transport["openssl_provider_module_sha256"] != OPENSSL_PROVIDER_MODULE_SHA256:
        raise PolicyError("LOCK-PIN", "OpenSSL PKCS#11 provider module differs from the pinned edge image")
    root_der = (root / ROOT_SIDECAR_PATH).read_bytes()
    exact = {
        "transport_root_der_sha256": root_der,
        "transport_root_spki_sha256": certificate_spki(root_der),
        "edge_image_manifest_sha256": _decoded(edge.get("index_base64")),
        "coredns_image_manifest_sha256": _decoded(coredns.get("index_base64")),
    }
    for field, value in exact.items():
        if canonical.sha256_hex(value) != transport[field]:
            raise PolicyError("LOCK-BINDING", f"{field} does not bind the committed exact bytes")

    if not provider_path.is_file():
        raise PolicyError("LOCK-MISSING", "the accepted key-provider lock is absent")
    provider_raw = provider_path.read_bytes()
    provider = _envelope(provider_raw, root, PROVIDER_SCHEMA_PATH, "BGOW-001.22", "ACCEPTED_KEY_PROVIDER_INPUT")
    if provider["transport_lock_sha256"] != canonical.sha256_hex(transport_raw):
        raise PolicyError("LOCK-ORDER", "the key-provider lock does not follow the accepted transport lock bytes")
    provider_receipts = _receipts(root, PROVIDER_RECEIPTS_PATH, "bgow.synthetic-key-provider-receipts.v1", provider_raw)
    if provider_receipts.get("producer_set") != PRODUCER_SET:
        raise PolicyError("LOCK-PIN", "provider receipts do not name the CURRENT accepted producer set")
    pins = provider_receipts.get("pins") if isinstance(provider_receipts.get("pins"), dict) else {}
    openbao = _image(pins.get("OPENBAO_IMAGE"), "openbao", _pin(provider, "OPENBAO_IMAGE"))
    _pulled(root, "openbao", openbao.get("base_pull"))
    softhsm = _image(pins.get("SOFTHSM2_IMAGE"), "seal_init", _pin(provider, "SOFTHSM2_IMAGE"))
    _pulled(root, "debian", softhsm.get("base_pull"))
    module = _dockerfile_checksum(root, "/usr/lib/softhsm/libsofthsm2.so", (
        "infra/key-management/Dockerfile", "infra/key-management/Dockerfile.openbao",
        "infra/key-management/Dockerfile.seal-init", "infra/key-management/Dockerfile.edge"))
    plugin = _dockerfile_checksum(root, "/opt/bgow/plugins/openbao-plugin-kms-pkcs11", ("infra/key-management/Dockerfile.openbao",))
    if _pin(provider, "SOFTHSM2_PKCS11_MODULE") != module or _pin(provider, "OPENBAO_KMS_PKCS11_PLUGIN") != plugin:
        raise PolicyError("LOCK-PIN", "SoftHSM2 module or OpenBao PKCS#11 plugin differs from its checksum pin")
    return {"transport": transport, "provider": provider}


def _decoded(value: Any) -> bytes:
    try:
        return base64.b64decode(str(value), validate=True)
    except ValueError as error:
        raise PolicyError("LOCK-RECEIPT", "receipt manifest bytes are not base64") from error


def _pin(provider: dict[str, Any], pin_id: str) -> str:
    rows = [row for row in provider["runtime_pins"] if isinstance(row, dict) and row.get("pin_id") == pin_id]
    ids = sorted(row.get("pin_id") for row in provider["runtime_pins"] if isinstance(row, dict))
    if ids != ["OPENBAO_IMAGE", "OPENBAO_KMS_PKCS11_PLUGIN", "SOFTHSM2_IMAGE", "SOFTHSM2_PKCS11_MODULE"] or len(rows) != 1:
        raise PolicyError("LOCK-PIN", "runtime pins are not exactly the four provider pin classes")
    row = rows[0]
    if set(row) != {"pin_id", "sha256", "state"} or row["state"] != "RESOLVED" or not re.fullmatch(r"[0-9a-f]{64}", str(row["sha256"])):
        raise PolicyError("LOCK-PIN", f"{pin_id} is not one resolved digest")
    return row["sha256"]


def _dockerfile_checksum(root: Path, target: str, dockerfiles: tuple[str, ...]) -> str:
    found = {match for name in dockerfiles for match in re.findall(
        r"([0-9a-f]{64})  " + re.escape(target), (root / name).read_text(encoding="utf-8"))}
    if len(found) != 1:
        raise PolicyError("LOCK-PIN", f"{target} has no single checksum pin")
    return found.pop()
