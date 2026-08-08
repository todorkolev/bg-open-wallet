"""Artefacts and published-schema observations for the IAM fixture lane."""

from __future__ import annotations

import ast
import base64
from copy import deepcopy
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
from typing import Any, Mapping

IAM_ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_ROOT = IAM_ROOT / "fixtures/materialized"
SCRATCH_ROOT = Path.home() / "bgow-scratch/bgow-006-worker-15"


@dataclass(frozen=True)
class Source:
    status: str
    artefact: str | None = None
    field: str | None = None
    owner: str | None = None
    artefact_needed: str | None = None
    parser: str | None = None
    mutation: str | None = None


@dataclass
class ArtifactImage:
    files: dict[str, bytes]
    modes: dict[str, int]

    def clone(self) -> "ArtifactImage":
        return ArtifactImage(deepcopy(self.files), dict(self.modes))


def _load_index() -> dict[str, Source]:
    rows = json.loads((TEMPLATE_ROOT / "observation-index.json").read_text(encoding="utf-8"))
    return {identifier: Source(**row) for identifier, row in rows.items()}


SOURCES = _load_index()


def published_schema_for(identifier: str) -> str | None:
    """Name the external schema that fixes the observed member path."""

    source = source_for(identifier)
    if source.parser == "keycloak_realm_export":
        return "Keycloak RealmRepresentation.roles -> RolesRepresentation.realm -> RoleRepresentation.name"
    if source.parser == "rfc7517_jwks":
        member = "alg (section 4.4)" if identifier == "IAM-12-jose_es256" else "kid (section 4.5)"
        return f"RFC 7517 sections 5/5.1 keys[] and {member}"
    if source.parser == "rfc9052_cose_key":
        return "RFC 9052 sections 7/7.1 COSE_Key map label 3 (alg)"
    return None

_ARTEFACTS = (
    "keycloak-realm.json",
    "spire-entries.json",
    "witness-jwks.json",
    "witness-root.json",
    "privileged-audit.jsonl",
    "fixture-svid.pem",
    "upstream-ca.pem",
)

_BOUNDARY_ARTEFACTS = (
    "keycloak-realm.json", "witness-jwks.json", "witness-root.json",
    "witness-cose-key.cbor",
)
RANGE_BOUNDARY_ARTEFACTS = {
    str(index): _BOUNDARY_ARTEFACTS[(index - 1) % len(_BOUNDARY_ARTEFACTS)]
    for index in range(1, 14)
}


def source_for(identifier: str) -> Source:
    return SOURCES[identifier]


def template_image() -> ArtifactImage:
    files = {name: (TEMPLATE_ROOT / name).read_bytes() for name in _ARTEFACTS}
    files["witness-cose-key.cbor"] = bytes.fromhex(
        (TEMPLATE_ROOT / "witness-cose-key.cbor.hex").read_text(encoding="ascii")
    )
    files["rendered-compose.yaml"] = (IAM_ROOT / "compose.yaml").read_bytes()
    return ArtifactImage(files, {name: 0o644 for name in files})


def write_image(image: ArtifactImage, root: Path) -> None:
    resolved = root.resolve()
    scratch = SCRATCH_ROOT.resolve()
    if not resolved.is_relative_to(scratch):
        raise ValueError(f"fixture artefacts must be written below {scratch}")
    if resolved.exists():
        shutil.rmtree(resolved)
    resolved.mkdir(parents=True)
    for relative, payload in image.files.items():
        target = resolved / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        os.chmod(target, image.modes.get(relative, 0o644))


def remove_materialisation(root: Path) -> None:
    resolved = root.resolve()
    scratch = SCRATCH_ROOT.resolve()
    if not resolved.is_relative_to(scratch) or resolved == scratch:
        raise ValueError(f"fixture cleanup must target a child below {scratch}")
    if resolved.exists():
        shutil.rmtree(resolved)


def _json_object(path: Path) -> Mapping[str, Any]:
    parsed = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(parsed, Mapping):
        raise TypeError(f"{path.name}: top level must be an object")
    return parsed


def _parse_keycloak(path: Path) -> Mapping[str, Any]:
    # Keycloak's own import command performs RealmRepresentation validity in
    # validate_keycloak_with_consumer().  The hot mutation path only decodes
    # JSON and never imposes a project-authored member whitelist.
    return _json_object(path)


def _parse_json_syntax(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _parse_jwks(path: Path) -> Mapping[str, Any]:
    return _json_object(path)


def _parse_tuf(path: Path) -> Mapping[str, Any]:
    return _json_object(path)


def _parse_jsonl_syntax(path: Path) -> tuple[Any, ...]:
    records: list[Any] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        records.append(json.loads(line))
    if not records:
        raise TypeError("JSON-Lines audit log must not be empty")
    return tuple(records)


def _parse_cbor(path: Path) -> Any:
    """Decode the definite-length RFC 8949 subset used by a COSE_Key."""

    payload = path.read_bytes()

    def read(offset: int) -> tuple[Any, int]:
        if offset >= len(payload):
            raise ValueError("truncated CBOR item")
        initial = payload[offset]
        major, additional = initial >> 5, initial & 0x1f
        offset += 1
        if additional < 24:
            argument = additional
        elif additional in (24, 25, 26, 27):
            width = 1 << (additional - 24)
            if offset + width > len(payload):
                raise ValueError("truncated CBOR argument")
            argument = int.from_bytes(payload[offset : offset + width], "big")
            offset += width
        else:
            raise ValueError("indefinite or reserved CBOR length is not canonical here")
        if major == 0:
            return argument, offset
        if major == 1:
            return -1 - argument, offset
        if major == 2:
            end = offset + argument
            if end > len(payload):
                raise ValueError("truncated CBOR byte string")
            return payload[offset:end], end
        if major == 5:
            result: dict[Any, Any] = {}
            for _ in range(argument):
                key, offset = read(offset)
                value, offset = read(offset)
                if key in result:
                    raise ValueError("duplicate CBOR map key")
                result[key] = value
            return result, offset
        raise ValueError(f"unsupported CBOR major type: {major}")

    value, consumed = read(0)
    if consumed != len(payload):
        raise ValueError("trailing CBOR bytes")
    if not isinstance(value, Mapping):
        raise TypeError("COSE_Key must be a CBOR map")
    return value


def _encode_cbor_integer(value: int) -> bytes:
    major, argument = (0, value) if value >= 0 else (1, -1 - value)
    if argument < 24:
        return bytes([(major << 5) | argument])
    if argument < 256:
        return bytes([(major << 5) | 24, argument])
    raise ValueError("fixture CBOR integer is outside the bounded encoder")


def _encode_cbor_bytes(value: bytes) -> bytes:
    if len(value) >= 256:
        raise ValueError("fixture CBOR byte string is outside the bounded encoder")
    prefix = bytes([(2 << 5) | len(value)]) if len(value) < 24 else bytes([(2 << 5) | 24, len(value)])
    return prefix + value


def _encode_cose_key(document: Mapping[int, Any]) -> bytes:
    encoded: list[tuple[bytes, bytes]] = []
    for key, value in document.items():
        encoded_key = _encode_cbor_integer(key)
        if isinstance(value, int):
            encoded_value = _encode_cbor_integer(value)
        elif isinstance(value, bytes):
            encoded_value = _encode_cbor_bytes(value)
        else:
            raise TypeError("fixture COSE_Key values must be integers or bytes")
        encoded.append((encoded_key, encoded_value))
    encoded.sort(key=lambda row: (len(row[0]), row[0]))
    if len(encoded) >= 24:
        raise ValueError("fixture COSE_Key has too many members")
    return bytes([(5 << 5) | len(encoded)]) + b"".join(key + value for key, value in encoded)


def validate_cose_key_canonical(path: Path) -> None:
    document = _parse_cbor(path)
    if _encode_cose_key(document) != path.read_bytes():
        raise ValueError("COSE_Key is not canonically encoded CBOR")


def _b64url(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _jwk_subject_public_key_info(jwk: Mapping[str, Any]) -> bytes:
    if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
        x = _b64url(str(jwk["x"]))
        y = _b64url(str(jwk["y"]))
        if len(x) != 32 or len(y) != 32:
            raise ValueError("P-256 JWK coordinates must each be 32 bytes")
        # RFC 5480 id-ecPublicKey + prime256v1 SubjectPublicKeyInfo DER.
        return bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004") + x + y
    if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
        public = _b64url(str(jwk["x"]))
        if len(public) != 32:
            raise ValueError("Ed25519 JWK public value must be 32 bytes")
        # RFC 8410 Ed25519 SubjectPublicKeyInfo DER.
        return bytes.fromhex("302a300506032b6570032100") + public
    raise ValueError("JWK is not one of the public-key forms observed by this fixture")


_JWK_CRYPTO_CACHE: dict[bytes, bool] = {}
_TUF_CRYPTO_CACHE: dict[bytes, bool] = {}
_COMPOSE_CLI_CACHE: dict[bytes, bool] = {}
_KEYCLOAK_CONSUMER_CACHE: dict[bytes, bool] = {}
_KEYCLOAK_REJECTION_CACHE: dict[bytes, tuple[int, str | None, str | None]] = {}


def validate_jwks_with_openssl(path: Path) -> None:
    """Require every RFC 7517 public key to be accepted by OpenSSL."""

    payload = path.read_bytes()
    if _JWK_CRYPTO_CACHE.get(payload):
        return
    document = _parse_jwks(path)
    keys = document.get("keys")
    if not isinstance(keys, list) or not keys:
        raise TypeError("RFC 7517 JWK Set requires non-empty keys[]")
    observed_public_keys = 0
    for key in keys:
        if not isinstance(key, Mapping):
            raise TypeError("RFC 7517 keys[] entries must be objects")
        if not (
            (key.get("kty") == "EC" and key.get("crv") == "P-256")
            or (key.get("kty") == "OKP" and key.get("crv") == "Ed25519")
        ):
            # RFC 7517 is extensible. JSON parsing remains the validity check
            # for unobserved key forms; this project does not define an
            # allowed-key-type list for the format.
            continue
        der = _jwk_subject_public_key_info(key)
        subprocess.run(
            ["openssl", "pkey", "-pubin", "-inform", "DER", "-check", "-noout"],
            input=der,
            check=True,
            capture_output=True,
        )
        observed_public_keys += 1
    if observed_public_keys == 0:
        raise ValueError("no P-256 or Ed25519 public key was available for the observations")
    _JWK_CRYPTO_CACHE[payload] = True


def validate_tuf_keys_with_openssl(path: Path) -> None:
    """Have OpenSSL parse and check every public key carried by TUF root metadata."""

    payload = path.read_bytes()
    if _TUF_CRYPTO_CACHE.get(payload):
        return
    document = _parse_tuf(path)
    keys = document["signed"]["keys"]
    if not isinstance(keys, Mapping) or not keys:
        raise TypeError("TUF root metadata requires non-empty signed.keys")
    checked_public_keys = 0
    for key in keys.values():
        if not isinstance(key, Mapping):
            raise TypeError("TUF signed.keys entries must be objects")
        if key.get("keytype") != "ed25519":
            # TUF root metadata permits other schemes. They remain accepted
            # by the JSON parser and are outside these observations.
            continue
        public = bytes.fromhex(key["keyval"]["public"])
        # RFC 8410 Ed25519 SubjectPublicKeyInfo DER.
        der = bytes.fromhex("302a300506032b6570032100") + public
        subprocess.run(
            ["openssl", "pkey", "-pubin", "-inform", "DER", "-check", "-noout"],
            input=der,
            check=True,
            capture_output=True,
        )
        checked_public_keys += 1
    if checked_public_keys == 0:
        raise ValueError("no Ed25519 TUF public key was checked by OpenSSL")
    _TUF_CRYPTO_CACHE[payload] = True


def validate_compose_with_cli(path: Path) -> None:
    """Have the Docker Compose consumer parse and normalize the document."""

    payload = path.read_bytes()
    if _COMPOSE_CLI_CACHE.get(payload):
        return
    subprocess.run(
        ["docker", "compose", "-f", str(path), "config", "--quiet"],
        check=True,
        capture_output=True,
        text=True,
    )
    _COMPOSE_CLI_CACHE[payload] = True


def execute_keycloak_consumer(path: Path) -> subprocess.CompletedProcess[str]:
    """Execute the pinned Keycloak importer and return its actual exit status."""

    command = [
        "docker", "run", "--rm", "--network", "none", "--user", "0:0",
        "-v", f"{path.resolve()}:/realm.json:ro",
        "quay.io/keycloak/keycloak:26.6.2",
        "import", "--file", "/realm.json", "--override", "false",
    ]
    return subprocess.run(command, check=False, capture_output=True, text=True)


def validate_keycloak_with_consumer(path: Path) -> None:
    """Import the realm with the exact pinned Keycloak consumer."""

    payload = path.read_bytes()
    if _KEYCLOAK_CONSUMER_CACHE.get(payload):
        return
    command = [
        "docker", "run", "--rm", "--network", "none", "--user", "0:0",
        "-v", f"{path.resolve()}:/realm.json:ro",
        "quay.io/keycloak/keycloak:26.6.2",
        "import", "--file", "/realm.json", "--override", "false",
    ]
    if payload in _KEYCLOAK_REJECTION_CACHE:
        returncode, stdout, stderr = _KEYCLOAK_REJECTION_CACHE[payload]
        raise subprocess.CalledProcessError(returncode, command, stdout, stderr)
    execution = execute_keycloak_consumer(path)
    try:
        execution.check_returncode()
    except subprocess.CalledProcessError as exc:
        _KEYCLOAK_REJECTION_CACHE[payload] = (exc.returncode, exc.stdout, exc.stderr)
        raise
    _KEYCLOAK_CONSUMER_CACHE[payload] = True


def parse_observation(root: Path, identifier: str) -> Any:
    """Parse and return the external format containing one observation."""

    source = source_for(identifier)
    if source.status != "OBSERVED" or not source.artefact or not source.parser:
        raise ValueError(f"{identifier} is deferred")
    path = root / source.artefact
    if source.parser == "keycloak_realm_export":
        return _parse_keycloak(path)
    if source.parser == "rfc7517_jwks":
        return _parse_jwks(path)
    if source.parser == "rfc9052_cose_key":
        return _parse_cbor(path)
    raise ValueError(f"unknown parser: {source.parser}")


def validate_artifact_formats(root: Path, *, run_keycloak_consumer: bool = True) -> None:
    """Parse emitted syntax and invoke available external format consumers."""

    _parse_keycloak(root / "keycloak-realm.json")
    validate_cose_key_canonical(root / "witness-cose-key.cbor")
    if run_keycloak_consumer:
        validate_keycloak_with_consumer(root / "keycloak-realm.json")
    _parse_json_syntax(root / "spire-entries.json")
    validate_jwks_with_openssl(root / "witness-jwks.json")
    validate_tuf_keys_with_openssl(root / "witness-root.json")
    _parse_jsonl_syntax(root / "privileged-audit.jsonl")
    validate_compose_with_cli(root / "rendered-compose.yaml")
    ssl._ssl._test_decode_cert(str(root / "fixture-svid.pem"))
    subprocess.run(
        ["openssl", "x509", "-in", str(root / "upstream-ca.pem"), "-noout"],
        check=True,
        capture_output=True,
        text=True,
    )


def observed_fields(root: Path, range_id: str) -> set[str]:
    fields: set[str] = set()
    for identifier, source in SOURCES.items():
        if not identifier.startswith(f"IAM-{range_id}-") or source.status != "OBSERVED":
            continue
        parse_observation(root, identifier)
        if source.field:
            fields.add(source.field)
    return fields


def _encode(document: Any) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()


def mutate_condition(image: ArtifactImage, identifier: str, _unused: Any = None) -> None:
    """Change only external-format bytes relevant to one named condition."""

    source = source_for(identifier)
    mutation = source.mutation
    assert source.artefact
    if source.parser == "keycloak_realm_export":
        document = json.loads(image.files[source.artefact])
        roles = document["roles"]["realm"]
        if mutation == "maker-spelling":
            next(row for row in roles if row["name"] == "MAKER")["name"] = "maker"
        elif mutation == "checker-spelling":
            next(row for row in roles if row["name"] == "CHECKER")["name"] = "checker"
        elif mutation == "custodian-spelling":
            next(row for row in roles if row["name"] == "KEY_CUSTODIAN")["name"] = "KEY_HOLDER"
        elif mutation == "auditor-spelling":
            next(row for row in roles if row["name"] == "AUDITOR")["name"] = "REVIEW_AUDITOR"
        elif mutation in {"release-role", "review-role", "audit-role"}:
            expected = {
                "release-role": "WITNESS_RELEASE_OPERATOR_ADMIN",
                "review-role": "WITNESS_INDEPENDENT_REVIEW_ADMIN",
                "audit-role": "WITNESS_AUDIT_ADMIN",
            }[mutation]
            next(row for row in roles if row["name"] == expected)["name"] = "WITNESS_OTHER_ADMIN"
        else:
            raise ValueError(mutation)
        image.files[source.artefact] = _encode(document)
        return
    if source.parser == "rfc7517_jwks":
        document = json.loads(image.files[source.artefact])
        keys = document["keys"]
        by_kid = lambda kid: next(row for row in keys if row["kid"] == kid)
        if mutation == "log-project-kid":
            by_kid("transparency-log-signer")["kid"] = "wrong-transparency-key"
        elif mutation == "log-external-kid":
            by_kid("transparency-log-c2sp-note-signer")["kid"] = "wrong-transparency-key"
        elif mutation in {
            "release-project-kid", "release-external-kid",
            "review-project-kid", "review-external-kid",
            "audit-project-kid", "audit-external-kid",
        }:
            expected = {
                "release-project-kid": "witness-release-operator",
                "release-external-kid": "witness-release-operator-c2sp",
                "review-project-kid": "witness-independent-review",
                "review-external-kid": "witness-independent-review-c2sp",
                "audit-project-kid": "witness-audit",
                "audit-external-kid": "witness-audit-c2sp",
            }[mutation]
            by_kid(expected)["kid"] = expected + "-wrong"
        elif mutation == "later-project-algorithm":
            next(row for row in keys if row["kid"] == "witness-audit")["alg"] = "RS256"
        else:
            raise ValueError(mutation)
        image.files[source.artefact] = _encode(document)
        return
    if source.parser == "rfc9052_cose_key":
        document = dict(_parse_cbor_bytes(image.files[source.artefact]))
        document[3] = -8
        image.files[source.artefact] = _encode_cose_key(document)
        return
    raise ValueError(f"unsupported mutation for {identifier}")


def _parse_cbor_bytes(payload: bytes) -> Any:
    """Parse materialised CBOR bytes without inventing a filesystem answer field."""

    probe = SCRATCH_ROOT / "cbor-parser-probe"
    probe.parent.mkdir(parents=True, exist_ok=True)
    probe.write_bytes(payload)
    try:
        return _parse_cbor(probe)
    finally:
        probe.unlink(missing_ok=True)


def identical_byte_cases(control: ArtifactImage, failing: ArtifactImage) -> bool:
    paths = set(control.files) | set(failing.files)
    return all(control.files.get(path) == failing.files.get(path) for path in paths)


def parser_value_source_errors(root: Path) -> tuple[str, ...]:
    """All parsers return decoded format structure, never invented leaf values."""

    errors: list[str] = []
    for identifier, source in SOURCES.items():
        if source.status != "OBSERVED":
            continue
        observed = parse_observation(root, identifier)
        if not isinstance(observed, Mapping):
            errors.append(identifier)
    return tuple(errors)


def _module_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                prefix = "fixture_contract."
                imports.add(prefix + module if module else prefix.rstrip("."))
                imports.update(prefix + alias.name for alias in node.names)
            else:
                imports.add(module)
                imports.update(f"{module}.{alias.name}" for alias in node.names)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "__import__":
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                imports.add(node.args[0].value)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                name = node.args[0].value
                imports.add("fixture_contract" + name if name.startswith(".") else name)
    return imports


def materializer_import_errors(source_text: str | None = None) -> tuple[str, ...]:
    forbidden = {"catalog", "policy", "fixture_contract.catalog", "fixture_contract.policy"}
    if source_text is not None:
        probe = SCRATCH_ROOT / "iam-import-probe.py"
        probe.parent.mkdir(parents=True, exist_ok=True)
        probe.write_text(source_text, encoding="utf-8")
        try:
            imports = _module_imports(probe)
        finally:
            probe.unlink(missing_ok=True)
        return tuple(sorted(name for name in imports if name in forbidden))
    imports = _module_imports(Path(__file__))
    return tuple(sorted(name for name in imports if name in forbidden))
