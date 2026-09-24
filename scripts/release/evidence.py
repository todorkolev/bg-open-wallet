"""Offline dependency, licence, NOTICE and CycloneDX evidence, and the one-way
binding edge table.

Two separable things live here.

**The binding graph.** Edges are derived from the exact generated schemas and
validator field sets that can carry object digests.  Adding a reverse digest
member therefore changes the graph and fails its cycle/terminal check; there
is no separately maintained table that can remain green while a schema gains
an edge.

**The evidence pack.** Acceptance criterion 26 asks that applicable source
has an explicit licence, that SBOM exceptions are justified, and that the
evidence pack identifies the full proposed evaluation target without claiming
certification. That is produced here offline over the locked closure, which is
small and enumerable from committed bytes: six pinned toolchains, one
hash-pinned Python dependency and three npm entries, all of which are local.

The named analysis tools did not run and nothing here pretends otherwise --
see ``NOT-EXECUTABLE-AT-THIS-GATE.md``. Licence facts are taken from bytes the
repository already verifies rather than asserted: the six toolchain licence
files and their SHA-256 digests are read out of
``scripts/build/verify-image-licenses.mjs``, which checks those exact digests
inside the executed image. Anything that cannot be resolved from committed
bytes becomes a recorded exception with a justification and a producing task,
never a guess.
"""

from __future__ import annotations

import json
import io
import plistlib
import struct
import zipfile
import re
from pathlib import Path
from typing import Any

from . import canonical
from .artifact_set import (
    CYCLONEDX_MEDIA_TYPE,
    CYCLONEDX_REQUIRED_TOP_LEVEL,
    CYCLONEDX_SCHEMA_SHA256,
    EXECUTION_OVERLAY,
    PROFILE_ID,
)
from .canonical import CanonicalError
from .archives import zipfile_parser_view

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]

TOOLCHAINS_LOCK = "scripts/build/toolchains.lock.json"
PYTHON_LOCK = "scripts/build/requirements.lock"
NPM_LOCK = "package-lock.json"
IMAGE_LICENCES = "scripts/build/verify-image-licenses.mjs"

# --------------------------------------------------------------------------
# The one-way binding table.
# --------------------------------------------------------------------------

EVIDENCE_SCHEMA_PATHS = {
    "APKSIGNER_VERIFICATION_REPORT": (
        "packages/contracts/generated/evidence/android-apksigner-verification-report-v1.schema.json"
    ),
    "MOBILE_STATIC_ASSESSMENT_REQUEST": (
        "packages/contracts/generated/evidence/mobile-static-assessment-request-v1.schema.json"
    ),
    "MOBILE_STATIC_ASSESSMENT_RESULT": (
        "packages/contracts/generated/evidence/mobile-static-assessment-result-v1.schema.json"
    ),
    "PLATFORM_QUALIFICATION_RESULT_ANDROID": (
        "packages/contracts/generated/evidence/android-qualification-result-v1.schema.json"
    ),
    "PLATFORM_QUALIFICATION_RESULT_IOS": (
        "packages/contracts/generated/evidence/ios-qualification-result-v1.schema.json"
    ),
}
GENERATED_SCHEMA_ROOT = "packages/contracts/generated"

REDACTION_EVIDENCE_FIELDS = (
    "schema_version",
    "profile_id",
    "run_id",
    "artifact_sha256",
    "raw_report_sha256",
    "policy_sha256",
    "applied_rule_ids",
    "removed_value_sha256",
    "outcome",
)

# Semantic producer vocabulary supplements aliases mechanically derived for
# every registered graph node.  It is not the graph authority: a newly
# discovered schema is a node and gains aliases without an edit here.  These
# entries cover contract vocabulary where a field uses a tool name (MobSF) or
# a shorter role noun rather than the registered schema name.
SEMANTIC_NODE_ALIASES = {
    "NATIVE_SIGNATURE_EVIDENCE": {"signature_evidence"},
    "PLATFORM_QUALIFICATION_RESULT": {"qualification_result"},
    "APKSIGNER_VERIFICATION_REPORT": {"apksigner_report"},
    "MOBILE_STATIC_ASSESSMENT_RESULT": {"static_assessment_result", "mobsf_result"},
    "MOBILE_STATIC_ASSESSMENT_REQUEST": {"assessment_request"},
    "MOBILE_STATIC_REDACTION_EVIDENCE": {"redaction_evidence"},
    "RAW_ASSESSMENT_REPORT": {"raw_report", "raw_assessment_report"},
    "TRUSTED_TIME_PROOF": {"trusted_time_proof"},
    "RELEASE_PROVENANCE_DSSE": {"provenance"},
    "RELEASE_SBOM": {"sbom"},
    "RELEASE_ARTIFACT_SET": {"artifact_set"},
}

# The kinds that must never gain an outgoing edge, because they are the leaves
# the criterion calls "raw": a report that could name its own consumer is the
# cycle this table exists to make unrepresentable.
TERMINAL_KINDS = frozenset(
    {"APKSIGNER_VERIFICATION_REPORT", "RAW_ASSESSMENT_REPORT", "TRUSTED_TIME_PROOF"}
)


def _schema_fields(value: Any) -> set[str]:
    fields: set[str] = set()
    if isinstance(value, dict):
        properties = value.get("properties")
        if isinstance(properties, dict):
            fields.update(properties)
        for child in value.values():
            fields.update(_schema_fields(child))
    elif isinstance(value, list):
        for child in value:
            fields.update(_schema_fields(child))
    return fields


def _schema_kind(path: Path) -> str:
    """Return the stable object kind encoded by a generated schema basename."""

    registered = _registered_schema_kind(path)
    if registered is not None:
        return registered
    stem = path.name.removesuffix(".schema.json")
    stem = re.sub(r"-v[0-9]+(?:-[0-9]+)*$", "", stem)
    aliases = {
        "android-qualification-result": "PLATFORM_QUALIFICATION_RESULT_ANDROID",
        "ios-qualification-result": "PLATFORM_QUALIFICATION_RESULT_IOS",
    }
    return aliases.get(stem, stem.replace("-", "_").upper())


def _registered_schema_kind(path: Path) -> str | None:
    by_basename = {
        Path(schema_path).name: kind
        for kind, schema_path in EVIDENCE_SCHEMA_PATHS.items()
    }
    return by_basename.get(path.name)


def _generated_schema_paths(base: Path) -> tuple[Path, ...]:
    root = base / GENERATED_SCHEMA_ROOT
    paths = tuple(sorted(root.rglob("*.schema.json")))
    if not paths:
        raise CanonicalError("binding table: no generated schemas were discovered")
    return paths


def derive_binding_edges(root: Path | None = None) -> tuple[tuple[str, str], ...]:
    """Derive digest edges from generated schemas and validator exact fields."""

    from . import artifact_set, mobile_assessment, release_identity

    base = REPOSITORY_ROOT if root is None else root
    sources: dict[str, set[str]] = {}
    schema_kinds: dict[str, str] = {}
    _add_generated_schema_sources(sources, schema_kinds, base)
    sources["MOBILE_STATIC_REDACTION_EVIDENCE"] = set(REDACTION_EVIDENCE_FIELDS)
    sources["NATIVE_SIGNATURE_EVIDENCE"] = set(artifact_set.NATIVE_EVIDENCE_EXACT_FIELDS)
    sources["RELEASE_ARTIFACT_SET_ROW"] = set(artifact_set.ARTIFACT_ROW_EXACT_FIELDS)
    sources["RELEASE_MANIFEST"] = set(release_identity.MANIFEST_EXACT_FIELDS)
    sources.setdefault("MOBILE_STATIC_ASSESSMENT_RESULT", set()).update(
        mobile_assessment.RESULT_EXACT_FIELDS
    )
    for source in (
        "MOBILE_STATIC_REDACTION_EVIDENCE",
        "NATIVE_SIGNATURE_EVIDENCE",
        "RELEASE_ARTIFACT_SET_ROW",
        "RELEASE_MANIFEST",
        "MOBILE_STATIC_ASSESSMENT_RESULT",
    ):
        schema_kinds[source.lower()] = _normalized_graph_kind(source)
    # First derive the aliases that the current schemas and validator fields
    # already use for each target node.  The second pass then resolves every
    # member through that per-node alias set, so an interposed role noun cannot
    # make an otherwise known target disappear.
    node_aliases: dict[str, set[str]] = {}
    for fields in sources.values():
        for field in fields:
            if not field.endswith(("_sha256", "_digest")):
                continue
            stem = field.removesuffix("_sha256").removesuffix("_digest")
            target = _seed_digest_target(stem, schema_kinds)
            if target is not None:
                node_aliases.setdefault(target, set()).add(stem)
    for kind, schema_path in EVIDENCE_SCHEMA_PATHS.items():
        target = _normalized_graph_kind(kind)
        stem = re.sub(
            r"-v[0-9]+(?:-[0-9]+)*$",
            "",
            Path(schema_path).name.removesuffix(".schema.json"),
        ).replace("-", "_")
        node_aliases.setdefault(target, set()).update({kind.lower(), stem})
    for kind in (
        "MOBILE_STATIC_REDACTION_EVIDENCE",
        "NATIVE_SIGNATURE_EVIDENCE",
        "RELEASE_ARTIFACT_SET_ROW",
        "RELEASE_MANIFEST",
        "MOBILE_STATIC_ASSESSMENT_RESULT",
    ):
        target = _normalized_graph_kind(kind)
        node_aliases.setdefault(target, set()).add(kind.lower())

    edges: set[tuple[str, str]] = set()
    for source, fields in sources.items():
        normalized_source = (
            "PLATFORM_QUALIFICATION_RESULT"
            if source.startswith("PLATFORM_QUALIFICATION_RESULT_")
            else source
        )
        for field in fields:
            if field.endswith(("_sha256", "_digest")):
                normalized_field = field.removesuffix("_sha256").removesuffix("_digest")
                target = _resolve_digest_target(
                    normalized_field,
                    node_aliases,
                    schema_kinds,
                    schema_kind_fallback=field.endswith("_digest"),
                )
                if target is not None:
                    edges.add((normalized_source, target))
    # Structural containment is an edge even though it is not a digest member.
    edges.add(("RELEASE_ARTIFACT_SET", "RELEASE_ARTIFACT_SET_ROW"))
    return tuple(sorted(edges))


def _add_generated_schema_sources(
    sources: dict[str, set[str]], schema_kinds: dict[str, str], base: Path
) -> None:
    """Add every generated schema to the derived binding graph authority."""

    for path in _generated_schema_paths(base):
        source = _schema_kind(path)
        if source in sources:
            raise CanonicalError(
                f"binding table: generated schema kind {source} is not unique"
            )
        schema = json.loads(path.read_text(encoding="utf-8"))
        sources[source] = _schema_fields(schema)
        schema_kinds[source.lower()] = _normalized_graph_kind(source)


def _normalized_graph_kind(kind: str) -> str:
    return (
        "PLATFORM_QUALIFICATION_RESULT"
        if kind.startswith("PLATFORM_QUALIFICATION_RESULT_")
        else kind
    )


def _seed_digest_target(stem: str, schema_kinds: dict[str, str]) -> str | None:
    exact = schema_kinds.get(stem)
    if exact is not None:
        return exact
    matches = {
        target
        for target, aliases in SEMANTIC_NODE_ALIASES.items()
        for alias in aliases
        if f"_{alias}_" in f"_{stem}_"
    }
    if len(matches) > 1:
        raise CanonicalError(
            f"binding table: digest member {stem!r} has ambiguous seed targets "
            f"{sorted(matches)}"
        )
    return next(iter(matches)) if matches else None


def _resolve_digest_target(
    member_stem: str,
    node_aliases: dict[str, set[str]],
    schema_kinds: dict[str, str],
    *,
    schema_kind_fallback: bool = False,
) -> str | None:
    """Resolve a digest member through aliases derived for every graph node.

    Matching token sequences, rather than one exact field spelling, means
    ``release_manifest_lock_digest`` and future interposed role nouns still
    resolve to ``RELEASE_MANIFEST`` and cannot hide a reverse edge.
    """

    padded = f"_{member_stem}_"
    matches: list[tuple[int, str]] = []
    for target, aliases in node_aliases.items():
        for alias in aliases:
            if f"_{alias}_" in padded:
                matches.append((len(alias), target))
    # ``node_aliases`` contains spellings observed in existing digest members.
    # It is deliberately not the node authority: a generated schema may have
    # no incoming edge yet.  Fall back to every discovered schema kind so an
    # interposed role noun (``_lock_``, ``_jws_`` or ``_payload_``) cannot hide
    # a newly introduced edge to one of those nodes.
    if schema_kind_fallback:
        for alias, target in schema_kinds.items():
            if f"_{alias}_" in padded:
                matches.append((len(alias), target))
    for target, aliases in SEMANTIC_NODE_ALIASES.items():
        for alias in aliases:
            if f"_{alias}_" in padded:
                matches.append((len(alias), target))
    if not matches:
        return None
    longest = max(length for length, _target in matches)
    targets = {target for length, target in matches if length == longest}
    if len(targets) != 1:
        raise CanonicalError(
            f"binding table: digest member {member_stem!r} has ambiguous targets "
            f"{sorted(targets)}"
        )
    return next(iter(targets))


def check_binding_edges(root: Path | None = None) -> tuple[tuple[str, str], ...]:
    """Assert the derived graph is a DAG and terminal schemas stay terminal."""

    edges = derive_binding_edges(root)
    _reject_binding_graph_cycles(edges)
    return edges


def _reject_binding_graph_cycles(edges: tuple[tuple[str, str], ...]) -> None:
    outgoing: dict[str, set[str]] = {}
    for source, target in edges:
        if source == target:
            raise CanonicalError(f"binding table: {source} names itself")
        outgoing.setdefault(source, set()).add(target)
    _reject_terminal_binding_sources(outgoing)

    state: dict[str, int] = {}

    def visit(node: str, trail: tuple[str, ...]) -> None:
        if state.get(node) == 2:
            return
        if state.get(node) == 1:
            raise CanonicalError(f"binding table: cycle through {' -> '.join((*trail, node))}")
        state[node] = 1
        for child in sorted(outgoing.get(node, ())):
            visit(child, (*trail, node))
        state[node] = 2

    for source in sorted(outgoing):
        visit(source, ())


def _reject_terminal_binding_sources(outgoing: dict[str, set[str]]) -> None:
    for kind in TERMINAL_KINDS:
        if outgoing.get(kind):
            raise CanonicalError(
                f"binding table: terminal kind {kind} gained an outgoing edge"
            )


BINDING_EDGES = check_binding_edges()


def validate_generated_evidence(
    kind: str,
    raw: bytes,
    *,
    root: Path | None = None,
    accepted_input_lock_bytes: bytes | None = None,
    exported_ipa_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Admit canonical object bytes against their generated schema.

    The edge graph and semantic admission use the same schema-path registry.
    Merely extracting property names is therefore never enough to accept an
    Android or iOS qualification result.
    """

    path = EVIDENCE_SCHEMA_PATHS.get(kind)
    if path is None:
        raise CanonicalError(f"generated evidence: no registered schema for {kind!r}")
    base = _root(root)
    schema = canonical.require_object(
        canonical.parse_strict((base / path).read_bytes(), f"{kind} schema"),
        f"{kind} schema",
    )
    value = canonical.require_object(
        canonical.load_canonical(raw, kind), kind
    )
    from . import supply_chain

    _validate_generated_evidence_schema(value, schema, kind)
    if kind == "PLATFORM_QUALIFICATION_RESULT_ANDROID":
        _validate_android_qualification_semantics(value)
    elif kind == "PLATFORM_QUALIFICATION_RESULT_IOS":
        if accepted_input_lock_bytes is None or exported_ipa_bytes is None:
            raise CanonicalError(
                "iOS qualification semantic admission requires the exact accepted "
                "input-lock and exported-IPA bytes"
            )
        _validate_ios_qualification_semantics(
            value,
            accepted_input_lock_bytes=accepted_input_lock_bytes,
            exported_ipa_bytes=exported_ipa_bytes,
        )
    return value


def _validate_generated_evidence_schema(
    value: Any, schema: dict[str, Any], kind: str
) -> None:
    from . import supply_chain

    supply_chain._validate_json_schema(  # type: ignore[attr-defined]
        value, schema, schema, kind
    )


def admit_generated_evidence_edges(
    kind: str,
    raw: bytes,
    *,
    root: Path | None = None,
    accepted_input_lock_bytes: bytes | None = None,
    exported_ipa_bytes: bytes | None = None,
) -> tuple[dict[str, Any], tuple[tuple[str, str], ...]]:
    """Validate exact object bytes before exposing their derived digest edges."""

    value = validate_generated_evidence(
        kind,
        raw,
        root=root,
        accepted_input_lock_bytes=accepted_input_lock_bytes,
        exported_ipa_bytes=exported_ipa_bytes,
    )
    source = (
        "PLATFORM_QUALIFICATION_RESULT"
        if kind.startswith("PLATFORM_QUALIFICATION_RESULT_")
        else kind
    )
    edges = tuple(
        edge for edge in check_binding_edges(root) if edge[0] == source
    )
    return value, edges


def _validate_android_qualification_semantics(obj: dict[str, Any]) -> None:
    """Enforce the generated schema's ordered run-bound Android identities."""

    from . import artifact_set

    rows = obj["artifacts"]
    expected_ids = ("android-verifier-apk", "android-wallet-apk")
    if [row["artifact_id"] for row in rows] != list(expected_ids):
        raise CanonicalError(
            "Android qualification artifacts must be verifier then wallet exactly"
        )
    for row, role in zip(rows, ("verifier", "wallet"), strict=True):
        canonical.require_const(
            row["application_id"],
            artifact_set.android_application_id(obj["run_id"], role),
            f"Android qualification {row['artifact_id']} run-bound application_id",
        )
        artifact_set.require_release_version(
            row["version_name"],
            f"Android qualification {row['artifact_id']}.version_name",
        )
        version_code = row["version_code"]
        if (
            not isinstance(version_code, int)
            or isinstance(version_code, bool)
            or not 1 <= version_code <= 2100000000
        ):
            raise CanonicalError(
                f"Android qualification {row['artifact_id']}.version_code is invalid"
            )
    canonical.require_const(
        rows[1]["version_name"],
        rows[0]["version_name"],
        "Android qualification release version equality",
    )
    canonical.require_const(
        rows[1]["version_code"],
        rows[0]["version_code"],
        "Android qualification build identity equality",
    )


def _validate_ios_qualification_semantics(
    obj: dict[str, Any],
    *,
    accepted_input_lock_bytes: bytes,
    exported_ipa_bytes: bytes,
) -> None:
    """Bind the complete signed code-object set to lock rows and IPA octets."""

    from . import archives, artifact_set

    lock = canonical.require_object(
        canonical.load_canonical(
            accepted_input_lock_bytes, "accepted iOS qualification input lock"
        ),
        "accepted iOS qualification input lock",
    )
    for field, expected in (
        ("run_id", obj["run_id"]),
        ("release_run_context_lock_sha256", obj["release_run_context_lock_sha256"]),
        ("qualified_device_id_sha256", obj["qualified_device_id_sha256"]),
    ):
        canonical.require_const(
            lock.get(field), expected, f"accepted iOS input lock.{field}"
        )
    canonical.require_const(
        obj["input_lock_sha256"],
        canonical.sha256_hex(accepted_input_lock_bytes),
        "iOS qualification input_lock_sha256 from exact bytes",
    )
    canonical.require_const(
        obj["exported_ipa_sha256"],
        canonical.sha256_hex(exported_ipa_bytes),
        "iOS qualification exported_ipa_sha256 from exact bytes",
    )
    archives.validate_ipa_archive(exported_ipa_bytes)
    derived = _derive_ipa_code_objects(exported_ipa_bytes)
    lock_rows = lock.get("expected_code_objects")
    if not isinstance(lock_rows, list):
        raise CanonicalError(
            "accepted iOS input lock.expected_code_objects: expected an array"
        )
    expected_paths = [row.get("relative_path") for row in lock_rows]
    if expected_paths != sorted(set(expected_paths)) or set(derived) != set(
        expected_paths
    ):
        raise CanonicalError(
            "iOS qualification code-object set does not equal the byte-derived IPA set"
        )
    main = next(
        (row for row in lock_rows if row.get("relative_path") == "Payload/BGOpenWallet.app"),
        None,
    )
    if main is None:
        raise CanonicalError("iOS qualification main app code object is absent")
    canonical.require_const(
        main.get("bundle_id"),
        artifact_set.ios_bundle_identifier(obj["run_id"]),
        "iOS qualification main app run-bound bundle_id",
    )
    result_rows = obj["code_objects"]
    result_paths = [row["relative_path"] for row in result_rows]
    if result_paths != expected_paths:
        raise CanonicalError(
            "iOS qualification code_objects do not equal the ordered input-lock set"
        )
    lock_by_path = {row["relative_path"]: row for row in lock_rows}
    for row in result_rows:
        path = row["relative_path"]
        computed = derived[path]
        for field in (
            "code_directory_sha256",
            "code_signature_superblob_sha256",
            "effective_entitlements_sha256",
        ):
            canonical.require_const(
                row[field], computed[field], f"iOS qualification {path}.{field}"
            )
        canonical.require_const(
            row["effective_entitlements_sha256"],
            lock_by_path[path]["expected_entitlements_sha256"],
            f"iOS qualification {path} locked entitlements",
        )
        canonical.require_const(
            computed["bundle_id"],
            lock_by_path[path]["bundle_id"],
            f"iOS qualification {path} locked bundle_id",
        )
        canonical.require_const(
            row["leaf_certificate_der_sha256"],
            lock["leaf_certificate_der_sha256"],
            f"iOS qualification {path} locked leaf certificate",
        )


def _derive_ipa_code_objects(raw: bytes) -> dict[str, dict[str, str]]:
    """Walk exact IPA ZIP bytes and hash each embedded Mach-O signature object."""

    with zipfile.ZipFile(
        io.BytesIO(zipfile_parser_view(raw, "iOS qualification IPA")), "r"
    ) as archive:
        names = set(archive.namelist())
        bundles: dict[str, tuple[str, str]] = {}
        for name in sorted(names):
            if not name.endswith("/Info.plist"):
                continue
            root = name[: -len("/Info.plist")]
            if not root.endswith((".app", ".appex", ".framework")):
                continue
            try:
                info = plistlib.loads(archive.read(name))
            except (plistlib.InvalidFileException, ValueError) as error:
                raise CanonicalError(f"iOS code object {root}: invalid Info.plist") from error
            executable = info.get("CFBundleExecutable")
            bundle_id = info.get("CFBundleIdentifier")
            if not isinstance(executable, str) or not executable:
                raise CanonicalError(
                    f"iOS code object {root}: CFBundleExecutable is required"
                )
            if not isinstance(bundle_id, str) or not bundle_id:
                raise CanonicalError(
                    f"iOS code object {root}: CFBundleIdentifier is required"
                )
            bundles[root] = (root + "/" + executable, bundle_id)
        result: dict[str, dict[str, str]] = {}
        claimed_executables = {row[0] for row in bundles.values()}
        for root, (executable, bundle_id) in bundles.items():
            if executable not in names:
                raise CanonicalError(
                    f"iOS code object {root}: declared executable is absent"
                )
            result[root] = _macho_signature_digests(archive.read(executable), root)
            result[root]["bundle_id"] = bundle_id
        for name in sorted(names - claimed_executables):
            if name.endswith("/") or any(
                name == root + "/Info.plist" for root in bundles
            ):
                continue
            data = archive.read(name)
            if _is_thin_macho(data):
                result[name] = _macho_signature_digests(data, name)
                result[name]["bundle_id"] = ""
        if not result:
            raise CanonicalError("iOS qualification IPA contains no signed code object")
        return result


def _is_thin_macho(raw: bytes) -> bool:
    return raw[:4] in {
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
    }


def _macho_signature_digests(raw: bytes, path: str) -> dict[str, str]:
    if not _is_thin_macho(raw):
        raise CanonicalError(f"iOS code object {path}: executable is not a thin Mach-O")
    little = raw[:4] in {b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"}
    endian = "<" if little else ">"
    is_64 = raw[:4] in {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"}
    header_size = 32 if is_64 else 28
    try:
        ncmds = struct.unpack_from(endian + "I", raw, 16)[0]
    except struct.error as error:
        raise CanonicalError(f"iOS code object {path}: truncated Mach-O header") from error
    offset = header_size
    signature: bytes | None = None
    for _ in range(ncmds):
        try:
            command, size = struct.unpack_from(endian + "II", raw, offset)
        except struct.error as error:
            raise CanonicalError(f"iOS code object {path}: truncated load command") from error
        if size < 8 or offset + size > len(raw):
            raise CanonicalError(f"iOS code object {path}: invalid load-command extent")
        if command == 0x1D:
            if size < 16 or signature is not None:
                raise CanonicalError(
                    f"iOS code object {path}: invalid LC_CODE_SIGNATURE cardinality"
                )
            data_offset, data_size = struct.unpack_from(
                endian + "II", raw, offset + 8
            )
            if data_size < 20 or data_offset + data_size > len(raw):
                raise CanonicalError(
                    f"iOS code object {path}: invalid code-signature extent"
                )
            signature = raw[data_offset : data_offset + data_size]
        offset += size
    if signature is None:
        raise CanonicalError(f"iOS code object {path}: LC_CODE_SIGNATURE is absent")
    try:
        magic, length, count = struct.unpack_from(">III", signature, 0)
    except struct.error as error:
        raise CanonicalError(f"iOS code object {path}: truncated signature superblob") from error
    if magic != 0xFADE0CC0 or length != len(signature) or count < 1:
        raise CanonicalError(f"iOS code object {path}: invalid signature superblob")
    blobs: dict[int, bytes] = {}
    for index in range(count):
        kind, blob_offset = struct.unpack_from(">II", signature, 12 + index * 8)
        blob_magic, blob_length = struct.unpack_from(">II", signature, blob_offset)
        if blob_length < 8 or blob_offset + blob_length > len(signature):
            raise CanonicalError(f"iOS code object {path}: invalid signature blob")
        blobs[kind] = signature[blob_offset : blob_offset + blob_length]
    code_directory = blobs.get(0)
    entitlements = blobs.get(5)
    if code_directory is None or entitlements is None:
        raise CanonicalError(
            f"iOS code object {path}: CodeDirectory and entitlements are required"
        )
    if struct.unpack_from(">I", code_directory, 0)[0] != 0xFADE0C02:
        raise CanonicalError(f"iOS code object {path}: invalid CodeDirectory magic")
    if struct.unpack_from(">I", entitlements, 0)[0] != 0xFADE7171:
        raise CanonicalError(f"iOS code object {path}: invalid entitlements magic")
    try:
        projected = plistlib.loads(entitlements[8:])
    except (plistlib.InvalidFileException, ValueError) as error:
        raise CanonicalError(f"iOS code object {path}: invalid entitlements plist") from error
    entitlement_digest = canonical.sha256_hex(
        canonical.canonicalize(
            {
                "domain": "BGOW_APPLE_EFFECTIVE_ENTITLEMENTS_V1",
                "relative_path": path,
                "entitlements": projected,
            }
        )
    )
    return {
        "code_directory_sha256": canonical.sha256_hex(code_directory),
        "code_signature_superblob_sha256": canonical.sha256_hex(signature),
        "effective_entitlements_sha256": entitlement_digest,
    }


def validate_redaction_evidence(raw: bytes) -> dict[str, Any]:
    """Validate the acyclic report-to-redaction evidence object."""

    obj = canonical.require_exact_fields(
        canonical.load_canonical(raw, "redaction evidence"),
        REDACTION_EVIDENCE_FIELDS,
        "redaction evidence",
    )
    canonical.require_const(obj["schema_version"], 1, "redaction evidence.schema_version")
    canonical.require_const(obj["profile_id"], PROFILE_ID, "redaction evidence.profile_id")
    canonical.require_run_id(obj["run_id"], "redaction evidence.run_id")
    for name in ("artifact_sha256", "raw_report_sha256", "policy_sha256"):
        canonical.require_bare_digest(obj[name], f"redaction evidence.{name}")
    for name in ("applied_rule_ids", "removed_value_sha256"):
        values = obj[name]
        if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
            raise CanonicalError(f"redaction evidence.{name}: expected an array of strings")
        canonical.require_ascending_unique(values, f"redaction evidence.{name}")
    for digest in obj["removed_value_sha256"]:
        canonical.require_bare_digest(digest, "redaction evidence.removed_value_sha256")
    canonical.require_const(obj["outcome"], "PASS", "redaction evidence.outcome")
    return obj


# --------------------------------------------------------------------------
# The locked closure and its licence evidence.
# --------------------------------------------------------------------------

EVALUATION_TARGET = {
    "target_id": "BGOW_SYNTHETIC_E2E_V1_RELEASE_TOOLING_TOE_PROPOSAL",
    "description": (
        "Proposed evaluation target for the SYNTHETIC_E2E_V1 release surface: the "
        "reproducible build foundation and its locked dependency closure, the release "
        "artifact set and its per-row SBOM, provenance and signature evidence, the "
        "release manifest chain with its trust capsule and transparency bundles, and "
        "the content-addressed release closure."
    ),
    "boundary_excludes": (
        "physical devices, external transparency logs and witnesses, Apple and Google "
        "distribution channels, and every production actor, root and endpoint"
    ),
    "claim": "SYNTHETIC TEST / NOT CERTIFIED",
}

# Every claim below is either read from committed bytes or recorded as an
# exception. A licence identifier that could not be resolved offline is NOT
# guessed: guessing one would be the exact substitution this task refuses.
EXCEPTION_JUSTIFICATIONS = {
    "PyYAML": (
        "PyYAML 6.0.3 is pinned by SHA-256 in scripts/build/requirements.lock, but its "
        "licence text is a wheel member rather than a committed repository byte and no "
        "offline resolver exists at this gate, so the licence identifier is recorded as "
        "unresolved rather than asserted."
    ),
    "<workspace-root>": (
        "This private first-party npm package is the repository build foundation, "
        "is not a distributed application artefact, and is not incorporated into "
        "any release artifact-set row. Its UNLICENSED disposition is therefore a "
        "bounded internal-build-tool exception, not an open-source or redistribution claim."
    ),
    "build-logic/node-foundation": (
        "This private first-party local package contains only repository build and "
        "verification logic, is not a distributed application artefact, and is not "
        "incorporated into any release artifact-set row. Its UNLICENSED disposition "
        "is a bounded internal-build-tool exception, not a distribution permission."
    ),
    "node_modules/@bg-open-wallet/build-foundation": (
        "This closure row is only the local workspace link to the private "
        "build-logic/node-foundation package; it introduces no additional bytes and "
        "is never a distributed application artefact. It carries the same bounded "
        "internal-build-tool exception as its link target."
    ),
    "apps/ios-wallet": (
        "This private first-party local package is the iOS web-rendering workspace "
        "registration in the repository build, carries no runtime dependency, is "
        "not a distributed application artefact, and is not incorporated into any "
        "release artifact-set row. Its UNLICENSED disposition is a bounded "
        "internal-build-tool exception, not a distribution permission."
    ),
    "apps/operator-portal": (
        "This private first-party local package is the operator-portal frontend "
        "workspace registration in the repository build, carries no runtime "
        "dependency, is not a distributed application artefact, and is not "
        "incorporated into any release artifact-set row. Its UNLICENSED disposition "
        "is a bounded internal-build-tool exception, not a distribution permission."
    ),
    "packages/testkit": (
        "This private first-party local package is the PKG-TESTKIT mailbox-viewer "
        "workspace registration in the repository build, carries no runtime "
        "dependency, is not a distributed application artefact, and is not "
        "incorporated into any release artifact-set row. Its UNLICENSED disposition "
        "is a bounded internal-build-tool exception, not a distribution permission."
    ),
    "node_modules/@bg-open-wallet/ios-wallet": (
        "This closure row is only the local workspace link to the private "
        "apps/ios-wallet package; it introduces no additional bytes and is never a "
        "distributed application artefact. It carries the same bounded "
        "internal-build-tool exception as its link target."
    ),
    "node_modules/@bg-open-wallet/operator-portal": (
        "This closure row is only the local workspace link to the private "
        "apps/operator-portal package; it introduces no additional bytes and is "
        "never a distributed application artefact. It carries the same bounded "
        "internal-build-tool exception as its link target."
    ),
    "node_modules/@bg-open-wallet/testkit": (
        "This closure row is only the local workspace link to the private "
        "packages/testkit package; it introduces no additional bytes and is never a "
        "distributed application artefact. It carries the same bounded "
        "internal-build-tool exception as its link target."
    ),
}
EXCEPTION_PRODUCING_TASK = "BGOW-001.44"
# Which task each exception row actually came from. Every row recorded before
# BGOW-001.130 keeps its historical binding to EXCEPTION_PRODUCING_TASK; the six
# rows the operator-portal frontend, mailbox viewer and iOS web rendering
# workspace registrations add are attributed to the task that introduced them,
# because naming an earlier task would misstate which change produced them.
WORKSPACE_EXCEPTION_PRODUCING_TASK = "BGOW-001.130"
EXCEPTION_PRODUCING_TASKS = {
    component_id: WORKSPACE_EXCEPTION_PRODUCING_TASK
    for component_id in (
        "apps/ios-wallet",
        "apps/operator-portal",
        "packages/testkit",
        "node_modules/@bg-open-wallet/ios-wallet",
        "node_modules/@bg-open-wallet/operator-portal",
        "node_modules/@bg-open-wallet/testkit",
    )
}
FIRST_PARTY_NPM_EXCEPTIONS = frozenset(
    {
        "<workspace-root>",
        "build-logic/node-foundation",
        "node_modules/@bg-open-wallet/build-foundation",
        # BGOW-001.130 registers three more private first-party workspaces and
        # their workspace links. Each is a build-time registration with no
        # runtime dependency and no release artifact-set row.
        "apps/ios-wallet",
        "apps/operator-portal",
        "packages/testkit",
        "node_modules/@bg-open-wallet/ios-wallet",
        "node_modules/@bg-open-wallet/operator-portal",
        "node_modules/@bg-open-wallet/testkit",
    }
)

_LICENCE_ROW = re.compile(
    r'\["(?P<tool>[A-Z_]+)",\s*\{\s*version:\s*"(?P<version>[^"]+)",\s*'
    r'path:\s*"(?P<path>[^"]+)",\s*sha256:\s*"(?P<sha256>[0-9a-f]{64})"\s*\}\]'
)
_ASSEMBLY_EXCEPTION = re.compile(
    r'digest\("(?P<path>/opt/java/openjdk/legal/java\.base/ASSEMBLY_EXCEPTION)"\)'
    r'\s*\n\s*!==\s*"(?P<sha256>[0-9a-f]{64})"'
)


def _root(root: Path | None) -> Path:
    return REPOSITORY_ROOT if root is None else root


def image_licence_evidence(root: Path | None = None) -> dict[str, dict[str, Any]]:
    """Return all explicit toolchain licence rows from the verified lock."""

    base = _root(root)
    lock = json.loads((base / TOOLCHAINS_LOCK).read_text(encoding="utf-8"))
    rows: dict[str, dict[str, Any]] = {}
    for tool in lock["toolchains"]:
        licence = tool.get("licence")
        if not isinstance(licence, dict) or not licence.get("materials"):
            raise CanonicalError(
                f"locked toolchain {tool.get('tool_id')} has no explicit licence materials"
            )
        rows[tool["tool_id"]] = {
            "version": tool["version"],
            "expression": licence["expression"],
            "materials": licence["materials"],
            "verifier": licence["verifier"],
        }
    if len(rows) != 14:
        raise CanonicalError(f"expected fourteen verified toolchain licence rows, got {len(rows)}")
    return rows


def locked_closure(root: Path | None = None) -> list[dict[str, Any]]:
    """Enumerate the complete locked dependency closure from committed bytes."""

    base = _root(root)
    components: list[dict[str, Any]] = []

    toolchains = json.loads((base / TOOLCHAINS_LOCK).read_text(encoding="utf-8"))
    licences = image_licence_evidence(root)
    for row in toolchains["toolchains"]:
        tool = row["tool_id"]
        evidence = licences.get(tool)
        if evidence is None:
            raise CanonicalError(f"locked toolchain {tool} has no verified licence row")
        if evidence["version"] != row["version"]:
            raise CanonicalError(
                f"locked toolchain {tool} version {row['version']} disagrees with its licence row"
            )
        components.append(
            {
                "component_id": tool,
                "ecosystem": "CONTAINER_TOOLCHAIN",
                "version": row["version"],
                "pin": "sha256:" + row["artifact_sha256"],
                "licence_disposition": "EXPLICIT_VERIFIED_LICENCE_BYTES",
                "licence_evidence_path": evidence["materials"][0]["path"],
                "licence_evidence_sha256": evidence["materials"][0]["sha256"],
                "licence_material": evidence["materials"],
                "declared_licence": evidence["expression"],
                "exception": False,
            }
        )

    adoption = toolchains["android_foundation"]["adoption"]
    sources = {row["id"]: row for row in adoption["sources"]}
    for row in adoption["coordinates"]:
        source_material = [
            {
                "path": f"android-adoption:licenses/{source_id}/{sources[source_id]['license_path']}",
                "sha256": sources[source_id]["license_sha256"],
            }
            for source_id in row["source_ids"]
        ]
        pom_name = row["pom_url"].rsplit("/", 1)[1]
        components.append(
            {
                "component_id": row["coordinate"],
                "ecosystem": "GRADLE_ANDROID_ADOPTION",
                "version": row["coordinate"].rsplit(":", 1)[1],
                "pin": "sha256:" + row["pom_sha256"],
                "licence_disposition": "EXPLICIT_VERIFIED_LICENCE_BYTES",
                "licence_evidence_path": source_material[0]["path"],
                "licence_evidence_sha256": source_material[0]["sha256"],
                "licence_material": [
                    {
                        "path": f"android-adoption:poms/{pom_name}",
                        "sha256": row["pom_sha256"],
                    },
                    *source_material,
                ],
                "declared_licence": row["license_expression"],
                "sbom_ref": row["sbom_ref"],
                "source_ids": row["source_ids"],
                "exception": False,
            }
        )

    for name, pin in _python_requirements(base):
        components.append(
            {
                "component_id": name,
                "ecosystem": "PYTHON",
                "version": pin["version"],
                "pin": pin["hash"],
                "licence_disposition": "UNRESOLVED_OFFLINE_RECORDED_EXCEPTION",
                "licence_evidence_path": PYTHON_LOCK,
                "licence_evidence_sha256": canonical.sha256_hex(
                    (base / PYTHON_LOCK).read_bytes()
                ),
                "exception": True,
            }
        )

    for entry in _npm_entries(base):
        components.append(entry)

    components.sort(key=lambda row: (row["ecosystem"], row["component_id"]))
    return components


def _python_requirements(base: Path) -> list[tuple[str, dict[str, str]]]:
    text = (base / PYTHON_LOCK).read_text(encoding="utf-8")
    rows: list[tuple[str, dict[str, str]]] = []
    for match in re.finditer(
        r"(?m)^(?P<name>[A-Za-z0-9._-]+)==(?P<version>[^\s\\]+)\s*\\\s*\n\s*--hash=(?P<hash>sha256:[0-9a-f]{64})",
        text,
    ):
        rows.append((match.group("name"), {"version": match.group("version"), "hash": match.group("hash")}))
    if not rows:
        raise CanonicalError("the hashed Python lock produced no pinned requirement")
    return rows


def _npm_entries(base: Path) -> list[dict[str, Any]]:
    lock = json.loads((base / NPM_LOCK).read_text(encoding="utf-8"))
    packages = lock["packages"]
    rows: list[dict[str, Any]] = []
    for path, entry in packages.items():
        resolved = entry.get("resolved")
        linked = bool(entry.get("link"))
        remote = bool(resolved) and not linked and str(resolved).startswith("http")
        if remote:
            # A remote npm dependency would leave the locked closure this task
            # is allowed to reason about offline. Fail rather than describe it.
            raise CanonicalError(f"npm entry {path!r} resolves to a remote registry artifact")
        declared_licence = entry.get("license")
        disposition = "EXPLICIT_DECLARED_LICENCE"
        if linked:
            target = packages.get(str(resolved))
            if not isinstance(target, dict) or not target.get("license"):
                raise CanonicalError(
                    f"linked npm entry {path!r} has no declared licence at {resolved!r}"
                )
            declared_licence = target["license"]
            disposition = "EXPLICIT_LINK_TARGET_DECLARED_LICENCE"
        is_unlicensed = declared_licence == "UNLICENSED"
        if is_unlicensed:
            disposition = "UNLICENSED_FIRST_PARTY_RECORDED_EXCEPTION"
        rows.append(
            {
                "component_id": path or "<workspace-root>",
                "ecosystem": "NPM",
                "version": entry.get("version") or "LINKED_LOCAL_WORKSPACE",
                "pin": "LOCAL_PATH:" + str(resolved) if resolved else "LOCAL_WORKSPACE",
                "licence_disposition": disposition,
                "licence_evidence_path": NPM_LOCK,
                "licence_evidence_sha256": canonical.sha256_hex((base / NPM_LOCK).read_bytes()),
                "declared_licence": declared_licence,
                "exception": is_unlicensed,
            }
        )
    return rows


def _require_complete_licence_evidence(components: list[dict[str, Any]]) -> None:
    """Reject a closure row that has neither real licence evidence nor exception."""

    for row in components:
        component = row["component_id"]
        disposition = row.get("licence_disposition")
        if not isinstance(disposition, str) or not disposition:
            raise CanonicalError(f"closure component {component} has no licence disposition")
        canonical.require_bare_digest(
            row.get("licence_evidence_sha256"), f"{component} licence evidence"
        )
        if row.get("declared_licence") == "UNLICENSED" and not row.get("exception"):
            raise CanonicalError(
                f"closure component {component} treats UNLICENSED as an explicit licence"
            )


def _require_exception_justification(component: str, justification: Any) -> None:
    if not isinstance(justification, str) or not justification.strip():
        raise CanonicalError(
            f"closure component {component} has no exception justification"
        )
    if component not in FIRST_PARTY_NPM_EXCEPTIONS:
        return
    normalized = justification.lower()
    if "build" not in normalized or not re.search(
        r"(?:not|never) (?:a )?distributed application artefact", normalized
    ):
        raise CanonicalError(
            f"closure component {component} exception must justify its bounded "
            "internal-build and non-distribution scope; recording absent licence "
            "text is insufficient"
        )


def _reject_certification_claims(target: dict[str, Any]) -> None:
    canonical.require_const(
        target.get("claim"), "SYNTHETIC TEST / NOT CERTIFIED", "evaluation target.claim"
    )
    rendered = json.dumps(target).lower()
    for forbidden in (
        "is certified",
        "certification achieved",
        "production ready",
        "compliant with",
    ):
        if forbidden in rendered:
            raise CanonicalError(
                f"evaluation target contains prohibited certification claim {forbidden!r}"
            )


def build_evidence_pack(root: Path | None = None) -> dict[str, Any]:
    """Produce the offline dependency, licence, NOTICE and exception evidence."""

    components = locked_closure(root)
    _require_complete_licence_evidence(components)
    _reject_certification_claims(EVALUATION_TARGET)
    exceptions = []
    for row in components:
        if not row["exception"]:
            continue
        justification = EXCEPTION_JUSTIFICATIONS.get(row["component_id"])
        if not justification:
            raise CanonicalError(
                f"closure component {row['component_id']} is an exception with no recorded justification"
            )
        _require_exception_justification(row["component_id"], justification)
        exceptions.append(
            {
                "component_id": row["component_id"],
                "ecosystem": row["ecosystem"],
                "justification": justification,
                "producing_task": EXCEPTION_PRODUCING_TASKS.get(
                    row["component_id"], EXCEPTION_PRODUCING_TASK
                ),
            }
        )
    return {
        "schema_version": 1,
        "profile_id": PROFILE_ID,
        "execution_overlay": EXECUTION_OVERLAY,
        "analysis_tools_executed": [],
        "analysis_tool_substitution": (
            "ORT, ScanCode, OSV and Trivy did not run; none is a locked executable input "
            "to the current build image. MobSF is exactly pinned, so a pending product-family "
            "label is not treated as preventing a local pin. This pack is an offline "
            "substitute over the locked closure and produces no vulnerability finding."
        ),
        "evaluation_target": EVALUATION_TARGET,
        "components": components,
        "exceptions": exceptions,
        "notice": build_notice(components),
    }


def build_notice(components: list[dict[str, Any]]) -> str:
    """Render the NOTICE text over the closure, naming its unresolved rows."""

    lines = [
        "NOTICE for the SYNTHETIC_E2E_V1 locked dependency closure.",
        "SYNTHETIC TEST / NOT CERTIFIED. This is not a certification claim.",
        "",
    ]
    for row in components:
        detail = row.get("declared_licence") or row["licence_disposition"]
        material = row.get("licence_material") or [
            {
                "path": row["licence_evidence_path"],
                "sha256": row["licence_evidence_sha256"],
            }
        ]
        evidence = ",".join(
            f"{item['path']}@{item['sha256'][:16]}" for item in material
        )
        lines.append(
            f"- {row['ecosystem']} {row['component_id']} {row['version']} "
            f"[{detail}] evidence={evidence}"
        )
    return "\n".join(lines) + "\n"


def build_cyclonedx(
    *, artifact_id: str, artifact_digest: str, release_version: str, root: Path | None = None
) -> dict[str, Any]:
    """Render a CycloneDX 1.6 bill of materials bound to one artifact-set row."""

    components = locked_closure(root)
    return {
        "bomFormat": CYCLONEDX_REQUIRED_TOP_LEVEL["bomFormat"],
        "specVersion": CYCLONEDX_REQUIRED_TOP_LEVEL["specVersion"],
        "version": CYCLONEDX_REQUIRED_TOP_LEVEL["version"],
        "metadata": {
            "component": {
                "type": "application",
                "name": artifact_id,
                "version": release_version,
                "hashes": [{"alg": "SHA-256", "content": artifact_digest}],
            },
            "properties": [
                {"name": "bgow:profile_id", "value": PROFILE_ID},
                {"name": "bgow:execution_overlay", "value": EXECUTION_OVERLAY},
                {"name": "bgow:schema_sha256", "value": CYCLONEDX_SCHEMA_SHA256},
                {"name": "bgow:media_type", "value": CYCLONEDX_MEDIA_TYPE},
            ],
        },
        "components": [
            {
                "type": "library",
                "name": row["component_id"],
                "version": row["version"],
                "properties": [
                    {"name": "bgow:ecosystem", "value": row["ecosystem"]},
                    {"name": "bgow:pin", "value": row["pin"]},
                    {"name": "bgow:licence_disposition", "value": row["licence_disposition"]},
                ],
            }
            for row in components
        ],
    }
