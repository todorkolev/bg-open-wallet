"""The one supported OCI image manifest and config shape.

Every ``oci-`` artifact row is a top-level image manifest and nothing else. An
image index, a nested manifest, an ``artifactType``, a ``subject`` and a
foreign or non-digest URL are all rejected, so there is exactly one admissible
shape rather than a family of them.

The config is pinned down to its runtime members: a fixed non-root user, an
exact entrypoint and working directory, empty ``Env`` and ``Cmd``, four labels
and an empty history with no ``created`` or ``author``. Those absences are as
load-bearing as the presences -- ``created`` alone would make the image
non-reproducible.

``validate_image_closure`` admits only bytes whose digests and sizes equal the
manifest descriptors, whose uncompressed digests equal the config diff IDs,
and whose layer changesets are derived from the tar bytes in manifest order.
It fetches no blob: entry NX-17 records that the 21 real artifact byte streams
do not exist at this gate.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import gzip
import io
import re
from typing import Any, Mapping

from . import canonical
from .archives import parse_ustar
from .canonical import CanonicalError

MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
CONFIG_MEDIA_TYPE = "application/vnd.oci.image.config.v1+json"
MANIFEST_SCHEMA_VERSION = 2
MANIFEST_MAXIMUM_BYTES = 4194304
CONFIG_MAXIMUM_BYTES = 16777216
LAYER_MAXIMUM_COMPRESSED_BYTES = 2147483648
LAYER_DESCRIPTOR_MAXIMUM = 128
CLOSURE_MAXIMUM_COMPRESSED_BYTES = 8589934592
CLOSURE_MAXIMUM_UNCOMPRESSED_BYTES = 17179869184

LAYER_MEDIA_TYPE_ALLOWLIST = (
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.oci.image.layer.v1.tar+zstd",
)

CONFIG_EXACT_TOP_LEVEL_FIELDS = ("architecture", "os", "config", "rootfs", "history")
CONFIG_PROHIBITED_TOP_LEVEL = ("author", "created", "os.features", "os.version", "variant")
CONFIG_OBJECT_EXACT_FIELDS = ("User", "Env", "Entrypoint", "Cmd", "WorkingDir", "Labels")
CONFIG_LABEL_EXACT_FIELDS = (
    "org.opencontainers.image.revision",
    "org.opencontainers.image.version",
    "bg.open-wallet.artifact-id",
    "bg.open-wallet.active-local-profile-manifest-sha256",
)

PLATFORM_OS = "linux"
PLATFORM_ARCHITECTURE = "amd64"
RUNTIME_USER = "65532:65532"
ENTRYPOINT = "/opt/bgow/bin/entrypoint"
WORKING_DIR = "/opt/bgow"
EMBEDDED_PROFILE_PATH = "/opt/bgow/profile/active-local-profile-manifest.json"
ENTRYPOINT_MODE = 0o555
EMBEDDED_PROFILE_MODE = 0o444

DESCRIPTOR_EXACT_FIELDS = ("mediaType", "digest", "size")

UNSAFE_LAYER_ENTRY_TYPES = frozenset(
    {
        "BLOCK_DEVICE",
        "CHARACTER_DEVICE",
        "FIFO",
        "SOCKET",
        "HARD_LINK",
    }
)


def validate_image_manifest(raw: bytes) -> dict[str, Any]:
    """Validate one top-level OCI image manifest for a release artifact row."""

    value = _parse_manifest_after_size_check(raw)
    obj = canonical.require_object(value, "oci manifest")
    _require_manifest_members(obj)
    _require_manifest_schema_version(obj["schemaVersion"])
    _require_manifest_media_type(obj["mediaType"])

    _require_config_descriptor_cardinality(obj["config"])
    config = _descriptor(obj["config"], "oci manifest.config")
    _require_config_descriptor_media_type(config["mediaType"])
    _require_config_descriptor_size(config["size"])

    layers = obj["layers"]
    _require_nonempty_layer_list(layers)
    _require_layer_descriptor_cardinality(len(layers))
    digests = []
    total = 0
    for index, layer in enumerate(layers):
        label = f"oci manifest.layers[{index}]"
        row = _descriptor(layer, label)
        _require_supported_layer_media_type(
            row["mediaType"], label=f"{label}.mediaType"
        )
        _require_layer_compressed_size(row["size"], label)
        digests.append(row["digest"])
        total += row["size"]
    _require_unique_layer_digests(digests)
    _require_closure_compressed_size(total)
    return obj


def _descriptor(value: Any, label: str) -> dict[str, Any]:
    obj = canonical.require_object(value, label)
    _require_descriptor_fields(obj, label)
    _require_descriptor_digest(obj["digest"], f"{label}.digest")
    size = obj["size"]
    _require_nonnegative_descriptor_size(size, label)
    return obj


def validate_image_config(
    raw: bytes, *, layer_count: int, artifact_id: str, source_commit: str,
    release_version: str, active_local_profile_manifest_sha256: str,
) -> dict[str, Any]:
    """Validate the OCI image config, its platform, rootfs and runtime members."""

    _require_config_maximum_bytes(len(raw))
    value = _parse_config_before_field_use(raw)
    obj = _require_config_top_level_contract(value)
    _require_platform_os(obj["os"])
    _require_platform_architecture(obj["architecture"])
    _require_empty_history(obj["history"])

    runtime = _require_runtime_config_fields(obj["config"])
    _require_runtime_user(runtime["User"])
    _require_working_dir(runtime["WorkingDir"])
    _require_empty_runtime_env(runtime["Env"])
    _require_empty_runtime_cmd(runtime["Cmd"])
    _require_entrypoint(runtime["Entrypoint"])
    labels = _require_runtime_label_fields(runtime["Labels"])
    _require_revision_label(labels["org.opencontainers.image.revision"], source_commit)
    _require_version_label(labels["org.opencontainers.image.version"], release_version)
    _require_artifact_id_label(labels["bg.open-wallet.artifact-id"], artifact_id)
    _require_profile_digest_label(
        labels["bg.open-wallet.active-local-profile-manifest-sha256"],
        active_local_profile_manifest_sha256,
    )

    rootfs = _require_rootfs_fields(obj["rootfs"])
    _require_rootfs_type(rootfs["type"])
    diff_ids = rootfs["diff_ids"]
    _require_diff_id_cardinality(diff_ids, layer_count)
    for index, diff_id in enumerate(diff_ids):
        _require_diff_id_form(diff_id, index)
    if len(set(diff_ids)) != len(diff_ids):
        raise CanonicalError("oci config.rootfs.diff_ids: a diff id repeats")
    return obj


def validate_image_config_semantics(raw: bytes) -> dict[str, Any]:
    """Validate standalone config shape without inventing expected label values.

    Exact dynamic label equality is deliberately *not* claimed here.  It is
    decided only by :func:`validate_image_closure`, whose expectations come
    from the independently verified release/tool context.
    """

    _require_config_maximum_bytes(len(raw))
    value = _parse_config_before_field_use(raw)
    obj = _require_config_top_level_contract(value)
    _require_platform_os(obj["os"])
    _require_platform_architecture(obj["architecture"])
    _require_empty_history(obj["history"])
    runtime = _require_runtime_config_fields(obj["config"])
    _require_runtime_user(runtime["User"])
    _require_working_dir(runtime["WorkingDir"])
    _require_empty_runtime_env(runtime["Env"])
    _require_empty_runtime_cmd(runtime["Cmd"])
    _require_entrypoint(runtime["Entrypoint"])
    labels = _require_runtime_label_fields(runtime["Labels"])
    canonical.require_source_commit(
        labels["org.opencontainers.image.revision"],
        "oci config.config.Labels.org.opencontainers.image.revision",
    )
    release_version = labels["org.opencontainers.image.version"]
    if (
        not isinstance(release_version, str)
        or re.fullmatch(
            r"(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})",
            release_version,
        )
        is None
    ):
        raise CanonicalError(
            "oci config.config.Labels.org.opencontainers.image.version: "
            "expected canonical release version"
        )
    artifact_id = labels["bg.open-wallet.artifact-id"]
    if not isinstance(artifact_id, str) or not artifact_id:
        raise CanonicalError(
            "oci config.config.Labels.bg.open-wallet.artifact-id: expected non-empty string"
        )
    canonical.require_bare_digest(
        labels["bg.open-wallet.active-local-profile-manifest-sha256"],
        "oci config.config.Labels.bg.open-wallet.active-local-profile-manifest-sha256",
    )
    rootfs = _require_rootfs_fields(obj["rootfs"])
    diff_ids = rootfs["diff_ids"]
    _require_rootfs_type(rootfs["type"])
    if (
        not isinstance(diff_ids, list)
        or not 1 <= len(diff_ids) <= LAYER_DESCRIPTOR_MAXIMUM
    ):
        raise CanonicalError(
            "oci config.rootfs.diff_ids: expected one to 128 descriptor digests"
        )
    for index, diff_id in enumerate(diff_ids):
        canonical.require_prefixed_digest(
            diff_id, f"oci config.rootfs.diff_ids[{index}]"
        )
    if len(set(diff_ids)) != len(diff_ids):
        raise CanonicalError("oci config.rootfs.diff_ids: a diff id repeats")
    return obj


def validate_layer_archive(raw: bytes, *, media_type: str) -> dict[str, Any]:
    """Validate one standalone OCI layer as a safe byte-derived changeset."""

    uncompressed = _uncompress_layer(raw, media_type)
    entries = parse_ustar(uncompressed, label="oci layer")
    filesystem: dict[str, dict[str, Any]] = {}
    _apply_layer(filesystem, entries, 0)
    return {
        "entries": len(entries),
        "uncompressed_sha256": canonical.sha256_hex(uncompressed),
    }


def validate_image_closure(
    manifest_raw: bytes,
    *,
    config_raw: bytes,
    layer_blobs_by_digest: Mapping[str, bytes],
    artifact_id: str,
    source_commit: str,
    release_version: str,
    active_local_profile_manifest_sha256: str,
    active_local_profile_manifest_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Validate the manifest, config and every descriptor-bound layer byte."""

    manifest = validate_image_manifest(manifest_raw)
    config_descriptor = manifest["config"]
    _require_descriptor_bytes(config_descriptor, config_raw, "oci manifest.config")
    config = validate_image_config(
        config_raw,
        layer_count=len(manifest["layers"]),
        artifact_id=artifact_id,
        source_commit=source_commit,
        release_version=release_version,
        active_local_profile_manifest_sha256=active_local_profile_manifest_sha256,
    )

    total_uncompressed = 0
    expected_digests = {row["digest"] for row in manifest["layers"]}
    _require_exact_layer_blob_set(layer_blobs_by_digest, expected_digests)
    manifest_changesets: list[list[dict[str, Any]]] = []
    for index, descriptor in enumerate(manifest["layers"]):
        digest = descriptor["digest"]
        compressed = layer_blobs_by_digest[digest]
        _require_descriptor_bytes(descriptor, compressed, f"oci manifest.layers[{index}]")
        uncompressed = _uncompress_layer(compressed, descriptor["mediaType"])
        total_uncompressed += len(uncompressed)
        _require_closure_uncompressed_size(total_uncompressed)
        _require_diff_id_matches(
            config["rootfs"]["diff_ids"][index], uncompressed, index
        )
        manifest_changesets.append(
            parse_ustar(uncompressed, label=f"oci layer[{index}]")
        )

    filesystem = _apply_manifest_changesets_in_order(
        manifest_changesets
    )

    _validate_final_filesystem(
        filesystem,
        active_local_profile_manifest_sha256=active_local_profile_manifest_sha256,
        active_local_profile_manifest_bytes=active_local_profile_manifest_bytes,
    )
    return {"manifest": manifest, "config": config, "filesystem": filesystem}


def validate_signed_image_closure(
    manifest_raw: bytes,
    *,
    config_raw: bytes,
    layer_blobs_by_digest: Mapping[str, bytes],
    active_local_profile_manifest_bytes: bytes,
    cosign_dsse_raw: bytes,
    cosign_public_key_spki_der: bytes,
    provenance_payload_raw: bytes,
    artifact_id: str,
    artifact_digest: str,
    source_commit: str,
    release_version: str,
    implementation_lock_index_digest: str,
) -> dict[str, Any]:
    """Admit the byte closure plus exact embedded profile and cosign subject.

    The artifact digest is derived from the top-level manifest bytes.  The
    cosign evidence is the exact DSSE envelope whose in-toto subject names that
    artifact ID and derived digest.
    """

    _require_artifact_digest_matches_manifest_bytes(manifest_raw, artifact_digest)
    profile_digest = canonical.sha256_hex(active_local_profile_manifest_bytes)
    closure = validate_image_closure(
        manifest_raw,
        config_raw=config_raw,
        layer_blobs_by_digest=layer_blobs_by_digest,
        artifact_id=artifact_id,
        source_commit=source_commit,
        release_version=release_version,
        active_local_profile_manifest_sha256=profile_digest,
        active_local_profile_manifest_bytes=active_local_profile_manifest_bytes,
    )
    from . import release_identity

    if not cosign_dsse_raw:
        _require_cosign_signature_present(cosign_dsse_raw)
    _verify_cosign_dsse_signature(
        cosign_dsse_raw,
        expected_payload=provenance_payload_raw,
        public_key_spki_der=cosign_public_key_spki_der,
    )
    release_identity.validate_provenance_statement(
        canonical.load_canonical(provenance_payload_raw, "cosign provenance payload"),
        artifact_id=artifact_id,
        artifact_digest=artifact_digest,
        source_commit=source_commit,
        implementation_lock_index_digest=implementation_lock_index_digest,
    )
    closure["cosign_dsse"] = canonical.parse_strict(cosign_dsse_raw, "cosign dsse")
    return closure


def _require_manifest_schema_version(value: Any) -> None:
    canonical.require_const(value, MANIFEST_SCHEMA_VERSION, "oci manifest.schemaVersion")


def _require_manifest_maximum_bytes(size: int) -> None:
    if size > MANIFEST_MAXIMUM_BYTES:
        raise CanonicalError(
            f"oci manifest exceeds {MANIFEST_MAXIMUM_BYTES} stored octets"
        )


def _parse_manifest_after_size_check(raw: bytes) -> Any:
    """Apply the stored-octet cap before admitting any JSON value."""

    _require_manifest_maximum_bytes(len(raw))
    return canonical.parse_strict(raw, "oci manifest")


def _require_config_maximum_bytes(size: int) -> None:
    if size > CONFIG_MAXIMUM_BYTES:
        raise CanonicalError(f"oci config exceeds {CONFIG_MAXIMUM_BYTES} stored octets")


def _require_manifest_members(obj: dict[str, Any]) -> None:
    """Reject the prohibited alternate-manifest shapes without inventing a schema.

    The profile explicitly prohibits artifactType, subject, an image index and
    a nested manifest.  It does not declare a manifest top-level exact-member
    set, so harmless OCI extension members remain admissible.
    """

    _reject_prohibited_manifest_members(obj)
    required = {"schemaVersion", "mediaType", "config", "layers"}
    missing = required - set(obj)
    if missing:
        raise CanonicalError(f"oci manifest: missing required members {sorted(missing)}")


def _reject_prohibited_manifest_members(obj: dict[str, Any]) -> None:
    """Reach every independently named prohibited manifest shape."""

    _reject_manifest_artifact_type(obj)
    _reject_manifest_subject(obj)
    _reject_manifest_index_or_nested_manifest(obj)


def _reject_manifest_artifact_type(obj: dict[str, Any]) -> None:
    if "artifactType" in obj:
        raise CanonicalError("oci manifest: member 'artifactType' is prohibited")


def _reject_manifest_subject(obj: dict[str, Any]) -> None:
    if "subject" in obj:
        raise CanonicalError("oci manifest: member 'subject' is prohibited")


def _reject_manifest_index_or_nested_manifest(obj: dict[str, Any]) -> None:
    if "manifests" in obj:
        raise CanonicalError("oci manifest: member 'manifests' is prohibited")


def _require_config_descriptor_size(size: int) -> None:
    if size > CONFIG_MAXIMUM_BYTES:
        raise CanonicalError(
            f"oci manifest.config.size exceeds {CONFIG_MAXIMUM_BYTES}"
        )


def _require_layer_descriptor_cardinality(count: int) -> None:
    if count > LAYER_DESCRIPTOR_MAXIMUM:
        raise CanonicalError(
            f"oci manifest.layers: more than {LAYER_DESCRIPTOR_MAXIMUM} descriptors"
        )


def _require_layer_compressed_size(size: int, label: str) -> None:
    if size > LAYER_MAXIMUM_COMPRESSED_BYTES:
        raise CanonicalError(f"{label}.size exceeds {LAYER_MAXIMUM_COMPRESSED_BYTES}")


def _require_closure_compressed_size(size: int) -> None:
    if size > CLOSURE_MAXIMUM_COMPRESSED_BYTES:
        raise CanonicalError(
            "oci manifest: the compressed layer closure exceeds its bound"
        )


def _require_closure_uncompressed_size(size: int) -> None:
    if size > CLOSURE_MAXIMUM_UNCOMPRESSED_BYTES:
        raise CanonicalError("oci closure: uncompressed layers exceed the closure bound")


def _require_platform_os(value: Any) -> None:
    canonical.require_const(value, PLATFORM_OS, "oci config.os")


def _require_platform_architecture(value: Any) -> None:
    canonical.require_const(value, PLATFORM_ARCHITECTURE, "oci config.architecture")


def _require_empty_history(value: Any) -> None:
    canonical.require_const(value, [], "oci config.history")


def _require_runtime_user(value: Any) -> None:
    canonical.require_const(value, RUNTIME_USER, "oci config.config.User")


def _require_entrypoint(value: Any) -> None:
    canonical.require_const(
        value, [ENTRYPOINT], "oci config.config.Entrypoint"
    )


def _require_working_dir(value: Any) -> None:
    canonical.require_const(value, WORKING_DIR, "oci config.config.WorkingDir")


def _require_revision_label(value: Any, expected: str) -> None:
    canonical.require_const(
        value,
        expected,
        "oci config.config.Labels.org.opencontainers.image.revision",
    )


def _require_version_label(value: Any, expected: str) -> None:
    canonical.require_const(
        value,
        expected,
        "oci config.config.Labels.org.opencontainers.image.version",
    )


def _require_artifact_id_label(value: Any, expected: str) -> None:
    canonical.require_const(
        value, expected, "oci config.config.Labels.bg.open-wallet.artifact-id"
    )


def _require_profile_digest_label(value: Any, expected: str) -> None:
    canonical.require_const(
        value,
        expected,
        "oci config.config.Labels.bg.open-wallet.active-local-profile-manifest-sha256",
    )


def _require_diff_id_cardinality(value: Any, layer_count: int) -> None:
    if not isinstance(value, list) or len(value) != layer_count:
        raise CanonicalError(
            "oci config.rootfs.diff_ids: expected exactly "
            f"{layer_count}, one per manifest layer in order"
        )


def _require_diff_id_form(value: Any, index: int) -> None:
    canonical.require_prefixed_digest(value, f"oci config.rootfs.diff_ids[{index}]")


def _require_diff_id_matches(value: Any, uncompressed: bytes, index: int) -> None:
    expected = _recompute_diff_id_from_uncompressed_bytes(uncompressed)
    _require_diff_id_recomputed_from_uncompressed_bytes(
        value, uncompressed, index
    )
    _require_recomputed_diff_id_positionally(value, expected, index)
    _require_diff_id_order(value, expected, index)


def _recompute_diff_id_from_uncompressed_bytes(uncompressed: bytes) -> str:
    return "sha256:" + canonical.sha256_hex(uncompressed)


def _require_diff_id_recomputed_from_uncompressed_bytes(
    value: Any, uncompressed: bytes, index: int
) -> None:
    expected = "sha256:" + canonical.sha256_hex(uncompressed)
    canonical.require_const(
        value, expected, f"oci config.rootfs.diff_ids[{index}] recomputed value"
    )


def _require_recomputed_diff_id_positionally(
    value: Any, expected: str, index: int
) -> None:
    canonical.require_const(
        value, expected, f"oci config.rootfs.diff_ids[{index}] positional comparison"
    )


def _require_diff_id_order(value: Any, expected: str, index: int) -> None:
    canonical.require_const(value, expected, f"oci config.rootfs.diff_ids[{index}]")


def _require_descriptor_digest(value: Any, label: str) -> None:
    canonical.require_prefixed_digest(value, label)


def _require_config_descriptor_cardinality(value: Any) -> None:
    if not isinstance(value, dict):
        raise CanonicalError("oci manifest: expected exactly one config descriptor")


def _apply_manifest_changesets_in_order(
    manifest_changesets: list[list[dict[str, Any]]],
) -> dict[str, dict[str, Any]]:
    """Apply the manifest-ordered list directly, preserving last-writer wins.

    The order is carried by the sequence itself rather than by indices produced
    while iterating that same sequence.  Reversing application can therefore no
    longer retain a self-confirming ``[0, 1, ...]`` trace.
    """

    filesystem: dict[str, dict[str, Any]] = {}
    for layer_index, entries in enumerate(manifest_changesets):
        _apply_layer(filesystem, entries, layer_index)
    return filesystem


def _require_nonempty_layer_list(value: Any) -> None:
    if not isinstance(value, list) or not value:
        raise CanonicalError("oci manifest.layers: expected at least one descriptor")


def _require_unique_layer_digests(digests: list[str]) -> None:
    if len(set(digests)) != len(digests):
        raise CanonicalError("oci manifest.layers: a descriptor digest repeats")


def _require_descriptor_fields(obj: dict[str, Any], label: str) -> None:
    _reject_descriptor_urls(obj, label)
    _reject_descriptor_inline_data(obj, label)
    _reject_descriptor_foreign_reference(obj, label)


def _reject_descriptor_urls(obj: dict[str, Any], label: str) -> None:
    if "urls" in obj:
        raise CanonicalError(f"{label}: descriptor members are not the supported set")


def _reject_descriptor_inline_data(obj: dict[str, Any], label: str) -> None:
    if "data" in obj:
        raise CanonicalError(f"{label}: descriptor members are not the supported set")


def _reject_descriptor_foreign_reference(obj: dict[str, Any], label: str) -> None:
    permitted = set(DESCRIPTOR_EXACT_FIELDS) | {"annotations", "urls", "data"}
    if not set(DESCRIPTOR_EXACT_FIELDS).issubset(obj) or not set(obj).issubset(
        permitted
    ):
        raise CanonicalError(f"{label}: descriptor members are not the supported set")


def _require_nonnegative_descriptor_size(size: Any, label: str) -> None:
    _require_descriptor_size_integer(size, label)
    _reject_descriptor_size_boolean(size, label)
    _require_descriptor_size_nonnegative(size, label)


def _require_descriptor_size_integer(size: Any, label: str) -> None:
    if not isinstance(size, int):
        raise CanonicalError(f"{label}.size: expected a non-negative integer")


def _reject_descriptor_size_boolean(size: Any, label: str) -> None:
    if isinstance(size, bool):
        raise CanonicalError(f"{label}.size: expected a non-negative integer")


def _require_descriptor_size_nonnegative(size: Any, label: str) -> None:
    if isinstance(size, int) and size < 0:
        raise CanonicalError(f"{label}.size: expected a non-negative integer")


def _require_exact_layer_blob_set(
    supplied: Mapping[str, bytes], expected_digests: set[str]
) -> None:
    if set(supplied) != expected_digests:
        raise CanonicalError(
            "oci closure: supplied layer digest set does not equal the manifest"
        )


def _require_config_top_level_contract(value: Any) -> dict[str, Any]:
    obj = canonical.require_object(value, "oci config")
    _require_config_top_level_members_present(obj)
    _reject_config_top_level_extra_members(obj)
    return obj


def _require_runtime_config_fields(value: Any) -> dict[str, Any]:
    obj = canonical.require_object(value, "oci config.config")
    _require_runtime_config_members_present(obj)
    _reject_runtime_config_extra_members(obj)
    return obj


def _require_empty_runtime_env(value: Any) -> None:
    if value != []:
        raise CanonicalError(
            "oci config.config.Env: must be empty, no build secret or runtime configuration"
        )


def _require_empty_runtime_cmd(value: Any) -> None:
    if value != []:
        raise CanonicalError("oci config.config.Cmd: must be the exact empty array")


def _require_runtime_label_fields(value: Any) -> dict[str, Any]:
    obj = canonical.require_object(value, "oci config.config.Labels")
    _require_runtime_label_members_present(obj)
    _reject_runtime_label_extra_members(obj)
    return obj


def _require_rootfs_fields(value: Any) -> dict[str, Any]:
    obj = canonical.require_object(value, "oci config.rootfs")
    _require_rootfs_type_member(obj)
    _require_rootfs_diff_ids_member(obj)
    _reject_rootfs_extra_members(obj)
    return obj


def _raise_exact_fields_mismatch(
    label: str, *, missing: set[str], extra: set[str]
) -> None:
    raise CanonicalError(
        f"{label}: exact fields mismatch; missing={sorted(missing)!r}; "
        f"extra={sorted(extra)!r}"
    )


def _require_config_top_level_members_present(obj: Mapping[str, Any]) -> None:
    missing = set(CONFIG_EXACT_TOP_LEVEL_FIELDS) - set(obj)
    if missing:
        _raise_exact_fields_mismatch("oci config", missing=missing, extra=set())


def _reject_config_top_level_extra_members(obj: Mapping[str, Any]) -> None:
    extra = set(obj) - set(CONFIG_EXACT_TOP_LEVEL_FIELDS)
    if extra:
        _raise_exact_fields_mismatch("oci config", missing=set(), extra=extra)


def _require_runtime_config_members_present(obj: Mapping[str, Any]) -> None:
    missing = set(CONFIG_OBJECT_EXACT_FIELDS) - set(obj)
    if missing:
        _raise_exact_fields_mismatch(
            "oci config.config", missing=missing, extra=set()
        )


def _reject_runtime_config_extra_members(obj: Mapping[str, Any]) -> None:
    extra = set(obj) - set(CONFIG_OBJECT_EXACT_FIELDS)
    if extra:
        _raise_exact_fields_mismatch(
            "oci config.config", missing=set(), extra=extra
        )


def _require_runtime_label_members_present(obj: Mapping[str, Any]) -> None:
    missing = set(CONFIG_LABEL_EXACT_FIELDS) - set(obj)
    if missing:
        _raise_exact_fields_mismatch(
            "oci config.config.Labels", missing=missing, extra=set()
        )


def _reject_runtime_label_extra_members(obj: Mapping[str, Any]) -> None:
    extra = set(obj) - set(CONFIG_LABEL_EXACT_FIELDS)
    if extra:
        _raise_exact_fields_mismatch(
            "oci config.config.Labels", missing=set(), extra=extra
        )


def _require_rootfs_type_member(obj: Mapping[str, Any]) -> None:
    if "type" not in obj:
        _raise_exact_fields_mismatch(
            "oci config.rootfs", missing={"type"}, extra=set()
        )


def _require_rootfs_diff_ids_member(obj: Mapping[str, Any]) -> None:
    if "diff_ids" not in obj:
        _raise_exact_fields_mismatch(
            "oci config.rootfs", missing={"diff_ids"}, extra=set()
        )


def _reject_rootfs_extra_members(obj: Mapping[str, Any]) -> None:
    extra = set(obj) - {"type", "diff_ids"}
    if extra:
        _raise_exact_fields_mismatch(
            "oci config.rootfs", missing=set(), extra=extra
        )


def _parse_config_before_field_use(raw: bytes) -> Any:
    """Reject duplicate members while parsing, before returning any field."""

    return canonical.parse_strict(raw, "oci config")


def _verify_cosign_dsse_signature(
    raw: bytes, *, expected_payload: bytes, public_key_spki_der: bytes
) -> None:
    from . import release_identity

    release_identity.validate_dsse_envelope(
        raw,
        expected_payload=expected_payload,
        public_key_spki_der=public_key_spki_der,
    )


def _require_cosign_signature_present(raw: bytes) -> None:
    if not raw:
        raise CanonicalError("cosign dsse: a signature is required")


def _require_manifest_media_type(value: Any) -> None:
    canonical.require_const(value, MANIFEST_MEDIA_TYPE, "oci manifest.mediaType")


def _require_config_descriptor_media_type(value: Any) -> None:
    canonical.require_const(value, CONFIG_MEDIA_TYPE, "oci manifest.config.mediaType")


def _require_rootfs_type(value: Any) -> None:
    canonical.require_const(value, "layers", "oci config.rootfs.type")


def _require_artifact_digest_matches_manifest_bytes(
    manifest_raw: bytes, artifact_digest: str
) -> None:
    """Bind the caller's cosign subject digest to the exact manifest octets."""

    canonical.require_const(
        artifact_digest,
        canonical.sha256_hex(manifest_raw),
        "oci artifact digest from exact top-level manifest bytes",
    )


def _require_descriptor_bytes(descriptor: dict[str, Any], raw: bytes, label: str) -> None:
    _require_descriptor_bytes_before_use(descriptor, raw, label)


def _require_descriptor_bytes_before_use(
    descriptor: dict[str, Any], raw: bytes, label: str
) -> None:
    """Complete both descriptor recomputations before bytes can be consumed."""

    _require_descriptor_size_matches_bytes(descriptor["size"], raw, label)
    _require_descriptor_digest_matches_bytes(descriptor["digest"], raw, label)


def _require_descriptor_size_matches_bytes(size: Any, raw: bytes, label: str) -> None:
    canonical.require_const(size, len(raw), f"{label}.size")


def _require_descriptor_digest_matches_bytes(
    digest: Any, raw: bytes, label: str
) -> None:
    canonical.require_const(
        digest, "sha256:" + canonical.sha256_hex(raw), f"{label}.digest"
    )


def _uncompress_layer(raw: bytes, media_type: str) -> bytes:
    _require_supported_layer_media_type(media_type, label="oci layer.mediaType")
    if (
        media_type.endswith("+gzip") and raw.startswith(b"\x28\xb5\x2f\xfd")
    ) or (
        media_type.endswith("+zstd") and raw.startswith(b"\x1f\x8b")
    ):
        _reject_layer_codec_mismatch(raw, media_type)
    if media_type == "application/vnd.oci.image.layer.v1.tar":
        _require_bounded_layer_output(len(raw), "raw")
        return raw
    if media_type == "application/vnd.oci.image.layer.v1.tar+gzip":
        return _gzip_decompress(raw)
    if media_type == "application/vnd.oci.image.layer.v1.tar+zstd":
        return _zstd_decompress(raw)
    # Reachable only in a deletion proof that removes the allowlist check.
    return raw


def _reject_layer_codec_mismatch(raw: bytes, media_type: str) -> None:
    raise CanonicalError(
        "oci layer: compressed bytes do not match the declared media type"
    )


def _require_bounded_layer_output(size: int, codec: str) -> None:
    try:
        _require_closure_uncompressed_size(size)
    except CanonicalError as error:
        raise CanonicalError(
            f"oci layer: {codec} output exceeds the closure bound"
        ) from error


def _gzip_decompress(raw: bytes) -> bytes:
    """Decode gzip incrementally without materializing output beyond the cap."""

    decoded = bytearray()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as stream:
            while True:
                remaining = CLOSURE_MAXIMUM_UNCOMPRESSED_BYTES - len(decoded)
                capacity = min(131072, max(1, remaining + 1))
                chunk = stream.read1(capacity)
                if not chunk:
                    break
                _require_bounded_layer_output(len(decoded) + len(chunk), "gzip")
                decoded.extend(chunk)
    except (OSError, EOFError) as error:
        return _reject_invalid_codec_bytes("gzip", str(error))
    return bytes(decoded)


def _reject_invalid_codec_bytes(codec: str, detail: str) -> bytes:
    suffix = f": {detail}" if detail else ""
    raise CanonicalError(f"oci layer: invalid {codec} bytes{suffix}")


def _require_supported_layer_media_type(media_type: str, *, label: str) -> None:
    if media_type not in LAYER_MEDIA_TYPE_ALLOWLIST:
        raise CanonicalError(
            f"{label}: {media_type!r} is not an allowed layer type"
        )


class _ZstdInBuffer(ctypes.Structure):
    _fields_ = (
        ("src", ctypes.c_void_p),
        ("size", ctypes.c_size_t),
        ("pos", ctypes.c_size_t),
    )


class _ZstdOutBuffer(ctypes.Structure):
    _fields_ = (
        ("dst", ctypes.c_void_p),
        ("size", ctypes.c_size_t),
        ("pos", ctypes.c_size_t),
    )


def _zstd_decompress(raw: bytes) -> bytes:
    """Decode a bounded zstd frame with the platform's libzstd.

    Python 3.13 has no standard-library zstd decoder.  Refusing the media type
    after accepting its descriptor would leave an admission gap, so use the
    ubiquitous ABI directly and fail closed when it is unavailable.
    """

    library = ctypes.util.find_library("zstd")
    if library is None:
        raise CanonicalError("oci layer: zstd validation is unavailable (libzstd not found)")
    zstd = ctypes.CDLL(library)
    zstd.ZSTD_createDStream.restype = ctypes.c_void_p
    zstd.ZSTD_freeDStream.argtypes = [ctypes.c_void_p]
    zstd.ZSTD_freeDStream.restype = ctypes.c_size_t
    zstd.ZSTD_initDStream.argtypes = [ctypes.c_void_p]
    zstd.ZSTD_initDStream.restype = ctypes.c_size_t
    zstd.ZSTD_decompressStream.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_ZstdOutBuffer),
        ctypes.POINTER(_ZstdInBuffer),
    ]
    zstd.ZSTD_decompressStream.restype = ctypes.c_size_t
    zstd.ZSTD_isError.argtypes = [ctypes.c_size_t]
    zstd.ZSTD_isError.restype = ctypes.c_uint

    stream = zstd.ZSTD_createDStream()
    if not stream:
        raise CanonicalError("oci layer: libzstd stream allocation failed")
    source = ctypes.create_string_buffer(raw)
    input_buffer = _ZstdInBuffer(
        ctypes.cast(source, ctypes.c_void_p), len(raw), 0
    )
    decoded = bytearray()
    try:
        initialized = int(zstd.ZSTD_initDStream(stream))
        if zstd.ZSTD_isError(initialized):
            return _reject_invalid_codec_bytes("zstd", "libzstd rejected the frame")
        while True:
            remaining = CLOSURE_MAXIMUM_UNCOMPRESSED_BYTES - len(decoded)
            capacity = min(131072, remaining + 1)
            destination = ctypes.create_string_buffer(capacity)
            output_buffer = _ZstdOutBuffer(
                ctypes.cast(destination, ctypes.c_void_p), capacity, 0
            )
            prior_input_position = input_buffer.pos
            pending = int(
                zstd.ZSTD_decompressStream(
                    stream, ctypes.byref(output_buffer), ctypes.byref(input_buffer)
                )
            )
            if zstd.ZSTD_isError(pending):
                return _reject_invalid_codec_bytes(
                    "zstd", "libzstd rejected the frame"
                )
            produced = int(output_buffer.pos)
            _require_bounded_layer_output(len(decoded) + produced, "zstd")
            decoded.extend(destination.raw[:produced])
            if pending == 0 and input_buffer.pos == input_buffer.size:
                break
            if input_buffer.pos == input_buffer.size:
                return _reject_invalid_codec_bytes("zstd", "truncated frame")
            if input_buffer.pos == prior_input_position and produced == 0:
                return _reject_invalid_codec_bytes("zstd", "stream made no progress")
    finally:
        zstd.ZSTD_freeDStream(stream)
    return bytes(decoded)


def _apply_layer(
    filesystem: dict[str, dict[str, Any]], entries: list[dict[str, Any]], layer_index: int
) -> None:
    """Validate and apply one byte-derived OCI layer changeset."""

    seen: set[str] = set()
    whiteouts: list[tuple[str, str | None, list[str], str]] = []
    regular_entries: list[tuple[str, dict[str, Any], str]] = []
    for index, entry in enumerate(entries):
        label = f"oci layer[{layer_index}] entry[{index}]"
        relative = entry["path"].rstrip("/")
        _require_relative_layer_path(relative, label)
        _require_portable_layer_path(relative, label)
        components = [part for part in relative.split("/") if part not in ("", ".")]
        _require_no_parent_components(components, label)
        # OCI tar names such as ``a//b`` and ``a/./b`` resolve to the same
        # extracted object as ``a/b``.  All changeset identity, whiteout and
        # parent-type decisions therefore use the resolved component spelling.
        relative = "/".join(components)
        mode = entry["mode"]
        if not isinstance(mode, int) or isinstance(mode, bool):
            raise CanonicalError(f"{label}.mode: expected an integer mode")
        _require_unprivileged_mode(mode, label)
        _require_not_world_writable(mode, label)
        parent, _, name = relative.rpartition("/")
        whiteout, target = _classify_whiteout(parent, name, entry, label)
        _require_safe_entry_type(entry["type"], label)
        path = "/" + relative
        _reject_duplicate_layer_path(path, seen, label)
        seen.add(path)
        if whiteout is not None:
            whiteouts.append((whiteout, target, components, label))
        else:
            regular_entries.append((path, entry, label))

    # Pass 1 (whiteouts): verify every whiteout's ancestor path against the
    # lower-layer filesystem before applying deletions strictly to lower-layer
    # entries, matching OCI Image Spec semantics.
    for _, _, components, label in whiteouts:
        _require_directory_ancestors(filesystem, components, label)
    for whiteout, target, components, _ in whiteouts:
        if whiteout == "opaque":
            parent_parts = tuple(components[:-1])
            for existing in [
                path
                for path in filesystem
                if (
                    len(tuple(part for part in path.strip("/").split("/") if part))
                    > len(parent_parts)
                    and tuple(part for part in path.strip("/").split("/") if part)[
                        : len(parent_parts)
                    ]
                    == parent_parts
                )
            ]:
                del filesystem[existing]
        elif whiteout == "remove":
            assert target is not None
            prefix = target.rstrip("/") + "/"
            for existing in [p for p in filesystem if p == target or p.startswith(prefix)]:
                del filesystem[existing]

    # Pass 2 (non-whiteout entries): apply all regular/directory/symlink entries
    # in order against the post-whiteout filesystem.
    for path, entry, label in regular_entries:
        _require_safe_parent_types(filesystem, path, entry["type"], label)
        filesystem[path] = entry


def _require_unprivileged_mode(mode: int, label: str) -> None:
    _reject_setuid_mode(mode, label)
    _reject_setgid_mode(mode, label)
    _reject_sticky_mode(mode, label)


def _reject_setuid_mode(mode: int, label: str) -> None:
    if mode & 0o4000:
        raise CanonicalError(f"{label}: setuid, setgid or sticky bits are prohibited")


def _reject_setgid_mode(mode: int, label: str) -> None:
    if mode & 0o2000:
        raise CanonicalError(f"{label}: setuid, setgid or sticky bits are prohibited")


def _reject_sticky_mode(mode: int, label: str) -> None:
    if mode & 0o1000:
        raise CanonicalError(f"{label}: setuid, setgid or sticky bits are prohibited")


def _require_no_parent_components(components: list[str], label: str) -> None:
    _reject_parent_layer_component(components, label)
    _require_layer_path_within_root(components, label)
    if not components:
        raise CanonicalError(f"{label}.path: unsafe path component")


def _reject_parent_layer_component(components: list[str], label: str) -> None:
    if ".." in components:
        raise CanonicalError(f"{label}.path: unsafe path component")


def _require_layer_path_within_root(components: list[str], label: str) -> None:
    depth = 0
    for component in components:
        depth += -1 if component == ".." else 1
        if depth < 0:
            raise CanonicalError(f"{label}.path: escapes the accumulated root")


def _classify_whiteout(
    parent: str, name: str, entry: Mapping[str, Any], label: str
) -> tuple[str | None, str | None]:
    whiteout = _require_standard_whiteout_marker(name, label)
    if whiteout == "opaque":
        whiteout = "opaque"
        target = None
    elif whiteout == "remove":
        removed = name[4:]
        _require_whiteout_within_root(parent, removed, label)
        target = "/" + "/".join(filter(None, (parent, removed)))
    else:
        return None, None

    # Special entries are not whiteouts and are rejected by their independently
    # owned entry-type decision.  This keeps that control deletion-resistant:
    # disabling it cannot turn a device or FIFO into an honored whiteout.
    if entry["type"] in UNSAFE_LAYER_ENTRY_TYPES:
        return None, None
    _require_whiteout_not_materialized(entry, label)
    return whiteout, target


def _require_standard_whiteout_marker(name: str, label: str) -> str | None:
    if name == ".wh..wh..opq":
        return "opaque"
    if not name.startswith(".wh."):
        return None
    removed = name[4:]
    if not removed or removed in (".", ".."):
        raise CanonicalError(f"{label}.path: invalid OCI whiteout target")
    return "remove"


def _require_whiteout_within_root(parent: str, removed: str, label: str) -> None:
    components = [part for part in (parent + "/" + removed).split("/") if part]
    depth = 0
    for component in components:
        depth += -1 if component == ".." else 1
        if depth < 0:
            raise CanonicalError(f"{label}.path: escapes the accumulated root")


def _require_whiteout_not_materialized(
    entry: Mapping[str, Any], label: str
) -> None:
    if entry["type"] != "REGULAR_FILE" or entry["content"] != b"":
        raise CanonicalError(f"{label}: OCI whiteout must be an empty regular file")


def _reject_duplicate_layer_path(path: str, seen: set[str], label: str) -> None:
    if path in seen:
        raise CanonicalError(f"{label}.path: duplicate path within one layer")


def _require_not_world_writable(mode: int, label: str) -> None:
    if mode & 0o002:
        raise CanonicalError(f"{label}: world-writable entries are prohibited")


def _require_relative_layer_path(relative: str, label: str) -> None:
    _require_nonempty_layer_path(relative, label)
    _require_nonabsolute_layer_path(relative, label)


def _require_nonempty_layer_path(relative: str, label: str) -> None:
    if not relative:
        raise CanonicalError(f"{label}.path: unsafe path component")


def _require_nonabsolute_layer_path(relative: str, label: str) -> None:
    if relative.startswith("/"):
        raise CanonicalError(f"{label}.path: unsafe path component")


def _require_portable_layer_path(relative: str, label: str) -> None:
    _reject_layer_backslash_path(relative, label)
    _reject_layer_nul_path(relative, label)


def _reject_layer_backslash_path(relative: str, label: str) -> None:
    if "\\" in relative:
        raise CanonicalError(f"{label}.path: unsafe path component")


def _reject_layer_nul_path(relative: str, label: str) -> None:
    if "\x00" in relative:
        raise CanonicalError(f"{label}.path: unsafe path component")


def _require_safe_entry_type(entry_type: str, label: str) -> None:
    _require_profile_safe_entry_type(entry_type, label)
    _reject_hard_link_entry(entry_type, label)


def _require_profile_safe_entry_type(entry_type: str, label: str) -> None:
    _reject_block_device_entry(entry_type, label)
    _reject_character_device_entry(entry_type, label)
    _reject_fifo_entry(entry_type, label)
    _reject_socket_entry(entry_type, label)


def _reject_unsafe_entry_type(entry_type: str, prohibited: str, label: str) -> None:
    if entry_type == prohibited:
        raise CanonicalError(
            f"{label}: device, FIFO, socket and hard-link entries are prohibited"
        )


def _reject_block_device_entry(entry_type: str, label: str) -> None:
    _reject_unsafe_entry_type(entry_type, "BLOCK_DEVICE", label)


def _reject_character_device_entry(entry_type: str, label: str) -> None:
    _reject_unsafe_entry_type(entry_type, "CHARACTER_DEVICE", label)


def _reject_fifo_entry(entry_type: str, label: str) -> None:
    _reject_unsafe_entry_type(entry_type, "FIFO", label)


def _reject_socket_entry(entry_type: str, label: str) -> None:
    _reject_unsafe_entry_type(entry_type, "SOCKET", label)


def _reject_hard_link_entry(entry_type: str, label: str) -> None:
    _reject_unsafe_entry_type(entry_type, "HARD_LINK", label)


def _require_safe_parent_types(
    filesystem: dict[str, dict[str, Any]], path: str, entry_type: str, label: str
) -> None:
    """Keep a regular file or link from becoming an entry-path component."""

    components = path.strip("/").split("/")
    _require_directory_ancestors(filesystem, components, label)
    _reject_non_directory_parent_replacement(filesystem, path, entry_type, label)


def _require_directory_ancestors(
    filesystem: dict[str, dict[str, Any]], components: list[str], label: str
) -> None:
    for depth in range(1, len(components)):
        ancestor = "/" + "/".join(components[:depth])
        ancestor_entry = filesystem.get(ancestor)
        if ancestor_entry is not None and ancestor_entry["type"] != "DIRECTORY":
            raise CanonicalError(
                f"{label}.path: parent {ancestor!r} is not a directory"
            )


def _reject_non_directory_parent_replacement(
    filesystem: dict[str, dict[str, Any]], path: str, entry_type: str, label: str
) -> None:
    if entry_type != "DIRECTORY" and any(
        existing.startswith(path + "/") for existing in filesystem
    ):
        raise CanonicalError(
            f"{label}.path: a non-directory cannot replace an entry parent"
        )


def _validate_final_filesystem(
    filesystem: dict[str, dict[str, Any]],
    *,
    active_local_profile_manifest_sha256: str,
    active_local_profile_manifest_bytes: bytes | None = None,
) -> None:
    entrypoint = filesystem.get(ENTRYPOINT)
    _require_entrypoint_present(entrypoint)
    assert entrypoint is not None
    _require_regular_entry_type(entrypoint, "layer filesystem entrypoint")
    _require_entrypoint_owner_mode(entrypoint)
    profile = filesystem.get(EMBEDDED_PROFILE_PATH)
    _require_embedded_profile_present(profile)
    assert profile is not None
    _require_embedded_profile_regular(profile)
    _require_embedded_profile_owner_mode(profile)
    _require_embedded_profile_digest(
        profile["content"], active_local_profile_manifest_sha256
    )
    if active_local_profile_manifest_bytes is not None:
        _require_embedded_profile_exact_bytes(
            profile["content"], active_local_profile_manifest_bytes
        )


def _require_embedded_profile_digest(content: bytes, expected_digest: str) -> None:
    canonical.require_const(
        canonical.sha256_hex(content),
        expected_digest,
        "layer filesystem embedded profile digest",
    )


def _require_entrypoint_present(row: Mapping[str, Any] | None) -> None:
    if row is None:
        raise CanonicalError(f"layer filesystem: {ENTRYPOINT} is absent")


def _require_embedded_profile_present(row: Mapping[str, Any] | None) -> None:
    if row is None:
        raise CanonicalError(f"layer filesystem: {EMBEDDED_PROFILE_PATH} is absent")


def _require_embedded_profile_exact_bytes(content: bytes, expected: bytes) -> None:
    canonical.require_const(
        content,
        expected,
        "layer filesystem embedded profile exact bytes",
    )


def _require_entrypoint_owner_mode(row: dict[str, Any]) -> None:
    _require_entrypoint_root_owner(row)
    _require_entrypoint_mode(row)


def _require_entrypoint_root_owner(row: dict[str, Any]) -> None:
    if row["uid"] != 0 or row["gid"] != 0:
        raise CanonicalError("layer filesystem entrypoint: must be root owned")


def _require_entrypoint_mode(row: dict[str, Any]) -> None:
    if row["mode"] != ENTRYPOINT_MODE:
        raise CanonicalError(
            "layer filesystem entrypoint: mode must be "
            f"{ENTRYPOINT_MODE:04o}, got {row['mode']:04o}"
        )


def _require_embedded_profile_regular(row: dict[str, Any]) -> None:
    if row["type"] != "REGULAR_FILE":
        raise CanonicalError(
            "layer filesystem profile: must be a regular file, not "
            f"{row['type']}"
        )


def _require_embedded_profile_owner_mode(row: dict[str, Any]) -> None:
    _require_embedded_profile_root_owner(row)
    _require_embedded_profile_mode(row)


def _require_embedded_profile_root_owner(row: dict[str, Any]) -> None:
    if row["uid"] != 0 or row["gid"] != 0:
        raise CanonicalError("layer filesystem profile: must be root owned")


def _require_embedded_profile_mode(row: dict[str, Any]) -> None:
    if row["mode"] != EMBEDDED_PROFILE_MODE:
        raise CanonicalError(
            "layer filesystem profile: mode must be "
            f"{EMBEDDED_PROFILE_MODE:04o}, got {row['mode']:04o}"
        )


def _require_regular_entry_type(row: dict[str, Any], label: str) -> None:
    if row["type"] != "REGULAR_FILE":
        raise CanonicalError(f"{label}: must be a regular file, not {row['type']}")
