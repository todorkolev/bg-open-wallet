#!/usr/bin/env python3
"""Verify the complete, offline-rebuilt MobSF OCI image closure.

The implementation lock deliberately records the image-manifest digest rather
than duplicating every transitive descriptor.  This verifier starts at that
digest, verifies every descriptor byte and rejects both missing and
unreferenced OCI blobs.  It then verifies the image configuration, ordered
rootfs diff IDs, repository-owned COPY inputs and every MobSF rule file pinned
by the rule inventory.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import shlex
import stat
import sys
import tarfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
OCI_INDEX_MEDIA_TYPE = "application/vnd.oci.image.index.v1+json"
OCI_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG_MEDIA_TYPE = "application/vnd.oci.image.config.v1+json"
OCI_GZIP_LAYER_MEDIA_TYPE = "application/vnd.oci.image.layer.v1.tar+gzip"
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_EXPECTED_FILE_BYTES = 32 * 1024 * 1024
MAX_LAYER_UNCOMPRESSED_BYTES = 16 * 1024 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED_BYTES = 48 * 1024 * 1024 * 1024
MOBSF_REPOSITORY = "docker.io/opensecurity/mobile-security-framework-mobsf"


class VerificationError(RuntimeError):
    """A fail-closed image verification error."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise VerificationError(message)


def no_duplicate_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise VerificationError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def reject_non_json_number(value: str) -> Any:
    raise VerificationError(f"non-JSON numeric value: {value}")


def parse_json_bytes(data: bytes, source: str) -> Any:
    require(len(data) <= MAX_JSON_BYTES, f"JSON is too large: {source}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise VerificationError(f"JSON is not UTF-8: {source}") from error
    require(not text.startswith("\ufeff"), f"JSON has a byte-order mark: {source}")
    try:
        return json.loads(
            text,
            object_pairs_hook=no_duplicate_object,
            parse_constant=reject_non_json_number,
        )
    except (json.JSONDecodeError, VerificationError) as error:
        if isinstance(error, VerificationError):
            raise
        raise VerificationError(f"invalid JSON in {source}: {error}") from error


def read_regular_file(path: Path, limit: int = MAX_JSON_BYTES) -> bytes:
    try:
        metadata = path.lstat()
    except FileNotFoundError as error:
        raise VerificationError(f"required file is missing: {path}") from error
    require(stat.S_ISREG(metadata.st_mode), f"required path is not a regular file: {path}")
    require(metadata.st_size <= limit, f"required file is too large: {path}")
    data = path.read_bytes()
    require(len(data) == metadata.st_size, f"short read from required file: {path}")
    return data


def read_json_file(path: Path) -> Any:
    return parse_json_bytes(read_regular_file(path), str(path))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_repository_path(repository_root: Path, relative: str) -> Path:
    require(isinstance(relative, str) and relative, "repository path is empty")
    require("\\" not in relative, f"repository path uses a backslash: {relative}")
    pure = PurePosixPath(relative)
    require(not pure.is_absolute(), f"repository path is absolute: {relative}")
    require(
        all(part not in ("", ".", "..") for part in pure.parts),
        f"repository path is not normalized: {relative}",
    )
    candidate = repository_root.joinpath(*pure.parts)
    try:
        candidate.relative_to(repository_root)
    except ValueError as error:
        raise VerificationError(f"repository path escapes root: {relative}") from error
    return candidate


def checked_sha256(value: Any, name: str) -> str:
    require(isinstance(value, str) and SHA256_RE.fullmatch(value) is not None, f"invalid {name}")
    return value


def checked_digest(value: Any, name: str) -> str:
    require(isinstance(value, str) and DIGEST_RE.fullmatch(value) is not None, f"invalid {name}")
    return value


def digest_hex(value: str) -> str:
    match = DIGEST_RE.fullmatch(value)
    require(match is not None, f"invalid SHA-256 digest: {value}")
    return match.group(1)


@dataclass(frozen=True)
class FileExpectation:
    sha256: str
    mode: int | None
    origin: str


@dataclass(frozen=True)
class SourceIdentity:
    version: str
    commit: str
    parent_manifest: str


@dataclass(frozen=True)
class VerificationInputs:
    expected_manifest: str
    expected_files: dict[str, FileExpectation]
    watched_ancestors: set[str]
    source: SourceIdentity


def parse_source_identity(repository_root: Path, version: str) -> SourceIdentity:
    path = repository_root / "scripts/build/mobile-static-assessment/source-availability.txt"
    text = read_regular_file(path, 64 * 1024).decode("utf-8")
    release_match = re.search(r"(?m)^Upstream release: v([^\s]+)$", text)
    commit_match = re.search(r"(?m)^Upstream source commit: ([0-9a-f]{40})$", text)
    manifest_match = re.search(r"(?m)^Upstream linux/amd64 OCI manifest: sha256:([0-9a-f]{64})$", text)
    require(release_match is not None, "source availability omits the upstream release")
    require(commit_match is not None, "source availability omits the upstream commit")
    require(manifest_match is not None, "source availability omits the upstream image manifest")
    require(release_match.group(1) == version, "source availability version differs from toolchains lock")
    return SourceIdentity(version, commit_match.group(1), manifest_match.group(1))


def parse_dockerfile_copies(
    repository_root: Path, source: SourceIdentity
) -> dict[str, FileExpectation]:
    dockerfile_path = repository_root / "scripts/build/mobile-static-assessment/Dockerfile"
    dockerfile = read_regular_file(dockerfile_path, 1024 * 1024).decode("utf-8")
    logical_lines: list[str] = []
    pending = ""
    for physical in dockerfile.splitlines():
        stripped = physical.strip()
        if not stripped or stripped.startswith("#"):
            continue
        pending = f"{pending} {stripped}".strip()
        if pending.endswith("\\"):
            pending = pending[:-1].rstrip()
            continue
        logical_lines.append(pending)
        pending = ""
    require(not pending, "Dockerfile ends in an unterminated continuation")

    from_rows = [line for line in logical_lines if line.upper().startswith("FROM ")]
    require(len(from_rows) == 1, "MobSF Dockerfile must have exactly one FROM row")
    from_parts = shlex.split(from_rows[0], posix=True)
    expected_parent = f"{MOBSF_REPOSITORY}@sha256:{source.parent_manifest}"
    require(from_parts == ["FROM", expected_parent], "MobSF Dockerfile parent image drift")
    require(
        not any(line.upper().startswith("ADD ") for line in logical_lines),
        "MobSF Dockerfile may not use ADD",
    )
    require(
        any(line.upper() == "HEALTHCHECK NONE" for line in logical_lines),
        "MobSF Dockerfile must disable the inherited healthcheck",
    )
    require(any(line == "CMD []" for line in logical_lines), "MobSF Dockerfile command must be empty")

    expectations: dict[str, FileExpectation] = {}
    for line in logical_lines:
        if not line.upper().startswith("COPY "):
            continue
        require("[" not in line, "JSON-form COPY is not accepted by the closure verifier")
        fields = shlex.split(line, posix=True)
        require(fields and fields[0] == "COPY", f"invalid COPY row: {line}")
        mode: int | None = None
        operands: list[str] = []
        for field in fields[1:]:
            if field.startswith("--chmod="):
                require(mode is None, f"duplicate COPY chmod: {line}")
                value = field.removeprefix("--chmod=")
                require(re.fullmatch(r"0?[0-7]{3,4}", value) is not None, f"invalid COPY chmod: {line}")
                mode = int(value, 8)
            elif field.startswith("--"):
                raise VerificationError(f"unsupported COPY option: {field}")
            else:
                operands.append(field)
        require(mode is not None, f"COPY must fix its final mode: {line}")
        require(len(operands) == 2, f"COPY must have one file source and destination: {line}")
        source_path, destination = operands
        require(not any(character in source_path for character in "*?["), f"COPY source is not exact: {line}")
        local_path = safe_repository_path(repository_root, source_path)
        local_bytes = read_regular_file(local_path, MAX_EXPECTED_FILE_BYTES)
        normalized_destination = normalize_rootfs_path(destination, "COPY destination")
        require(destination.startswith("/"), f"COPY destination must be absolute: {line}")
        require(normalized_destination not in expectations, f"duplicate COPY destination: {destination}")
        expectations[normalized_destination] = FileExpectation(
            sha256_bytes(local_bytes), mode, source_path
        )

    required_copy_sources = {
        "scripts/build/mobile-static-assessment/mobsf-offline-assess.py",
        "scripts/build/mobile-static-assessment/mobsf-command-v1.jcs.json",
        "scripts/build/mobile-static-assessment/source-availability.txt",
        "packages/contracts/generated/evidence/mobile-static-assessment-request-v1.schema.json",
        "packages/contracts/generated/evidence/mobile-static-assessment-result-v1.schema.json",
        "packages/contracts/generated/implementation-locks/android-qualification-v1.schema.json",
        "packages/contracts/generated/implementation-locks/apple-development-signing-v1.schema.json",
    }
    copied_sources = {expectation.origin for expectation in expectations.values()}
    require(copied_sources == required_copy_sources, "MobSF Dockerfile COPY input set drift")
    return expectations


def normalize_rootfs_path(value: str, description: str) -> str:
    require(isinstance(value, str) and value, f"empty {description}")
    require("\\" not in value, f"backslash in {description}: {value}")
    stripped = value[1:] if value.startswith("/") else value
    while stripped.startswith("./"):
        stripped = stripped[2:]
    pure = PurePosixPath(stripped)
    require(not pure.is_absolute(), f"absolute {description}: {value}")
    require(
        all(part not in ("", ".", "..") for part in pure.parts),
        f"non-normalized {description}: {value}",
    )
    normalized = str(pure)
    require(normalized not in ("", "."), f"empty normalized {description}: {value}")
    return normalized


def load_verification_inputs(repository_root: Path) -> VerificationInputs:
    lock_path = repository_root / "scripts/build/toolchains.lock.json"
    lock = read_json_file(lock_path)
    require(isinstance(lock, dict), "toolchains lock root is not an object")
    mobile = lock.get("mobile_static_assessment")
    require(isinstance(mobile, dict), "toolchains lock omits mobile_static_assessment")
    require(mobile.get("tool_id") == "MOBSF", "toolchains lock mobile tool is not MOBSF")
    version = mobile.get("version")
    require(isinstance(version, str) and version, "toolchains lock has an invalid MobSF version")
    expected_manifest = checked_sha256(
        mobile.get("container_manifest_sha256"), "MobSF container manifest SHA-256"
    )

    pinned_path_fields = (
        ("policy_path", "policy_sha256"),
        ("config_path", "config_sha256"),
        ("command_path", "command_sha256"),
        ("rule_data_path", "rule_data_sha256"),
        ("assessment_request_schema_path", "assessment_request_schema_sha256"),
        ("normalized_result_schema_path", "normalized_result_schema_sha256"),
    )
    pinned_paths: dict[str, str] = {}
    for path_field, digest_field in pinned_path_fields:
        relative = mobile.get(path_field)
        require(isinstance(relative, str), f"invalid mobile lock path: {path_field}")
        expected = checked_sha256(mobile.get(digest_field), digest_field)
        actual = sha256_bytes(read_regular_file(safe_repository_path(repository_root, relative), MAX_JSON_BYTES))
        require(actual == expected, f"mobile lock input digest mismatch: {relative}")
        pinned_paths[path_field] = relative

    rule_data = read_json_file(safe_repository_path(repository_root, pinned_paths["rule_data_path"]))
    require(isinstance(rule_data, dict), "MobSF rule data root is not an object")
    require(rule_data.get("schema_version") == 1, "MobSF rule data schema version drift")
    require(rule_data.get("rule_data_id") == "MOBSF_PINNED_RULE_INVENTORY_V1", "MobSF rule-data ID drift")
    files = rule_data.get("files")
    require(isinstance(files, list) and files, "MobSF rule inventory has no files")
    expected_files: dict[str, FileExpectation] = {}
    previous_path = ""
    for index, row in enumerate(files):
        require(isinstance(row, dict) and set(row) == {"path", "sha256"}, f"invalid rule file row {index}")
        path = normalize_rootfs_path(row.get("path"), f"rule file path {index}")
        digest = checked_sha256(row.get("sha256"), f"rule file digest {index}")
        require(path > previous_path, "MobSF rule file rows are not sorted and unique")
        require(path not in expected_files, f"duplicate MobSF rule path: {path}")
        expected_files[path] = FileExpectation(digest, None, pinned_paths["rule_data_path"])
        previous_path = path

    source = parse_source_identity(repository_root, version)
    copy_expectations = parse_dockerfile_copies(repository_root, source)
    for path, expectation in copy_expectations.items():
        require(path not in expected_files, f"COPY destination collides with a MobSF rule path: {path}")
        expected_files[path] = expectation

    lock_copy_bindings = {
        pinned_paths["command_path"]: "opt/bgow/contracts/mobsf-command-v1.jcs.json",
        pinned_paths["assessment_request_schema_path"]: "opt/bgow/contracts/mobile-static-assessment-request-v1.schema.json",
        pinned_paths["normalized_result_schema_path"]: "opt/bgow/contracts/mobile-static-assessment-result-v1.schema.json",
    }
    for source_path, destination in lock_copy_bindings.items():
        require(
            destination in expected_files and expected_files[destination].origin == source_path,
            f"locked input is not copied to its fixed image path: {source_path}",
        )

    ancestors: set[str] = set()
    for path in expected_files:
        parts = PurePosixPath(path).parts
        for length in range(1, len(parts)):
            ancestors.add("/".join(parts[:length]))
    return VerificationInputs(expected_manifest, expected_files, ancestors, source)


class OciArchive:
    def __init__(self, path: Path) -> None:
        metadata = path.lstat()
        require(stat.S_ISREG(metadata.st_mode), f"OCI archive is not a regular file: {path}")
        try:
            self.tar = tarfile.open(path, mode="r:")
        except tarfile.TarError as error:
            raise VerificationError(f"invalid uncompressed OCI archive: {error}") from error
        self.members: dict[str, tarfile.TarInfo] = {}
        for member in self.tar.getmembers():
            name = member.name[:-1] if member.isdir() and member.name.endswith("/") else member.name
            require(name and not name.startswith("/"), f"unsafe OCI archive member: {member.name}")
            pure = PurePosixPath(name)
            require(
                all(part not in ("", ".", "..") for part in pure.parts) and str(pure) == name,
                f"non-normalized OCI archive member: {member.name}",
            )
            require(name not in self.members, f"duplicate OCI archive member: {name}")
            require(member.isfile() or member.isdir(), f"non-regular OCI archive member: {name}")
            self.members[name] = member

    def close(self) -> None:
        self.tar.close()

    def regular_names(self) -> set[str]:
        return {name for name, member in self.members.items() if member.isfile()}

    def open_regular(self, name: str) -> BinaryIO:
        member = self.members.get(name)
        require(member is not None and member.isfile(), f"OCI archive file is missing: {name}")
        extracted = self.tar.extractfile(member)
        require(extracted is not None, f"cannot open OCI archive file: {name}")
        return extracted

    def read_regular(self, name: str, limit: int) -> bytes:
        member = self.members.get(name)
        require(member is not None and member.isfile(), f"OCI archive file is missing: {name}")
        require(member.size <= limit, f"OCI archive file is too large: {name}")
        with self.open_regular(name) as source:
            data = source.read(limit + 1)
            require(len(data) == member.size, f"short read from OCI archive file: {name}")
            require(len(data) <= limit, f"OCI archive file is too large: {name}")
            return data


def validate_descriptor(
    descriptor: Any,
    description: str,
    expected_media_type: str,
    require_platform: bool = False,
) -> dict[str, Any]:
    require(isinstance(descriptor, dict), f"{description} descriptor is not an object")
    allowed = {"mediaType", "digest", "size", "annotations"}
    if require_platform:
        allowed.add("platform")
    require(set(descriptor).issubset(allowed), f"unsupported members in {description} descriptor")
    required = {"mediaType", "digest", "size"} | ({"platform"} if require_platform else set())
    require(required.issubset(descriptor), f"missing members in {description} descriptor")
    require(descriptor["mediaType"] == expected_media_type, f"{description} media type drift")
    checked_digest(descriptor["digest"], f"{description} digest")
    require(
        isinstance(descriptor["size"], int)
        and not isinstance(descriptor["size"], bool)
        and descriptor["size"] >= 0,
        f"invalid {description} size",
    )
    if "annotations" in descriptor:
        annotations = descriptor["annotations"]
        require(
            isinstance(annotations, dict)
            and all(isinstance(key, str) and isinstance(value, str) for key, value in annotations.items()),
            f"invalid {description} annotations",
        )
    if require_platform:
        require(
            descriptor["platform"] == {"architecture": "amd64", "os": "linux"},
            f"{description} platform is not exactly linux/amd64",
        )
    return descriptor


def read_descriptor_blob(
    archive: OciArchive, descriptor: dict[str, Any], description: str, limit: int
) -> bytes:
    digest = descriptor["digest"]
    name = f"blobs/sha256/{digest_hex(digest)}"
    member = archive.members.get(name)
    require(member is not None and member.isfile(), f"missing {description} blob: {digest}")
    require(member.size == descriptor["size"], f"{description} descriptor size mismatch")
    data = archive.read_regular(name, limit)
    require(sha256_bytes(data) == digest_hex(digest), f"{description} digest mismatch")
    return data


class HashingReader:
    def __init__(self, source: BinaryIO, limit: int | None = None) -> None:
        self.source = source
        self.hash = hashlib.sha256()
        self.count = 0
        self.limit = limit

    def read(self, size: int = -1) -> bytes:
        data = self.source.read(size)
        if data:
            self.hash.update(data)
            self.count += len(data)
            if self.limit is not None and self.count > self.limit:
                raise VerificationError("decompressed OCI layer exceeds its size limit")
        return data

    def readable(self) -> bool:
        return True


@dataclass(frozen=True)
class RootfsEntry:
    kind: str
    sha256: str | None
    mode: int


def classify_watched_member(
    layer: tarfile.TarFile,
    member: tarfile.TarInfo,
    path: str,
) -> RootfsEntry:
    if member.isfile():
        require(member.size <= MAX_EXPECTED_FILE_BYTES, f"watched rootfs file is too large: {path}")
        extracted = layer.extractfile(member)
        require(extracted is not None, f"cannot read watched rootfs file: {path}")
        digest = hashlib.sha256()
        count = 0
        while True:
            chunk = extracted.read(1024 * 1024)
            if not chunk:
                break
            count += len(chunk)
            require(count <= MAX_EXPECTED_FILE_BYTES, f"watched rootfs file is too large: {path}")
            digest.update(chunk)
        require(count == member.size, f"short watched rootfs file: {path}")
        return RootfsEntry("file", digest.hexdigest(), member.mode & 0o7777)
    if member.isdir():
        return RootfsEntry("directory", None, member.mode & 0o7777)
    if member.issym():
        return RootfsEntry("symlink", None, member.mode & 0o7777)
    if member.islnk():
        return RootfsEntry("hardlink", None, member.mode & 0o7777)
    return RootfsEntry("special", None, member.mode & 0o7777)


def whiteout_effect(path: str) -> tuple[str, str] | None:
    pure = PurePosixPath(path)
    basename = pure.name
    if basename == ".wh..wh..opq":
        parent = str(pure.parent)
        return ("opaque", "" if parent == "." else parent)
    if basename.startswith(".wh."):
        target_name = basename.removeprefix(".wh.")
        require(target_name != "", f"empty rootfs whiteout target: {path}")
        parent = "" if str(pure.parent) == "." else str(pure.parent)
        target = f"{parent}/{target_name}" if parent else target_name
        return ("remove", target)
    return None


def affected_by_whiteout(candidate: str, operation: tuple[str, str]) -> bool:
    kind, target = operation
    if kind == "remove":
        return candidate == target or candidate.startswith(f"{target}/")
    if not target:
        return True
    return candidate.startswith(f"{target}/")


def process_layer(
    archive: OciArchive,
    descriptor: dict[str, Any],
    watched: set[str],
    state: dict[str, RootfsEntry],
    layer_index: int,
) -> tuple[dict[str, RootfsEntry], str, int]:
    digest = descriptor["digest"]
    blob_name = f"blobs/sha256/{digest_hex(digest)}"
    member = archive.members.get(blob_name)
    require(member is not None and member.isfile(), f"missing layer blob {layer_index}: {digest}")
    require(member.size == descriptor["size"], f"layer descriptor size mismatch at index {layer_index}")
    compressed_source = archive.open_regular(blob_name)
    compressed = HashingReader(compressed_source)
    decompressed = HashingReader(gzip.GzipFile(fileobj=compressed, mode="rb"), MAX_LAYER_UNCOMPRESSED_BYTES)
    additions: dict[str, RootfsEntry] = {}
    whiteouts: list[tuple[str, str]] = []
    watched_seen: set[str] = set()
    try:
        with tarfile.open(fileobj=decompressed, mode="r|") as layer:
            for layer_member in layer:
                if layer_member.name in (".", "./"):
                    require(layer_member.isdir(), f"non-directory root entry in layer {layer_index}")
                    continue
                path = normalize_rootfs_path(layer_member.name, f"layer {layer_index} member")
                operation = whiteout_effect(path)
                if operation is not None:
                    require(layer_member.isfile(), f"non-regular rootfs whiteout: {path}")
                    whiteouts.append(operation)
                    continue
                if path in watched:
                    require(path not in watched_seen, f"duplicate watched path in layer {layer_index}: {path}")
                    watched_seen.add(path)
                    additions[path] = classify_watched_member(layer, layer_member, path)
        while decompressed.read(1024 * 1024):
            pass
        while compressed.read(1024 * 1024):
            pass
    except (gzip.BadGzipFile, EOFError, tarfile.TarError, OSError) as error:
        raise VerificationError(f"invalid layer archive at index {layer_index}: {error}") from error
    finally:
        try:
            decompressed.source.close()
        finally:
            compressed_source.close()

    require(compressed.count == member.size, f"short layer blob at index {layer_index}")
    require(compressed.hash.hexdigest() == digest_hex(digest), f"layer digest mismatch at index {layer_index}")
    next_state = {
        path: entry
        for path, entry in state.items()
        if not any(affected_by_whiteout(path, operation) for operation in whiteouts)
    }
    next_state.update(additions)
    return next_state, decompressed.hash.hexdigest(), decompressed.count


def validate_image_config(config: Any, inputs: VerificationInputs) -> list[str]:
    require(isinstance(config, dict), "OCI image config is not an object")
    require(config.get("architecture") == "amd64", "OCI image config architecture drift")
    require(config.get("os") == "linux", "OCI image config OS drift")
    require(config.get("created") == "1970-01-01T00:00:00Z", "OCI image created timestamp is not reproducible")
    runtime = config.get("config")
    require(isinstance(runtime, dict), "OCI runtime config is not an object")
    require(runtime.get("User") == "9901:9901", "MobSF image user drift")
    require(runtime.get("Entrypoint") == ["/opt/bgow/bin/mobsf-offline-assess"], "MobSF image entrypoint drift")
    # OCI/Docker omits the field when Dockerfile `CMD []` resets it; an
    # explicit empty array has the same no-argument semantics.
    require(runtime.get("Cmd") in (None, []), "MobSF image command must be empty")
    require(
        runtime.get("WorkingDir") == "/home/mobsf/Mobile-Security-Framework-MobSF",
        "MobSF image workdir drift",
    )
    healthcheck = runtime.get("Healthcheck")
    require(healthcheck in (None, {"Test": ["NONE"]}), "MobSF inherited healthcheck was not disabled")
    require(runtime.get("OnBuild") in (None, []), "MobSF image has inherited ONBUILD commands")

    environment = runtime.get("Env")
    require(isinstance(environment, list), "MobSF image environment is not an array")
    parsed_environment: dict[str, str] = {}
    for item in environment:
        require(isinstance(item, str) and "=" in item, "invalid MobSF image environment row")
        key, value = item.split("=", 1)
        require(key and key not in parsed_environment, f"duplicate MobSF image environment key: {key}")
        parsed_environment[key] = value
    required_environment = {
        "DJANGO_SUPERUSER_USERNAME": "",
        "DJANGO_SUPERUSER_PASSWORD": "",
        "MOBSF_API_KEY": "",
        "MOBSF_SECRET_KEY": "",
        "MOBSF_UPSTREAM_PROXY_ENABLED": "",
        "MOBSF_VT_ENABLED": "",
        "MOBSF_VT_UPLOAD": "",
        "JAVA_HOME": "/jdk-22.0.2",
        "PATH": "/jdk-22.0.2/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        "TZ": "UTC",
    }
    for key, value in required_environment.items():
        require(parsed_environment.get(key) == value, f"MobSF image environment drift: {key}")

    labels = runtime.get("Labels")
    require(isinstance(labels, dict), "MobSF image labels are not an object")
    expected_labels = {
        "org.opencontainers.image.title": "BG Open Wallet offline MobSF assessment",
        "org.opencontainers.image.version": f"{inputs.source.version}-bgow.1",
        "org.opencontainers.image.licenses": "GPL-3.0-only",
        "org.opencontainers.image.revision": inputs.source.commit,
        "org.opencontainers.image.source": "https://github.com/MobSF/Mobile-Security-Framework-MobSF",
    }
    for key, value in expected_labels.items():
        require(labels.get(key) == value, f"MobSF image label drift: {key}")

    rootfs = config.get("rootfs")
    require(isinstance(rootfs, dict) and set(rootfs) == {"type", "diff_ids"}, "invalid OCI rootfs config")
    require(rootfs.get("type") == "layers", "OCI rootfs type is not layers")
    diff_ids = rootfs.get("diff_ids")
    require(isinstance(diff_ids, list) and diff_ids, "OCI rootfs has no diff IDs")
    for index, diff_id in enumerate(diff_ids):
        checked_digest(diff_id, f"rootfs diff ID {index}")
    return diff_ids


def verify_metadata(path: Path, manifest_digest: str, config_digest: str) -> None:
    metadata = read_json_file(path)
    require(isinstance(metadata, dict), "buildx metadata is not an object")
    require(metadata.get("containerimage.digest") == manifest_digest, "buildx manifest metadata drift")
    require(metadata.get("containerimage.config.digest") == config_digest, "buildx config metadata drift")
    descriptor = metadata.get("containerimage.descriptor")
    if descriptor is not None:
        require(isinstance(descriptor, dict), "buildx descriptor metadata is not an object")
        require(descriptor.get("digest") == manifest_digest, "buildx descriptor digest drift")


def verify_archive(
    archive_path: Path,
    repository_root: Path,
    metadata_path: Path | None,
) -> tuple[str, str, list[str]]:
    inputs = load_verification_inputs(repository_root)
    archive = OciArchive(archive_path)
    try:
        layout = parse_json_bytes(archive.read_regular("oci-layout", 4096), "oci-layout")
        require(layout == {"imageLayoutVersion": "1.0.0"}, "OCI layout version drift")
        index = parse_json_bytes(archive.read_regular("index.json", MAX_JSON_BYTES), "index.json")
        require(isinstance(index, dict), "OCI index is not an object")
        require(set(index).issubset({"schemaVersion", "mediaType", "manifests", "annotations"}), "OCI index members drift")
        require(index.get("schemaVersion") == 2, "OCI index schema version drift")
        require(index.get("mediaType") == OCI_INDEX_MEDIA_TYPE, "OCI index media type drift")
        manifests = index.get("manifests")
        require(isinstance(manifests, list) and len(manifests) == 1, "OCI index must contain exactly one manifest")
        manifest_descriptor = validate_descriptor(
            manifests[0], "image manifest", OCI_MANIFEST_MEDIA_TYPE, require_platform=True
        )
        expected_manifest_digest = f"sha256:{inputs.expected_manifest}"
        require(
            manifest_descriptor["digest"] == expected_manifest_digest,
            "rebuilt image manifest differs from the authoritative toolchains lock",
        )
        manifest_bytes = read_descriptor_blob(
            archive, manifest_descriptor, "image manifest", MAX_JSON_BYTES
        )
        manifest = parse_json_bytes(manifest_bytes, "image manifest")
        require(isinstance(manifest, dict), "OCI image manifest is not an object")
        require(
            set(manifest).issubset({"schemaVersion", "mediaType", "config", "layers", "annotations"}),
            "OCI image manifest members drift",
        )
        require(manifest.get("schemaVersion") == 2, "OCI image manifest schema version drift")
        require(manifest.get("mediaType") == OCI_MANIFEST_MEDIA_TYPE, "OCI image manifest media type drift")
        config_descriptor = validate_descriptor(
            manifest.get("config"), "image config", OCI_CONFIG_MEDIA_TYPE
        )
        layer_rows = manifest.get("layers")
        require(isinstance(layer_rows, list) and layer_rows, "OCI image manifest has no layers")
        layers = [
            validate_descriptor(row, f"layer {index}", OCI_GZIP_LAYER_MEDIA_TYPE)
            for index, row in enumerate(layer_rows)
        ]
        descriptor_digests = [config_descriptor["digest"], *(row["digest"] for row in layers)]
        require(len(descriptor_digests) == len(set(descriptor_digests)), "OCI config/layer descriptor digest reuse")

        closure_blob_names = {
            f"blobs/sha256/{digest_hex(manifest_descriptor['digest'])}",
            *(f"blobs/sha256/{digest_hex(digest)}" for digest in descriptor_digests),
        }
        regular_names = archive.regular_names()
        require(
            regular_names == {"oci-layout", "index.json", *closure_blob_names},
            "OCI archive has missing or unreferenced closure objects",
        )

        config_bytes = read_descriptor_blob(archive, config_descriptor, "image config", MAX_JSON_BYTES)
        config = parse_json_bytes(config_bytes, "image config")
        diff_ids = validate_image_config(config, inputs)
        require(len(diff_ids) == len(layers), "OCI layer/diff-ID count mismatch")

        watched = set(inputs.expected_files) | inputs.watched_ancestors
        state: dict[str, RootfsEntry] = {}
        computed_diff_ids: list[str] = []
        total_uncompressed = 0
        for layer_index, layer_descriptor in enumerate(layers):
            state, diff_id, uncompressed_size = process_layer(
                archive, layer_descriptor, watched, state, layer_index
            )
            total_uncompressed += uncompressed_size
            require(total_uncompressed <= MAX_TOTAL_UNCOMPRESSED_BYTES, "OCI rootfs exceeds its total size limit")
            computed_diff_ids.append(f"sha256:{diff_id}")
        require(computed_diff_ids == diff_ids, "ordered OCI rootfs diff IDs do not match layer bytes")

        for path, expectation in sorted(inputs.expected_files.items()):
            entry = state.get(path)
            require(entry is not None, f"required rootfs file is absent: /{path}")
            require(entry.kind == "file", f"required rootfs path is not a regular file: /{path}")
            require(entry.sha256 == expectation.sha256, f"required rootfs file digest mismatch: /{path}")
            if expectation.mode is not None:
                require(entry.mode == expectation.mode, f"required rootfs file mode mismatch: /{path}")
        for path in inputs.watched_ancestors:
            entry = state.get(path)
            require(
                entry is None or entry.kind == "directory",
                f"required rootfs ancestor is not a directory: /{path}",
            )

        manifest_digest = manifest_descriptor["digest"]
        config_digest = config_descriptor["digest"]
        if metadata_path is not None:
            verify_metadata(metadata_path, manifest_digest, config_digest)
        return manifest_digest, config_digest, [row["digest"] for row in layers]
    finally:
        archive.close()


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path, help="uncompressed OCI layout tar")
    parser.add_argument("--metadata", type=Path, help="buildx --metadata-file output")
    parser.add_argument("--repository-root", required=True, type=Path)
    return parser.parse_args()


def main() -> int:
    arguments = parse_arguments()
    try:
        repository_root = arguments.repository_root.resolve(strict=True)
        require(repository_root.is_dir(), "repository root is not a directory")
        manifest, config, layers = verify_archive(
            arguments.archive, repository_root, arguments.metadata
        )
    except (OSError, VerificationError) as error:
        print(f"mobile-static image verification failed: {error}", file=sys.stderr)
        return 1
    print(
        f"mobile-static image closure OK: manifest={manifest} config={config} "
        f"layers={len(layers)} layer_digests={','.join(layers)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
