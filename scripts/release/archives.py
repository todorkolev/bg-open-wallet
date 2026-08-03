"""Android and iOS byte-level archive safety constraints.

The public validators accept stored archive octets and derive their own entry
tables.  A caller cannot assert an entry list, a byte count or an
``has_extra_octets`` flag: ZIP central-directory and local-header boundaries,
ustar headers, sizes, types and termination are read from the bytes being
admitted.  "Without extraction" means no path is written to a filesystem; it
does not mean trusting a table produced by somebody else.

* The physical IPA is a ZIP with exactly one ``Payload/*.app`` bundle, a
  method allowlist, ratio and depth bounds, and no prepended or trailing
  non-ZIP octets.
* The simulator artifact is an uncompressed POSIX ustar with normalized
  headers, directories before children, and exactly two 512-octet zero blocks
  and nothing after them.

Both reject symlinks that escape their root and both reject duplicate or
case-colliding paths, which is where an archive smuggles a second file into a
verified tree.
"""

from __future__ import annotations

import unicodedata
import io
import plistlib
import stat
import struct
import zipfile
from typing import Any, Callable

from . import canonical
from .canonical import CanonicalError

IPA_ARTIFACT_ID = "ios-wallet-physical-ipa"
IPA_STORED_FILE_MAXIMUM_BYTES = 536870912
IPA_ENTRY_COUNT_MAXIMUM = 100000
IPA_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES = 2147483648
IPA_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES = 536870912
IPA_COMPRESSION_RATIO_MAXIMUM = 100
IPA_PATH_UTF8_MAXIMUM_BYTES = 1024
IPA_PATH_COMPONENT_UTF8_MAXIMUM_BYTES = 255
IPA_PATH_DEPTH_MAXIMUM = 64
SYMLINK_CHAIN_DEPTH_MAXIMUM = 16
ZIP_METHODS_ALLOWED = (0, 8)
APK_SIGNING_BLOCK_MAGIC = b"APK Sig Block 42"
APK_SIGNATURE_SCHEME_V2_BLOCK_ID = 0x7109871A
APK_SIGNATURE_SCHEME_V3_BLOCK_ID = 0xF05368C0
APK_SIGNATURE_SCHEME_BLOCK_IDS = frozenset(
    (APK_SIGNATURE_SCHEME_V2_BLOCK_ID, APK_SIGNATURE_SCHEME_V3_BLOCK_ID)
)

APK_ARTIFACT_IDS = ("android-verifier-apk", "android-wallet-apk")
APK_STORED_FILE_MAXIMUM_BYTES = 2147483648
APK_ENTRY_COUNT_MAXIMUM = 100000
APK_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES = 4294967296
APK_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES = 1073741824
APK_COMPRESSION_RATIO_MAXIMUM = 100
APK_PATH_UTF8_MAXIMUM_BYTES = 1024
APK_PATH_COMPONENT_UTF8_MAXIMUM_BYTES = 255
APK_PATH_DEPTH_MAXIMUM = 64

ZIP_EOCD_SIGNATURE = b"PK\x05\x06"
ZIP_EOCD_SIZE = 22
ZIP_COMMENT_MAXIMUM_BYTES = 65535
ZIP64_EOCD_SIGNATURE = b"PK\x06\x06"
ZIP64_EOCD_FIXED_SIZE = 56
ZIP64_EOCD_MINIMUM_DATA_SIZE = 44
ZIP64_EOCD_LOCATOR_SIGNATURE = b"PK\x06\x07"
ZIP64_EOCD_LOCATOR_SIZE = 20

TAR_ARTIFACT_ID = "ios-wallet-simulator-app-tar"
TAR_ROOT_ENTRY = "bg-open-wallet-synthetic.app/"
TAR_STORED_FILE_MAXIMUM_BYTES = 1073741824
TAR_ENTRY_COUNT_MAXIMUM = 100000
TAR_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES = 1073741824
TAR_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES = 536870912
TAR_NAME_FIELD_MAXIMUM_BYTES = 100
TAR_PREFIX_FIELD_MAXIMUM_BYTES = 155
TAR_PATH_UTF8_MAXIMUM_BYTES = 256
TAR_PATH_COMPONENT_UTF8_MAXIMUM_BYTES = 100
TAR_PATH_DEPTH_MAXIMUM = 64
TAR_ALLOWED_ENTRY_TYPES = ("DIRECTORY", "REGULAR_FILE", "SYMBOLIC_LINK")
TAR_PROHIBITED_ENTRY_TYPES = (
    "BLOCK_DEVICE",
    "CHARACTER_DEVICE",
    "FIFO",
    "HARD_LINK",
    "SOCKET",
)
TAR_DIRECTORY_MODE = 0o755
TAR_SYMLINK_MODE = 0o777
TAR_EXECUTABLE_MODE = 0o755
TAR_REGULAR_MODE = 0o644
TAR_TERMINATION_ZERO_BLOCKS = 2
TAR_BLOCK_OCTETS = 512
PAX_EXTENDED_HEADER_TYPE = b"x"
PAX_GLOBAL_HEADER_TYPE = b"g"
PAX_SEMANTIC_ATTRIBUTE_NAMES = frozenset(
    {
        "path",
        "linkpath",
        "size",
        "schily.filetype",
        "schily.devmajor",
        "schily.devminor",
        "schily.realsize",
        "schily.linkpath",
    }
)
PAX_FILETYPE_BY_ENTRY_TYPE = {
    "REGULAR_FILE": "regular",
    "SYMBOLIC_LINK": "symlink",
    "CHARACTER_DEVICE": "character special",
    "BLOCK_DEVICE": "block special",
    "DIRECTORY": "directory",
    "FIFO": "fifo",
}

IPA_ENTRY_FIELDS = ("path", "type", "method", "compressed_size", "uncompressed_size", "link_target")
TAR_ENTRY_FIELDS = (
    "path",
    "type",
    "mode",
    "size",
    "uid",
    "gid",
    "mtime",
    "uname",
    "gname",
    "link_target",
    "executable",
)

MACH_O_MAGICS = frozenset(
    {
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
        b"\xca\xfe\xba\xbf",
        b"\xbf\xba\xfe\xca",
    }
)


def _require_ipa_stored_file_size(size: int) -> None:
    if size > IPA_STORED_FILE_MAXIMUM_BYTES:
        raise CanonicalError(
            f"ipa: stored file exceeds {IPA_STORED_FILE_MAXIMUM_BYTES} octets"
        )


def _require_ipa_entry_count(count: int) -> None:
    if count > IPA_ENTRY_COUNT_MAXIMUM:
        raise CanonicalError(f"ipa: more than {IPA_ENTRY_COUNT_MAXIMUM} entries")


def _require_ipa_single_entry_size(size: int, label: str) -> None:
    if size > IPA_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES:
        raise CanonicalError(
            f"{label}: entry exceeds the single-entry uncompressed bound"
        )


def _require_ipa_total_size(size: int) -> None:
    if size > IPA_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES:
        raise CanonicalError("ipa: total uncompressed size exceeds its bound")


def _require_ipa_compression_ratio(
    uncompressed: int, compressed: int, label: str
) -> None:
    if (
        compressed > 0
        and uncompressed / compressed > IPA_COMPRESSION_RATIO_MAXIMUM
    ):
        raise CanonicalError(
            f"{label}: compression ratio exceeds {IPA_COMPRESSION_RATIO_MAXIMUM}"
        )


def _require_ipa_zip_method(method: Any, label: str) -> None:
    if method not in ZIP_METHODS_ALLOWED:
        raise CanonicalError(
            f"{label}.method: only STORED (0) and DEFLATE (8) are allowed"
        )


def _require_single_ipa_bundle(bundles: set[str]) -> None:
    if len(bundles) != 1:
        raise CanonicalError(
            f"ipa: expected exactly one Payload app bundle, found {len(bundles)}"
        )


def _require_simulator_stored_file_size(size: int) -> None:
    if size > TAR_STORED_FILE_MAXIMUM_BYTES:
        raise CanonicalError(
            "simulator tar: stored file exceeds "
            f"{TAR_STORED_FILE_MAXIMUM_BYTES} octets"
        )


def _require_simulator_entry_count(count: int) -> None:
    if count > TAR_ENTRY_COUNT_MAXIMUM:
        raise CanonicalError(
            f"simulator tar: more than {TAR_ENTRY_COUNT_MAXIMUM} entries"
        )


def _require_simulator_single_entry_size(size: int, label: str) -> None:
    if size > TAR_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES:
        raise CanonicalError(f"{label}: entry exceeds the single-entry bound")


def _require_simulator_total_size(size: int) -> None:
    if size > TAR_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES:
        raise CanonicalError("simulator tar: total uncompressed size exceeds its bound")


def _require_ipa_safe_path(path: Any, label: str) -> str:
    components = _safe_path_components(path, label)
    _require_ipa_path_maximum(path, label)
    _require_ipa_path_depth(components, label)
    _require_ipa_path_component_maximum(components, label)
    return "/".join(components)


def _safe_path(path: Any, label: str, *, component_maximum: int, path_maximum: int, depth_maximum: int) -> str:
    components = _safe_path_components(path, label)
    _require_path_maximum(path, path_maximum, label)
    _require_path_depth(components, depth_maximum, label)
    _require_path_component_maximum(components, component_maximum, label)
    return "/".join(components)


def _safe_path_components(path: Any, label: str) -> list[str]:
    if not isinstance(path, str) or not path:
        raise CanonicalError(f"{label}: expected a non-empty path")
    _require_archive_path_spelling(path, label)
    _require_path_nfc(path, label)
    components = [part for part in path.split("/") if part]
    _reject_relative_traversal(components, label)
    return components


def _require_path_maximum(path: str, maximum: int, label: str) -> None:
    if len(path.encode("utf-8")) > maximum:
        raise CanonicalError(f"{label}: path exceeds {maximum} UTF-8 octets")


def _require_path_depth(components: list[str], maximum: int, label: str) -> None:
    if len(components) > maximum:
        raise CanonicalError(f"{label}: path depth exceeds {maximum}")


def _require_path_component_maximum(
    components: list[str], maximum: int, label: str
) -> None:
    for part in components:
        if len(part.encode("utf-8")) > maximum:
            raise CanonicalError(
                f"{label}: path component exceeds {maximum} UTF-8 octets"
            )


def _require_path_nfc(path: str, label: str) -> None:
    if unicodedata.normalize("NFC", path) != path:
        raise CanonicalError(f"{label}: path is not UTF-8 NFC normalized")


def _require_ipa_path_maximum(path: str, label: str) -> None:
    if len(path.encode("utf-8")) > IPA_PATH_UTF8_MAXIMUM_BYTES:
        raise CanonicalError(
            f"{label}: path exceeds {IPA_PATH_UTF8_MAXIMUM_BYTES} UTF-8 octets"
        )


def _require_ipa_path_component_maximum(components: list[str], label: str) -> None:
    if any(
        len(component.encode("utf-8")) > IPA_PATH_COMPONENT_UTF8_MAXIMUM_BYTES
        for component in components
    ):
        raise CanonicalError(
            f"{label}: path component exceeds "
            f"{IPA_PATH_COMPONENT_UTF8_MAXIMUM_BYTES} UTF-8 octets"
        )


def _require_ipa_path_depth(components: list[str], label: str) -> None:
    if len(components) > IPA_PATH_DEPTH_MAXIMUM:
        raise CanonicalError(
            f"{label}: path depth exceeds {IPA_PATH_DEPTH_MAXIMUM}"
        )


def _require_ipa_symlink_chain_depth(depth: int, label: str) -> None:
    if depth > SYMLINK_CHAIN_DEPTH_MAXIMUM:
        raise CanonicalError(
            f"{label}: symbolic-link chain exceeds {SYMLINK_CHAIN_DEPTH_MAXIMUM} links"
        )


def _require_simulator_path_component_maximum(
    components: list[str], label: str
) -> None:
    if any(
        len(component.encode("utf-8")) > TAR_PATH_COMPONENT_UTF8_MAXIMUM_BYTES
        for component in components
    ):
        raise CanonicalError(
            f"{label}: path component exceeds "
            f"{TAR_PATH_COMPONENT_UTF8_MAXIMUM_BYTES} UTF-8 octets"
        )


def _require_simulator_path_depth(components: list[str], label: str) -> None:
    if len(components) > TAR_PATH_DEPTH_MAXIMUM:
        raise CanonicalError(
            f"{label}: path depth exceeds {TAR_PATH_DEPTH_MAXIMUM}"
        )


def _require_simulator_symlink_chain_depth(depth: int, label: str) -> None:
    if depth > SYMLINK_CHAIN_DEPTH_MAXIMUM:
        raise CanonicalError(
            f"{label}: symbolic-link chain exceeds {SYMLINK_CHAIN_DEPTH_MAXIMUM} links"
        )


def _reject_relative_traversal(components: list[str], label: str) -> None:
    if any(part == ".." or part == "." for part in components):
        raise CanonicalError(f"{label}: relative traversal components are prohibited")


def _reject_collisions(paths: list[str], label: str) -> None:
    _reject_duplicate_paths(paths, label)
    _reject_case_colliding_paths(paths, label)


def _reject_case_colliding_paths(paths: list[str], label: str) -> None:
    folded = [path.casefold() for path in paths]
    if len(set(paths)) == len(paths) and len(set(folded)) != len(folded):
        raise CanonicalError(f"{label}: a case-colliding path is present")


def _require_archive_path_spelling(path: str, label: str) -> None:
    _reject_absolute_archive_path(path, label)
    _reject_prohibited_archive_path_octet(path, label)


def _reject_prohibited_archive_path_octet(path: str, label: str) -> None:
    _reject_backslash_archive_path(path, label)
    _reject_nul_archive_path(path, label)


def _reject_absolute_archive_path(path: str, label: str) -> None:
    if path.startswith("/"):
        raise CanonicalError(
            f"{label}: absolute, backslash or NUL paths are prohibited"
        )


def _reject_backslash_archive_path(path: str, label: str) -> None:
    if "\\" in path:
        raise CanonicalError(
            f"{label}: absolute, backslash or NUL paths are prohibited"
        )


def _reject_nul_archive_path(path: str, label: str) -> None:
    if "\x00" in path:
        raise CanonicalError(
            f"{label}: absolute, backslash or NUL paths are prohibited"
        )


def _reject_duplicate_paths(paths: list[str], label: str) -> None:
    if len(set(paths)) != len(paths):
        raise CanonicalError(f"{label}: a duplicate path is present")


def _path_is_at_or_below(path: str, root: str) -> bool:
    """Compare archive paths by components, never by string prefix."""

    return _path_components_are_at_or_below(path, root)


def _path_components_are_at_or_below(path: str, root: str) -> bool:
    path_components = tuple(part for part in path.strip("/").split("/") if part)
    root_components = tuple(part for part in root.strip("/").split("/") if part)
    return path_components[: len(root_components)] == root_components


def _resolve_symlink(path: str, target: str, roots: set[str], label: str) -> str:
    _require_relative_symlink_target(target, label)
    base = path.rsplit("/", 1)[0] if "/" in path else ""
    parts = (base.split("/") if base else []) + target.split("/")
    resolved: list[str] = []
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not resolved:
                raise CanonicalError(f"{label}: symlink target escapes the archive root")
            resolved.pop()
            continue
        resolved.append(part)
    joined = "/".join(resolved)
    _require_symlink_within_roots(joined, roots, label)
    return joined


def _require_relative_symlink_target(target: str, label: str) -> None:
    _reject_absolute_symlink_target(target, label)
    _reject_nul_symlink_target(target, label)


def _reject_absolute_symlink_target(target: str, label: str) -> None:
    if target.startswith("/"):
        raise CanonicalError(f"{label}: symlink target must be relative")


def _reject_nul_symlink_target(target: str, label: str) -> None:
    if "\x00" in target:
        raise CanonicalError(f"{label}: symlink target must be relative")


def _require_symlink_within_roots(
    resolved: str, roots: set[str], label: str
) -> None:
    matching_roots = {
        root
        for root in roots
        if _path_components_are_at_or_below(resolved, root)
    }
    if not matching_roots:
        raise CanonicalError(
            f"{label}: symlink target resolves outside the permitted root"
        )
    for root in matching_roots:
        if not _path_is_at_or_below(resolved, root):
            raise CanonicalError(
                f"{label}: symlink target resolves outside the permitted root"
            )


def _reject_symlink_cycles(
    entries: list[dict[str, Any]], roots: set[str], label: str,
    *, require_chain_depth: Callable[[int, str], None] | None = None,
) -> None:
    """Resolve the admitted link graph, including links in path components.

    A link target need not equal another link path to traverse it.  For
    example, ``A -> B/child`` traverses the link at ``B`` before it can reach
    ``child``.  Following only exact target names therefore misses the
    component-mediated cycle ``A -> B/child`` / ``B -> A/child``.
    """

    links = {
        entry["path"].rstrip("/"): _resolve_symlink(
            entry["path"],
            entry["link_target"],
            roots,
            f"{label} symlink {entry['path']!r}",
        ).rstrip("/")
        for entry in entries
        if entry["type"] == "SYMBOLIC_LINK"
    }
    for origin in sorted(links):
        seen: set[str] = set()
        cursor = origin
        depth = 0
        while True:
            components = cursor.split("/")
            traversed_link = next(
                (
                    "/".join(components[:index])
                    for index in range(1, len(components) + 1)
                    if "/".join(components[:index]) in links
                ),
                None,
            )
            if traversed_link is None:
                break
            if traversed_link in seen:
                raise CanonicalError(
                    f"{label}: symbolic-link cycle at {traversed_link!r}"
                )
            seen.add(traversed_link)
            remainder = components[len(traversed_link.split("/")) :]
            cursor = "/".join(
                part for part in (links[traversed_link], *remainder) if part
            )
            depth += 1
            if require_chain_depth is not None:
                require_chain_depth(depth, label)
            elif depth > SYMLINK_CHAIN_DEPTH_MAXIMUM:
                raise CanonicalError(
                    f"{label}: symbolic-link chain exceeds "
                    f"{SYMLINK_CHAIN_DEPTH_MAXIMUM} links"
                )


def validate_ipa_archive(raw: bytes) -> dict[str, Any]:
    """Validate one exact stored IPA ZIP without extracting it."""

    entries = _zip_entries(
        raw,
        label="ipa",
        stored_maximum=IPA_STORED_FILE_MAXIMUM_BYTES,
        single_entry_maximum=IPA_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES,
        total_maximum=IPA_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES,
        compression_ratio_maximum=IPA_COMPRESSION_RATIO_MAXIMUM,
        require_stored_size=_require_ipa_stored_file_size,
        require_single_entry_size=_require_ipa_single_entry_size,
        require_total_size=_require_ipa_total_size,
        require_compression_ratio=_require_ipa_compression_ratio,
    )
    return _validate_ipa_entries(entries)


def validate_apk_archive(raw: bytes) -> dict[str, Any]:
    """Validate one Android APK from its exact ZIP octets without extraction."""

    entries = _zip_entries(
        raw,
        label="apk",
        stored_maximum=APK_STORED_FILE_MAXIMUM_BYTES,
        single_entry_maximum=APK_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES,
        total_maximum=APK_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES,
        compression_ratio_maximum=APK_COMPRESSION_RATIO_MAXIMUM,
        allow_apk_signing_block=True,
    )
    if not entries or len(entries) > APK_ENTRY_COUNT_MAXIMUM:
        raise CanonicalError("apk: invalid entry cardinality")
    paths: list[str] = []
    for index, entry in enumerate(entries):
        label = f"apk entry[{index}]"
        path = _safe_path(
            entry["path"],
            label,
            component_maximum=APK_PATH_COMPONENT_UTF8_MAXIMUM_BYTES,
            path_maximum=APK_PATH_UTF8_MAXIMUM_BYTES,
            depth_maximum=APK_PATH_DEPTH_MAXIMUM,
        )
        paths.append(path)
        _require_apk_method(entry["method"], label)
        _reject_apk_symlink(entry["type"], label)
    _reject_collisions(paths, "apk")
    return {
        "entries": len(entries),
        "uncompressed_total": sum(entry["uncompressed_size"] for entry in entries),
    }


def _require_apk_method(method: Any, label: str) -> None:
    if method not in ZIP_METHODS_ALLOWED:
        raise CanonicalError(
            f"{label}.method: only STORED (0) and DEFLATE (8) are allowed"
        )


def _reject_apk_symlink(entry_type: str, label: str) -> None:
    if entry_type == "SYMBOLIC_LINK":
        raise CanonicalError(f"{label}: symbolic links are prohibited in an APK")


def _zip_entries(
    raw: bytes,
    *,
    label: str,
    stored_maximum: int,
    single_entry_maximum: int,
    total_maximum: int,
    compression_ratio_maximum: int,
    require_stored_size: Callable[[int], None] | None = None,
    require_single_entry_size: Callable[[int, str], None] | None = None,
    require_total_size: Callable[[int], None] | None = None,
    require_compression_ratio: Callable[[int, int, str], None] | None = None,
    allow_apk_signing_block: bool = False,
) -> list[dict[str, Any]]:
    """Derive a ZIP entry table and prove the ZIP occupies all input octets."""

    if require_stored_size is not None:
        require_stored_size(len(raw))
    elif len(raw) > stored_maximum:
        raise CanonicalError(f"{label}: stored file exceeds {stored_maximum} octets")
    eocd, end_record = find_exact_zip_eocd(
        raw, label, allow_comment_extent_mismatch_for_rejection=True
    )
    (
        _signature,
        disk,
        central_disk,
        disk_entries,
        total_entries,
        central_size,
        central_offset,
        comment_size,
    ) = end_record
    _require_single_disk_zip(disk, central_disk, disk_entries, total_entries, label)
    _reject_zip64(disk_entries, total_entries, central_size, central_offset, label)
    if central_offset + central_size != eocd:
        raise CanonicalError(
            f"{label}: central directory does not exactly precede the ZIP end record"
        )
    _require_zip_exact_stored_extent(
        eocd_end=eocd + ZIP_EOCD_SIZE + comment_size,
        stored_size=len(raw),
        local_header_offsets=(),
        label=label,
    )
    _validate_zip_header_relations(
        raw,
        label=label,
        central_offset=central_offset,
        central_size=central_size,
        total_entries=total_entries,
        allow_apk_signing_block=allow_apk_signing_block,
    )

    try:
        with zipfile.ZipFile(
            io.BytesIO(_zipfile_parser_view(raw, eocd)), "r"
        ) as archive:
            infos = archive.infolist()
            if len(infos) != total_entries:
                raise CanonicalError(f"{label}: central-directory entry count mismatch")
            _require_zip_exact_stored_extent(
                eocd_end=eocd + 22 + comment_size,
                stored_size=len(raw),
                local_header_offsets=tuple(info.header_offset for info in infos),
                label=label,
            )
            rows: list[dict[str, Any]] = []
            streamed_total = 0
            for index, info in enumerate(infos):
                _reject_zip_encryption(info.flag_bits, label, index)
                unix_mode = (info.external_attr >> 16) & 0xFFFF
                file_type = stat.S_IFMT(unix_mode)
                if info.is_dir():
                    kind = "DIRECTORY"
                elif file_type == stat.S_IFLNK:
                    kind = "SYMBOLIC_LINK"
                elif file_type in (0, stat.S_IFREG):
                    kind = "REGULAR_FILE"
                else:
                    raise CanonicalError(
                        f"{label} entry[{index}]: non-file ZIP entry type is prohibited"
                    )
                if require_single_entry_size is not None:
                    require_single_entry_size(
                        info.file_size, f"{label} entry[{index}]"
                    )
                elif info.file_size > single_entry_maximum:
                    raise CanonicalError(
                        f"{label} entry[{index}]: declared size exceeds its bound"
                    )
                if require_compression_ratio is not None:
                    require_compression_ratio(
                        info.file_size,
                        info.compress_size,
                        f"{label} entry[{index}]",
                    )
                elif (
                    info.compress_size
                    and info.file_size / info.compress_size > compression_ratio_maximum
                ):
                    raise CanonicalError(
                        f"{label} entry[{index}]: declared compression ratio exceeds its bound"
                    )
                content = bytearray()
                actual = 0
                with archive.open(info, "r") as member:
                    while chunk := member.read(1024 * 1024):
                        actual += len(chunk)
                        streamed_total += len(chunk)
                        if require_single_entry_size is not None:
                            require_single_entry_size(
                                actual, f"{label} entry[{index}]"
                            )
                        elif actual > single_entry_maximum:
                            raise CanonicalError(
                                f"{label} entry[{index}]: expanded beyond its bound"
                            )
                        if require_total_size is not None:
                            require_total_size(streamed_total)
                        elif streamed_total > total_maximum:
                            raise CanonicalError(f"{label}: expanded total exceeds its bound")
                        if kind == "SYMBOLIC_LINK":
                            content.extend(chunk)
                if actual != info.file_size:
                    raise CanonicalError(
                        f"{label} entry[{index}]: decompressed size mismatch"
                    )
                link_target = ""
                if kind == "SYMBOLIC_LINK":
                    if len(content) > IPA_PATH_UTF8_MAXIMUM_BYTES:
                        raise CanonicalError(
                            f"{label} entry[{index}]: symlink target is oversized"
                        )
                    link_target = bytes(content).decode("utf-8")
                rows.append(
                    {
                        "path": info.filename,
                        "type": kind,
                        "method": info.compress_type,
                        "compressed_size": info.compress_size,
                        "uncompressed_size": info.file_size,
                        "link_target": link_target,
                    }
                )
    except (zipfile.BadZipFile, UnicodeDecodeError, RuntimeError) as error:
        raise CanonicalError(f"{label}: invalid ZIP bytes: {error}") from error
    return rows


def find_exact_zip_eocd(
    raw: bytes,
    label: str,
    *,
    missing_message: str = "ZIP end-of-central-directory record is missing",
    comment_extent_message: str = (
        "prepended or trailing non-ZIP octets are prohibited"
    ),
    central_extent_message: str = (
        "central directory does not exactly precede the ZIP end record"
    ),
    allow_comment_extent_mismatch_for_rejection: bool = False,
    resolve_zip64: bool = False,
) -> tuple[int, tuple[bytes, int, int, int, int, int, int, int]]:
    """Locate the EOCD whose declared regions occupy the exact archive.

    A ZIP comment is arbitrary bytes and may itself contain an EOCD signature.
    Arithmetic alone cannot distinguish such bytes from the real record.
    Candidates are therefore considered from the end backwards until the
    declared entry count parses as one exact central directory and the declared
    comment ends at the final stored octet.  A structurally present ZIP64 end
    record is used to establish that identity.  By default the classic values
    are still returned so the physical archive lane can enforce its pinned
    ZIP64 prohibition; ``resolve_zip64`` returns the authoritative values for a
    caller whose contract admits ZIP64.
    """

    lower = max(0, len(raw) - ZIP_EOCD_SIZE - ZIP_COMMENT_MAXIMUM_BYTES)
    before = len(raw)
    saw_comment_extent = False
    saw_central_extent = False
    structural_candidates: list[
        tuple[
            int,
            tuple[bytes, int, int, int, int, int, int, int],
            bool,
        ]
    ] = []
    while before > lower:
        offset = raw.rfind(ZIP_EOCD_SIGNATURE, lower, before)
        if offset < 0:
            break
        before = offset
        if offset + ZIP_EOCD_SIZE > len(raw):
            continue
        values = struct.unpack_from("<4s4H2LH", raw, offset)
        comment_size = values[7]
        comment_extent = offset + ZIP_EOCD_SIZE + comment_size == len(raw)
        effective_values = values
        central_boundary = offset
        zip64 = _zip64_eocd_values(raw, offset, values)
        if zip64 is not None:
            effective_values, central_boundary = zip64
        central_size = effective_values[5]
        central_offset = effective_values[6]
        central_arithmetic = (
            central_offset <= central_boundary
            and central_size <= central_boundary - central_offset
            and central_offset + central_size == central_boundary
        )
        central_extent = central_arithmetic and _zip_central_directory_is_structural(
            raw, effective_values
        )
        if central_extent:
            structural_candidates.append(
                (
                    offset,
                    effective_values if resolve_zip64 else values,
                    comment_extent,
                )
            )
        saw_comment_extent = saw_comment_extent or comment_extent
        saw_central_extent = saw_central_extent or central_arithmetic
    if len(structural_candidates) > 1:
        raise CanonicalError(
            f"{label}: multiple structurally valid ZIP end records are prohibited"
        )
    if structural_candidates:
        offset, selected_values, comment_extent = structural_candidates[0]
        if comment_extent:
            return offset, selected_values
    if (
        allow_comment_extent_mismatch_for_rejection
        and structural_candidates
    ):
        # This is never an accepted EOCD.  It lets the archive lane preserve
        # its dedicated exact-stored-extent enforcement and deletion proof.
        offset, selected_values, _comment_extent = structural_candidates[0]
        return offset, selected_values
    if saw_central_extent:
        raise CanonicalError(f"{label}: {comment_extent_message}")
    if saw_comment_extent:
        raise CanonicalError(f"{label}: {central_extent_message}")
    raise CanonicalError(f"{label}: {missing_message}")


def _zip64_eocd_values(
    raw: bytes,
    classic_offset: int,
    classic: tuple[bytes, int, int, int, int, int, int, int],
) -> tuple[tuple[bytes, int, int, int, int, int, int, int], int] | None:
    """Resolve one immediately adjacent, internally consistent ZIP64 ending."""

    sentinels = (0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF)
    locator_offset = classic_offset - ZIP64_EOCD_LOCATOR_SIZE
    if locator_offset < 0:
        return None
    try:
        locator = struct.unpack_from("<4sLQL", raw, locator_offset)
    except struct.error:
        return None
    if locator[0] != ZIP64_EOCD_LOCATOR_SIGNATURE:
        return None

    zip64_offset = locator[2]
    if zip64_offset < 0 or zip64_offset + ZIP64_EOCD_FIXED_SIZE > locator_offset:
        return None
    try:
        zip64 = struct.unpack_from("<4sQ2H2L4Q", raw, zip64_offset)
    except struct.error:
        return None
    if (
        zip64[0] != ZIP64_EOCD_SIGNATURE
        or zip64[1] != ZIP64_EOCD_MINIMUM_DATA_SIZE
        or zip64_offset + 12 + zip64[1] != locator_offset
        or zip64[3] < 45
        or locator[1] != zip64[4]
        or locator[1] != 0
        or locator[3] != 1
    ):
        return None

    authoritative = (zip64[4], zip64[5], zip64[6], zip64[7], zip64[8], zip64[9])
    if any(
        classic_value != sentinel and classic_value != authoritative_value
        for classic_value, authoritative_value, sentinel in zip(
            classic[1:7], authoritative, sentinels, strict=True
        )
    ):
        return None

    return (
        (
            classic[0],
            authoritative[0],
            authoritative[1],
            authoritative[2],
            authoritative[3],
            authoritative[4],
            authoritative[5],
            classic[7],
        ),
        zip64_offset,
    )


def _zip_central_directory_is_structural(
    raw: bytes, values: tuple[bytes, int, int, int, int, int, int, int]
) -> bool:
    """Prove that one EOCD points at its exact declared central directory."""

    total_entries = values[4]
    central_size = values[5]
    central_offset = values[6]
    central_end = central_offset + central_size
    if central_offset < 0 or central_end > len(raw):
        return False

    offset = central_offset
    local_offsets: list[int] = []
    for _index in range(total_entries):
        if offset + 46 > central_end:
            return False
        try:
            row = struct.unpack_from("<4s6H3L5H2L", raw, offset)
        except struct.error:
            return False
        if row[0] != b"PK\x01\x02":
            return False
        row_end = offset + 46 + row[10] + row[11] + row[12]
        if row_end > central_end:
            return False
        local_offsets.append(row[16])
        offset = row_end

    if offset != central_end:
        return False
    if total_entries == 0:
        return central_offset == 0
    return bool(local_offsets) and min(local_offsets) == 0


def _zipfile_parser_view(raw: bytes, eocd: int) -> bytes:
    """Remove only the already-bounded comment from the stdlib parser view.

    Python's ``zipfile`` searches for the last EOCD signature and documents an
    assumption that the signature is absent from comments.  Structural checks
    operate on ``raw``; this view only makes that impossible-by-construction
    assumption true for the downstream member parser.
    """

    if eocd + ZIP_EOCD_SIZE == len(raw):
        return raw
    return raw[: eocd + ZIP_EOCD_SIZE - 2] + b"\0\0"


def zipfile_parser_view(raw: bytes, label: str) -> bytes:
    """Return a stdlib-safe parser view after proving the exact ZIP extent."""

    eocd, _end_record = find_exact_zip_eocd(raw, label)
    return _zipfile_parser_view(raw, eocd)


def _require_zip_exact_stored_extent(
    *,
    eocd_end: int,
    stored_size: int,
    local_header_offsets: tuple[int, ...],
    label: str,
) -> None:
    """Require the parsed ZIP to occupy every supplied stored octet."""

    if eocd_end != stored_size or (
        local_header_offsets and min(local_header_offsets) != 0
    ):
        raise CanonicalError(
            f"{label}: prepended or trailing non-ZIP octets are prohibited"
        )


def _require_single_disk_zip(
    disk: int,
    central_disk: int,
    disk_entries: int,
    total_entries: int,
    label: str,
) -> None:
    _require_zip_disk_fields_zero(disk, central_disk, label)
    _require_zip_central_directory_single_volume(
        disk_entries, total_entries, label
    )


def _require_zip_disk_fields_zero(
    disk: int, central_disk: int, label: str
) -> None:
    _require_zip_disk_number_zero(disk, label)
    _require_zip_central_disk_zero(central_disk, label)


def _require_zip_central_directory_single_volume(
    disk_entries: int, total_entries: int, label: str
) -> None:
    _require_zip_split_entry_counts_equal(disk_entries, total_entries, label)


def _require_zip_disk_number_zero(disk: int, label: str) -> None:
    if disk != 0:
        raise CanonicalError(f"{label}: multi-disk ZIP archives are prohibited")


def _require_zip_central_disk_zero(central_disk: int, label: str) -> None:
    if central_disk != 0:
        raise CanonicalError(f"{label}: multi-disk ZIP archives are prohibited")


def _require_zip_split_entry_counts_equal(
    disk_entries: int, total_entries: int, label: str
) -> None:
    if disk_entries != total_entries:
        raise CanonicalError(f"{label}: split central directories are prohibited")


def _reject_zip64(
    disk_entries: int,
    total_entries: int,
    central_size: int,
    central_offset: int,
    label: str,
) -> None:
    _reject_zip64_disk_entry_sentinel(disk_entries, label)
    _reject_zip64_total_entry_sentinel(total_entries, label)
    _reject_zip64_central_size_sentinel(central_size, label)
    _reject_zip64_central_offset_sentinel(central_offset, label)


def _raise_zip64(label: str) -> None:
    raise CanonicalError(f"{label}: ZIP64 is outside the bounded archive profile")


def _reject_zip64_disk_entry_sentinel(value: int, label: str) -> None:
    if value == 0xFFFF:
        _raise_zip64(label)


def _reject_zip64_total_entry_sentinel(value: int, label: str) -> None:
    if value == 0xFFFF:
        _raise_zip64(label)


def _reject_zip64_central_size_sentinel(value: int, label: str) -> None:
    if value == 0xFFFFFFFF:
        _raise_zip64(label)


def _reject_zip64_central_offset_sentinel(value: int, label: str) -> None:
    if value == 0xFFFFFFFF:
        _raise_zip64(label)


def _reject_zip_encryption(flags: int, label: str, index: int) -> None:
    if flags & 0x1:
        raise CanonicalError(
            f"{label} entry[{index}]: encrypted ZIP entries are prohibited"
        )


def _require_nonoverlapping_zip_ranges(
    *,
    label: str,
    ordered_offsets: list[int] | None = None,
    data_end: int | None = None,
    boundary: int | None = None,
    index: int = 0,
) -> None:
    if ordered_offsets is not None:
        _reject_repeated_zip_offsets(ordered_offsets, label)
    if data_end is not None and boundary is not None:
        _reject_zip_extent_overlap(data_end, boundary, label, index)


def _reject_repeated_zip_offsets(ordered_offsets: list[int], label: str) -> None:
    if len(ordered_offsets) != len(set(ordered_offsets)):
        raise CanonicalError(f"{label}: local header offsets repeat")


def _reject_zip_extent_overlap(
    data_end: int, boundary: int, label: str, index: int
) -> None:
    if data_end > boundary:
        raise CanonicalError(
            f"{label}: compressed entry[{index}] overlaps another record"
        )


def _require_zip_data_descriptor_consistency(
    *,
    flags: int,
    descriptor: bytes,
    local_values: tuple[int, int, int],
    central_values: tuple[int, int, int],
    label: str,
    index: int,
) -> None:
    if flags & 0x08:
        if len(descriptor) == 16 and descriptor[:4] == b"PK\x07\x08":
            descriptor = descriptor[4:]
        _reject_invalid_zip_descriptor_extent(descriptor, label, index)
        # Reachable only when the exact extent enforcement is deleted by the
        # mutation sweep; production rejects above before unpacking.
        if len(descriptor) != 12:
            return
        descriptor_values = struct.unpack("<3L", descriptor)
        _require_zip_descriptor_crc(
            descriptor_values[0], central_values[0], label, index
        )
        _require_zip_descriptor_sizes(
            descriptor_values[1:3], central_values[1:3], label, index
        )
        _require_zip_local_descriptor_placeholders(
            local_values, central_values, label, index
        )
    else:
        _reject_undeclared_zip_descriptor_bytes(descriptor, label, index)
        _require_zip_descriptor_crc(central_values[0], central_values[0], label, index)
        _require_zip_descriptor_sizes(
            central_values[1:3], central_values[1:3], label, index
        )
        _require_zip_local_descriptor_placeholders(
            local_values, central_values, label, index
        )
        _require_zip_local_central_values_equal_without_descriptor(
            local_values, central_values, label, index
        )


def _reject_invalid_zip_descriptor_extent(
    descriptor: bytes, label: str, index: int
) -> None:
    if len(descriptor) != 12:
        raise CanonicalError(
            f"{label}: data descriptor entry[{index}] has an invalid extent"
        )


def _reject_undeclared_zip_descriptor_bytes(
    descriptor: bytes, label: str, index: int
) -> None:
    if descriptor:
        raise CanonicalError(f"{label}: undeclared bytes follow local entry[{index}]")


def _require_zip_local_central_values_equal_without_descriptor(
    local_values: tuple[int, int, int],
    central_values: tuple[int, int, int],
    label: str,
    index: int,
) -> None:
    if local_values != central_values:
        raise CanonicalError(
            f"{label}: local and central sizes or CRC differ for entry[{index}]"
        )


def _raise_zip_descriptor_mismatch(label: str, index: int) -> None:
    raise CanonicalError(
        f"{label}: data descriptor entry[{index}] differs from its central row"
    )


def _require_zip_descriptor_crc(
    value: int, expected: int, label: str, index: int
) -> None:
    if value != expected:
        _raise_zip_descriptor_mismatch(label, index)


def _require_zip_descriptor_compressed_size(
    value: int, expected: int, label: str, index: int
) -> None:
    if value != expected:
        _raise_zip_descriptor_mismatch(label, index)


def _require_zip_descriptor_uncompressed_size(
    value: int, expected: int, label: str, index: int
) -> None:
    if value != expected:
        _raise_zip_descriptor_mismatch(label, index)


def _require_zip_descriptor_sizes(
    values: tuple[int, int],
    expected: tuple[int, int],
    label: str,
    index: int,
) -> None:
    _require_zip_descriptor_compressed_size(
        values[0], expected[0], label, index
    )
    _require_zip_descriptor_uncompressed_size(
        values[1], expected[1], label, index
    )


def _raise_zip_local_placeholder_mismatch(label: str, index: int) -> None:
    raise CanonicalError(
        f"{label}: local descriptor placeholders are inconsistent for entry[{index}]"
    )


def _require_zip_local_descriptor_crc_placeholder(
    value: int, expected: int, label: str, index: int
) -> None:
    if value not in (0, expected):
        _raise_zip_local_placeholder_mismatch(label, index)


def _require_zip_local_descriptor_compressed_placeholder(
    value: int, expected: int, label: str, index: int
) -> None:
    if value not in (0, expected):
        _raise_zip_local_placeholder_mismatch(label, index)


def _require_zip_local_descriptor_uncompressed_placeholder(
    value: int, expected: int, label: str, index: int
) -> None:
    if value not in (0, expected):
        _raise_zip_local_placeholder_mismatch(label, index)


def _require_zip_local_descriptor_placeholders(
    values: tuple[int, int, int],
    expected: tuple[int, int, int],
    label: str,
    index: int,
) -> None:
    _require_zip_local_descriptor_crc_placeholder(
        values[0], expected[0], label, index
    )
    _require_zip_local_descriptor_compressed_placeholder(
        values[1], expected[1], label, index
    )
    _require_zip_local_descriptor_uncompressed_placeholder(
        values[2], expected[2], label, index
    )


def _require_apk_signing_block(
    raw: bytes, block_start: int, central_offset: int, label: str
) -> None:
    """Validate a structurally bound v2/v3 APK Signing Block in a known gap.

    The block is not a ZIP record.  Android places it immediately before the
    central directory and binds its extent with equal leading and trailing
    uint64 sizes.  Signature validity remains the separately required
    apksigner assessment.  The caller first derives ``block_start`` from the
    final local entry and its optional data descriptor, so member payload
    octets can never be mistaken for this structure.
    """

    magic_size = len(APK_SIGNING_BLOCK_MAGIC)
    footer_size = 8 + magic_size
    region_size = central_offset - block_start
    if region_size < footer_size + 8:
        raise CanonicalError(
            f"{label}: undeclared bytes do not form an APK Signing Block: "
            "invalid extent"
        )
    trailing_size_offset = central_offset - footer_size
    if (
        raw[central_offset - magic_size : central_offset]
        != APK_SIGNING_BLOCK_MAGIC
    ):
        raise CanonicalError(
            f"{label}: undeclared bytes do not form an APK Signing Block: "
            "magic differs"
        )
    block_size = struct.unpack_from("<Q", raw, trailing_size_offset)[0]
    total_size = block_size + 8
    if block_size < footer_size or total_size != region_size:
        raise CanonicalError(f"{label}: APK Signing Block has an invalid extent")
    leading_size = struct.unpack_from("<Q", raw, block_start)[0]
    if leading_size != block_size:
        raise CanonicalError(f"{label}: APK Signing Block sizes differ")

    pair_offset = block_start + 8
    signature_scheme_ids: set[int] = set()
    while pair_offset < trailing_size_offset:
        if pair_offset + 8 > trailing_size_offset:
            raise CanonicalError(
                f"{label}: APK Signing Block pair length is truncated"
            )
        pair_size = struct.unpack_from("<Q", raw, pair_offset)[0]
        if pair_size < 4:
            raise CanonicalError(
                f"{label}: APK Signing Block pair has an invalid extent"
            )
        pair_end = pair_offset + 8 + pair_size
        if pair_end > trailing_size_offset:
            raise CanonicalError(
                f"{label}: APK Signing Block pair overruns the block"
            )
        pair_id = struct.unpack_from("<L", raw, pair_offset + 8)[0]
        if pair_id in APK_SIGNATURE_SCHEME_BLOCK_IDS:
            if pair_size == 4:
                raise CanonicalError(
                    f"{label}: APK signature-scheme pair has an empty value"
                )
            signature_scheme_ids.add(pair_id)
        pair_offset = pair_end
    if pair_offset != trailing_size_offset:
        raise CanonicalError(f"{label}: APK Signing Block pair extent is inconsistent")
    if not signature_scheme_ids:
        raise CanonicalError(
            f"{label}: APK Signing Block has no v2 or v3 signature-scheme pair"
        )


def _zip_data_descriptor_end(
    raw: bytes,
    *,
    data_end: int,
    flags: int,
    central_values: tuple[int, int, int],
) -> int:
    """Derive the final member extent without consuming any following gap."""

    if not flags & 0x08:
        return data_end
    expected = struct.pack("<3L", *central_values)
    if raw[data_end : data_end + 12] == expected:
        return data_end + 12
    if raw[data_end : data_end + 4] == b"PK\x07\x08":
        return data_end + 16
    return data_end + 12


def _raise_zip_header_identity_mismatch(label: str, index: int) -> None:
    raise CanonicalError(
        f"{label}: local and central header identity differs for entry[{index}]"
    )


def _require_zip_local_central_header_identity(
    *,
    signature: bytes,
    local_name: bytes,
    central_name: bytes,
    flags: int,
    central_flags: int,
    method: int,
    central_method: int,
    crc: int,
    central_crc: int,
    compressed: int,
    central_compressed: int,
    uncompressed: int,
    central_uncompressed: int,
    label: str,
    index: int,
) -> None:
    _require_zip_local_offset_identity(signature, label, index)
    _require_zip_local_name_identity(local_name, central_name, label, index)
    _require_zip_local_flags_identity(flags, central_flags, label, index)
    _require_zip_local_method_identity(method, central_method, label, index)
    _require_zip_local_crc_identity(crc, central_crc, flags, label, index)
    _require_zip_local_sizes_identity(
        (compressed, uncompressed),
        (central_compressed, central_uncompressed),
        flags,
        label,
        index,
    )


def _require_zip_local_offset_identity(
    signature: bytes, label: str, index: int
) -> None:
    if signature != b"PK\x03\x04":
        _raise_zip_header_identity_mismatch(label, index)


def _require_zip_local_name_identity(
    value: bytes, expected: bytes, label: str, index: int
) -> None:
    if value != expected:
        _raise_zip_header_identity_mismatch(label, index)


def _require_zip_local_flags_identity(
    value: int, expected: int, label: str, index: int
) -> None:
    if value != expected:
        _raise_zip_header_identity_mismatch(label, index)


def _require_zip_local_method_identity(
    value: int, expected: int, label: str, index: int
) -> None:
    if value != expected:
        _raise_zip_header_identity_mismatch(label, index)


def _require_zip_local_crc_identity(
    value: int, expected: int, flags: int, label: str, index: int
) -> None:
    if value != expected and not (flags & 0x08 and value == 0):
        _raise_zip_header_identity_mismatch(label, index)


def _require_zip_local_compressed_size_identity(
    value: int, expected: int, flags: int, label: str, index: int
) -> None:
    if value != expected and not (flags & 0x08 and value == 0):
        _raise_zip_header_identity_mismatch(label, index)


def _require_zip_local_uncompressed_size_identity(
    value: int, expected: int, flags: int, label: str, index: int
) -> None:
    if value != expected and not (flags & 0x08 and value == 0):
        _raise_zip_header_identity_mismatch(label, index)


def _require_zip_local_sizes_identity(
    values: tuple[int, int],
    expected: tuple[int, int],
    flags: int,
    label: str,
    index: int,
) -> None:
    _require_zip_local_compressed_size_identity(
        values[0], expected[0], flags, label, index
    )
    _require_zip_local_uncompressed_size_identity(
        values[1], expected[1], flags, label, index
    )


def _validate_zip_header_relations(
    raw: bytes,
    *,
    label: str,
    central_offset: int,
    central_size: int,
    total_entries: int,
    allow_apk_signing_block: bool = False,
) -> None:
    """Bind every central row to its exact local header and stored extent."""

    central_rows: list[dict[str, Any]] = []
    offset = central_offset
    for index in range(total_entries):
        if offset + 46 > central_offset + central_size:
            raise CanonicalError(f"{label}: truncated central directory entry[{index}]")
        try:
            values = struct.unpack_from("<4s6H3L5H2L", raw, offset)
        except struct.error as error:
            raise CanonicalError(
                f"{label}: truncated central directory entry[{index}]"
            ) from error
        (
            signature,
            _made_by,
            _needed,
            flags,
            method,
            _mtime,
            _mdate,
            crc,
            compressed,
            uncompressed,
            name_size,
            extra_size,
            comment_size,
            disk_start,
            _internal,
            _external,
            local_offset,
        ) = values
        if signature != b"PK\x01\x02" or disk_start != 0:
            raise CanonicalError(f"{label}: invalid central directory entry[{index}]")
        end = offset + 46 + name_size + extra_size + comment_size
        if end > central_offset + central_size:
            raise CanonicalError(f"{label}: central directory entry[{index}] overruns")
        central_rows.append(
            {
                "flags": flags,
                "method": method,
                "crc": crc,
                "compressed": compressed,
                "uncompressed": uncompressed,
                "name": raw[offset + 46 : offset + 46 + name_size],
                "local_offset": local_offset,
            }
        )
        offset = end
    if offset != central_offset + central_size:
        raise CanonicalError(f"{label}: central directory byte extent is inconsistent")

    ordered_offsets = sorted(row["local_offset"] for row in central_rows)
    _require_nonoverlapping_zip_ranges(
        ordered_offsets=ordered_offsets, label=label
    )
    boundaries = {
        local_offset: (
            ordered_offsets[index + 1]
            if index + 1 < len(ordered_offsets)
            else central_offset
        )
        for index, local_offset in enumerate(ordered_offsets)
    }
    for index, row in enumerate(central_rows):
        local_offset = row["local_offset"]
        if local_offset + 30 > central_offset:
            raise CanonicalError(f"{label}: local header entry[{index}] is out of bounds")
        try:
            local = struct.unpack_from("<4s5H3L2H", raw, local_offset)
        except struct.error as error:
            raise CanonicalError(f"{label}: truncated local header entry[{index}]") from error
        (
            signature,
            _needed,
            flags,
            method,
            _mtime,
            _mdate,
            crc,
            compressed,
            uncompressed,
            name_size,
            extra_size,
        ) = local
        name_start = local_offset + 30
        data_start = name_start + name_size + extra_size
        if data_start > boundaries[local_offset]:
            raise CanonicalError(f"{label}: local header entry[{index}] overruns")
        local_name = raw[name_start : name_start + name_size]
        _require_zip_local_central_header_identity(
            signature=signature,
            local_name=local_name,
            central_name=row["name"],
            flags=flags,
            central_flags=row["flags"],
            method=method,
            central_method=row["method"],
            crc=crc,
            central_crc=row["crc"],
            compressed=compressed,
            central_compressed=row["compressed"],
            uncompressed=uncompressed,
            central_uncompressed=row["uncompressed"],
            label=label,
            index=index,
        )
        data_end = data_start + row["compressed"]
        _require_nonoverlapping_zip_ranges(
            data_end=data_end,
            boundary=boundaries[local_offset],
            label=label,
            index=index,
        )
        is_final_local_entry = (
            bool(ordered_offsets) and local_offset == ordered_offsets[-1]
        )
        descriptor_end = (
            _zip_data_descriptor_end(
                raw,
                data_end=data_end,
                flags=flags,
                central_values=(
                    row["crc"],
                    row["compressed"],
                    row["uncompressed"],
                ),
            )
            if is_final_local_entry
            else boundaries[local_offset]
        )
        _require_nonoverlapping_zip_ranges(
            data_end=descriptor_end,
            boundary=boundaries[local_offset],
            label=label,
            index=index,
        )
        descriptor = raw[data_end:descriptor_end]
        _require_zip_data_descriptor_consistency(
            flags=flags,
            descriptor=descriptor,
            local_values=(crc, compressed, uncompressed),
            central_values=(row["crc"], row["compressed"], row["uncompressed"]),
            label=label,
            index=index,
        )
        if is_final_local_entry:
            gap = raw[descriptor_end:central_offset]
            if gap and allow_apk_signing_block:
                _require_apk_signing_block(
                    raw, descriptor_end, central_offset, label
                )
            elif gap:
                raise CanonicalError(
                    f"{label}: undeclared bytes follow local entry[{index}]"
                )


def _validate_ipa_entries(entries: list[dict[str, Any]]) -> dict[str, Any]:
    if not entries:
        raise CanonicalError("ipa: entry table is empty")
    _require_ipa_entry_count(len(entries))

    paths: list[str] = []
    bundles: set[str] = set()
    total = 0
    for index, entry in enumerate(entries):
        label = f"ipa entry[{index}]"
        row = canonical.require_exact_fields(entry, IPA_ENTRY_FIELDS, label)
        path = _require_ipa_safe_path(row["path"], label)
        paths.append(path)
        _require_ipa_zip_method(row["method"], label)
        uncompressed = row["uncompressed_size"]
        compressed = row["compressed_size"]
        for name, size in (("uncompressed_size", uncompressed), ("compressed_size", compressed)):
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                raise CanonicalError(f"{label}.{name}: expected a non-negative integer")
        total += uncompressed
        components = path.split("/")
        if len(components) >= 2 and components[0] == "Payload" and components[1].endswith(".app"):
            bundles.add(components[1])
        elif components[0] != "Payload":
            raise CanonicalError(f"{label}: every IPA entry must live under Payload/")
    _reject_collisions(paths, "ipa")
    _require_single_ipa_bundle(bundles)
    bundle = next(iter(bundles))
    _require_ipa_entries_under_bundle(entries, bundle)
    for index, entry in enumerate(entries):
        if entry["type"] == "SYMBOLIC_LINK":
            _resolve_symlink(entry["path"], entry["link_target"], {f"Payload/{bundle}"}, f"ipa entry[{index}]")
    _reject_symlink_cycles(
        entries,
        {f"Payload/{bundle}"},
        "ipa",
        require_chain_depth=_require_ipa_symlink_chain_depth,
    )
    return {"payload_app_bundle": bundle, "entries": len(entries), "uncompressed_total": total}


def _require_ipa_entries_under_bundle(
    entries: list[dict[str, Any]], bundle: str
) -> None:
    for index, entry in enumerate(entries):
        root = f"Payload/{bundle}"
        if not _path_components_are_at_or_below(entry["path"], root):
            raise CanonicalError(
                f"ipa entry[{index}]: entry resolves outside the sole Payload app bundle"
            )
        if not _path_is_at_or_below(entry["path"], root):
            raise CanonicalError(
                f"ipa entry[{index}]: entry resolves outside the sole Payload app bundle"
            )


def validate_simulator_tar_archive(raw: bytes) -> dict[str, Any]:
    """Validate one exact stored simulator POSIX ustar without extracting it."""

    _require_simulator_stored_file_size(len(raw))
    entries = parse_ustar(raw, label="simulator tar", exact_two_zero_blocks=True)
    return _validate_simulator_entries(entries)


def _validate_simulator_entries(entries: list[dict[str, Any]]) -> dict[str, Any]:
    if not entries:
        raise CanonicalError("simulator tar: entry table is empty")
    _require_simulator_entry_count(len(entries))
    _require_simulator_root_entry(entries[0]["path"])

    executable_paths = _simulator_executable_paths(entries)
    paths: list[str] = []
    total = 0
    for index, entry in enumerate(entries):
        label = f"simulator tar entry[{index}]"
        policy_row = {
            **{name: entry[name] for name in TAR_ENTRY_FIELDS if name != "executable"},
            "executable": entry["path"].rstrip("/") in executable_paths,
        }
        row = canonical.require_exact_fields(policy_row, TAR_ENTRY_FIELDS, label)
        _require_simulator_entry_type(row["type"], label)
        path = _require_simulator_safe_path(
            row["path"].rstrip("/") or row["path"], label
        )
        _require_simulator_entry_under_root(path, label)
        _require_ustar_split(
            row["path"],
            entry["ustar_name"],
            entry["ustar_prefix"],
            label,
        )
        paths.append(path)
        # Header normalization: a nonzero mtime or a populated uname reproduces
        # the packer's machine, not the artifact.
        _require_simulator_header_normalization(row, label)
        size = row["size"]
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise CanonicalError(f"{label}.size: expected a non-negative integer")
        _require_simulator_single_entry_size(size, label)
        total += size
        _require_mode(row, label)
    _require_simulator_total_size(total)
    _reject_simulator_collisions([path.rstrip("/") for path in paths])
    _require_directories_before_children(entries)

    root = TAR_ROOT_ENTRY.rstrip("/")
    for index, entry in enumerate(entries):
        if entry["type"] == "SYMBOLIC_LINK":
            _resolve_symlink(
                entry["path"], entry["link_target"], {root}, f"simulator tar entry[{index}]"
            )
    _reject_symlink_cycles(
        entries,
        {root},
        "simulator tar",
        require_chain_depth=_require_simulator_symlink_chain_depth,
    )
    return {"entries": len(entries), "uncompressed_total": total}


def _simulator_executable_paths(entries: list[dict[str, Any]]) -> set[str]:
    """Derive executable decisions only from the parsed archive payloads."""

    executable = {
        entry["path"].rstrip("/")
        for entry in entries
        if entry["type"] == "REGULAR_FILE"
        and entry["content"][:4] in MACH_O_MAGICS
    }
    for entry in entries:
        path = entry["path"].rstrip("/")
        if entry["type"] != "REGULAR_FILE" or not path.endswith("/Info.plist"):
            continue
        try:
            plist = plistlib.loads(entry["content"])
        except (plistlib.InvalidFileException, ValueError, TypeError, OverflowError):
            # Bundle semantic validation is a later Apple-lane obligation.  An
            # unreadable plist declares no executable at this byte-safety gate.
            continue
        declared = plist.get("CFBundleExecutable") if isinstance(plist, dict) else None
        if (
            isinstance(declared, str)
            and declared
            and "/" not in declared
            and "\\" not in declared
            and "\x00" not in declared
        ):
            executable.add(f"{path.rsplit('/', 1)[0]}/{declared}")
    return executable


def _require_simulator_safe_path(
    path: Any, label: str
) -> str:
    components = _safe_path_components(path, label)
    _require_path_maximum(path, TAR_PATH_UTF8_MAXIMUM_BYTES, label)
    _require_simulator_path_depth(components, label)
    _require_simulator_path_component_maximum(components, label)
    return "/".join(components)


def _reject_simulator_collisions(paths: list[str]) -> None:
    _reject_collisions(paths, "simulator tar")


def parse_ustar(
    raw: bytes, *, label: str, exact_two_zero_blocks: bool = False
) -> list[dict[str, Any]]:
    """Parse strict POSIX ustar bytes into rows derived solely from those bytes.

    This is the simulator lane, whose stored format expressly excludes PAX and
    GNU extensions.  Feed archives use ``parse_ustar_or_neutral_pax`` instead.
    """

    return _parse_posix_tar(
        raw,
        label=label,
        exact_two_zero_blocks=exact_two_zero_blocks,
        allow_neutral_pax=False,
    )


def parse_ustar_or_neutral_pax(
    raw: bytes, *, label: str
) -> list[dict[str, Any]]:
    """Parse POSIX ustar/PAX while ignoring only semantic-neutral PAX metadata.

    PAX records that override path, type, size, link, or device semantics are
    rejected.  Other records are structurally validated but never applied to
    the returned rows, so attributes such as atime, ctime, comment, and a
    sub-second mtime cannot alter any value the feed validator decides on.
    """

    return _parse_posix_tar(
        raw,
        label=label,
        exact_two_zero_blocks=False,
        allow_neutral_pax=True,
    )


def _parse_posix_tar(
    raw: bytes,
    *,
    label: str,
    exact_two_zero_blocks: bool,
    allow_neutral_pax: bool,
) -> list[dict[str, Any]]:
    """Parse the common POSIX block structure under an explicit lane policy.

    The returned ``content`` member is the exact regular-file payload.  Callers
    must remove it before passing a row to an exact-field policy validator.
    """

    _require_ustar_block_alignment(len(raw), label)
    entries: list[dict[str, Any]] = []
    global_pax_attributes: dict[str, str] = {}
    next_pax_attributes: dict[str, str] = {}
    offset = 0
    last_entry_end = 0
    zero_blocks = 0
    while offset < len(raw):
        header = raw[offset : offset + TAR_BLOCK_OCTETS]
        if header == b"\0" * TAR_BLOCK_OCTETS:
            if zero_blocks == 0:
                _require_ustar_terminator_immediately_after_last_entry(
                    offset, last_entry_end, label
                )
            zero_blocks += 1
            offset += TAR_BLOCK_OCTETS
            if zero_blocks == TAR_TERMINATION_ZERO_BLOCKS:
                break
            continue
        _reject_ustar_header_after_zero_block(zero_blocks, label)
        _require_ustar_header_format(header, label)
        _verify_tar_checksum(header, label, len(entries))
        path_text = (
            _tar_simulator_header_text
            if exact_two_zero_blocks
            else _tar_oci_path_text
        )
        other_text = (
            _tar_simulator_header_text
            if exact_two_zero_blocks
            else _tar_text
        )
        name = path_text(header[0:100], f"{label} name")
        prefix = path_text(header[345:500], f"{label} prefix")
        path = f"{prefix}/{name}" if prefix else name
        size = _tar_octal(header[124:136], f"{label} entry[{len(entries)}].size")
        mode = _tar_octal(header[100:108], f"{label} entry[{len(entries)}].mode")
        uid = _tar_octal(header[108:116], f"{label} entry[{len(entries)}].uid")
        gid = _tar_octal(header[116:124], f"{label} entry[{len(entries)}].gid")
        mtime = _tar_octal(header[136:148], f"{label} entry[{len(entries)}].mtime")
        typeflag = header[156:157]
        link_target = other_text(header[157:257], f"{label} link target")
        uname = other_text(header[265:297], f"{label} uname")
        gname = other_text(header[297:329], f"{label} gname")
        device_major = _tar_device_number(
            header[329:337], f"{label} entry[{len(entries)}].device major"
        )
        device_minor = _tar_device_number(
            header[337:345], f"{label} entry[{len(entries)}].device minor"
        )
        data_start = offset + TAR_BLOCK_OCTETS
        data_end = data_start + size
        padded_end = data_start + ((size + TAR_BLOCK_OCTETS - 1) // TAR_BLOCK_OCTETS) * TAR_BLOCK_OCTETS
        _require_ustar_payload_bounds(
            data_end, padded_end, len(raw), f"{label} entry[{len(entries)}]"
        )
        _require_zero_tar_padding(
            raw[data_end:padded_end], f"{label} entry[{len(entries)}]"
        )
        if typeflag in (PAX_EXTENDED_HEADER_TYPE, PAX_GLOBAL_HEADER_TYPE):
            if not allow_neutral_pax:
                _require_ustar_entry_type(
                    typeflag, label=label, index=len(entries)
                )
            attributes = _parse_pax_attributes(
                raw[data_start:data_end], label=label, index=len(entries)
            )
            if typeflag == PAX_GLOBAL_HEADER_TYPE:
                global_pax_attributes.update(attributes)
            else:
                next_pax_attributes.update(attributes)
            offset = padded_end
            last_entry_end = padded_end
            continue
        if typeflag in {
            PAX_EXTENDED_HEADER_TYPE,
            PAX_GLOBAL_HEADER_TYPE,
            b"L",
            b"K",
            b"S",
        }:
            kind = _require_ustar_typeflag_before_use(
                typeflag, label=label, index=len(entries)
            )
        else:
            kind = _require_ustar_entry_type(
                typeflag, label=label, index=len(entries)
            )
        effective_pax_attributes = dict(global_pax_attributes)
        effective_pax_attributes.update(next_pax_attributes)
        next_pax_attributes.clear()
        _require_neutral_pax_effects(
            effective_pax_attributes,
            path=path,
            entry_type=kind,
            size=size,
            link_target=link_target,
            device_major=device_major,
            device_minor=device_minor,
            label=label,
            index=len(entries),
        )
        entries.append(
            {
                "path": path,
                "type": kind,
                "mode": mode,
                "size": size,
                "uid": uid,
                "gid": gid,
                "mtime": mtime,
                "uname": uname,
                "gname": gname,
                "link_target": link_target,
                "content": raw[data_start:data_end],
                "ustar_name": name,
                "ustar_prefix": prefix,
            }
        )
        offset = padded_end
        last_entry_end = padded_end

    _require_ustar_termination(zero_blocks, label)
    trailing = raw[offset:]
    if exact_two_zero_blocks:
        _require_no_trailing_ustar_octets(trailing, label)
    _reject_nonzero_after_tar_terminator(trailing, label)
    return entries


def _parse_pax_attributes(
    payload: bytes, *, label: str, index: int
) -> dict[str, str]:
    """Parse PAX records with last-writer semantics for repeated keys."""

    attributes: dict[str, str] = {}
    offset = 0
    while offset < len(payload):
        space = payload.find(b" ", offset)
        if space < 0:
            raise CanonicalError(
                f"{label} entry[{index}]: malformed PAX record length"
            )
        length_raw = payload[offset:space]
        if (
            not length_raw
            or not length_raw.isdigit()
            or (len(length_raw) > 1 and length_raw.startswith(b"0"))
        ):
            raise CanonicalError(
                f"{label} entry[{index}]: malformed PAX record length"
            )
        length = int(length_raw)
        record_end = offset + length
        if record_end <= space + 2 or record_end > len(payload):
            raise CanonicalError(
                f"{label} entry[{index}]: malformed PAX record extent"
            )
        record = payload[space + 1 : record_end]
        if not record.endswith(b"\n") or b"=" not in record[:-1]:
            raise CanonicalError(
                f"{label} entry[{index}]: malformed PAX key-value record"
            )
        key_raw, value_raw = record[:-1].split(b"=", 1)
        try:
            key = key_raw.decode("utf-8")
            value = value_raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise CanonicalError(
                f"{label} entry[{index}]: PAX records must be UTF-8"
            ) from error
        if not key or "\x00" in key or b"\0" in value_raw:
            raise CanonicalError(
                f"{label} entry[{index}]: malformed PAX key-value record"
            )
        attributes[key] = value
        offset = record_end
    return attributes


def _require_neutral_pax_effects(
    attributes: dict[str, str],
    *,
    path: str,
    entry_type: str,
    size: int,
    link_target: str,
    device_major: int,
    device_minor: int,
    label: str,
    index: int,
) -> None:
    """Admit metadata only when its effective header semantics are unchanged."""

    for key, value in attributes.items():
        normalized = key.casefold()
        if normalized == "path":
            _require_pax_path_effect(value, path, key, label, index)
        elif normalized == "size":
            _require_pax_size_effect(value, size, key, label, index)
        elif normalized in {"linkpath", "schily.linkpath"}:
            _require_pax_link_effect(value, link_target, key, label, index)
        elif normalized == "schily.filetype":
            _require_pax_type_effect(value, entry_type, key, label, index)
        elif normalized == "schily.devmajor":
            _require_pax_device_major_effect(
                value, device_major, key, label, index
            )
        elif normalized == "schily.devminor":
            _require_pax_device_minor_effect(
                value, device_minor, key, label, index
            )
        elif (
            normalized in PAX_SEMANTIC_ATTRIBUTE_NAMES
            or normalized.startswith("gnu.sparse.")
        ):
            _reject_semantic_pax_effect(key, label, index)


def _require_pax_path_effect(
    value: str, header_path: str, key: str, label: str, index: int
) -> None:
    if value != header_path:
        _reject_semantic_pax_effect(key, label, index)


def _require_pax_size_effect(
    value: str, header_size: int, key: str, label: str, index: int
) -> None:
    try:
        pax_size = int(value, 10)
    except ValueError:
        _reject_semantic_pax_effect(key, label, index)
        return
    if pax_size < 0 or pax_size != header_size:
        _reject_semantic_pax_effect(key, label, index)


def _require_pax_link_effect(
    value: str, header_link: str, key: str, label: str, index: int
) -> None:
    if value != header_link:
        _reject_semantic_pax_effect(key, label, index)


def _require_pax_type_effect(
    value: str, header_type: str, key: str, label: str, index: int
) -> None:
    expected = PAX_FILETYPE_BY_ENTRY_TYPE.get(header_type)
    if expected is None or value != expected:
        _reject_semantic_pax_effect(key, label, index)


def _require_pax_device_major_effect(
    value: str, header_device: int, key: str, label: str, index: int
) -> None:
    _require_pax_device_effect(value, header_device, key, label, index)


def _require_pax_device_minor_effect(
    value: str, header_device: int, key: str, label: str, index: int
) -> None:
    _require_pax_device_effect(value, header_device, key, label, index)


def _require_pax_device_effect(
    value: str, header_device: int, key: str, label: str, index: int
) -> None:
    try:
        pax_device = int(value, 10)
    except ValueError:
        _reject_semantic_pax_effect(key, label, index)
        return
    if pax_device < 0 or pax_device != header_device:
        _reject_semantic_pax_effect(key, label, index)


def _tar_device_number(field: bytes, label: str) -> int:
    if not field.rstrip(b"\0 "):
        return 0
    return _tar_octal(field, label)


def _reject_semantic_pax_effect(key: str, label: str, index: int) -> None:
    raise CanonicalError(
        f"{label} entry[{index}]: PAX attribute {key!r} changes "
        "path, type, size, link, or device semantics"
    )


def _reject_ustar_header_after_zero_block(zero_blocks: int, label: str) -> None:
    if zero_blocks:
        raise CanonicalError(f"{label}: a nonzero header follows a zero block")


def _require_ustar_header_format(header: bytes, label: str) -> None:
    _require_uncompressed_posix_ustar_stream(header, label)


def _require_uncompressed_posix_ustar_stream(header: bytes, label: str) -> None:
    _require_ustar_magic(header, label)
    _require_ustar_version(header, label)


def _require_ustar_magic(header: bytes, label: str) -> None:
    if header[257:263] != b"ustar\0":
        raise CanonicalError(f"{label}: every entry must use POSIX ustar headers")


def _require_ustar_version(header: bytes, label: str) -> None:
    if header[263:265] != b"00":
        raise CanonicalError(f"{label}: every entry must use POSIX ustar headers")


def _require_ustar_block_alignment(size: int, label: str) -> None:
    if size % TAR_BLOCK_OCTETS:
        raise CanonicalError(f"{label}: stored bytes are not 512-octet aligned")


def _require_ustar_payload_bounds(
    data_end: int, padded_end: int, stored_size: int, label: str
) -> None:
    _require_ustar_declared_payload_bounds(data_end, stored_size, label)
    _require_ustar_padded_payload_bounds(padded_end, stored_size, label)


def _require_ustar_declared_payload_bounds(
    data_end: int, stored_size: int, label: str
) -> None:
    if data_end > stored_size:
        raise CanonicalError(f"{label}: truncated file payload")


def _require_ustar_padded_payload_bounds(
    padded_end: int, stored_size: int, label: str
) -> None:
    if padded_end > stored_size:
        raise CanonicalError(f"{label}: truncated file payload")


def _require_zero_tar_padding(padding: bytes, label: str) -> None:
    if any(padding):
        raise CanonicalError(f"{label}: nonzero tar padding octets")


def _require_ustar_termination(zero_blocks: int, label: str) -> None:
    _require_two_zero_ustar_blocks(zero_blocks, label)


def _require_two_zero_ustar_blocks(zero_blocks: int, label: str) -> None:
    if zero_blocks != TAR_TERMINATION_ZERO_BLOCKS:
        raise CanonicalError(
            f"{label}: must end with at least {TAR_TERMINATION_ZERO_BLOCKS} zero blocks"
        )


def _require_ustar_terminator_immediately_after_last_entry(
    terminator_offset: int, last_entry_end: int, label: str
) -> None:
    if terminator_offset != last_entry_end:
        raise CanonicalError(
            f"{label}: terminator must begin immediately after the last entry"
        )


def _reject_nonzero_after_tar_terminator(trailing: bytes, label: str) -> None:
    """Reject payload hidden behind a syntactically valid tar terminator."""

    if trailing and any(trailing):
        raise CanonicalError(f"{label}: nonzero octets follow the tar terminator")


def _require_no_trailing_ustar_octets(trailing: bytes, label: str) -> None:
    """Require the simulator's exact two-block end, including zero octets."""

    if trailing:
        raise CanonicalError(
            f"{label}: must end with exactly {TAR_TERMINATION_ZERO_BLOCKS} "
            f"{TAR_BLOCK_OCTETS}-octet zero blocks and no trailing octets"
        )


def _verify_tar_checksum(header: bytes, label: str, index: int) -> None:
    expected = _tar_octal(
        header[148:156], f"{label} entry[{index}].checksum", checksum=True
    )
    actual = sum(header[:148]) + (8 * 0x20) + sum(header[156:])
    if expected != actual:
        raise CanonicalError(
            f"{label} entry[{index}]: header checksum {expected} does not equal {actual}"
        )


def _tar_text(field: bytes, label: str) -> str:
    try:
        return field.split(b"\0", 1)[0].decode("utf-8")
    except UnicodeDecodeError as error:
        raise CanonicalError(f"{label}: expected UTF-8: {error}") from error


def _tar_oci_path_text(field: bytes, label: str) -> str:
    _require_tar_oci_path_utf8(field, label)
    return _decode_checked_tar_text(field)


def _tar_simulator_header_text(field: bytes, label: str) -> str:
    _require_tar_simulator_header_utf8(field, label)
    return _decode_checked_tar_text(field)


def _require_tar_oci_path_utf8(field: bytes, label: str) -> None:
    """Decide the OCI layer-path UTF-8 obligation before path decoding."""

    _tar_text(field, label)


def _require_tar_simulator_header_utf8(field: bytes, label: str) -> None:
    """Decide the simulator header UTF-8 obligation before field decoding."""

    _tar_text(field, label)


def _decode_checked_tar_text(field: bytes) -> str:
    """Decode a field whose strict UTF-8 admission was already decided."""

    return field.split(b"\0", 1)[0].decode("utf-8", errors="replace")


def _tar_name_text(field: bytes, label: str) -> str:
    return _tar_text(field, label)


def _tar_prefix_text(field: bytes, label: str) -> str:
    return _tar_text(field, label)


def _tar_link_target_text(field: bytes, label: str) -> str:
    return _tar_text(field, label)


def _tar_uname_text(field: bytes, label: str) -> str:
    return _tar_text(field, label)


def _tar_gname_text(field: bytes, label: str) -> str:
    return _tar_text(field, label)


def _require_ustar_entry_type(typeflag: bytes, *, label: str, index: int) -> str:
    if typeflag == PAX_EXTENDED_HEADER_TYPE:
        _reject_ustar_pax_extended_typeflag(typeflag, label=label, index=index)
        return "REGULAR_FILE"
    if typeflag == PAX_GLOBAL_HEADER_TYPE:
        _reject_ustar_pax_global_typeflag(typeflag, label=label, index=index)
        return "REGULAR_FILE"
    if typeflag == b"L":
        _reject_ustar_gnu_long_name_typeflag(typeflag, label=label, index=index)
        return "REGULAR_FILE"
    if typeflag == b"K":
        _reject_ustar_gnu_long_link_typeflag(typeflag, label=label, index=index)
        return "REGULAR_FILE"
    if typeflag == b"S":
        _reject_ustar_sparse_typeflag(typeflag, label=label, index=index)
        return "REGULAR_FILE"
    kinds = {
        b"\0": "REGULAR_FILE",
        b"0": "REGULAR_FILE",
        b"1": "HARD_LINK",
        b"2": "SYMBOLIC_LINK",
        b"3": "CHARACTER_DEVICE",
        b"4": "BLOCK_DEVICE",
        b"5": "DIRECTORY",
        b"6": "FIFO",
    }
    kind = kinds.get(typeflag)
    if kind is None:
        _reject_unsupported_ustar_typeflag(typeflag, label=label, index=index)
        return "REGULAR_FILE"
    return kind


def _require_ustar_typeflag_before_use(
    typeflag: bytes, *, label: str, index: int
) -> str:
    """Decide the typeflag before any payload-specific behavior is selected."""

    _raise_unsupported_ustar_typeflag(typeflag, label=label, index=index)
    # Reachable only when the deletion proof removes the parse-time rejection.
    return "REGULAR_FILE"


def _reject_ustar_pax_extended_typeflag(
    typeflag: bytes, *, label: str, index: int
) -> None:
    _raise_unsupported_ustar_typeflag(typeflag, label=label, index=index)


def _reject_ustar_pax_global_typeflag(
    typeflag: bytes, *, label: str, index: int
) -> None:
    _raise_unsupported_ustar_typeflag(typeflag, label=label, index=index)


def _reject_ustar_gnu_long_name_typeflag(
    typeflag: bytes, *, label: str, index: int
) -> None:
    _raise_unsupported_ustar_typeflag(typeflag, label=label, index=index)


def _reject_ustar_gnu_long_link_typeflag(
    typeflag: bytes, *, label: str, index: int
) -> None:
    _raise_unsupported_ustar_typeflag(typeflag, label=label, index=index)


def _reject_ustar_sparse_typeflag(
    typeflag: bytes, *, label: str, index: int
) -> None:
    _raise_unsupported_ustar_typeflag(typeflag, label=label, index=index)


def _reject_unsupported_ustar_typeflag(
    typeflag: bytes, *, label: str, index: int
) -> None:
    _raise_unsupported_ustar_typeflag(typeflag, label=label, index=index)


def _raise_unsupported_ustar_typeflag(
    typeflag: bytes, *, label: str, index: int
) -> None:
    raise CanonicalError(
        f"{label} entry[{index}]: unsupported tar typeflag {typeflag!r}"
    )


def _tar_octal(field: bytes, label: str, *, checksum: bool = False) -> int:
    if field and field[0] & 0x80:
        _reject_tar_base256(field, label)
        return 0
    digits = field[:-2] if checksum else field[:-1]
    terminator = field[-2:] if checksum else field[-1:]
    standard_terminator = (
        terminator == b"\0 " if checksum else terminator in (b"\0", b" ")
    )
    # A field is zero-padded when unused digit positions contain zeroes.  Once
    # the value itself fills every digit position there is no unused position
    # and POSIX/GNU correctly emit a nonzero first digit (for example a ustar
    # checksum of 0o112505).  Requiring a literal leading zero rejected those
    # otherwise canonical headers.
    if not standard_terminator or not digits or digits.startswith(b" "):
        _reject_tar_numeric_padding(field, label)
        return 0
    if any(octet not in b"01234567" for octet in digits):
        _reject_tar_non_octal(digits, label)
        return 0
    return int(digits, 8)


def _reject_tar_base256(field: bytes, label: str) -> None:
    raise CanonicalError(f"{label}: base-256 tar integers are prohibited")


def _reject_tar_non_octal(field: bytes, label: str) -> None:
    raise CanonicalError(f"{label}: expected an ASCII octal integer")


def _reject_tar_numeric_padding(field: bytes, label: str) -> None:
    raise CanonicalError(
        f"{label}: must be zero-padded ASCII octal with the standard terminator"
    )


def _require_ustar_split(
    path: str, stored_name: str, stored_prefix: str, label: str
) -> None:
    octets = path.encode("utf-8")
    if len(octets) <= TAR_NAME_FIELD_MAXIMUM_BYTES:
        if stored_prefix or stored_name.encode("utf-8") != octets:
            raise CanonicalError(f"{label}: noncanonical ustar prefix/name split")
        return
    valid_splits = [
        index
        for index, octet in enumerate(octets)
        if octet == ord("/")
        and 0 < index <= TAR_PREFIX_FIELD_MAXIMUM_BYTES
        and len(octets) - index - 1 <= TAR_NAME_FIELD_MAXIMUM_BYTES
    ]
    if not valid_splits:
        raise CanonicalError(f"{label}: no valid ustar prefix/name split exists")
    split = max(valid_splits)
    if (
        stored_prefix.encode("utf-8") != octets[:split]
        or stored_name.encode("utf-8") != octets[split + 1 :]
    ):
        raise CanonicalError(
            f"{label}: ustar prefix/name fields do not use the unique longest valid split"
        )


def _require_simulator_root_entry(path: Any) -> None:
    if path != TAR_ROOT_ENTRY:
        raise CanonicalError(
            f"simulator tar: the first entry must be {TAR_ROOT_ENTRY!r}"
        )


def _require_simulator_entry_under_root(path: str, label: str) -> None:
    if not _path_components_are_at_or_below(path, TAR_ROOT_ENTRY):
        raise CanonicalError(f"{label}: every entry must live under {TAR_ROOT_ENTRY}")
    if not _path_is_at_or_below(path, TAR_ROOT_ENTRY):
        raise CanonicalError(f"{label}: every entry must live under {TAR_ROOT_ENTRY}")


def _require_simulator_entry_type(entry_type: Any, label: str) -> None:
    if entry_type in TAR_PROHIBITED_ENTRY_TYPES:
        raise CanonicalError(f"{label}.type: {entry_type} is prohibited")
    if entry_type not in TAR_ALLOWED_ENTRY_TYPES:
        raise CanonicalError(
            f"{label}.type: {entry_type!r} is not an allowed entry type"
        )


def _require_simulator_header_normalization(
    row: dict[str, Any], label: str
) -> None:
    _require_simulator_uid_zero(row, label)
    _require_simulator_gid_zero(row, label)
    _require_simulator_mtime_zero(row, label)
    _require_simulator_uname_empty(row, label)
    _require_simulator_gname_empty(row, label)


def _require_simulator_uid_zero(row: dict[str, Any], label: str) -> None:
    _require_simulator_header_value(row, "uid", 0, label)


def _require_simulator_gid_zero(row: dict[str, Any], label: str) -> None:
    _require_simulator_header_value(row, "gid", 0, label)


def _require_simulator_mtime_zero(row: dict[str, Any], label: str) -> None:
    _require_simulator_header_value(row, "mtime", 0, label)


def _require_simulator_uname_empty(row: dict[str, Any], label: str) -> None:
    _require_simulator_header_value(row, "uname", "", label)


def _require_simulator_gname_empty(row: dict[str, Any], label: str) -> None:
    _require_simulator_header_value(row, "gname", "", label)


def _require_simulator_header_value(
    row: dict[str, Any], name: str, expected: Any, label: str
) -> None:
    if row[name] != expected:
        raise CanonicalError(
            f"{label}.{name}: must be normalized to {expected!r}"
        )


def _require_simulator_entry_order(
    current: bytes, previous: bytes, index: int
) -> None:
    if current <= previous:
        raise CanonicalError(
            f"simulator tar entry[{index}]: entries are not UTF-8 path-octet ascending"
        )


def _require_simulator_parent_before_child(
    path: str, parent: str, seen: set[str], index: int
) -> None:
    if "/" in path.rstrip("/") and parent + "/" not in seen:
        raise CanonicalError(
            f"simulator tar entry[{index}]: parent directory {parent}/ "
            "does not precede its child"
        )


def _require_mode(row: dict[str, Any], label: str) -> None:
    mode = row["mode"]
    if not isinstance(mode, int) or isinstance(mode, bool):
        raise CanonicalError(f"{label}.mode: expected an integer mode")
    if row["type"] == "DIRECTORY":
        _require_simulator_directory_mode(mode, label)
        return
    elif row["type"] == "SYMBOLIC_LINK":
        _require_simulator_symlink_mode(mode, label)
        return
    else:
        _require_regular_mode(mode, row["executable"], label)
        return


def _require_simulator_directory_mode(mode: int, label: str) -> None:
    if mode != TAR_DIRECTORY_MODE:
        raise CanonicalError(
            f"{label}.mode: must be {TAR_DIRECTORY_MODE:04o}, got {mode:04o}"
        )


def _require_simulator_symlink_mode(mode: int, label: str) -> None:
    if mode != TAR_SYMLINK_MODE:
        raise CanonicalError(
            f"{label}.mode: must be {TAR_SYMLINK_MODE:04o}, got {mode:04o}"
        )


def _require_regular_mode(mode: int, executable: bool, label: str) -> None:
    expected = TAR_EXECUTABLE_MODE if executable else TAR_REGULAR_MODE
    if mode != expected:
        raise CanonicalError(f"{label}.mode: must be {expected:04o}, got {mode:04o}")


def _require_directories_before_children(entries: list[dict[str, Any]]) -> None:
    seen: set[str] = set()
    previous = b""
    for index, entry in enumerate(entries):
        path = entry["path"]
        octets = path.encode("utf-8")
        _require_simulator_entry_order(octets, previous, index)
        previous = octets
        parent = path.rstrip("/").rsplit("/", 1)[0]
        _require_simulator_parent_before_child(path, parent, seen, index)
        if entry["type"] == "DIRECTORY":
            seen.add(path if path.endswith("/") else path + "/")
