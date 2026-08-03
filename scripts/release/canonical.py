"""RFC 8785 JCS canonicalization and strict JSON loading.

Every release object this package validates is defined by the profile as
``RFC8785_JCS_UTF8_NO_BOM_NO_TRAILING_OCTETS``, so a validator that parses
before it checks bytes is checking the wrong thing. Two rules follow and both
are enforced here rather than left to each caller:

* a stored object is admissible only when its exact octets equal the
  canonicalization of its own parsed value, and
* a digest is computed over those exact octets, never over a re-serialization.

The canonicalizer is deliberately a full RFC 8785 implementation rather than
``json.dumps(sort_keys=True, separators=(",", ":"))``. That shortcut differs
from JCS on member names outside the Basic Multilingual Plane, because RFC 8785
sorts by UTF-16 code unit and Python sorts by code point, and on numbers, where
JCS pins the ECMAScript spelling. ``test_release_tooling`` proves agreement
with ``scripts/contracts/foundation.py`` -- the repository's own canonical
serializer -- over the committed contract corpus and over vectors chosen so
that the shortcut and JCS disagree.

Nothing in this module reads the network, the clock or the environment.
"""

from __future__ import annotations

import hashlib
import base64
import json
import math
import re
from typing import Any

BOM = b"\xef\xbb\xbf"
LOWERCASE_SHA256 = re.compile(r"\A[0-9a-f]{64}\Z")
PREFIXED_SHA256 = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
LOWERCASE_COMMIT = re.compile(r"\A[0-9a-f]{40}\Z")
RUN_ID = re.compile(r"\A[A-Za-z0-9_-]{22}\Z")
BASE64URL_SEGMENT = re.compile(r"\A[A-Za-z0-9_-]+\Z")
RFC3339_UTC_SECONDS = re.compile(
    r"\A(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z\Z"
)
I_JSON_MAXIMUM_INTEGER = 9007199254740991


class CanonicalError(ValueError):
    """A canonicalization, encoding or byte-identity rule rejected an input."""


def _reject_surrogates(value: str, location: str) -> None:
    for character in value:
        if 0xD800 <= ord(character) <= 0xDFFF:
            raise CanonicalError(f"{location}: lone UTF-16 surrogate is not valid UTF-8")


def _sort_key(name: str) -> bytes:
    """RFC 8785 section 3.2.3 sorts member names by UTF-16 code unit."""

    _reject_surrogates(name, "object member name")
    return name.encode("utf-16-be")


def _number(value: int | float) -> str:
    """Spell a number with the RFC 8785 section 3.2.2.3 ECMAScript rules."""

    if isinstance(value, int):
        if abs(value) > I_JSON_MAXIMUM_INTEGER:
            raise CanonicalError("JSON integer is outside the I-JSON exact range")
        return str(value)
    if not math.isfinite(value):
        raise CanonicalError("non-finite JSON number is rejected")
    if value == 0:
        return "0"
    negative = value < 0
    spelling = repr(abs(value)).lower()
    if "e" in spelling:
        significand, exponent_text = spelling.split("e", 1)
        exponent = int(exponent_text)
    else:
        significand, exponent = spelling, 0
    if "." in significand:
        integer_part, fractional_part = significand.split(".", 1)
    else:
        integer_part, fractional_part = significand, ""
    digits = (integer_part + fractional_part).lstrip("0") or "0"
    decimal_exponent = exponent - len(fractional_part)
    while len(digits) > 1 and digits.endswith("0"):
        digits = digits[:-1]
        decimal_exponent += 1
    point = len(digits) + decimal_exponent
    if 0 < point <= 21:
        if point >= len(digits):
            result = digits + "0" * (point - len(digits))
        else:
            result = digits[:point] + "." + digits[point:]
    elif -6 < point <= 0:
        result = "0." + "0" * (-point) + digits
    else:
        result = digits[0]
        if len(digits) > 1:
            result += "." + digits[1:]
        scientific = point - 1
        result += "e" + ("+" if scientific >= 0 else "") + str(scientific)
    return "-" + result if negative else result


def _text(value: Any, location: str) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _number(value)
    if isinstance(value, str):
        _reject_surrogates(value, location)
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    if isinstance(value, (list, tuple)):
        return (
            "["
            + ",".join(
                _text(child, f"{location}[{index}]")
                for index, child in enumerate(value)
            )
            + "]"
        )
    if isinstance(value, dict):
        if any(not isinstance(name, str) for name in value):
            raise CanonicalError(f"{location}: non-string JSON member name")
        members = [
            json.dumps(name, ensure_ascii=False, allow_nan=False)
            + ":"
            + _text(value[name], f"{location}.{name}")
            for name in sorted(value, key=_sort_key)
        ]
        return "{" + ",".join(members) + "}"
    raise CanonicalError(f"{location}: unsupported JSON type {type(value).__name__}")


def canonicalize(value: Any) -> bytes:
    """Return the exact RFC 8785 JCS UTF-8 octets of ``value``."""

    return _text(value, "$").encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return the lowercase-hex SHA-256 of exact octets."""

    if not isinstance(data, (bytes, bytearray)):
        raise CanonicalError("digest input must be exact octets")
    return hashlib.sha256(bytes(data)).hexdigest()


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, child in pairs:
        if name in result:
            raise CanonicalError(f"duplicate JSON member name: {name}")
        result[name] = child
    return result


def _reject_constant(literal: str) -> Any:
    raise CanonicalError(f"non-finite JSON literal is rejected: {literal}")


def parse_strict(raw: bytes, label: str = "object") -> Any:
    """Parse JSON octets, rejecting a BOM, duplicates and non-finite numbers."""

    if not isinstance(raw, (bytes, bytearray)):
        raise CanonicalError(f"{label}: input must be exact octets")
    if bytes(raw[:3]) == BOM:
        raise CanonicalError(f"{label}: a byte-order mark is prohibited")
    try:
        text = bytes(raw).decode("utf-8")
    except (UnicodeDecodeError, UnicodeEncodeError) as error:
        raise CanonicalError(f"{label}: input is not valid UTF-8: {error}") from error
    try:
        return json.loads(
            text, object_pairs_hook=_strict_object, parse_constant=_reject_constant
        )
    except json.JSONDecodeError as error:
        raise CanonicalError(f"{label}: invalid JSON: {error}") from error


def load_canonical(raw: bytes, label: str = "object") -> Any:
    """Parse octets and require them to be that value's exact JCS serialization.

    This is the byte-identity gate. Trailing octets, a reordered member, added
    whitespace or a re-spelled number all change the octets without changing
    the parsed value, and every one of them is rejected here.
    """

    value = parse_strict(raw, label)
    if bytes(raw) != canonicalize(value):
        raise CanonicalError(f"{label}: octets are not exact RFC 8785 JCS bytes")
    return value


def require_object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise CanonicalError(f"{label}: value must be a JSON object")
    return value


def require_exact_fields(value: Any, fields: tuple[str, ...], label: str) -> dict[str, Any]:
    """Require an object whose member-name set is exactly ``fields``."""

    obj = require_object(value, label)
    present = set(obj)
    expected = set(fields)
    if present != expected:
        missing = sorted(expected - present)
        unknown = sorted(present - expected)
        raise CanonicalError(f"{label}: exact fields mismatch; missing={missing}, unknown={unknown}")
    return obj


def require_const(value: Any, expected: Any, label: str) -> Any:
    if value != expected or type(value) is not type(expected):
        raise CanonicalError(f"{label}: expected exactly {expected!r}, got {value!r}")
    return value


def require_bare_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or LOWERCASE_SHA256.fullmatch(value) is None:
        raise CanonicalError(f"{label}: expected bare lowercase-hex SHA-256")
    return value


def require_prefixed_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or PREFIXED_SHA256.fullmatch(value) is None:
        raise CanonicalError(f"{label}: expected sha256:<64 lowercase hex>")
    return value


def require_source_commit(value: Any, label: str) -> str:
    if not isinstance(value, str) or LOWERCASE_COMMIT.fullmatch(value) is None:
        raise CanonicalError(f"{label}: expected 40 lowercase-hex commit octets")
    return value


def require_run_id(value: Any, label: str) -> str:
    """Require base64url without padding of exactly 16 octets."""

    if not isinstance(value, str) or RUN_ID.fullmatch(value) is None:
        raise CanonicalError(f"{label}: expected 22-character unpadded base64url run_id")
    _require_canonical_run_id(value, label)
    return value


def _require_canonical_run_id(value: str, label: str) -> None:
    """Reject alternate unused-pad-bit spellings of the same 16 octets."""

    try:
        decoded = base64.b64decode(value + "==", altchars=b"-_", validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise CanonicalError(f"{label}: invalid base64url run_id") from error
    if len(decoded) != 16:
        raise CanonicalError(f"{label}: run_id must decode to exactly 16 octets")
    canonical_spelling = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
    if value != canonical_spelling:
        raise CanonicalError(f"{label}: run_id is not in canonical base64url spelling")


def require_rfc3339_utc(value: Any, label: str) -> str:
    """Require ``RFC3339_UTC_SECONDS_Z`` and reject an impossible calendar date."""

    if not isinstance(value, str):
        raise CanonicalError(f"{label}: expected an RFC 3339 UTC timestamp string")
    match = RFC3339_UTC_SECONDS.fullmatch(value)
    if match is None:
        raise CanonicalError(f"{label}: expected RFC 3339 UTC seconds with a literal Z")
    year, month, day, hour, minute, second = (int(part) for part in match.groups())
    import datetime

    try:
        datetime.datetime(year, month, day, hour, minute, second, tzinfo=datetime.timezone.utc)
    except ValueError as error:
        raise CanonicalError(f"{label}: not a real UTC instant: {error}") from error
    return value


def decode_base64url_segment(value: Any, label: str) -> bytes:
    """Decode one canonical, non-empty, unpadded base64url segment."""

    if not isinstance(value, str) or BASE64URL_SEGMENT.fullmatch(value) is None:
        raise CanonicalError(f"{label}: expected non-empty unpadded base64url")
    try:
        decoded = base64.b64decode(
            value + ("=" * (-len(value) % 4)), altchars=b"-_", validate=True
        )
    except ValueError as error:
        raise CanonicalError(f"{label}: invalid base64url: {error}") from error
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
        raise CanonicalError(f"{label}: non-canonical base64url encoding")
    return decoded


def validate_compact_jws(
    value: Any,
    *,
    label: str,
    expected_typ: str,
    expected_logical_key_id: str,
    maximum_bytes: int,
) -> tuple[dict[str, Any], Any, bytes]:
    """Admit the complete structural compact-JWS envelope.

    This validates all three segments, the exact protected header, purpose-bound
    ``kid``, algorithm, canonical JSON payload and ES256 P1363 signature
    encoding. It deliberately does not verify the signature against a public
    key; this gate has no key material.
    """

    if not isinstance(value, (str, bytes, bytearray)):
        raise CanonicalError(f"{label}: expected compact JWS ASCII bytes")
    try:
        text = value if isinstance(value, str) else bytes(value).decode("ascii")
        text.encode("ascii")
    except UnicodeDecodeError as error:
        raise CanonicalError(f"{label}: compact JWS must be ASCII: {error}") from error
    if len(text.encode("ascii")) > maximum_bytes:
        raise CanonicalError(f"{label}: exceeds {maximum_bytes} octets")
    parts = text.split(".")
    if len(parts) != 3:
        raise CanonicalError(f"{label}: expected exactly three compact JWS segments")
    header_raw = decode_base64url_segment(parts[0], f"{label}.protected")
    payload_raw = decode_base64url_segment(parts[1], f"{label}.payload")
    signature = decode_base64url_segment(parts[2], f"{label}.signature")
    header = require_exact_fields(
        load_canonical(header_raw, f"{label}.protected"),
        ("alg", "kid", "typ"),
        f"{label}.protected",
    )
    require_const(header["alg"], "ES256", f"{label}.protected.alg")
    require_const(header["typ"], expected_typ, f"{label}.protected.typ")
    kid = header["kid"]
    prefix = expected_logical_key_id + "."
    if not isinstance(kid, str) or not kid.startswith(prefix):
        raise CanonicalError(
            f"{label}.protected.kid: expected a {expected_logical_key_id} key version"
        )
    decode_base64url_segment(kid[len(prefix) :], f"{label}.protected.kid version")
    if len(signature) != 64:
        raise CanonicalError(
            f"{label}.signature: ES256 P1363 encoding must be exactly 64 octets"
        )
    payload = load_canonical(payload_raw, f"{label}.payload")
    return header, payload, signature


def instant(value: str) -> int:
    """Return POSIX seconds for a value already accepted by ``require_rfc3339_utc``."""

    import datetime

    match = RFC3339_UTC_SECONDS.fullmatch(value)
    if match is None:
        raise CanonicalError("instant() requires an RFC 3339 UTC seconds timestamp")
    year, month, day, hour, minute, second = (int(part) for part in match.groups())
    moment = datetime.datetime(
        year, month, day, hour, minute, second, tzinfo=datetime.timezone.utc
    )
    return int(moment.timestamp())


def require_ascending_unique(values: list[str], label: str) -> list[str]:
    """Require UTF-8 lexicographic ascending order with no repeated value."""

    encoded = [value.encode("utf-8") for value in values]
    if encoded != sorted(set(encoded)):
        raise CanonicalError(f"{label}: rows are not UTF-8 ascending unique")
    return values
