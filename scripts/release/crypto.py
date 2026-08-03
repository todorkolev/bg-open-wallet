"""Small dependency-free verification primitives for release fixtures.

Only verification lives here.  Test fixtures are signed by the independent
foundation oracle and supply their public keys separately to the release
validators.  P-256 signatures are accepted only in low-S form.
"""

from __future__ import annotations

import hashlib
from typing import Any, Mapping

from . import canonical
from .canonical import CanonicalError

P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_SPKI_PREFIX = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d03010703420004"
)

ED25519_Q = 2**255 - 19
ED25519_L = 2**252 + 27742317777372353535851937790883648493
ED25519_D = (-121665 * pow(121666, ED25519_Q - 2, ED25519_Q)) % ED25519_Q
ED25519_I = pow(2, (ED25519_Q - 1) // 4, ED25519_Q)


def _inverse(value: int, modulus: int) -> int:
    if value % modulus == 0:
        raise CanonicalError("cryptographic point or signature has no inverse")
    return pow(value, -1, modulus)


def _p256_add(
    left: tuple[int, int] | None, right: tuple[int, int] | None
) -> tuple[int, int] | None:
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % P256_P == 0:
        return None
    if left == right:
        slope = (3 * x1 * x1 + P256_A) * _inverse(2 * y1, P256_P) % P256_P
    else:
        slope = (y2 - y1) * _inverse(x2 - x1, P256_P) % P256_P
    x3 = (slope * slope - x1 - x2) % P256_P
    return x3, (slope * (x1 - x3) - y1) % P256_P


def _p256_multiply(
    scalar: int, point: tuple[int, int] | None = P256_G
) -> tuple[int, int] | None:
    scalar %= P256_N
    result: tuple[int, int] | None = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _p256_add(result, addend)
        addend = _p256_add(addend, addend)
        scalar >>= 1
    return result


def p256_point_from_spki(spki_der: bytes) -> tuple[int, int]:
    if not isinstance(spki_der, bytes) or not spki_der.startswith(P256_SPKI_PREFIX):
        raise CanonicalError("P-256 public key is not the exact uncompressed SPKI DER form")
    point = spki_der[len(P256_SPKI_PREFIX) :]
    if len(point) != 64:
        raise CanonicalError("P-256 SPKI public point must contain two 32-octet coordinates")
    x = int.from_bytes(point[:32], "big")
    y = int.from_bytes(point[32:], "big")
    if (
        x >= P256_P
        or y >= P256_P
        or (y * y - (x * x * x + P256_A * x + P256_B)) % P256_P
    ):
        raise CanonicalError("P-256 SPKI public point is not on the curve")
    return x, y


def verify_p256_p1363(
    message: bytes, signature: bytes, spki_der: bytes, *, label: str
) -> None:
    if len(signature) != 64:
        raise CanonicalError(f"{label}: expected a 64-octet P-256 P1363 signature")
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not 1 <= r < P256_N:
        raise CanonicalError(f"{label}: P-256 signature r is out of range")
    if not 1 <= s <= P256_N // 2:
        raise CanonicalError(f"{label}: P-256 signature is zero, out of range or high-S")
    public = p256_point_from_spki(spki_der)
    digest = int.from_bytes(hashlib.sha256(message).digest(), "big")
    inverse = _inverse(s, P256_N)
    result = _p256_add(
        _p256_multiply((digest * inverse) % P256_N),
        _p256_multiply((r * inverse) % P256_N, public),
    )
    if result is None or result[0] % P256_N != r:
        raise CanonicalError(f"{label}: P-256 signature verification failed")


def p256_der_to_p1363(signature: bytes, *, label: str) -> bytes:
    """Parse the canonical ASN.1 DER ECDSA signature used by C2SP type 0x02."""

    if len(signature) < 8 or signature[0] != 0x30:
        raise CanonicalError(f"{label}: expected an ASN.1 DER SEQUENCE")
    if signature[1] & 0x80 or signature[1] != len(signature) - 2:
        raise CanonicalError(f"{label}: DER sequence length is non-canonical")
    offset = 2
    values: list[int] = []
    for name in ("r", "s"):
        if offset + 2 > len(signature) or signature[offset] != 0x02:
            raise CanonicalError(f"{label}: DER {name} is not an INTEGER")
        length = signature[offset + 1]
        offset += 2
        if length == 0 or length & 0x80 or offset + length > len(signature):
            raise CanonicalError(f"{label}: DER {name} length is invalid")
        raw = signature[offset : offset + length]
        offset += length
        if raw[0] & 0x80 or (len(raw) > 1 and raw[0] == 0 and raw[1] < 0x80):
            raise CanonicalError(f"{label}: DER {name} is not a canonical positive integer")
        values.append(int.from_bytes(raw, "big"))
    if offset != len(signature):
        raise CanonicalError(f"{label}: trailing DER signature octets")
    r, s = values
    if not 1 <= r < P256_N or not 1 <= s <= P256_N // 2:
        raise CanonicalError(f"{label}: C2SP P-256 signature is out of range or high-S")
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_p256_der(message: bytes, signature: bytes, spki_der: bytes, *, label: str) -> None:
    verify_p256_p1363(
        message, p256_der_to_p1363(signature, label=label), spki_der, label=label
    )


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(ED25519_D * y * y + 1, ED25519_Q - 2, ED25519_Q)
    x = pow(xx, (ED25519_Q + 3) // 8, ED25519_Q)
    if (x * x - xx) % ED25519_Q:
        x = x * ED25519_I % ED25519_Q
    return ED25519_Q - x if x & 1 else x


ED25519_B_Y = 4 * pow(5, ED25519_Q - 2, ED25519_Q) % ED25519_Q
ED25519_B_X = _ed_xrecover(ED25519_B_Y)
ED25519_B = (ED25519_B_X, ED25519_B_Y, 1, ED25519_B_X * ED25519_B_Y % ED25519_Q)


def _ed_add(
    left: tuple[int, int, int, int], right: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = left
    x2, y2, z2, t2 = right
    a = (y1 - x1) * (y2 - x2) % ED25519_Q
    b = (y1 + x1) * (y2 + x2) % ED25519_Q
    c = 2 * ED25519_D * t1 * t2 % ED25519_Q
    d = 2 * z1 * z2 % ED25519_Q
    e, f, g, h = (b - a) % ED25519_Q, (d - c) % ED25519_Q, (
        d + c
    ) % ED25519_Q, (b + a) % ED25519_Q
    return e * f % ED25519_Q, g * h % ED25519_Q, f * g % ED25519_Q, e * h % ED25519_Q


def _ed_multiply(
    point: tuple[int, int, int, int], scalar: int
) -> tuple[int, int, int, int]:
    result = (0, 1, 1, 0)
    addend = point
    while scalar:
        if scalar & 1:
            result = _ed_add(result, addend)
        addend = _ed_add(addend, addend)
        scalar >>= 1
    return result


def _ed_encode(point: tuple[int, int, int, int]) -> bytes:
    x0, y0, z, _ = point
    inverse = pow(z, ED25519_Q - 2, ED25519_Q)
    x, y = x0 * inverse % ED25519_Q, y0 * inverse % ED25519_Q
    result = bytearray(y.to_bytes(32, "little"))
    result[31] |= (x & 1) << 7
    return bytes(result)


def _ed_decode(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) != 32 or raw == b"\x01" + b"\0" * 31:
        raise CanonicalError("Ed25519 point encoding is invalid or small-order")
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= ED25519_Q:
        raise CanonicalError("Ed25519 point encoding is non-canonical")
    x = _ed_xrecover(y)
    if (x & 1) != raw[31] >> 7:
        x = ED25519_Q - x
    point = (x, y, 1, x * y % ED25519_Q)
    if _ed_encode(point) != raw or _ed_encode(_ed_multiply(point, ED25519_L)) != (
        b"\x01" + b"\0" * 31
    ):
        raise CanonicalError("Ed25519 public point is invalid")
    return point


def verify_ed25519(
    message: bytes, signature: bytes, public_key: bytes, *, label: str
) -> None:
    if len(signature) != 64:
        raise CanonicalError(f"{label}: expected a 64-octet Ed25519 signature")
    public = _ed_decode(public_key)
    r_point = _ed_decode(signature[:32])
    scalar = int.from_bytes(signature[32:], "little")
    if scalar >= ED25519_L:
        raise CanonicalError(f"{label}: Ed25519 signature scalar is non-canonical")
    challenge = int.from_bytes(
        hashlib.sha512(signature[:32] + public_key + message).digest(), "little"
    ) % ED25519_L
    if _ed_encode(_ed_multiply(ED25519_B, scalar)) != _ed_encode(
        _ed_add(r_point, _ed_multiply(public, challenge))
    ):
        raise CanonicalError(f"{label}: Ed25519 signature verification failed")


KEY_VERSION_FIELDS = (
    "logical_key_id",
    "kid",
    "public_key_spki_der",
    "valid_from",
    "valid_until",
)


def verify_project_jws(
    value: bytes | str,
    *,
    label: str,
    expected_typ: str,
    expected_logical_key_id: str,
    maximum_bytes: int,
    key_versions_by_kid: Mapping[str, Mapping[str, Any]],
    signed_at: str,
    run_start: str,
    run_expires: str,
) -> tuple[dict[str, Any], Any]:
    """Verify one purpose-bound project compact JWS with an external key set.

    Key records are supplied by the caller and selected by the complete
    immutable ``kid``.  Their complete validity interval must itself be inside
    the run horizon, and the authenticated signing time must be in both
    inclusive/exclusive intervals.
    """

    header, payload, signature = canonical.validate_compact_jws(
        value,
        label=label,
        expected_typ=expected_typ,
        expected_logical_key_id=expected_logical_key_id,
        maximum_bytes=maximum_bytes,
    )
    record = key_versions_by_kid.get(header["kid"])
    if record is None:
        raise CanonicalError(f"{label}: no independently supplied key version for kid")
    admitted = canonical.require_exact_fields(record, KEY_VERSION_FIELDS, f"{label} key version")
    canonical.require_const(
        admitted["logical_key_id"],
        expected_logical_key_id,
        f"{label} key version.logical_key_id",
    )
    canonical.require_const(admitted["kid"], header["kid"], f"{label} key version.kid")
    spki = admitted["public_key_spki_der"]
    if not isinstance(spki, bytes):
        raise CanonicalError(f"{label} key version.public_key_spki_der: expected bytes")
    start = canonical.instant(
        canonical.require_rfc3339_utc(run_start, f"{label} run_start")
    )
    end = canonical.instant(
        canonical.require_rfc3339_utc(run_expires, f"{label} run_expires")
    )
    valid_from = canonical.instant(
        canonical.require_rfc3339_utc(
            admitted["valid_from"], f"{label} key version.valid_from"
        )
    )
    valid_until = canonical.instant(
        canonical.require_rfc3339_utc(
            admitted["valid_until"], f"{label} key version.valid_until"
        )
    )
    instant = canonical.instant(
        canonical.require_rfc3339_utc(signed_at, f"{label} signed_at")
    )
    if not start <= valid_from < valid_until <= end:
        raise CanonicalError(f"{label}: signer key interval is outside the run horizon")
    if not start <= instant < end or not valid_from <= instant < valid_until:
        raise CanonicalError(f"{label}: signing time is outside its key interval or run horizon")
    text = value if isinstance(value, str) else bytes(value).decode("ascii")
    first, second, _third = text.split(".")
    verify_p256_p1363(
        f"{first}.{second}".encode("ascii"),
        signature,
        spki,
        label=f"{label}.signature",
    )
    return header, payload
