package bg.openwallet.wallet.proximity

import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.MdocDeviceRequestVerifier
import bg.openwallet.androidwallet.MdocRefusalReason
import bg.openwallet.androidwallet.MdocRequestRefused
import bg.openwallet.androidwallet.ProximityReaderAccessPolicy
import java.math.BigInteger
import java.security.cert.X509Certificate
import java.time.Instant

/** Parsed ISO/IEC 18013-5 `DeviceRequest` (exactly one `DocRequest`) ready for consent review. */
typealias ParsedMdocDeviceRequest = bg.openwallet.androidwallet.ParsedMdocDeviceRequest

/**
 * Holder-side entry point for incoming ISO/IEC 18013-5 `DeviceRequest` CBOR. Delegates to the
 * shared strict [MdocDeviceRequestVerifier]: ReaderAuth is always required (signature over
 * `ReaderAuthenticationBytes`, `x5chain` to a trusted reader root, access-certificate CRL and
 * current signed RP registration/service/instance/purpose binding, reader EKU, validity and RP
 * identity), only one `DocRequest` is accepted, and `intentToRetain = true` is refused.
 *
 * Freshness checks require explicit accepted signed+monotonic trusted time (`now`); when absent,
 * offline disclosure fails closed and never falls back to adjustable device wall-clock time.
 */
object MdocDeviceRequestParser {
    /** Fail-closed parse: throws [bg.openwallet.androidwallet.MdocRequestRefused] on any policy failure or absent trusted time. */
    fun parse(
        deviceRequestCbor: ByteArray,
        sessionTranscript: ByteArray,
        trustedReaderRoots: List<X509Certificate> = emptyList(),
        now: Instant? = null,
        readerAccessPolicy: ProximityReaderAccessPolicy? = null,
    ): ParsedMdocDeviceRequest {
        val acceptedNow = now ?: throw MdocRequestRefused(
            MdocRefusalReason.READER_TRUST_UNCONFIGURED,
            "Accepted trusted time is unavailable for offline ReaderAuth freshness",
        )
        return MdocDeviceRequestVerifier.parse(
            deviceRequestCbor = deviceRequestCbor,
            sessionTranscript = sessionTranscript,
            trustedReaderRoots = trustedReaderRoots,
            now = acceptedNow,
            readerAccessPolicy = readerAccessPolicy,
        )
    }

    /** Structural parse plus ReaderAuth evaluation, without retention/ReaderAuth enforcement. */
    fun inspect(
        deviceRequestCbor: ByteArray,
        sessionTranscript: ByteArray,
        trustedReaderRoots: List<X509Certificate> = emptyList(),
        now: Instant? = null,
        readerAccessPolicy: ProximityReaderAccessPolicy? = null,
    ): ParsedMdocDeviceRequest {
        val acceptedNow = now ?: throw MdocRequestRefused(
            MdocRefusalReason.READER_TRUST_UNCONFIGURED,
            "Accepted trusted time is unavailable for offline ReaderAuth freshness",
        )
        return MdocDeviceRequestVerifier.inspect(
            deviceRequestCbor = deviceRequestCbor,
            sessionTranscript = sessionTranscript,
            trustedReaderRoots = trustedReaderRoots,
            now = acceptedNow,
            readerAccessPolicy = readerAccessPolicy,
        )
    }

    /** Converts an ECDSA DER signature (from AndroidKeyStore) into 64-byte IEEE P1363 (r || s) for COSE_Sign1. */
    internal fun derToP1363(der: ByteArray): ByteArray {
        require(der.size >= 8 && der[0] == 0x30.toByte()) { "Invalid DER ECDSA signature" }
        var pos = 1
        val seqLen = der[pos++].toInt() and 0xFF
        require(seqLen == der.size - pos) { "Malformed DER sequence length" }
        fun readInt(): ByteArray {
            require(der[pos++] == 0x02.toByte()) { "Expected DER integer" }
            val len = der[pos++].toInt() and 0xFF
            val raw = der.copyOfRange(pos, pos + len)
            pos += len
            val unsigned = BigInteger(1, raw).toByteArray().let {
                if (it.size == 33 && it[0] == 0.toByte()) it.copyOfRange(1, 33) else it
            }
            require(unsigned.size <= 32) { "ECDSA coordinate exceeds 32 bytes" }
            return ByteArray(32 - unsigned.size) + unsigned
        }
        val r = readInt()
        val s = readInt()
        require(pos == der.size) { "Trailing DER bytes" }
        return r + s
    }

    /** Encodes a detached ES256 COSE_Sign1 array using a 64-byte IEEE P1363 signature. */
    internal fun encodeDetachedEs256CoseSign1(p1363Signature: ByteArray): ByteArray {
        require(p1363Signature.size == 64) { "ES256 P1363 signature must be 64 bytes" }
        val protectedHeader = CborEncoding.map(CborEncoding.integer(1L) to CborEncoding.integer(-7L))
        return CborEncoding.array(
            CborEncoding.bytes(protectedHeader),
            CborEncoding.map(),
            CborEncoding.nullValue(),
            CborEncoding.bytes(p1363Signature),
        )
    }

    /** Builds the COSE `Sig_structure` input bytes to sign for detached ES256 `COSE_Sign1`. */
    internal fun es256DetachedSigStructure(detachedPayload: ByteArray): ByteArray {
        val protectedHeader = CborEncoding.map(CborEncoding.integer(1L) to CborEncoding.integer(-7L))
        return CborEncoding.array(
            CborEncoding.text("Signature1"),
            CborEncoding.bytes(protectedHeader),
            CborEncoding.bytes(ByteArray(0)),
            CborEncoding.bytes(detachedPayload),
        )
    }
}
