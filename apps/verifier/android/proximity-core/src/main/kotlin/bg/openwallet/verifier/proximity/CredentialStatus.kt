package bg.openwallet.verifier.proximity

import java.io.ByteArrayOutputStream
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.zip.DataFormatException
import java.util.zip.Inflater

/** MSO `status` reference: `status: {status_list: {idx: uint, uri: tstr}}` (IETF Token Status List). */
data class MsoStatusReference(val index: Long, val uri: String)

/**
 * IETF Token Status List values: `0x00` VALID, `0x01` INVALID (revoked), `0x02` SUSPENDED. Any
 * other (application-specific) value is treated as REVOKED so the verifier fails closed.
 */
enum class CredentialStatus { VALID, REVOKED, SUSPENDED, UNKNOWN }

/** Status-list revocation hook consulted by [Iso18013DeviceResponseVerifier] for every presented MSO. */
fun interface CredentialStatusChecker {
    fun status(reference: MsoStatusReference, now: Instant, issuingIaca: X509Certificate): CredentialStatus
}

/** The MSO-referenced credential is revoked or suspended according to supplied status evidence. */
class CredentialRevoked : IllegalStateException("Credential status is not valid")

/** Status evidence was required but the credential status could not be established. */
class CredentialStatusUnknown(message: String) : IllegalArgumentException(message)

/**
 * Previously fetched and authenticated Token Status List evidence: the list URI, bits per entry
 * (1, 2, 4 or 8), the zlib/DEFLATE-compressed byte array `lst` and its validity window. Any status
 * other than `0x00` is treated as not valid, and stale, foreign or out-of-range evidence is
 * `UNKNOWN`, so the verifier fails closed.
 */
class TokenStatusListEvidence(
    private val uri: String,
    private val bits: Int,
    compressedList: ByteArray,
    private val issuedAt: Instant,
    private val expiresAt: Instant,
    exactInflatedBytes: Int? = null,
) {
    private val statuses: ByteArray

    init {
        require(bits == 1 || bits == 2 || bits == 4 || bits == 8) { "Status list bits must be 1, 2, 4 or 8" }
        require(runCatching { java.net.URI(uri).scheme }.getOrNull() == "https") { "Status list URI must be HTTPS" }
        require(issuedAt.isBefore(expiresAt)) { "Status list validity window is empty" }
        statuses = inflate(compressedList, exactInflatedBytes ?: MAX_INFLATED)
        require(exactInflatedBytes == null || statuses.size == exactInflatedBytes) { "Incorrect status list size" }
    }

    fun status(reference: MsoStatusReference, now: Instant): CredentialStatus {
        if (reference.uri != uri) return CredentialStatus.UNKNOWN
        if (now.isBefore(issuedAt) || !now.isBefore(expiresAt)) return CredentialStatus.UNKNOWN
        if (reference.index !in 0 until statuses.size.toLong() * (8 / bits)) return CredentialStatus.UNKNOWN
        val bitOffset = reference.index * bits
        val byteIndex = bitOffset / 8
        val shift = (bitOffset % 8).toInt()
        val value = ((statuses[byteIndex.toInt()].toInt() and 0xff) ushr shift) and ((1 shl bits) - 1)
        return when (value) {
            0 -> CredentialStatus.VALID
            2 -> CredentialStatus.SUSPENDED
            else -> CredentialStatus.REVOKED
        }
    }

    private companion object {
        const val MAX_INFLATED = 4 * 1024 * 1024

        fun inflate(compressed: ByteArray, limit: Int): ByteArray {
            require(compressed.isNotEmpty()) { "Status list is empty" }
            val inflater = Inflater()
            try {
                inflater.setInput(compressed)
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (!inflater.finished()) {
                    val n = try {
                        inflater.inflate(buffer)
                    } catch (error: DataFormatException) {
                        throw IllegalArgumentException("Status list is not valid zlib data", error)
                    }
                    if (n == 0 && (inflater.needsInput() || inflater.needsDictionary())) {
                        throw IllegalArgumentException("Status list is truncated")
                    }
                    out.write(buffer, 0, n)
                    require(out.size() <= limit) { "Status list exceeds the size limit" }
                }
                require(inflater.remaining == 0) { "Trailing bytes after the status list" }
                return out.toByteArray()
            } finally {
                inflater.end()
            }
        }
    }
}
