package bg.openwallet.attestationprovider

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Wire format: 8-byte issuance time, 8-byte random nonce ID, 16-byte authentication tag. */
internal class MembershipNonceTokens(runId: String, private val teardown: Instant, private val random: SecureRandom) {
    private val key = SecretKeySpec(ByteArray(32).also(random::nextBytes), "HmacSHA256")
    private val context = "BGOW_MEMBERSHIP_NONCE_V1\n$runId\n".toByteArray(Charsets.US_ASCII)

    data class Verified(val id: Long, val expiresAt: Instant)

    fun create(now: Instant): String {
        val body = ByteBuffer.allocate(16).putLong(now.epochSecond).put(ByteArray(8).also(random::nextBytes)).array()
        return B64.encodeToString(body + authenticator(body, expiresAt(now.epochSecond)))
    }

    fun verify(value: String, now: Instant): Verified = try {
        check(value.length == 43)
        val bytes = decodeBase64Url(value)
        check(bytes.size == 32)
        val body = bytes.copyOfRange(0, 16)
        val claims = ByteBuffer.wrap(body)
        val issuedAt = claims.long
        val expires = expiresAt(issuedAt)
        check(MessageDigest.isEqual(authenticator(body, expires), bytes.copyOfRange(16, 32)))
        check(issuedAt <= now.epochSecond && now < expires)
        Verified(claims.long, expires)
    } catch (_: Exception) {
        membershipRefusal(MembershipFailure.INVALID_NONCE)
    }

    private fun expiresAt(issuedAt: Long): Instant = minOf(Instant.ofEpochSecond(issuedAt).plusSeconds(300), teardown)

    private fun authenticator(body: ByteArray, expires: Instant): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(key)
        update(context)
        update(body)
        doFinal(ByteBuffer.allocate(12).putLong(expires.epochSecond).putInt(expires.nano).array()).copyOf(16)
    }
}
