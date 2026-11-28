package bg.openwallet.attestationprovider

import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal const val MEMBERSHIP_OFFER_LIFETIME_SECONDS = 900L

/** A dedicated process-local key bounds outstanding offers to the lifetime of this issuer. */
internal class MembershipOfferTokens(private val runId: String, private val random: SecureRandom) {
    private val key = SecretKeySpec(ByteArray(32).also(random::nextBytes), "HmacSHA256")

    data class Verified(val id: String, val expiresAt: Instant)

    fun create(mode: MembershipMode, snapshot: String, issuedAt: Instant, expiresAt: Instant): String {
        val payload = JSON.createObjectNode().put("run_id", runId).put("mode", mode.name)
            .put("offer_id", randomB64(16, random)).put("snapshot", snapshot)
            .put("issued_at", issuedAt.toString()).put("expires_at", expiresAt.toString())
        val encoded = B64.encodeToString(Jcs.encode(payload))
        return "$encoded.${B64.encodeToString(authenticator(encoded))}"
    }

    fun verify(token: String, mode: MembershipMode, snapshot: String, now: Instant): Verified = try {
        check(token.length <= 1024)
        val parts = token.split('.', limit = 3)
        check(parts.size == 2)
        val (encoded, tag) = parts
        check(MessageDigest.isEqual(authenticator(encoded), decodeBase64Url(tag)))
        val payload = JSON.readTree(decodeBase64Url(encoded))
        check(payload.memberText("run_id") == runId && payload.memberText("mode") == mode.name &&
            payload.memberText("snapshot") == snapshot)
        val issuedAt = Instant.parse(payload.memberText("issued_at"))
        val expiresAt = Instant.parse(payload.memberText("expires_at"))
        check(issuedAt <= now && now < expiresAt && expiresAt <= issuedAt.plusSeconds(MEMBERSHIP_OFFER_LIFETIME_SECONDS))
        Verified(payload.memberText("offer_id"), expiresAt)
    } catch (_: Exception) {
        membershipRefusal(MembershipFailure.INVALID_OFFER)
    }

    private fun authenticator(payload: String): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(key)
        doFinal("BGOW_MEMBERSHIP_OFFER_V1.$payload".toByteArray(Charsets.UTF_8))
    }
}
