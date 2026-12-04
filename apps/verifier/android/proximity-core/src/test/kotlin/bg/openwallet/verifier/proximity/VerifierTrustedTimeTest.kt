package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.testing.TestX509
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.time.Instant
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class VerifierTrustedTimeTest {
    @Test
    fun signedChallengeResponseSeedsMonotonicDecisionTimeAndResetRequiresRefresh() {
        val signer = TestX509.p256()
        val key = signer.public as ECPublicKey
        val run = "AAAAAAAAAAAAAAAAAAAAAA"
        val utc = Instant.parse("2026-02-01T12:00:00Z")
        val b64 = Base64.getUrlEncoder().withoutPadding()
        fun digest(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        fun hex(bytes: ByteArray) = digest(bytes).joinToString("") { "%02x".format(it) }
        val kid = "trusted-time-signer.${b64.encodeToString(digest(key.encoded))}"
        fun jws(type: String, payload: String): String {
            val header = """{"alg":"ES256","kid":"$kid","typ":"application/vnd.bg-open-wallet.trusted-time-$type.v1+jws"}"""
            val input = "${b64.encodeToString(header.toByteArray())}.${b64.encodeToString(payload.toByteArray())}"
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(signer.private)
                update(input.toByteArray(Charsets.US_ASCII))
                TestX509.derToP1363(sign())
            }
            return "$input.${b64.encodeToString(signature)}"
        }
        val anchor = jws("anchor", """{"expires_at":"${utc.plusSeconds(86_400)}","issued_at":"$utc","previous_digest":"${"0".repeat(64)}","profile_id":"onboarding-synthetic-v1","run_id":"$run","sequence":0}""")
        val anchorDigest = hex(anchor.toByteArray(Charsets.US_ASCII))
        var tick = 4_000L
        val time = VerifierTrustedTime(
            runId = run,
            signers = listOf(
                TrustedTimeSigner(
                    publicKey = key,
                    state = TrustedTimeSigner.STATE_CURRENT,
                    signingNotBefore = utc.minusSeconds(3_600),
                    signingNotAfter = utc.plusSeconds(86_400 * 30L),
                ),
            ),
            genesisDigest = anchorDigest,
            monotonicMillis = { tick },
        )
        assertNull(time.now())
        fun proofFor(request: ByteArray): String {
            val challenge = Regex(""""client_challenge":"([^"]+)"""").find(request.toString(Charsets.UTF_8))!!.groupValues[1]
            return jws("refresh-proof", """{"anchor_digest":"$anchorDigest","anchor_sequence":0,"client_challenge":"$challenge","expires_at":"${utc.plusSeconds(60)}","profile_id":"onboarding-synthetic-v1","run_id":"$run","server_time":"$utc"}""")
        }
        // Head must be captured before generating challenge; bundled chain in accept() is rejected.
        assertThrows(IllegalStateException::class.java) { time.begin() }
        val proof = proofFor(time.begin(listOf(anchor)))
        tick += 750
        time.accept(proof)
        tick += 1_250
        assertEquals(utc.plusMillis(1_250), time.now())
        assertThrows(IllegalStateException::class.java) { time.accept(proof) }
        tick = 10
        assertNull(time.now())
        val stale = proofFor(time.begin(listOf(anchor)))
        tick += 30_001
        assertThrows(IllegalArgumentException::class.java) { time.accept(stale) }
        assertNull(time.now())
    }
}
