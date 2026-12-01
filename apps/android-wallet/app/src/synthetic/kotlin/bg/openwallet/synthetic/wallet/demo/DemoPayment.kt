package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.HistoryParty
import bg.openwallet.androidwallet.OsCsprng
import bg.openwallet.synthetic.wallet.b64
import bg.openwallet.synthetic.wallet.digest
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.json
import bg.openwallet.synthetic.wallet.objectOf
import bg.openwallet.synthetic.wallet.reference
import bg.openwallet.synthetic.wallet.sha
import bg.openwallet.synthetic.wallet.unb64
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

internal const val FULL_PROFILE = "SYNTHETIC_FULL_V1"
internal const val DEMO_PIN = "482619"
internal const val DEMO_PAYEE_NAME = "Sample payee"
internal val PAYMENT_PARTY = HistoryParty(
    "synthetic-payment-rp", "relying-party", "Synthetic PSP", "https://payment.rp.bg-open-wallet.test", "BG",
)
private const val MODE = "direct_post.jwt"
private const val CATEGORY = "sca"
internal const val LEGACY_PIN_PBKDF2_ITERATIONS = 100_000
internal const val PIN_PBKDF2_ITERATIONS = 600_000
private const val PIN_KEY_BITS = 256

internal class DemoPin(
    private val now: () -> Long,
    private val loadFailures: () -> List<Long>,
    private val commitFailures: (List<Long>) -> Unit,
    private val loadPinHash: () -> StoredPinHash? = { null },
    private val savePinHash: (StoredPinHash) -> Unit = {},
) {
    private val fallbackSalt = OsCsprng.next(16)
    private val fallbackExpected = DEMO_PIN.toCharArray().let {
        try { legacyFingerprint(fallbackSalt, it) } finally { it.fill('0') }
    }

    fun configure(currentPin: CharArray?, newPin: CharArray) {
        try {
            val attemptAt = now()
            val failures = loadFailures().filter { it > attemptAt - 600 }
            requireFull(failures.size < 5, FullIssue.PIN_LOCKED)
            requireFull(newPin.size == 6 && newPin.all { it in '0'..'9' }, FullIssue.INVALID_PIN)
            if (loadPinHash() != null) {
                requireFull(currentPin != null, FullIssue.MISSING_FACTOR)
                check(requireNotNull(currentPin))
            }
            val salt = OsCsprng.next(16)
            val derived = derive(newPin, salt, PIN_PBKDF2_ITERATIONS)
            try {
                savePinHash(StoredPinHash(b64(salt), b64(derived), PIN_PBKDF2_ITERATIONS))
            } finally {
                derived.fill(0)
            }
        } finally {
            currentPin?.fill('0')
            newPin.fill('0')
        }
    }

    fun check(pin: CharArray) {
        try {
            val attemptAt = now()
            val failures = loadFailures().filter { it > attemptAt - 600 }
            requireFull(failures.size < 5, FullIssue.PIN_LOCKED)
            val stored = loadPinHash()
            val valid = if (stored != null) {
                val expectedHash = unb64(stored.hash)
                val supplied = derive(pin, unb64(stored.salt), stored.iterations)
                try {
                    MessageDigest.isEqual(supplied, expectedHash)
                } finally {
                    supplied.fill(0)
                    expectedHash.fill(0)
                }
            } else {
                val supplied = legacyFingerprint(fallbackSalt, pin)
                try {
                    MessageDigest.isEqual(supplied, fallbackExpected)
                } finally {
                    supplied.fill(0)
                }
            }
            if (!valid) {
                commitFailures(failures + attemptAt)
                throw FullRefusal(FullIssue.MISSING_FACTOR)
            }
            if (failures.isNotEmpty()) commitFailures(emptyList())
        } finally {
            pin.fill('0')
        }
    }

    private fun derive(pin: CharArray, salt: ByteArray, iterations: Int = PIN_PBKDF2_ITERATIONS): ByteArray {
        val spec = PBEKeySpec(pin, salt, iterations, PIN_KEY_BITS)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    private fun legacyFingerprint(salt: ByteArray, pin: CharArray): ByteArray {
        val encoder = StandardCharsets.UTF_8.newEncoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val buffer = encoder.encode(CharBuffer.wrap(pin))
        val bytes = ByteArray(buffer.remaining())
        try {
            buffer.get(bytes)
            val combined = salt + bytes
            return try { sha(combined) } finally { combined.fill(0) }
        } finally {
            bytes.fill(0)
            if (buffer.hasArray()) buffer.array().fill(0)
        }
    }
}

/** Dedicated fixture possession key exposed only through sign and verify. */
private class PaymentPossession {
    private val key = p256()
    fun sign(claims: Map<String, Any>) = signed("kb+jwt", claims, key)
    fun verify(response: String) = verifyJws(response, key.public, "kb+jwt")
}

internal class DemoPayment(
    private val now: () -> Long,
    private val pinVerifier: DemoPin,
) {
    private val issuer = p256()
    private val encryptionKey = SecretKeySpec(OsCsprng.next(32), "AES")
    private val possession = PaymentPossession()
    private var active: Pending? = null
    private var response: Response? = null

    private data class Pending(val review: PaymentReview, val hash: String, val nonce: String, val expires: Long)
    private data class Response(
        val id: String,
        val jti: String,
        val hash: String,
        val nonce: String,
        val expires: Long,
        val amr: List<String>,
    )

    fun start(type: PaymentType, scenario: PaymentScenario): PaymentReview {
        clear()
        val id = reference()
        val exp = now() + 120
        val nonce = reference()
        val expected = mapOf(
            "aud" to FULL_PROFILE, "nonce" to nonce, "exp" to exp, "enc" to "A256GCM",
            "category" to CATEGORY, "response_mode" to MODE, "locales" to listOf("bg", "en"),
            "policy" to listOf("sca_authentication"), "type" to type.urn, "payload" to fixture(type, id),
        )
        val unsigned = scenario == PaymentScenario.UNSIGNED
        val claims = if (unsigned) {
            val wire = roundTrip(json(expected))
            try { objectOf(wire) } finally { wire.fill(0) }
        } else {
            val jar = signed("oauth-authz-req+jwt", expected, if (scenario == PaymentScenario.SIGNED) issuer else p256())
            val wire = roundTrip(jar.toByteArray())
            try {
                validated(FullIssue.INVALID_REQUEST_SIGNATURE) {
                    verifyJws(wire.toString(Charsets.US_ASCII), issuer.public, "oauth-authz-req+jwt")
                }
            } finally { wire.fill(0) }
        }
        requireFull(claims == expected && now() < exp, FullIssue.INVALID_PAYMENT_REQUEST)
        @Suppress("UNCHECKED_CAST")
        val payload = claims.getValue("payload") as Map<String, Any>
        val review = PaymentReview(id, type, objectOf(json(payload)), unsigned)
        active = Pending(review.copy(payload = objectOf(json(payload))), transactionHash(type, payload), nonce, exp)
        return review
    }

    fun authorize(review: PaymentReview, hasPossession: Boolean, pin: CharArray, allowUnsigned: Boolean): PaymentAuthorization {
        try {
            val request = active ?: throw FullRefusal(FullIssue.REQUEST_EXPIRED)
            requireFull(now() < request.expires, FullIssue.REQUEST_EXPIRED)
            requireFull(request.review == review && request.hash == transactionHash(review.type, review.payload), FullIssue.ALTERED_PAYMENT)
            requireFull(!review.unsigned || allowUnsigned, FullIssue.UNSIGNED_CONFIRMATION_REQUIRED)
            requireFull(hasPossession, FullIssue.MISSING_FACTOR)
            pinVerifier.check(pin)
            val jti = reference()
            active = null
            val bound = Response(review.id, jti, request.hash, request.nonce, request.expires, listOf("pop", "pin"))
            response = bound
            return PaymentAuthorization(possession.sign(responseClaims(bound)))
        } catch (refusal: FullRefusal) {
            if (refusal.issue != FullIssue.MISSING_FACTOR && refusal.issue != FullIssue.UNSIGNED_CONFIRMATION_REQUIRED) {
                active = null
            }
            throw refusal
        } finally { pin.fill('0') }
    }

    fun confirmWithDevice(
        review: PaymentReview,
        hasPossession: Boolean,
        authKind: PaymentDeviceAuthKind,
        allowUnsigned: Boolean,
    ): PaymentAuthorization {
        try {
            val request = active ?: throw FullRefusal(FullIssue.REQUEST_EXPIRED)
            requireFull(now() < request.expires, FullIssue.REQUEST_EXPIRED)
            requireFull(request.review == review && request.hash == transactionHash(review.type, review.payload), FullIssue.ALTERED_PAYMENT)
            requireFull(!review.unsigned || allowUnsigned, FullIssue.UNSIGNED_CONFIRMATION_REQUIRED)
            requireFull(hasPossession, FullIssue.MISSING_FACTOR)
            val amr = listOf("pop", authKind.amrValue)
            requireFull(amr.size == 2 && amr[0] != amr[1], FullIssue.MISSING_FACTOR)
            val jti = reference()
            active = null
            val bound = Response(review.id, jti, request.hash, request.nonce, request.expires, amr)
            response = bound
            return PaymentAuthorization(possession.sign(responseClaims(bound)))
        } catch (refusal: FullRefusal) {
            if (refusal.issue != FullIssue.MISSING_FACTOR && refusal.issue != FullIssue.UNSIGNED_CONFIRMATION_REQUIRED) {
                active = null
            }
            throw refusal
        }
    }

    fun accept(token: PaymentAuthorization, status: PaymentStatus, replay: Map<String, Long>, consume: (Map<String, Long>) -> Unit) {
        val claims = validated(FullIssue.INVALID_PAYMENT_REQUEST) { possession.verify(token.response) }
        val jti = claims["jti"] as String
        val marker = digest(jti.toByteArray())
        requireFull((replay[marker] ?: 0) <= now(), FullIssue.DUPLICATE_JTI)
        val pending = response ?: throw FullRefusal(FullIssue.REQUEST_EXPIRED)
        requireFull(now() < pending.expires && claims == responseClaims(pending), FullIssue.INVALID_PAYMENT_REQUEST)
        consume(replay.filterValues { it > now() } + (marker to now() + 86_400))
        response = null
        requireFull(status == PaymentStatus.CURRENT, FullIssue.PSP_STATUS_UNAVAILABLE)
    }

    fun cancel(id: String): Boolean {
        if (active?.review?.id != id) return false
        clear()
        return true
    }

    fun clear() { active = null; response = null }

    private fun responseClaims(response: Response) = mapOf(
        "aud" to PAYMENT_PARTY.contact, "nonce" to response.nonce, "response_mode" to MODE,
        "jti" to response.jti, "amr" to response.amr, "transaction_id" to response.id,
        "transaction_data_hashes" to listOf(response.hash), "exp" to response.expires,
    )

    private fun transactionHash(type: PaymentType, payload: Map<String, Any>) =
        b64(sha(json(mapOf("type" to type.urn, "payload" to payload))))

    private fun roundTrip(bytes: ByteArray): ByteArray {
        val iv = OsCsprng.next(12)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        return try {
            cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, GCMParameterSpec(128, iv))
            cipher.updateAAD(FULL_PROFILE.toByteArray())
            val ciphertext = cipher.doFinal(bytes)
            try {
                cipher.init(Cipher.DECRYPT_MODE, encryptionKey, GCMParameterSpec(128, iv))
                cipher.updateAAD(FULL_PROFILE.toByteArray())
                cipher.doFinal(ciphertext)
            } finally { ciphertext.fill(0) }
        } finally { bytes.fill(0) }
    }

    private fun fixture(type: PaymentType, id: String): Map<String, Any> {
        val payment = mapOf(
            "transaction_id" to id, "payee" to mapOf("name" to DEMO_PAYEE_NAME, "id" to "BG00TEST00000000000000"),
            "amount" to 25L, "currency" to "EUR",
        )
        return when (type) {
            PaymentType.PAYMENT -> payment
            PaymentType.LOGIN_RISK -> mapOf("transaction_id" to id, "service" to "Synthetic Banking", "action" to "new_device_login")
            PaymentType.ACCOUNT_ACCESS -> mapOf("transaction_id" to id, "aisp" to mapOf(
                "legal_name" to "Synthetic Account Services", "brand_name" to "Account Demo",
                "domain_name" to "payment.rp.bg-open-wallet.test",
            ), "description" to "Read synthetic account balances")
            PaymentType.E_MANDATE -> mapOf("transaction_id" to id, "reference_number" to "SYN-MANDATE-01",
                "purpose" to "Recurring civic services",
                "payment_payload" to payment + ("recurrence" to mapOf("frequency" to "MNTH")))
        }
    }
}
