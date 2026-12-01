package bg.openwallet.infra.iam.keycloakopskeys

import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.time.Duration
import java.time.Instant
import java.util.Base64

internal const val FULL_REALM = "bgow-synthetic-full-workforce"
internal const val REALM_KEY_PROVIDER = "bgow-ops-keys"
internal const val ES256 = "ES256"
internal const val MAX_SIGNING_INPUT = 128 * 1024
internal val TOKEN_OVERLAP_WINDOW: Duration = Duration.ofMinutes(15)
internal val MAX_ROTATION_PROPAGATION_SKEW: Duration = Duration.ofMinutes(2)

/** The only remote operation exposed to the provider. There is no private-key representation. */
internal fun interface WorkforceKeyHandle {
    fun sign(input: ByteArray): BrokerSignature
}

internal data class BrokerSignature(val version: String, val der: ByteArray, val publicSpki: ByteArray)

internal data class PublicPin(val generation: Long, val key: ECPublicKey) {
    val kid: String = "workforce-realm-signer." +
        Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(key.encoded))
}

internal data class PinSet(val current: PublicPin, val previous: PublicPin? = null, val previousUntil: Instant? = null)

internal fun readPublicPins(path: Path): PinSet {
    // First line: generation SPKI-base64url. Optional second line adds the prior key's UTC expiry.
    val text = Files.newInputStream(path).use { it.readNBytes(2049) }
    require(text.size in 1..2048)
    val lines = text.toString(Charsets.US_ASCII).trimEnd('\n').split('\n')
    require(lines.size in 1..2)
    fun pin(fields: List<String>): PublicPin {
        val generation = fields[0].toLong()
        require(generation > 0)
        val spki = Base64.getUrlDecoder().decode(fields[1])
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki)) as ECPublicKey
        val p256 = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
        require(key.params.curve == p256.curve && key.params.generator == p256.generator &&
            key.params.order == p256.order && key.params.cofactor == p256.cofactor)
        require(key.encoded.contentEquals(spki))
        return PublicPin(generation, key)
    }

    val current = lines[0].split(' ').also { require(it.size == 2) }.let(::pin)
    if (lines.size == 1) return PinSet(current)
    val previous = lines[1].split(' ').also { require(it.size == 3) }
    return PinSet(current, pin(previous), Instant.parse(previous[2]))
}

/** A two-key public cache with a bounded readiness result. Token signatures are never cached. */
internal class WorkforceSigner(
    private val handle: WorkforceKeyHandle,
    private val pins: () -> PinSet,
    private val clock: () -> Instant = Instant::now,
) {
    private val random = SecureRandom()
    private var accepted: PinSet? = null
    private var readyUntil: Instant = Instant.MIN
    private var lastIssuedAt: Instant? = null

    @Synchronized
    fun activeForIssuance(): PublicPin {
        val set = loadPins()
        val now = clock()
        if (!now.isBefore(readyUntil)) {
            val nonce = ByteArray(32).also(random::nextBytes)
            checkedSign(set.current, "BGOW_WORKFORCE_SIGNER_READINESS_V1\u0000".toByteArray(Charsets.US_ASCII) + nonce)
            readyUntil = clock().plusSeconds(2)
        }
        return set.current
    }

    @Synchronized
    fun sign(kid: String, signingInput: ByteArray): ByteArray {
        val set = loadPins()
        if (set.current.kid != kid || signingInput.size !in 1..MAX_SIGNING_INPUT) {
            readyUntil = Instant.MIN
            throw IOException("WORKFORCE_SIGNING_CONTEXT_INVALID")
        }
        return checkedSign(set.current, signingInput).also { lastIssuedAt = clock() }
    }

    @Synchronized
    fun publicKeys(): List<PublicPin> {
        val set = try { loadPins() } catch (_: IOException) { accepted } ?: return emptyList()
        val previous = set.previous?.takeIf { clock().isBefore(set.previousUntil!!) }
        return listOfNotNull(set.current, previous)
    }

    private fun loadPins(): PinSet {
        try {
            val next = pins()
            val now = clock()
            if (next.previous != null) {
                require(next.previous.generation == next.current.generation - 1 && next.previous.kid != next.current.kid)
                require(
                    next.previousUntil != null &&
                        !next.previousUntil.isAfter(now.plus(TOKEN_OVERLAP_WINDOW).plus(MAX_ROTATION_PROPAGATION_SKEW)),
                )
            } else require(next.previousUntil == null)
            val old = accepted
            if (old == null || next == old) {
                accepted = next
                return next
            }
            if (next.current == old.current && next.previous == null && old.previous != null) {
                require(old.previousUntil != null && !now.isBefore(old.previousUntil))
                accepted = next
                return next
            }
            require(next.current.generation - 1 == old.current.generation && next.previous == old.current)
            require(next.current.kid != old.previous?.kid)
            // Keep enough overlap for any token minted immediately before the rotation.
            require(old.previousUntil?.let { !now.isBefore(it) } != false)
            val latestExpiry = lastIssuedAt?.plus(TOKEN_OVERLAP_WINDOW)
            require(next.previousUntil != null && next.previousUntil.isAfter(now) &&
                (latestExpiry == null || !next.previousUntil.isBefore(latestExpiry)))
            readyUntil = Instant.MIN
            lastIssuedAt = null
            accepted = next
            return next
        } catch (failure: Exception) {
            readyUntil = Instant.MIN
            throw IOException("WORKFORCE_PUBLIC_PINS_INVALID", failure)
        }
    }

    private fun checkedSign(pin: PublicPin, data: ByteArray): ByteArray {
        try {
            val signed = handle.sign(data.clone())
            if (signed.version != pin.kid || !signed.publicSpki.contentEquals(pin.key.encoded) ||
                signed.der.size !in 8..72 || !Signature.getInstance("SHA256withECDSA").run {
                    initVerify(pin.key)
                    update(data)
                    verify(signed.der)
                }
            ) throw IOException("WORKFORCE_BROKER_SIGNATURE_MISMATCH")
            return signed.der.clone()
        } catch (failure: Exception) {
            readyUntil = Instant.MIN
            throw IOException("WORKFORCE_ISSUANCE_UNAVAILABLE", failure)
        }
    }
}
