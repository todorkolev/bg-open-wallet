package bg.openwallet.walletprovider

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.time.Duration
import java.util.Base64

object Encoding {
    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val decoder = Base64.getUrlDecoder()

    fun base64Url(bytes: ByteArray): String = encoder.encodeToString(bytes)
    fun decodeBase64Url(value: String): ByteArray = decoder.decode(value)
    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    fun sha256Hex(bytes: ByteArray): String = sha256(bytes).joinToString("") { "%02x".format(it) }
    fun constantTimeEqual(left: ByteArray, right: ByteArray): Boolean = MessageDigest.isEqual(left, right)
}

internal val ACTIVATION_REQUEST_DIGEST_FIELDS = setOf(
    "attestation_object",
    "client_data_json",
    "device_evidence",
    "device_evidence_signature",
)

internal fun ActivateCommand.canonicalRequestDigest(): String {
    val canonicalRequest = Json.objectOf(
        "attestation_object" to Json.quote(Encoding.base64Url(attestationObject)),
        "client_data_json" to Json.quote(Encoding.base64Url(clientDataJson)),
        "device_evidence" to Json.quote(Encoding.base64Url(deviceEvidence)),
        "device_evidence_signature" to Json.quote(Encoding.base64Url(deviceEvidenceSignature)),
    )
    return Encoding.sha256Hex(canonicalRequest.toByteArray(StandardCharsets.UTF_8))
}

internal fun requireMatchingActivationRequestDigest(committedDigest: String?, requestDigest: String) {
    if (committedDigest == null) throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
    if (!Encoding.constantTimeEqual(
            committedDigest.toByteArray(StandardCharsets.US_ASCII),
            requestDigest.toByteArray(StandardCharsets.US_ASCII),
        )
    ) throw WalletProviderException("WUA_BINDING_FAILED")
}

class SecureValues(private val random: SecureRandom = SecureRandom()) {
    fun id128(): String = randomBytes(16).let(Encoding::base64Url)
    fun challenge256(): String = randomBytes(32).let(Encoding::base64Url)
    fun sessionToken(): String = randomBytes(32).let(Encoding::base64Url)

    private fun randomBytes(size: Int) = ByteArray(size).also(random::nextBytes)
}

class WebAuthnVerifier(
    private val clock: Clock,
    private val rpId: String = "selfcare.bg-open-wallet.test",
    private val origin: String = "https://selfcare.bg-open-wallet.test",
) {
    fun verify(bootstrap: Bootstrap, clientDataJson: ByteArray, attestationObject: ByteArray): WebAuthnCredential {
        val clientDataBytes = clientDataJson.copyOf()
        val attestationBytes = attestationObject.copyOf()
        if (!clock.instant().isBefore(bootstrap.expiresAt)) throw WalletProviderException("WUA_CHALLENGE_EXPIRED")
        val client = Json.parse(clientDataBytes.toString(StandardCharsets.UTF_8)) as? JsonValue.Object
            ?: throw WalletProviderException("WUA_WEBAUTHN_INVALID")
        if (client.fields.keys != setOf("type", "challenge", "origin", "crossOrigin")) {
            throw WalletProviderException("WUA_WEBAUTHN_INVALID")
        }
        if (client.string("type") != "webauthn.create" ||
            client.string("challenge") != bootstrap.webauthnChallenge ||
            client.string("origin") != origin ||
            (client.fields["crossOrigin"] as? JsonValue.BooleanValue)?.value != false
        ) {
            throw WalletProviderException("WUA_WEBAUTHN_BINDING_FAILED")
        }

        val attestation = CborReader(attestationBytes).read() as? CborValue.MapValue
            ?: throw WalletProviderException("WUA_WEBAUTHN_INVALID")
        if (attestation.entries.keys != setOf(CborValue.Text("fmt"), CborValue.Text("attStmt"), CborValue.Text("authData"))) {
            throw WalletProviderException("WUA_WEBAUTHN_INVALID")
        }
        if (attestation.text("fmt") != "none" || attestation.map("attStmt").entries.isNotEmpty()) {
            throw WalletProviderException("WUA_WEBAUTHN_ATTESTATION_PROHIBITED")
        }
        val authData = attestation.bytes("authData")
        if (authData.size < 55) throw WalletProviderException("WUA_WEBAUTHN_INVALID")
        val expectedRpHash = Encoding.sha256(rpId.toByteArray(StandardCharsets.UTF_8))
        if (!Encoding.constantTimeEqual(expectedRpHash, authData.copyOfRange(0, 32))) {
            throw WalletProviderException("WUA_WEBAUTHN_BINDING_FAILED")
        }
        val flags = authData[32].toInt() and 0xff
        if (flags and 0x01 == 0 || flags and 0x04 == 0 || flags and 0x40 == 0) {
            throw WalletProviderException("WUA_USER_VERIFICATION_REQUIRED")
        }
        val signCount = ByteBuffer.wrap(authData, 33, 4).int.toLong() and 0xffffffffL
        val credentialLength = ByteBuffer.wrap(authData, 53, 2).short.toInt() and 0xffff
        val credentialEnd = 55 + credentialLength
        if (credentialLength != 16 || credentialEnd >= authData.size) {
            throw WalletProviderException("WUA_WEBAUTHN_INVALID")
        }
        val credentialId = Encoding.base64Url(authData.copyOfRange(55, credentialEnd))
        val cose = CborReader(authData.copyOfRange(credentialEnd, authData.size)).read() as? CborValue.MapValue
            ?: throw WalletProviderException("WUA_WEBAUTHN_INVALID")
        if (cose.entries.keys != setOf(
                CborValue.IntegerValue(1), CborValue.IntegerValue(3), CborValue.IntegerValue(-1),
                CborValue.IntegerValue(-2), CborValue.IntegerValue(-3),
            ) || cose.integer(1) != 2L || cose.integer(3) != -7L || cose.integer(-1) != 1L
        ) {
            throw WalletProviderException("WUA_WEBAUTHN_ALGORITHM_REJECTED")
        }
        val x = cose.bytes(-2)
        val y = cose.bytes(-3)
        if (x.size != 32 || y.size != 32) throw WalletProviderException("WUA_WEBAUTHN_INVALID")
        return WebAuthnCredential(credentialId, P256PublicJwk(Encoding.base64Url(x), Encoding.base64Url(y)), signCount)
    }
}

class DeviceEvidenceVerifier(private val trustedAdapterKey: PublicKey) {
    fun verify(payload: ByteArray, signature: ByteArray): VerifiedDeviceEvidence {
        val payloadBytes = payload.copyOf()
        val signatureBytes = signature.copyOf()
        val signatureValid = try {
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(trustedAdapterKey)
            verifier.update(payloadBytes)
            verifier.verify(signatureBytes)
        } catch (_: Exception) {
            false
        }
        if (!signatureValid) throw WalletProviderException("WUA_DEVICE_EVIDENCE_SIGNATURE_INVALID")
        val root = Json.parse(payloadBytes.toString(StandardCharsets.UTF_8)) as? JsonValue.Object
            ?: throw WalletProviderException("WUA_DEVICE_EVIDENCE_INVALID")
        if (root.fields.keys != setOf("assurance_claim", "challenge", "keys", "lane", "unit_handle", "user_control")) {
            throw WalletProviderException("WUA_DEVICE_EVIDENCE_INVALID")
        }
        val assurance = root.string("assurance_claim")
        val lane = root.string("lane")
        if (assurance != "NONE" || lane != "SYNTHETIC_TEST") {
            throw WalletProviderException("WUA_NON_SYNTHETIC_ADMISSION_REJECTED")
        }
        val userControl = (root.fields["user_control"] as? JsonValue.BooleanValue)?.value
            ?: throw WalletProviderException("WUA_DEVICE_EVIDENCE_INVALID")
        if (!userControl) throw WalletProviderException("WUA_USER_CONTROL_FAILED")
        val keyValues = (root.fields["keys"] as? JsonValue.Array)?.values
            ?: throw WalletProviderException("WUA_DEVICE_EVIDENCE_INVALID")
        if (keyValues.isEmpty() || keyValues.size > 64) throw WalletProviderException("WUA_DEVICE_KEY_SET_INVALID")
        val keys = keyValues.map { value ->
            val item = value as? JsonValue.Object ?: throw WalletProviderException("WUA_DEVICE_EVIDENCE_INVALID")
            if (item.fields.keys != setOf("crv", "handle", "kty", "x", "y") ||
                item.string("crv") != "P-256" || item.string("kty") != "EC"
            ) throw WalletProviderException("WUA_DEVICE_KEY_SET_INVALID")
            val handle = item.string("handle")
            if (!handle.matches(Regex("^[A-Za-z0-9_-]{1,64}$"))) {
                throw WalletProviderException("WUA_DEVICE_KEY_SET_INVALID")
            }
            val jwk = P256PublicJwk(item.string("x"), item.string("y"))
            validateP256(jwk)
            DeviceKey(handle, jwk)
        }
        if (keys.map { it.handle }.toSet().size != keys.size || keys.map { it.publicKey }.toSet().size != keys.size) {
            throw WalletProviderException("WUA_DEVICE_KEY_REUSE")
        }
        return VerifiedDeviceEvidence(
            root.string("unit_handle"),
            root.string("challenge"),
            assurance,
            true,
            userControl,
            keys,
        )
    }

    private fun validateP256(jwk: P256PublicJwk) {
        try {
            jwk.toPublicKey()
        } catch (_: RuntimeException) {
            throw WalletProviderException("WUA_DEVICE_KEY_SET_INVALID")
        }
    }
}

fun P256PublicJwk.toPublicKey(): PublicKey {
    val xBytes = Encoding.decodeBase64Url(x)
    val yBytes = Encoding.decodeBase64Url(y)
    require(xBytes.size == 32 && yBytes.size == 32)
    val parameters = AlgorithmParameters.getInstance("EC")
    parameters.init(ECGenParameterSpec("secp256r1"))
    val spec = ECPublicKeySpec(
        ECPoint(BigInteger(1, xBytes), BigInteger(1, yBytes)),
        parameters.getParameterSpec(java.security.spec.ECParameterSpec::class.java),
    )
    return KeyFactory.getInstance("EC").generatePublic(spec)
}

fun publicKeyFromX509(encoded: ByteArray): PublicKey =
    KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(encoded.copyOf()))

sealed interface CborValue {
    data class IntegerValue(val value: Long) : CborValue
    class Bytes(value: ByteArray) : CborValue {
        private val bytes = value.copyOf()
        val value: ByteArray get() = bytes.copyOf()
        override fun equals(other: Any?): Boolean = other is Bytes && bytes.contentEquals(other.bytes)
        override fun hashCode(): Int = bytes.contentHashCode()
    }
    data class Text(val value: String) : CborValue
    data class MapValue(val entries: Map<CborValue, CborValue>) : CborValue {
        fun text(name: String): String = (entries[Text(name)] as? Text)?.value ?: error("missing CBOR text")
        fun bytes(name: String): ByteArray = (entries[Text(name)] as? Bytes)?.value ?: error("missing CBOR bytes")
        fun map(name: String): MapValue = entries[Text(name)] as? MapValue ?: error("missing CBOR map")
        fun bytes(name: Int): ByteArray = (entries[IntegerValue(name.toLong())] as? Bytes)?.value ?: error("missing CBOR bytes")
        fun integer(name: Int): Long = (entries[IntegerValue(name.toLong())] as? IntegerValue)?.value ?: error("missing CBOR integer")
    }
}

class CborReader(bytes: ByteArray) {
    private val bytes = bytes.copyOf()
    private var offset = 0

    fun read(): CborValue {
        val result = item()
        require(offset == bytes.size) { "trailing CBOR data" }
        return result
    }

    private fun item(): CborValue {
        require(offset < bytes.size) { "truncated CBOR" }
        val initial = bytes[offset++].toInt() and 0xff
        val major = initial ushr 5
        val argument = length(initial and 0x1f)
        return when (major) {
            0 -> CborValue.IntegerValue(argument)
            1 -> CborValue.IntegerValue(-1L - argument)
            2 -> CborValue.Bytes(readBytes(argument))
            3 -> CborValue.Text(readBytes(argument).toString(StandardCharsets.UTF_8))
            5 -> {
                val map = linkedMapOf<CborValue, CborValue>()
                repeat(argument.toInt()) {
                    val key = item()
                    require(map[key] == null) { "duplicate CBOR map key" }
                    map[key] = item()
                }
                CborValue.MapValue(map)
            }
            else -> error("unsupported CBOR major type")
        }
    }

    private fun length(additional: Int): Long = when (additional) {
        in 0..23 -> additional.toLong()
        24 -> unsigned(1)
        25 -> unsigned(2)
        26 -> unsigned(4)
        else -> error("indefinite or oversized CBOR value")
    }

    private fun unsigned(count: Int): Long {
        require(offset + count <= bytes.size) { "truncated CBOR length" }
        var result = 0L
        repeat(count) { result = (result shl 8) or (bytes[offset++].toLong() and 0xff) }
        return result
    }

    private fun readBytes(count: Long): ByteArray {
        require(count <= 1_048_576 && offset + count <= bytes.size) { "oversized or truncated CBOR bytes" }
        return bytes.copyOfRange(offset, offset + count.toInt()).also { offset += count.toInt() }
    }
}

fun defaultChallengeExpiry(clock: Clock) = clock.instant().plus(Duration.ofMinutes(5))
