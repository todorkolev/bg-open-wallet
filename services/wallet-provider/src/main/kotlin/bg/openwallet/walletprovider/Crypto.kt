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
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64

object Encoding {
    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val decoder = Base64.getUrlDecoder()

    fun base64Url(bytes: ByteArray): String = encoder.encodeToString(bytes)
    fun decodeBase64Url(value: String): ByteArray {
        val decoded = decoder.decode(value)
        require(base64Url(decoded) == value) { "non-canonical base64url" }
        return decoded
    }
    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    fun sha256Hex(bytes: ByteArray): String = sha256(bytes).joinToString("") { "%02x".format(it) }
    fun constantTimeEqual(left: ByteArray, right: ByteArray): Boolean = MessageDigest.isEqual(left, right)
}

object BgowPad {
    private val magic = "BGOWPAD1".toByteArray(StandardCharsets.US_ASCII)
    private const val prefixBytes = 12

    fun encode(inner: ByteArray, exactSize: Int, random: SecureRandom = SecureRandom()): ByteArray {
        require(inner.size <= exactSize - prefixBytes)
        return ByteArray(exactSize).also { result ->
            magic.copyInto(result)
            ByteBuffer.wrap(result, magic.size, 4).putInt(inner.size)
            inner.copyInto(result, prefixBytes)
            if (prefixBytes + inner.size < exactSize) {
                val padding = ByteArray(exactSize - prefixBytes - inner.size).also(random::nextBytes)
                padding.copyInto(result, prefixBytes + inner.size)
            }
        }
    }

    fun decode(encoded: ByteArray, exactSize: Int): ByteArray {
        if (encoded.size != exactSize || !encoded.copyOfRange(0, magic.size).contentEquals(magic)) {
            throw WalletProviderException("WUA_WIA_WIRE_INVALID")
        }
        val length = ByteBuffer.wrap(encoded, magic.size, 4).int
        if (length < 0 || length > exactSize - prefixBytes) throw WalletProviderException("WUA_WIA_WIRE_INVALID")
        return encoded.copyOfRange(prefixBytes, prefixBytes + length)
    }
}

internal val P256_ORDER: BigInteger =
    BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

class SignerBinding(
    val logicalKeyId: String,
    x5c: List<String>,
    trustedRoot: String,
) {
    val x5c: List<String> = x5c.toList()
    private val chain: List<X509Certificate> = this.x5c.map(::decodeCertificate)
    private val root: X509Certificate = decodeCertificate(trustedRoot)
    val leafPublicKey: PublicKey = chain.firstOrNull()?.publicKey
        ?: throw IllegalArgumentException("signer certificate chain is empty")

    init {
        require(logicalKeyId.isNotBlank())
        require(chain.none { it.encoded.contentEquals(root.encoded) }) { "x5c must omit the trust root" }
        require(root.basicConstraints >= 0) { "signer trust root is not a CA" }
        require(chain.first().basicConstraints < 0) { "signer leaf is a CA" }
        require(leafPublicKey.algorithm == "EC") { "signer leaf is not EC" }
        chain.zipWithNext().forEach { (child, issuer) -> child.verify(issuer.publicKey) }
        chain.last().verify(root.publicKey)
        root.verify(root.publicKey)
    }

    fun validateAt(now: java.time.Instant) {
        val date = java.util.Date.from(now)
        chain.forEach { it.checkValidity(date) }
        root.checkValidity(date)
    }

    internal fun requireReaderAuthLeaf() {
        val leaf = chain.first()
        val key = leafPublicKey as? java.security.interfaces.ECPublicKey
        require(key?.params?.order == P256_ORDER && leaf.sigAlgOID == "1.2.840.10045.4.3.2")
        require(leaf.extendedKeyUsage == listOf("1.0.18013.5.1.6"))
        require(leaf.keyUsage?.withIndex()?.filter { it.value }?.map { it.index } == listOf(0))
    }

    fun verifyLowSEs256(signingInput: ByteArray, signature: ByteArray, errorCode: String) {
        if (signature.size != 64) throw WalletProviderException(errorCode)
        val r = BigInteger(1, signature.copyOfRange(0, 32))
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        if (r.signum() <= 0 || r >= P256_ORDER || s.signum() <= 0 || s > P256_ORDER.shiftRight(1)) {
            throw WalletProviderException(errorCode)
        }
        val valid = runCatching {
            Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(leafPublicKey)
                update(signingInput.copyOf())
                verify(signature.copyOf())
            }
        }.getOrDefault(false)
        if (!valid) throw WalletProviderException(errorCode)
    }

    private companion object {
        fun decodeCertificate(value: String): X509Certificate {
            val decoded = Base64.getDecoder().decode(value)
            require(Base64.getEncoder().encodeToString(decoded) == value) { "non-canonical x5c base64" }
            return CertificateFactory.getInstance("X.509")
                .generateCertificate(decoded.inputStream()) as X509Certificate
        }
    }
}

internal val ACTIVATION_REQUEST_DIGEST_FIELDS = setOf(
    "attestation_object",
    "client_data_json",
    "device_evidence",
    "device_evidence_signature",
)

internal fun ActivateCommand.canonicalRequestDigest(): String {
    physicalDeviceEvidence?.let {
        val request = Json.objectOf(
            "attestation_object" to Json.quote(Encoding.base64Url(attestationObject)),
            "client_data_json" to Json.quote(Encoding.base64Url(clientDataJson)),
            "physical_device_evidence" to Json.canonical(it),
        )
        return Encoding.sha256Hex(request.toByteArray(StandardCharsets.UTF_8))
    }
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

private val webAuthnClientDataFields = setOf("type", "challenge", "origin", "crossOrigin")
private val androidWebAuthnRequiredFields = setOf("type", "challenge", "origin")
private val androidWebAuthnOptionalFields = setOf("crossOrigin", "androidPackageName")
private const val CHROMIUM_CLIENT_DATA_GREASE = "other_keys_can_be_added_here"

internal fun JsonValue.Object.hasWebAuthnClientData(
    allowBrowserExtension: Boolean,
    allowAndroidOriginFields: Boolean = false,
): Boolean {
    if (fields.keys == webAuthnClientDataFields ||
        (allowBrowserExtension && fields.keys == webAuthnClientDataFields + CHROMIUM_CLIENT_DATA_GREASE &&
            fields[CHROMIUM_CLIENT_DATA_GREASE] is JsonValue.StringValue)
    ) return true
    if (!allowAndroidOriginFields) return false
    val allowed = androidWebAuthnRequiredFields + androidWebAuthnOptionalFields +
        if (allowBrowserExtension) setOf(CHROMIUM_CLIENT_DATA_GREASE) else emptySet()
    if (!fields.keys.containsAll(androidWebAuthnRequiredFields) || !allowed.containsAll(fields.keys)) return false
    if (CHROMIUM_CLIENT_DATA_GREASE in fields && fields[CHROMIUM_CLIENT_DATA_GREASE] !is JsonValue.StringValue) return false
    return true
}

internal fun JsonValue.Object.verifyWebAuthnOrigin(
    expectedOrigin: String,
    additionalAndroidOrigins: Set<String>,
    allowedAndroidPackages: Set<String>,
): Boolean {
    val actualOrigin = (fields["origin"] as? JsonValue.StringValue)?.value ?: return false
    val isAndroidOrigin = actualOrigin in additionalAndroidOrigins && actualOrigin.startsWith("android:apk-key-hash:")
    if (actualOrigin != expectedOrigin && !isAndroidOrigin) return false
    val crossOrigin = fields["crossOrigin"]
    if (crossOrigin != null) {
        if ((crossOrigin as? JsonValue.BooleanValue)?.value != false) return false
    } else if (!isAndroidOrigin) {
        return false
    }
    val packageName = fields["androidPackageName"]
    if (isAndroidOrigin) {
        val value = (packageName as? JsonValue.StringValue)?.value ?: return false
        if (value !in allowedAndroidPackages) return false
    } else if (packageName != null) {
        return false
    }
    return true
}

class WebAuthnVerifier(
    private val clock: Clock,
    private val rpId: String = "selfcare.bg-open-wallet.test",
    private val origin: String = "https://selfcare.bg-open-wallet.test",
    private val additionalAndroidOrigins: Set<String> = emptySet(),
    private val allowedAndroidPackages: Set<String> = emptySet(),
) {
    fun verify(bootstrap: Bootstrap, clientDataJson: ByteArray, attestationObject: ByteArray): WebAuthnCredential =
        verifyRegistration(bootstrap.webauthnChallenge, bootstrap.expiresAt, clientDataJson, attestationObject, 16..16)

    internal fun verifyRegistration(
        challenge: String,
        expiresAt: Instant,
        clientDataJson: ByteArray,
        attestationObject: ByteArray,
        credentialLengths: IntRange,
        allowBrowserExtension: Boolean = false,
        extraAndroidOrigins: Set<String> = additionalAndroidOrigins,
        extraAndroidPackages: Set<String> = allowedAndroidPackages,
    ): WebAuthnCredential {
        val clientDataBytes = clientDataJson.copyOf()
        val attestationBytes = attestationObject.copyOf()
        if (!clock.instant().isBefore(expiresAt)) throw WalletProviderException("WUA_CHALLENGE_EXPIRED")
        val client = Json.parse(clientDataBytes.toString(StandardCharsets.UTF_8)) as? JsonValue.Object
            ?: throw WalletProviderException("WUA_WEBAUTHN_INVALID")
        if (!client.hasWebAuthnClientData(allowBrowserExtension, extraAndroidOrigins.isNotEmpty())) {
            throw WalletProviderException("WUA_WEBAUTHN_INVALID")
        }
        if (client.string("type") != "webauthn.create" ||
            client.string("challenge") != challenge ||
            !client.verifyWebAuthnOrigin(origin, extraAndroidOrigins, extraAndroidPackages)
        ) {
            throw WalletProviderException("WUA_WEBAUTHN_BINDING_FAILED")
        }
        val verifiedOrigin = client.string("origin")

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
        if (credentialLength !in credentialLengths || credentialEnd >= authData.size) {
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
        val recoveryKey = P256PublicJwk(Encoding.base64Url(x), Encoding.base64Url(y))
            .requireValid("WUA_RECOVERY_ENROLLMENT_REQUIRED")
        return WebAuthnCredential(credentialId, recoveryKey, signCount, verifiedOrigin)
    }
}

class DeviceEvidenceVerifier(private val trustedAdapterKey: PublicKey) {
    fun verify(payload: ByteArray, signature: ByteArray): VerifiedDeviceEvidence {
        val payloadBytes = payload.copyOf()
        requireAdapterSignature(payloadBytes, signature.copyOf())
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

    internal fun verifyTargetKeys(
        evidence: TargetKeyDeviceEvidence?,
        runId: String,
        unitHandle: String,
        processId: String,
        nonce: String,
        keys: List<P256PublicJwk>,
    ): Instant {
        val error = "WUA_TARGET_KEY_EVIDENCE_INVALID"
        if (evidence == null) throw WalletProviderException(error)
        val payload = evidence.payload
        requireAdapterSignature(payload, evidence.signature)
        val claims = Json.parse(payload.toString(StandardCharsets.UTF_8)) as? JsonValue.Object
            ?: throw WalletProviderException(error)
        val expected = mapOf(
            "purpose" to "bgow-ka-target-key-evidence-v1",
            "run_id" to runId,
            "unit_handle" to unitHandle,
            "issuance_process_id" to processId,
            "c_nonce" to nonce,
            "ordered_target_spki_sha256" to orderedTargetSpkiDigest(keys),
            "key_storage" to KA_HIGH_ASSURANCE,
            "user_authentication" to KA_HIGH_ASSURANCE,
        )
        if (claims.fields.keys != expected.keys + "issued_at" ||
            expected.any { (name, value) -> claims.fields[name] != JsonValue.StringValue(value) }
        ) throw WalletProviderException(error)
        return runCatching { Instant.parse(claims.string("issued_at")) }.getOrNull()
            ?: throw WalletProviderException(error)
    }

    private fun requireAdapterSignature(payload: ByteArray, signature: ByteArray) {
        val valid = runCatching {
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(trustedAdapterKey)
            verifier.update(payload)
            verifier.verify(signature)
        }.getOrDefault(false)
        if (!valid) throw WalletProviderException("WUA_DEVICE_EVIDENCE_SIGNATURE_INVALID")
    }

    private fun validateP256(jwk: P256PublicJwk) {
        try {
            jwk.toPublicKey()
        } catch (_: RuntimeException) {
            throw WalletProviderException("WUA_DEVICE_KEY_SET_INVALID")
        }
    }
}

internal const val KA_HIGH_ASSURANCE = "iso_18045_high"

// SHA-256 over consecutively encoded DER SubjectPublicKeyInfo values in request order.
internal fun orderedTargetSpkiDigest(keys: List<P256PublicJwk>): String {
    val encoded = java.io.ByteArrayOutputStream()
    keys.forEach { encoded.writeBytes(it.toPublicKey().encoded) }
    return Encoding.sha256Hex(encoded.toByteArray())
}

fun P256PublicJwk.toPublicKey(): PublicKey {
    val xBytes = Encoding.decodeBase64Url(x)
    val yBytes = Encoding.decodeBase64Url(y)
    require(xBytes.size == 32 && yBytes.size == 32)
    val affineX = BigInteger(1, xBytes)
    val affineY = BigInteger(1, yBytes)
    requireP256Point(affineX, affineY)
    val parameters = AlgorithmParameters.getInstance("EC")
    parameters.init(ECGenParameterSpec("secp256r1"))
    val spec = ECPublicKeySpec(
        ECPoint(affineX, affineY),
        parameters.getParameterSpec(java.security.spec.ECParameterSpec::class.java),
    )
    return KeyFactory.getInstance("EC").generatePublic(spec)
}

internal fun requireP256Point(affineX: BigInteger, affineY: BigInteger) {
    require(affineX.signum() >= 0 && affineY.signum() >= 0 &&
        affineX < P256_FIELD_PRIME && affineY < P256_FIELD_PRIME
    )
    val left = affineY.modPow(BigInteger.TWO, P256_FIELD_PRIME)
    val right = affineX.modPow(BigInteger.valueOf(3), P256_FIELD_PRIME)
        .subtract(affineX.multiply(BigInteger.valueOf(3)))
        .add(P256_CURVE_B)
        .mod(P256_FIELD_PRIME)
    require(left == right) { "P-256 point is not on the curve" }
}

private val P256_FIELD_PRIME =
    BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
private val P256_CURVE_B =
    BigInteger("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)

fun P256PublicJwk.requireValid(code: String = "WUA_KEY_BINDING_MISMATCH"): P256PublicJwk {
    try {
        toPublicKey()
    } catch (_: RuntimeException) {
        throw WalletProviderException(code)
    }
    return this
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
    data class ArrayValue(val values: List<CborValue>) : CborValue
    data class MapValue(val entries: Map<CborValue, CborValue>) : CborValue {
        fun text(name: String): String = (entries[Text(name)] as? Text)?.value ?: error("missing CBOR text")
        fun bytes(name: String): ByteArray = (entries[Text(name)] as? Bytes)?.value ?: error("missing CBOR bytes")
        fun map(name: String): MapValue = entries[Text(name)] as? MapValue ?: error("missing CBOR map")
        fun bytes(name: Int): ByteArray = (entries[IntegerValue(name.toLong())] as? Bytes)?.value ?: error("missing CBOR bytes")
        fun integer(name: Int): Long = (entries[IntegerValue(name.toLong())] as? IntegerValue)?.value ?: error("missing CBOR integer")
    }
}

class CborReader internal constructor(bytes: ByteArray, private val strict: Boolean) {
    constructor(bytes: ByteArray) : this(bytes, strict = false)

    private val bytes = bytes.copyOf()
    private var offset = 0
    internal val exhausted: Boolean get() = offset == bytes.size

    fun read(): CborValue = readNext().also { finish() }

    internal fun readNext(): CborValue = item(depth = 0)

    internal fun finish() {
        require(exhausted) { "trailing CBOR data" }
    }

    private fun item(depth: Int): CborValue {
        require(offset < bytes.size) { "truncated CBOR" }
        require(!strict || depth <= 8) { "deeply nested CBOR" }
        val initial = bytes[offset++].toInt() and 0xff
        val major = initial ushr 5
        val argument = length(initial and 0x1f)
        return when (major) {
            0 -> CborValue.IntegerValue(argument)
            1 -> CborValue.IntegerValue(-1L - argument)
            2 -> CborValue.Bytes(readBytes(argument))
            3 -> CborValue.Text(readText(argument))
            4 -> {
                if (!strict) unsupported("unsupported CBOR major type")
                require(argument <= 32) { "oversized CBOR array" }
                CborValue.ArrayValue(List(argument.toInt()) { item(depth + 1) })
            }
            5 -> {
                require(!strict || argument <= 32) { "oversized CBOR map" }
                val map = linkedMapOf<CborValue, CborValue>()
                repeat(argument.toInt()) {
                    val key = item(depth + 1)
                    require(!strict || key is CborValue.Text || key is CborValue.IntegerValue) {
                        "unsupported CBOR map key"
                    }
                    require(map[key] == null) { "duplicate CBOR map key" }
                    map[key] = item(depth + 1)
                }
                CborValue.MapValue(map)
            }
            else -> unsupported("unsupported CBOR major type")
        }
    }

    private fun readText(length: Long): String {
        val encoded = readBytes(length)
        val decoded = encoded.toString(StandardCharsets.UTF_8)
        require(!strict || decoded.toByteArray(StandardCharsets.UTF_8).contentEquals(encoded)) { "invalid CBOR UTF-8" }
        return decoded
    }

    private fun length(additional: Int): Long {
        val (value, minimum) = when (additional) {
            in 0..23 -> return additional.toLong()
            24 -> unsigned(1) to 24L
            25 -> unsigned(2) to 256L
            26 -> unsigned(4) to 65536L
            else -> unsupported("indefinite or oversized CBOR value")
        }
        require(!strict || value >= minimum) { "non-minimal CBOR argument" }
        return value
    }

    private fun unsupported(message: String): Nothing {
        if (strict) throw IllegalArgumentException(message)
        error(message)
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
