package bg.openwallet.validationservice

import bg.openwallet.infra.evidence.Dsse
import bg.openwallet.infra.evidence.DsseVerification
import bg.openwallet.infra.evidence.EvidenceBatchClass
import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonBoolean
import bg.openwallet.infra.keys.JsonInteger
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.JsonValue
import bg.openwallet.infra.keys.StrictJson
import org.erdtman.jcs.JsonCanonicalizer
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.HexFormat
import java.util.zip.Inflater

internal object Limits {
    const val JWT = 262_144
    const val MDOC = 1_048_576
    const val CAPSULE = 1_048_576
    const val PROJECTION = 262_144
    const val BUNDLE = 4_194_304
    const val PDF = 8_388_608
    const val CERTIFICATE = 65_536
    const val CRL = 1_048_576
    const val MAX_JSON_DEPTH = 64
    val CPU: Duration = Duration.ofSeconds(3)
}

internal class Budget(private val started: Long = System.nanoTime()) {
    fun check() {
        if (Duration.ofNanos(System.nanoTime() - started) > Limits.CPU) {
            refuse(FindingDimension.POLICY, FindingCode.INPUT_TIMEOUT, ValidationObservation.DEPENDENCY_FAILURE,
                "validation CPU budget exceeded")
        }
    }
}

internal object Digests {
    private val hex = HexFormat.of().withLowerCase()
    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes.copyOf())
    fun sha256Hex(bytes: ByteArray): String = hex.formatHex(sha256(bytes))
    fun hex(bytes: ByteArray): String = hex.formatHex(bytes)
    fun matches(left: String, right: String): Boolean = MessageDigest.isEqual(
        left.toByteArray(StandardCharsets.US_ASCII), right.toByteArray(StandardCharsets.US_ASCII),
    )
}

internal object Encoding {
    private val urlEncoder = Base64.getUrlEncoder().withoutPadding()
    private val urlDecoder = Base64.getUrlDecoder()
    private val stdEncoder = Base64.getEncoder()
    private val stdDecoder = Base64.getDecoder()

    fun b64Url(bytes: ByteArray): String = urlEncoder.encodeToString(bytes)
    fun decodeB64Url(value: String, maximum: Int): ByteArray = try {
        require(value.isNotEmpty() && '=' !in value && '+' !in value && '/' !in value)
        urlDecoder.decode(value).also { require(it.size <= maximum && b64Url(it) == value) }
    } catch (_: IllegalArgumentException) {
        refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
            "non-canonical base64url")
    }

    fun decodeB64(value: String, maximum: Int): ByteArray = try {
        stdDecoder.decode(value).also { require(it.size <= maximum && stdEncoder.encodeToString(it) == value) }
    } catch (_: IllegalArgumentException) {
        refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
            "non-canonical padded base64")
    }
}

internal fun exactJcs(bytes: ByteArray, maximum: Int): JsonObject {
    requireRule(bytes.isNotEmpty(), FindingDimension.SYNTAX, FindingCode.INPUT_EMPTY,
        ValidationObservation.SYNTAX_INVALID, "empty JSON")
    requireRule(bytes.size <= maximum, FindingDimension.POLICY, FindingCode.INPUT_OVERSIZE,
        ValidationObservation.POLICY_INVALID, "JSON exceeds $maximum bytes")
    val canonical = try { JsonCanonicalizer(bytes.copyOf()).encodedUTF8 } catch (_: Exception) {
        refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
            "invalid RFC 8785 JSON")
    }
    requireRule(canonical.contentEquals(bytes), FindingDimension.SYNTAX, FindingCode.HEADER_NOT_JCS,
        ValidationObservation.SYNTAX_INVALID, "JSON is not exact RFC 8785 JCS")
    val parsed = try { StrictJson.parse(bytes.copyOf()) } catch (failure: IllegalArgumentException) {
        val code = if (failure.message?.contains("duplicate") == true) FindingCode.DUPLICATE_MEMBER else FindingCode.MALFORMED_ENCODING
        refuse(FindingDimension.SYNTAX, code, ValidationObservation.SYNTAX_INVALID, "strict JSON rejected")
    }
    requireRule(jsonDepth(parsed) <= Limits.MAX_JSON_DEPTH, FindingDimension.POLICY, FindingCode.INPUT_OVERSIZE,
        ValidationObservation.POLICY_INVALID, "JSON nesting exceeds bound")
    return parsed as? JsonObject ?: refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING,
        ValidationObservation.SYNTAX_INVALID, "top-level JSON is not an object")
}

private fun jsonDepth(value: JsonValue): Int = when (value) {
    is JsonObject -> 1 + (value.members.values.maxOfOrNull(::jsonDepth) ?: 0)
    is JsonArray -> 1 + (value.values.maxOfOrNull(::jsonDepth) ?: 0)
    else -> 1
}

internal fun JsonObject.exact(vararg names: String) {
    requireRule(members.keys == names.toSet(), FindingDimension.SYNTAX, FindingCode.HEADER_NOT_EXACT,
        ValidationObservation.SYNTAX_INVALID, "members are not exact: expected ${names.toList()}")
}

internal fun JsonObject.string(name: String): String = (members[name] as? JsonString)?.value
    ?: refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
        "$name is not a string")
internal fun JsonObject.integer(name: String): Long = (members[name] as? JsonInteger)?.value
    ?: refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
        "$name is not an integer")
internal fun JsonObject.obj(name: String): JsonObject = members[name] as? JsonObject
    ?: refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
        "$name is not an object")
internal fun JsonObject.array(name: String): JsonArray = members[name] as? JsonArray
    ?: refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
        "$name is not an array")
internal fun JsonObject.boolean(name: String): Boolean = (members[name] as? JsonBoolean)?.value
    ?: refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
        "$name is not a boolean")
internal fun JsonArray.strings(): List<String> = values.map { (it as? JsonString)?.value
    ?: refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
        "array member is not a string") }

internal data class CompactJws(
    val compact: ByteArray,
    val encodedHeader: String,
    val encodedPayload: String,
    val headerBytes: ByteArray,
    val payloadBytes: ByteArray,
    val signature: ByteArray,
    val header: JsonObject,
    val payload: JsonObject,
) {
    fun signingInput(): ByteArray = "$encodedHeader.$encodedPayload".toByteArray(StandardCharsets.US_ASCII)
}

internal fun decodeJws(compact: ByteArray, maximum: Int = Limits.JWT): CompactJws {
    requireRule(compact.isNotEmpty(), FindingDimension.SYNTAX, FindingCode.INPUT_EMPTY,
        ValidationObservation.SYNTAX_INVALID, "compact JWS is empty")
    requireRule(compact.size <= maximum, FindingDimension.POLICY, FindingCode.INPUT_OVERSIZE,
        ValidationObservation.POLICY_INVALID, "compact JWS exceeds bound")
    val text = try { StandardCharsets.US_ASCII.newDecoder().decode(java.nio.ByteBuffer.wrap(compact.copyOf())).toString() }
    catch (_: Exception) { refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING,
        ValidationObservation.SYNTAX_INVALID, "compact JWS is not ASCII") }
    val parts = text.split('.')
    requireRule(parts.size == 3 && parts.none(String::isEmpty), FindingDimension.SYNTAX,
        FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID, "compact JWS needs three segments")
    val headerBytes = Encoding.decodeB64Url(parts[0], maximum)
    val payloadBytes = Encoding.decodeB64Url(parts[1], maximum)
    val signature = Encoding.decodeB64Url(parts[2], 256)
    return CompactJws(compact.copyOf(), parts[0], parts[1], headerBytes, payloadBytes, signature,
        exactJcs(headerBytes, 65_536), exactJcs(payloadBytes, maximum))
}

private data class JoseCurve(val standardName: String, val octets: Int, val signature: String, val order: BigInteger)
private val joseCurves = mapOf(
    "ES256" to JoseCurve("secp256r1", 32, "SHA256withECDSAinP1363Format",
        BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)),
    "ES384" to JoseCurve("secp384r1", 48, "SHA384withECDSAinP1363Format",
        BigInteger("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)),
    "ES512" to JoseCurve("secp521r1", 66, "SHA512withECDSAinP1363Format",
        BigInteger("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebB6fb71e91386409", 16)),
)

private val nistCurveSpecs: Map<String, ECParameterSpec> = mapOf(
    "secp256r1" to nistCurveSpec("secp256r1"),
    "secp384r1" to nistCurveSpec("secp384r1"),
    "secp521r1" to nistCurveSpec("secp521r1"),
)

private fun nistCurveSpec(standardName: String): ECParameterSpec =
    AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec(standardName)) }
        .getParameterSpec(ECParameterSpec::class.java)

internal fun nistParameterSpec(standardName: String): ECParameterSpec =
    nistCurveSpecs.getValue(standardName)

internal fun isValidOnCurvePoint(x: BigInteger, y: BigInteger, spec: ECParameterSpec): Boolean {
    val field = spec.curve.field as? ECFieldFp ?: return false
    val p = field.p
    if (x.signum() < 0 || x >= p || y.signum() < 0 || y >= p) return false
    val lhs = y.multiply(y).mod(p)
    val rhs = x.multiply(x).mod(p).multiply(x).add(spec.curve.a.multiply(x)).add(spec.curve.b).mod(p)
    return lhs == rhs
}

internal fun isValidOnCurvePoint(point: ECPoint, spec: ECParameterSpec): Boolean =
    point != ECPoint.POINT_INFINITY && isValidOnCurvePoint(point.affineX, point.affineY, spec)

internal fun isExactNistCurve(key: PublicKey, standardName: String): Boolean {
    val ec = key as? ECPublicKey ?: return false
    val expected = nistCurveSpecs[standardName] ?: return false
    val actual = ec.params
    return actual.curve == expected.curve &&
        actual.generator == expected.generator &&
        actual.order == expected.order &&
        actual.cofactor == expected.cofactor &&
        isValidOnCurvePoint(ec.w, expected)
}

internal fun verifyEs256(jws: CompactJws, key: PublicKey) {
    requireRule(jws.header.string("alg") == "ES256", FindingDimension.SIGNATURE,
        FindingCode.WRONG_ALGORITHM, ValidationObservation.SIGNATURE_INVALID, "ES256 algorithm required")
    verifyEcJose(jws, key, setOf("ES256"))
}

internal fun verifyEcJose(jws: CompactJws, key: PublicKey, allowed: Set<String>) {
    val algorithm = jws.header.string("alg")
    val curve = joseCurves[algorithm] ?: refuse(FindingDimension.SIGNATURE,
        FindingCode.WRONG_ALGORITHM, ValidationObservation.SIGNATURE_INVALID,
        "JOSE algorithm is not supported")
    requireRule(algorithm in allowed, FindingDimension.SIGNATURE,
        FindingCode.WRONG_ALGORITHM, ValidationObservation.SIGNATURE_INVALID,
        "JOSE algorithm is not in the exact validation allowlist")
    requireRule(isExactNistCurve(key, curve.standardName), FindingDimension.SIGNATURE,
        FindingCode.WRONG_KEY, ValidationObservation.SIGNATURE_INVALID, "$algorithm key curve mismatch")
    requireRule(jws.signature.size == curve.octets * 2, FindingDimension.SIGNATURE, FindingCode.SIGNATURE_FAILED,
        ValidationObservation.SIGNATURE_INVALID, "$algorithm signature is not exact P1363")
    val r = BigInteger(1, jws.signature.copyOfRange(0, curve.octets))
    val s = BigInteger(1, jws.signature.copyOfRange(curve.octets, curve.octets * 2))
    requireRule(r.signum() > 0 && r < curve.order && s.signum() > 0 && s <= curve.order.shiftRight(1),
        FindingDimension.SIGNATURE, FindingCode.HIGH_S_SIGNATURE, ValidationObservation.SIGNATURE_INVALID,
        "$algorithm signature is invalid or high-S")
    val valid = try {
        val verifier = Signature.getInstance(curve.signature)
        verifier.initVerify(key)
        verifier.update(jws.signingInput())
        verifier.verify(jws.signature.copyOf())
    } catch (_: GeneralSecurityException) {
        false
    }
    requireRule(valid, FindingDimension.SIGNATURE, FindingCode.SIGNATURE_FAILED,
        ValidationObservation.SIGNATURE_INVALID, "$algorithm signature verification failed")
}

internal fun publicKey(spki: ByteArray, algorithm: String = "EC"): PublicKey = try {
    KeyFactory.getInstance(algorithm).generatePublic(X509EncodedKeySpec(spki.copyOf()))
} catch (_: Exception) {
    refuse(FindingDimension.SIGNATURE, FindingCode.WRONG_KEY, ValidationObservation.SIGNATURE_INVALID,
        "public key SPKI is invalid")
}

internal fun publicJwk(jwk: JsonObject): PublicKey {
    jwk.exact("crv", "kty", "x", "y")
    requireRule(jwk.string("kty") == "EC" && jwk.string("crv") == "P-256", FindingDimension.SIGNATURE,
        FindingCode.WRONG_KEY, ValidationObservation.SIGNATURE_INVALID, "JWK is not exact public P-256")
    val x = Encoding.decodeB64Url(jwk.string("x"), 32)
    val y = Encoding.decodeB64Url(jwk.string("y"), 32)
    requireRule(x.size == 32 && y.size == 32, FindingDimension.SIGNATURE, FindingCode.WRONG_KEY,
        ValidationObservation.SIGNATURE_INVALID, "P-256 coordinates are not 32 octets")
    val parameters = nistParameterSpec("secp256r1")
    val point = ECPoint(BigInteger(1, x), BigInteger(1, y))
    requireRule(isValidOnCurvePoint(point, parameters), FindingDimension.SIGNATURE, FindingCode.WRONG_KEY,
        ValidationObservation.SIGNATURE_INVALID, "P-256 point is not on curve")
    return try {
        KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, parameters))
    } catch (_: Exception) {
        refuse(FindingDimension.SIGNATURE, FindingCode.WRONG_KEY, ValidationObservation.SIGNATURE_INVALID,
            "P-256 point is invalid")
    }
}

internal fun parseCertificate(der: ByteArray): X509Certificate {
    requireRule(der.isNotEmpty() && der.size <= Limits.CERTIFICATE, FindingDimension.CHAIN,
        FindingCode.WRONG_CERTIFICATE_PROFILE, ValidationObservation.CHAIN_INVALID, "certificate size invalid")
    return try { CertificateFactory.getInstance("X.509").generateCertificate(der.copyOf().inputStream()) as X509Certificate }
    catch (_: Exception) { refuse(FindingDimension.CHAIN, FindingCode.CHAIN_FAILED,
        ValidationObservation.CHAIN_INVALID, "certificate DER invalid") }
}

internal fun x5c(header: JsonObject, root: X509Certificate, at: Instant, exactlyOne: Boolean = false): List<X509Certificate> {
    val values = header.array("x5c").strings()
    requireRule(values.isNotEmpty() && (!exactlyOne || values.size == 1), FindingDimension.CHAIN,
        FindingCode.CHAIN_FAILED, ValidationObservation.CHAIN_INVALID, "x5c cardinality invalid")
    val chain = values.map { parseCertificate(Encoding.decodeB64(it, Limits.CERTIFICATE)) }
    requireRule(chain.none { it.encoded.contentEquals(root.encoded) || it.subjectX500Principal == it.issuerX500Principal },
        FindingDimension.CHAIN, FindingCode.ROOT_INCLUDED, ValidationObservation.CHAIN_INVALID,
        "trust root is included in x5c")
    requireRule(chain.first().basicConstraints == -1, FindingDimension.CHAIN,
        FindingCode.CHAIN_FAILED, ValidationObservation.CHAIN_INVALID, "x5c signer must be an end-entity certificate")
    val issuers = chain.drop(1) + root
    // Presented self-issued certificates are prohibited above, so each subordinate CA counts.
    issuers.forEachIndexed { caDepth, issuer ->
        val keyUsage = issuer.keyUsage
        requireRule(issuer.basicConstraints >= caDepth && (keyUsage == null || keyUsage.getOrElse(5) { false }),
            FindingDimension.CHAIN, FindingCode.CHAIN_FAILED, ValidationObservation.CHAIN_INVALID,
            "x5c issuer lacks CA signing authority or exceeds its path length constraint")
    }
    validateCertificateTime(root, at)
    chain.forEach { validateCertificateTime(it, at) }
    try {
        val path = CertificateFactory.getInstance("X.509").generateCertPath(chain)
        val parameters = PKIXParameters(setOf(TrustAnchor(root, null))).apply {
            date = Date.from(at)
            isRevocationEnabled = false
        }
        CertPathValidator.getInstance("PKIX").validate(path, parameters)
    } catch (_: GeneralSecurityException) {
        refuse(FindingDimension.CHAIN, FindingCode.CHAIN_FAILED, ValidationObservation.CHAIN_INVALID,
            "x5c does not form a valid path to the trusted root")
    }
    return chain
}

internal fun validateCertificateTime(certificate: X509Certificate, at: Instant) {
    requireRule(!at.isBefore(certificate.notBefore.toInstant()), FindingDimension.TIME, FindingCode.NOT_YET_VALID,
        ValidationObservation.TIME_INVALID, "certificate not yet valid")
    requireRule(at.isBefore(certificate.notAfter.toInstant()), FindingDimension.TIME, FindingCode.EXPIRED,
        ValidationObservation.TIME_INVALID, "certificate expired")
}

internal fun inflateStatus(encoded: String, bits: Int): IntArray {
    requireRule(bits == 1 || bits == 2, FindingDimension.STATUS, FindingCode.STATUS_LIST_PROFILE,
        ValidationObservation.STATUS_INVALID, "status bits must be one or two")
    val compressed = Encoding.decodeB64Url(encoded, 65_536)
    val expected = 16_384 * bits / 8
    val inflater = Inflater(false)
    return try {
        inflater.setInput(compressed)
        val packed = ByteArray(expected)
        var offset = 0
        while (!inflater.finished() && offset < packed.size) {
            val count = inflater.inflate(packed, offset, packed.size - offset)
            if (count == 0) break
            offset += count
        }
        require(inflater.finished() && inflater.remaining == 0 && offset == expected)
        IntArray(16_384) { index ->
            val bit = index * bits
            (packed[bit / 8].toInt().ushr(bit % 8)) and ((1 shl bits) - 1)
        }.also { require(bits != 2 || it.none { value -> value == 3 }) }
    } catch (_: Exception) {
        refuse(FindingDimension.STATUS, FindingCode.STATUS_LIST_DECOMPRESSION,
            ValidationObservation.STATUS_INVALID, "bounded status-list decompression failed")
    } finally { inflater.end() }
}

internal fun verifyDsse(batchClass: EvidenceBatchClass, envelope: ByteArray, spki: ByteArray): DsseVerification =
    try { Dsse.verify(batchClass, envelope.copyOf(), spki.copyOf()) } catch (_: Exception) {
        refuse(FindingDimension.SIGNATURE, FindingCode.SIGNATURE_FAILED,
            ValidationObservation.SIGNATURE_INVALID, "DSSE verification failed")
    }

private val d4Markers = listOf(
    "-----begin private key-----", "-----begin ec private key-----", "\"private_key\"",
    "\"provider_credentials\"", "\"recovery_secret\"", "\"pkcs8\"", "\"client_secret\"",
)
private const val D4_CHUNK_BYTES = 65_536
private val d4Overlap = d4Markers.maxOf(String::length) - 1

internal fun containsD4(bytes: ByteArray, budget: Budget): Boolean {
    var start = 0
    while (start < bytes.size) {
        budget.check()
        val length = minOf(bytes.size - start, D4_CHUNK_BYTES + d4Overlap)
        val text = String(bytes, start, length, StandardCharsets.ISO_8859_1).lowercase()
        if (d4Markers.any(text::contains)) return true
        if (start + length == bytes.size) break
        start += D4_CHUNK_BYTES
    }
    return false
}
