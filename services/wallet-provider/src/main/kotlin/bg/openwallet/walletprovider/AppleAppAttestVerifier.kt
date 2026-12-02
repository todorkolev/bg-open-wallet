package bg.openwallet.walletprovider

import java.nio.ByteBuffer
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64

internal const val APPLE_APP_ATTEST_NONCE_OID = "1.2.840.113635.100.8.2"
private const val ATTESTED_CREDENTIAL_DATA = 0x40
private const val EXTENSION_DATA = 0x80
private const val AUTHENTICATOR_HEADER_BYTES = 37
private const val MAX_AUTHENTICATOR_DATA_BYTES = 4096
private const val MAX_COUNTER = 0xffffffffL

enum class AppleAppAttestEnvironment(vararg aaguids: String) {
    PRODUCTION("appattest\u0000\u0000\u0000\u0000\u0000\u0000\u0000"),
    DEVELOPMENT("appattestdevelop", "appattestsandbox");

    private val identifiers = aaguids.map { it.toByteArray(Charsets.US_ASCII) }

    internal fun matches(bytes: ByteArray): Boolean = identifiers.any { Encoding.constantTimeEqual(it, bytes) }
}

class VerifiedAppleAppAttest internal constructor(
    val keyId: String,
    leafPublicKeySpkiDer: ByteArray,
    val environment: AppleAppAttestEnvironment,
    clientDataHash: ByteArray,
) {
    private val spki = leafPublicKeySpkiDer.copyOf()
    private val verifiedClientDataHash = clientDataHash.copyOf()
    val leafPublicKeySpkiDer: ByteArray get() = spki.copyOf()
    val clientDataHash: ByteArray get() = verifiedClientDataHash.copyOf()
    val signCount: Long get() = 0
    val signalRole: String get() = "APP_INTEGRITY_RISK_SIGNAL"
    val assuranceClaim: String get() = "NONE"
}

class AppleAppAttestVerifier(
    trustedRoots: List<X509Certificate>,
    expectedAppId: String,
    allowedEnvironments: Set<AppleAppAttestEnvironment> = setOf(AppleAppAttestEnvironment.PRODUCTION),
) {
    private val certificates = AttestationCertificates(trustedRoots)
    private val environments = allowedEnvironments.toSet()
    private val rpIdHash = Encoding.sha256(expectedAppId.toByteArray())

    init {
        require(expectedAppId.length in 3..255 && expectedAppId.substringBefore('.').isNotBlank() &&
            expectedAppId.substringAfter('.', "").isNotBlank() && expectedAppId.none(Char::isWhitespace)
        ) { "App Attest requires an app ID" }
        require(environments.isNotEmpty()) { "App Attest requires an allowed environment" }
    }

    /** [clientDataHash] binds this request to a fresh challenge issued by the caller. */
    fun verifyAttestation(
        attestationObject: ByteArray,
        clientDataHash: ByteArray,
        keyId: String,
        now: Instant,
    ): VerifiedAppleAppAttest = verifyHardwareEvidence("WUA_APP_ATTEST_INVALID") {
        require(attestationObject.size in 1..(128 * 1024) && clientDataHash.size == 32 && keyId.length in 43..44) {
            "invalid App Attest input size"
        }
        val attestation = CborReader(attestationObject, strict = true).read().asMap()
        attestation.requireKeys("fmt", "attStmt", "authData")
        require(attestation.field<CborValue.Text>("fmt").value == "apple-appattest") { "invalid App Attest format" }
        val statement = attestation.field<CborValue.MapValue>("attStmt")
        statement.requireKeys("x5c", "receipt")
        val chain = statement.field<CborValue.ArrayValue>("x5c").values.map {
            requireNotNull(it as? CborValue.Bytes) { "expected App Attest certificate bytes" }.value
        }
        require(statement.field<CborValue.Bytes>("receipt").value.isNotEmpty()) { "missing App Attest receipt" }
        val leaf = certificates.verify(chain, now, APPLE_APP_ATTEST_NONCE_OID)
        val key = leaf.publicKey.requireAttestationP256()
        val authData = attestation.field<CborValue.Bytes>("authData").value
        val header = readHeader(authData)
        require(header.flags and ATTESTED_CREDENTIAL_DATA != 0 && header.signCount == 0L) {
            "invalid initial App Attest authenticator data"
        }

        val credential = ByteBuffer.wrap(authData, AUTHENTICATOR_HEADER_BYTES, authData.size - AUTHENTICATOR_HEADER_BYTES)
        require(credential.remaining() >= 16 + Short.SIZE_BYTES + 32) { "truncated App Attest credential data" }
        val aaguid = ByteArray(16).also { credential.get(it) }
        val environment = requireNotNull(environments.firstOrNull { it.matches(aaguid) }) {
            "App Attest environment is not allowed"
        }
        require(credential.short.toInt() == 32) { "invalid App Attest credential ID size" }
        val credentialId = ByteArray(32).also { credential.get(it) }
        val x = key.w.affineX.toByteArray().paddedCoordinate()
        val y = key.w.affineY.toByteArray().paddedCoordinate()
        val decodedKeyId = Base64.getDecoder().decode(keyId)
        val canonicalKeyId = Base64.getEncoder().encodeToString(decodedKeyId)
        require((keyId == canonicalKeyId || keyId == canonicalKeyId.trimEnd('=')) &&
            Encoding.constantTimeEqual(Encoding.sha256(byteArrayOf(4) + x + y), credentialId) &&
            Encoding.constantTimeEqual(credentialId, decodedKeyId)
        ) { "App Attest credential key mismatch" }

        val trailing = CborReader(authData.copyOfRange(credential.position(), authData.size), strict = true)
        val cose = trailing.readNext().asMap()
        val expectedCoseKey = mapOf(
            CborValue.IntegerValue(1) to CborValue.IntegerValue(2), // EC2
            CborValue.IntegerValue(3) to CborValue.IntegerValue(-7), // ES256
            CborValue.IntegerValue(-1) to CborValue.IntegerValue(1), // P-256
            CborValue.IntegerValue(-2) to CborValue.Bytes(x),
            CborValue.IntegerValue(-3) to CborValue.Bytes(y),
        )
        require(cose.entries == expectedCoseKey) { "App Attest COSE key mismatch" }
        // Apple's published enrollment includes extensions even when ED is clear.
        if (!trailing.exhausted || header.flags and EXTENSION_DATA != 0) trailing.readNext().asMap()
        trailing.finish()

        val nonceSequence = AttestationDer(leaf.attestationExtension(APPLE_APP_ATTEST_NONCE_OID)).single().sequence()
        val taggedNonce = nonceSequence.single()
        require(taggedNonce.tag == 1) { "invalid App Attest nonce tag" }
        val nonce = Encoding.sha256(authData + clientDataHash)
        require(Encoding.constantTimeEqual(nonce, taggedNonce.explicit().single().octets())) {
            "App Attest nonce mismatch"
        }
        VerifiedAppleAppAttest(canonicalKeyId, key.encoded, environment, clientDataHash)
    }

    /**
     * Returns the verified counter. The caller supplies the challenge-bound [clientDataHash] and
     * atomically advances its persisted counter from [previousSignCount] before accepting the request.
     */
    fun verifyAssertion(
        assertionObject: ByteArray,
        clientDataHash: ByteArray,
        enrolledLeafPublicKeySpkiDer: ByteArray,
        previousSignCount: Long,
        enrolledEnvironment: AppleAppAttestEnvironment,
    ): Long = verifyHardwareEvidence("WUA_APP_ATTEST_ASSERTION_INVALID") {
        if (enrolledEnvironment !in environments) throw WalletProviderException("WUA_APP_ATTEST_INVALID")
        require(assertionObject.size in 1..8192 && clientDataHash.size == 32 &&
            enrolledLeafPublicKeySpkiDer.size in 1..256 && previousSignCount in 0..MAX_COUNTER
        ) { "invalid App Attest assertion inputs" }
        val assertion = CborReader(assertionObject, strict = true).read().asMap()
        assertion.requireKeys("authenticatorData", "signature")
        val authenticatorData = assertion.field<CborValue.Bytes>("authenticatorData").value
        val header = readHeader(authenticatorData)
        val extensions = authenticatorData.copyOfRange(AUTHENTICATOR_HEADER_BYTES, authenticatorData.size)
        if (header.flags and EXTENSION_DATA != 0) {
            CborReader(extensions, strict = true).read().asMap()
        } else {
            require(extensions.isEmpty()) { "unexpected App Attest assertion extensions" }
        }
        val signature = assertion.field<CborValue.Bytes>("signature").value
        require(signature.size in 8..72) { "invalid App Attest signature size" }
        requireSignatureDer(signature)
        val key = publicKeyFromX509(enrolledLeafPublicKeySpkiDer).requireAttestationP256()
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(key)
        verifier.update(Encoding.sha256(authenticatorData + clientDataHash))
        require(verifier.verify(signature)) { "App Attest assertion signature mismatch" }
        if (header.signCount <= previousSignCount) throw WalletProviderException("WUA_APP_ATTEST_REPLAY")
        header.signCount
    }

    private data class AuthenticatorHeader(val flags: Int, val signCount: Long)

    private fun readHeader(bytes: ByteArray): AuthenticatorHeader {
        require(bytes.size in AUTHENTICATOR_HEADER_BYTES..MAX_AUTHENTICATOR_DATA_BYTES) {
            "invalid App Attest authenticator data size"
        }
        require(Encoding.constantTimeEqual(rpIdHash, bytes.copyOfRange(0, 32))) { "App Attest RP ID mismatch" }
        return AuthenticatorHeader(bytes[32].toInt() and 0xff, ByteBuffer.wrap(bytes, 33, 4).int.toLong() and MAX_COUNTER)
    }
}

internal fun ByteArray.paddedCoordinate(): ByteArray {
    val coordinate = if (size == 33) copyOfRange(1, 33) else this
    return coordinate.copyInto(ByteArray(32), destinationOffset = 32 - coordinate.size)
}

private fun CborValue.asMap(): CborValue.MapValue =
    requireNotNull(this as? CborValue.MapValue) { "expected App Attest CBOR map" }

private fun CborValue.MapValue.requireKeys(vararg names: String) {
    require(entries.keys == names.map(CborValue::Text).toSet()) { "unexpected App Attest CBOR keys" }
}

private inline fun <reified T : CborValue> CborValue.MapValue.field(name: String): T =
    requireNotNull(entries[CborValue.Text(name)] as? T) { "unexpected App Attest CBOR field type" }

internal fun requireSignatureDer(signature: ByteArray) {
    val pair = AttestationDer(signature).single().sequence()
    repeat(2) {
        val scalar = pair.read().unsignedInteger()
        require(scalar.signum() > 0 && scalar < P256_ORDER) { "invalid P-256 signature scalar" }
    }
    pair.finish()
}
