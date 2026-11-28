package bg.openwallet.walletprovider

import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.time.Instant
import java.util.Base64

class AppleAppAttestCredential(
    val unitHandle: String,
    val keyId: String,
    publicKeySpkiDer: ByteArray,
    val signCount: Long,
    val environment: AppleAppAttestEnvironment,
) {
    private val spki = publicKeySpkiDer.copyOf()
    val publicKeySpkiDer: ByteArray get() = spki.copyOf()

    internal fun withSignCount(count: Long) = AppleAppAttestCredential(unitHandle, keyId, spki, count, environment)
}

data class AppleAppAttestChallenge(
    val unitHandle: String,
    val id: String,
    val value: String,
    val expiresAt: Instant,
)

internal data class PhysicalDeviceActivation(val key: DeviceKey, val appIntegritySignal: VerifiedAppleAppAttest? = null)

private val keyIdPattern = Regex("[A-Za-z0-9_-]{1,64}")
private val commonEvidenceFields =
    setOf("platform", "assurance_claim", "unit_handle", "key_id", "public_key_spki_der", "proof_signature", "user_control")

internal fun HardwareDeviceEvidenceVerifier.verifyActivation(
    evidence: JsonValue.Object,
    bootstrap: Bootstrap,
    now: Instant,
): PhysicalDeviceActivation = verifyHardwareEvidence("WUA_PHYSICAL_DEVICE_EVIDENCE_INVALID") {
    val platform = evidence.requiredEvidenceString("platform")
    val platformFields = when (platform) {
        "ANDROID_KEY_ATTESTATION" -> setOf("key_purpose", "certificate_chain")
        "IOS_APP_ATTEST" -> setOf("app_integrity")
        else -> throw WalletProviderException("WUA_PHYSICAL_DEVICE_EVIDENCE_INVALID")
    }
    require(evidence.fields.keys == commonEvidenceFields + platformFields)
    require(evidence.requiredEvidenceString("assurance_claim") == "NONE")
    require(evidence.fields["user_control"] == JsonValue.BooleanValue(true))
    require(evidence.requiredEvidenceString("unit_handle") == bootstrap.unitHandle)
    val keyId = evidence.requiredEvidenceString("key_id")
    require(keyIdPattern.matches(keyId))
    val spki = decodeAttestationBase64(evidence.requiredEvidenceString("public_key_spki_der"), maxBytes = 256)
    val proof = decodeAttestationBase64(evidence.requiredEvidenceString("proof_signature"), maxBytes = 72)
    if (platform == "ANDROID_KEY_ATTESTATION") {
        require(evidence.requiredEvidenceString("key_purpose") == AndroidKeyPurpose.UNIT_POP.name)
        val certificates = requireNotNull(evidence.fields["certificate_chain"] as? JsonValue.Array).values
        require(certificates.size in 2..8)
        val chain = certificates.map {
            decodeAttestationBase64(requireNotNull(it as? JsonValue.StringValue).value, maxBytes = 64 * 1024)
        }
        val verified = checkNotNull(verifyAndroid(
            chain, bootstrap.deviceChallenge.toByteArray(Charsets.US_ASCII), spki, now, AndroidKeyPurpose.UNIT_POP,
        ).platformKeyEvidence)
        val key = publicKeyFromX509(verified.leafPublicKeySpkiDer).requireAttestationP256()
        val transcript = "bgow-physical-activate-v1\n${bootstrap.unitHandle}\n${bootstrap.deviceChallenge}"
        verifyUnitKeyProof(key, proof, transcript.toByteArray(Charsets.UTF_8))
        PhysicalDeviceActivation(key.deviceKey(keyId))
    } else {
        AttestationDer(spki).single().sequence()
        val key = publicKeyFromX509(spki).requireAttestationP256()
        require(spki.contentEquals(key.encoded)) { "expected a DER P-256 SPKI" }
        val transcript = "bgow-user-authorization-v1\n${bootstrap.unitHandle}\n${bootstrap.deviceChallenge}"
        verifyUnitKeyProof(key, proof, transcript.toByteArray(Charsets.UTF_8))
        val appIntegrity = requireNotNull(evidence.fields["app_integrity"] as? JsonValue.Object)
        require(appIntegrity.fields.keys == setOf("assurance_claim", "key_id", "attestation_object"))
        require(appIntegrity.requiredEvidenceString("assurance_claim") == "NONE")
        val requestData = ("bgow-apple-enrollment-v1\n${bootstrap.unitHandle}\n${bootstrap.deviceChallenge}\n" +
            Encoding.sha256Hex(spki)).toByteArray(Charsets.UTF_8)
        val expectedClientDataHash = appIntegrityClientDataHash(
            bootstrap.deviceChallenge, "enrollment", Encoding.sha256Hex(requestData), bootstrap.unitHandle,
        )
        val signal = checkNotNull(verifyApple(
            decodeAttestationBase64(appIntegrity.requiredEvidenceString("attestation_object"), maxBytes = 128 * 1024),
            expectedClientDataHash, appIntegrity.requiredEvidenceString("key_id"), now,
        ).appIntegritySignal)
        require(!signal.leafPublicKeySpkiDer.contentEquals(key.encoded)) { "App Attest and unit keys must be distinct" }
        PhysicalDeviceActivation(key.deviceKey(keyId), signal)
    }
}

internal fun appIntegrityClientDataHash(
    challenge: String,
    operation: String,
    requestSha256: String,
    unitHandle: String,
): ByteArray = Encoding.sha256(
    Json.objectOf(
        "challenge" to Json.quote(challenge),
        "domain" to Json.quote("BGOW_APP_INTEGRITY_V1"),
        "operation" to Json.quote(operation),
        "request_sha256" to Json.quote(requestSha256),
        "unit_handle" to Json.quote(unitHandle),
    ).toByteArray(Charsets.UTF_8),
)

internal fun decodeAttestationBase64(value: String, maxBytes: Int): ByteArray {
    require(value.length in 1..((maxBytes + 2) / 3 * 4))
    val bytes = Base64.getDecoder().decode(value)
    val canonical = Base64.getEncoder().encodeToString(bytes)
    require(bytes.size in 1..maxBytes && (value == canonical || value == canonical.trimEnd('=')))
    return bytes
}

private fun JsonValue.Object.requiredEvidenceString(name: String): String =
    requireNotNull(fields[name] as? JsonValue.StringValue).value

private fun ECPublicKey.deviceKey(id: String) = DeviceKey(
    id, P256PublicJwk(Encoding.base64Url(w.affineX.toByteArray().paddedCoordinate()),
        Encoding.base64Url(w.affineY.toByteArray().paddedCoordinate())),
)

internal fun verifyUnitKeyProof(key: PublicKey, signature: ByteArray, transcript: ByteArray) {
    requireSignatureDer(signature)
    val verifier = Signature.getInstance("SHA256withECDSA")
    verifier.initVerify(key)
    verifier.update(transcript)
    require(verifier.verify(signature)) { "unit key proof signature mismatch" }
}
