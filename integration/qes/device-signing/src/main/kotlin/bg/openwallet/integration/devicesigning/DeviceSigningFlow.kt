package bg.openwallet.integration.devicesigning

import bg.openwallet.androidwallet.AdmissionProfile
import bg.openwallet.androidwallet.KeyLane
import bg.openwallet.androidwallet.OpaqueKeyHandle
import bg.openwallet.androidwallet.SyntheticDeviceSigningClient
import bg.openwallet.androidwallet.SyntheticOpaqueKeyAdapter
import bg.openwallet.androidwallet.SyntheticSigningChallenge
import bg.openwallet.androidwallet.SyntheticSigningReceipt
import bg.openwallet.androidwallet.TypedValidationResult
import bg.openwallet.validationservice.FindingCode
import bg.openwallet.validationservice.PadesRequest
import bg.openwallet.validationservice.ValidationContext
import bg.openwallet.validationservice.ValidationOutcome
import bg.openwallet.validationservice.ValidationReport
import bg.openwallet.validationservice.ValidationService
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.operator.ContentSigner
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

internal data class LocalSigningHistoryRecord(
    val transactionId: String,
    val result: String,
    val failureReason: String?,
    val validation: TypedValidationResult?,
    val syntheticLabel: String,
)

internal class TruthfulSigningHistory {
    private val records = mutableListOf<LocalSigningHistoryRecord>()
    fun success(transactionId: String, validation: TypedValidationResult) {
        require(validation == TypedValidationResult.VALID) { "HISTORY_FALSE_SUCCESS_REJECTED" }
        records += LocalSigningHistoryRecord(transactionId, "SUCCESS", null, validation, DeviceSigningCanon.SYNTHETIC_LABEL)
    }
    fun failure(transactionId: String, reason: String, validation: TypedValidationResult? = null) {
        require(reason.isNotBlank()) { "HISTORY_FAILURE_REASON_REQUIRED" }
        records += LocalSigningHistoryRecord(transactionId, "FAILED", reason, validation, DeviceSigningCanon.SYNTHETIC_LABEL)
    }
    fun cancel(transactionId: String) = failure(transactionId, "USER_CANCELLED")
    fun snapshot(): List<LocalSigningHistoryRecord> = records.toList()
}

internal data class StagedSigningUnit(
    val keyId: String,
    val client: SyntheticDeviceSigningClient,
    val adapter: SyntheticOpaqueKeyAdapter,
    val handle: OpaqueKeyHandle,
    val issued: IssuedSyntheticLeaf,
    val csrDer: ByteArray,
    val compactProof: ByteArray,
    val challenge: SyntheticSigningChallenge,
    val requestId: String,
)

internal data class CompletedSigning(
    val signedPdf: ByteArray,
    val report: ValidationReport,
    val typedValidation: TypedValidationResult,
    val receipt: SyntheticSigningReceipt,
    val permit: WysiwysPermit,
    val leafSerial: java.math.BigInteger,
)

internal class DeviceSigningFlow(
    private val admitted: AdmittedDeviceSigningManifest,
    private val runtimeManifest: () -> SignedDeviceSigningManifest,
    private val runId: String,
    private val clock: Clock,
    private val authority: SyntheticSigningAuthority,
    val history: TruthfulSigningHistory = TruthfulSigningHistory(),
) {
    private val validator = ValidationService()

    fun stage(
        keyId: String,
        requestId: String,
        challengeSeed: Byte,
        realAdapter: SyntheticOpaqueKeyAdapter = SyntheticOpaqueKeyAdapter(AdmissionProfile.SYNTHETIC),
    ): StagedSigningUnit {
        ManifestAdmission.requireUnchanged(admitted, runtimeManifest())
        require(admitted.lane == DeviceSigningLane.SYNTHETIC_ADAPTER) { "PHYSICAL_DEVICE_TYPED_ONLY" }
        val handle = realAdapter.createSigningKey(keyId)
        val csr = targetKeyCsr(realAdapter, handle, 10_000)
        val bridge = PrecreatedSyntheticAdapter(realAdapter, keyId, handle)
        val client = SyntheticDeviceSigningClient(admitted.androidManifest, bridge, null, clock)
        val challengeValue = b64Url(sha256(ByteArray(32) { index -> (challengeSeed + index).toByte() }))
        val now = clock.instant()
        val challenge = SyntheticSigningChallenge(challengeValue, now.epochSecond, now.plusSeconds(300).epochSecond)
        val snapshot = client.stage(keyId, csr, requestId, runId, challenge, now.epochSecond)
        require(snapshot.handle == handle) { "STAGED_HANDLE_REJECTED" }
        val proof = client.challengeProof()
        val issued = authority.issue(csr, proof, challenge, requestId, now)
        client.acceptCertificate(issued.chain)
        return StagedSigningUnit(keyId, client, realAdapter, handle, issued, csr, proof, challenge, requestId)
    }

    fun signAndValidate(
        transactionId: String,
        unit: StagedSigningUnit,
        prepared: PreparedDocument,
        displayedCanonicalRender: String = prepared.permit.canonicalRender,
        suppliedPermit: WysiwysPermit = prepared.permit,
    ): CompletedSigning {
        try {
            ManifestAdmission.requireUnchanged(admitted, runtimeManifest())
            CanonicalWysiwys.authorize(prepared, displayedCanonicalRender, suppliedPermit, clock.instant())
            val authorization = unit.adapter.freshAuthorization(unit.handle, "SIGN", 2)
            val signed = unit.client.signPdf(unit.handle, authorization, prepared.pdf)
            CanonicalWysiwys.verifySignedBinding(signed, suppliedPermit)
            val crl = authority.publishCrl(clock.instant(), emptySet())
            val report = validate(signed, crl)
            val typed = mapValidation(report)
            require(typed == TypedValidationResult.VALID) { "FINAL_VALIDATION_${typed.name}" }
            val receipt = unit.client.finalize(typed)
            history.success(transactionId, typed)
            return CompletedSigning(signed, report, typed, receipt, suppliedPermit, unit.issued.serial)
        } catch (failure: RuntimeException) {
            history.failure(transactionId, failure.message ?: failure.javaClass.simpleName)
            throw failure
        }
    }

    fun validate(signedPdf: ByteArray, crlDer: ByteArray): ValidationReport = validator.validate(
        PadesRequest(
            ValidationContext(
                "PAdES-B-B",
                DeviceSigningCanon.PROFILE_ID,
                "1",
                "synthetic-device-signing-policy-v1",
                "1",
                clock.instant(),
            ),
            signedPdf,
            authority.rootCertificate.encoded,
            crlDer,
            clock.instant(),
        ),
    )

    fun recordValidationFailure(transactionId: String, report: ValidationReport): TypedValidationResult {
        val typed = mapValidation(report)
        require(typed != TypedValidationResult.VALID) { "FAILURE_HISTORY_CANNOT_RECORD_VALID" }
        history.failure(transactionId, "FINAL_VALIDATION_${typed.name}", typed)
        return typed
    }

    companion object {
        fun mapValidation(report: ValidationReport): TypedValidationResult = when {
            report.result == ValidationOutcome.VALID -> TypedValidationResult.VALID
            report.result == ValidationOutcome.INDETERMINATE || report.result == ValidationOutcome.UNSUPPORTED ->
                TypedValidationResult.INDETERMINATE
            report.result == ValidationOutcome.INVALID && report.findings.any { it.code == FindingCode.REVOKED } ->
                TypedValidationResult.INVALID_REVOKED
            else -> TypedValidationResult.INVALID
        }
    }
}

internal data class IosDeviceSigningResult(
    val lane: DeviceSigningLane,
    val wysiwysVerified: Boolean,
    val renderedDigestMatchesSigned: Boolean,
    val canonicalRenderDigest: String,
    val finalValidation: TypedValidationResult,
)

internal data class ValidatedIosDeviceSigning(
    val lane: DeviceSigningLane,
    val canonicalRenderDigest: String,
    val finalValidation: TypedValidationResult,
)

internal object IosDeviceSigningAdapter {
    fun accept(result: IosDeviceSigningResult): ValidatedIosDeviceSigning {
        require(result.lane == DeviceSigningLane.SYNTHETIC_ADAPTER) { "IOS_LANE_REJECTED" }
        require(result.wysiwysVerified) { "IOS_WYSIWYS_REJECTED" }
        require(result.renderedDigestMatchesSigned) { "IOS_RENDERED_SIGNED_DIGEST_REJECTED" }
        require(Regex("^[0-9a-f]{64}$").matches(result.canonicalRenderDigest)) { "IOS_RENDER_DIGEST_REJECTED" }
        require(result.finalValidation == TypedValidationResult.VALID) { "IOS_FINAL_VALIDATION_REJECTED" }
        return ValidatedIosDeviceSigning(result.lane, result.canonicalRenderDigest, result.finalValidation)
    }
}

private fun targetKeyCsr(adapter: SyntheticOpaqueKeyAdapter, handle: OpaqueKeyHandle, sequence: Long): ByteArray {
    val builder = PKCS10CertificationRequestBuilder(X500Name(""), SubjectPublicKeyInfo.getInstance(adapter.publicKey(handle)))
    val bytes = ByteArrayOutputStream()
    val signer = object : ContentSigner {
        override fun getAlgorithmIdentifier(): AlgorithmIdentifier = AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256)
        override fun getOutputStream(): OutputStream = bytes
        override fun getSignature(): ByteArray {
            val authorization = adapter.freshAuthorization(handle, "SIGN", sequence)
            return adapter.sign(handle, authorization, bytes.toByteArray())
        }
    }
    return builder.build(signer).encoded
}

internal fun fixedClock(instant: Instant): Clock = Clock.fixed(instant, ZoneOffset.UTC)
