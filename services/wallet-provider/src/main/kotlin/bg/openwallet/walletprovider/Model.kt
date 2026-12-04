package bg.openwallet.walletprovider

import java.io.Serializable
import java.time.Instant

enum class UnitState { INSTALLED, OPERATIONAL, VALID, REVOKED }

enum class BootstrapDisposition { OPEN, CANCELLED, ABANDONED, COMMITTED }

enum class IssuanceKind { PID_MDOC, PID_SD_JWT_VC, PROOF_OF_AGE }

data class P256PublicJwk(val x: String, val y: String) : Serializable {
    fun canonicalJson(): String =
        "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":${Json.quote(x)},\"y\":${Json.quote(y)}}"
}

data class Bootstrap(
    val attemptId: String,
    val bindingDigest: String,
    val accountHandle: String,
    val unitHandle: String,
    val webauthnChallenge: String,
    val deviceChallenge: String,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val activationRequestDigest: String? = null,
    val disposition: BootstrapDisposition = BootstrapDisposition.OPEN,
    val additionalUnit: Boolean = false,
)

data class WebAuthnCredential(
    val credentialId: String,
    val publicKey: P256PublicJwk,
    val signCount: Long,
    val origin: String? = SELFCARE_ORIGIN,
) : Serializable {
    companion object {
        private const val serialVersionUID: Long = 8194527951664622817L
    }
}

data class DeviceKey(val handle: String, val publicKey: P256PublicJwk, val expiresAt: Instant? = null)

data class UnitRecord(
    val accountHandle: String,
    val unitHandle: String,
    val state: UnitState,
    val webAuthn: WebAuthnCredential,
    val deviceKeys: Map<String, DeviceKey>,
    val sessionHandle: String,
    val sessionTokenHash: String,
    val activatedAt: Instant,
    val sessionExpiresAt: Instant,
)

data class UnitSessionChallenge(
    val unitHandle: String,
    val id: String,
    val value: String,
    val expiresAt: Instant,
    val sourcePrefix: String = "",
)

internal data class UnitSession(val unit: UnitRecord, val token: String)

data class VerifiedDeviceEvidence(
    val unitHandle: String,
    val challenge: String,
    val assuranceClaim: String,
    val syntheticLane: Boolean,
    val userControl: Boolean,
    val keys: List<DeviceKey>,
)

data class IssuerNonce(
    val receiptId: String,
    val accountHandle: String,
    val unitHandle: String,
    val sessionHandle: String,
    val issuanceKind: IssuanceKind,
    val issuer: String,
    val nonce: String,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val maximumCredentialValidUntil: Instant,
    val consumed: Boolean = false,
)

data class PoaIssuerNonce(val digest: String, val issuedAt: Instant, val expiresAt: Instant)
data class PidIssuerNonce(val digest: String, val issuedAt: Instant, val expiresAt: Instant)

data class StatusReference(val uri: String, val index: Int, val expiresAt: Instant)

data class IssuedWia(
    val compactJwt: String,
    val digest: String,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val status: StatusReference,
)

data class IssuedKa(
    val compactJwt: String,
    val digest: String,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val status: StatusReference,
    val targetKeys: List<DeviceKey>,
)

data class IssuanceProcess(
    val processId: String,
    val accountHandle: String,
    val unitHandle: String,
    val sessionHandle: String,
    val issuer: String,
    val kind: IssuanceKind,
    val wia: IssuedWia,
    val usedTargetKeys: Set<String>,
    val completedKinds: Set<IssuanceKind>,
)

data class IssuanceResult(
    val processId: String,
    val wia: IssuedWia,
    val ka: IssuedKa,
    val paddedResponse: WalletAttestationResponse? = null,
)

class WalletAttestationResponse internal constructor(bytes: ByteArray) {
    private val encoded = bytes.copyOf()
    init { require(encoded.size == WALLET_ATTESTATION_BODY_BYTES) }
    internal fun bytes(): ByteArray = encoded.copyOf()
    override fun equals(other: Any?): Boolean = other is WalletAttestationResponse && encoded.contentEquals(other.encoded)
    override fun hashCode(): Int = encoded.contentHashCode()

    internal constructor(processId: String, wia: IssuedWia, ka: IssuedKa) : this(BgowPad.encode(
        Json.objectOf(
            "issuance_process_id" to Json.quote(processId),
            "ka_compact_jwt" to Json.quote(ka.compactJwt),
            "wia_compact_jwt" to Json.quote(wia.compactJwt),
        ).toByteArray(Charsets.UTF_8),
        WALLET_ATTESTATION_BODY_BYTES,
    ))
}

data class StoredIssuance(
    val requestDigest: String,
    val result: IssuanceResult,
    val invalidated: Boolean = false,
)

data class StartBootstrapCommand(
    val attemptId: String? = null,
    val bindingSecret: String? = null,
)

data class StartBootstrapResult(
    val attemptId: String,
    val bindingSecret: String,
    val accountHandle: String,
    val unitHandle: String,
    val webauthnChallenge: String,
    val deviceChallenge: String,
    val expiresAt: Instant,
)

class ActivateCommand(
    val attemptId: String,
    val bindingSecret: String,
    clientDataJson: ByteArray,
    attestationObject: ByteArray,
    deviceEvidence: ByteArray,
    deviceEvidenceSignature: ByteArray,
    val physicalDeviceEvidence: JsonValue.Object? = null,
) {
    private val clientDataJsonBytes = clientDataJson.copyOf()
    private val attestationObjectBytes = attestationObject.copyOf()
    private val deviceEvidenceBytes = deviceEvidence.copyOf()
    private val deviceEvidenceSignatureBytes = deviceEvidenceSignature.copyOf()

    val clientDataJson: ByteArray get() = clientDataJsonBytes.copyOf()
    val attestationObject: ByteArray get() = attestationObjectBytes.copyOf()
    val deviceEvidence: ByteArray get() = deviceEvidenceBytes.copyOf()
    val deviceEvidenceSignature: ByteArray get() = deviceEvidenceSignatureBytes.copyOf()

    init {
        require(physicalDeviceEvidence == null || deviceEvidence.isEmpty() && deviceEvidenceSignature.isEmpty())
    }

    fun copy(
        attemptId: String = this.attemptId,
        bindingSecret: String = this.bindingSecret,
        clientDataJson: ByteArray = this.clientDataJson,
        attestationObject: ByteArray = this.attestationObject,
        deviceEvidence: ByteArray = this.deviceEvidence,
        deviceEvidenceSignature: ByteArray = this.deviceEvidenceSignature,
        physicalDeviceEvidence: JsonValue.Object? = this.physicalDeviceEvidence,
    ): ActivateCommand = ActivateCommand(
        attemptId,
        bindingSecret,
        clientDataJson,
        attestationObject,
        deviceEvidence,
        deviceEvidenceSignature,
        physicalDeviceEvidence,
    )
}

data class ActivationResult(
    val accountHandle: String,
    val unitHandle: String,
    val state: UnitState,
    val sessionHandle: String?,
    val sessionToken: String?,
    val sessionExpiresAt: Instant?,
    val idempotentReplay: Boolean,
    val credentialFlowWiaCount: Int = 0,
    val credentialFlowKaCount: Int = 0,
)

data class IssueCommand(
    val unitAuthorization: String,
    val processId: String,
    val kind: IssuanceKind,
    val issuer: String,
    val nonce: String,
    val targetKeys: List<P256PublicJwk>,
    val requestDigest: String,
    val deviceEvidence: TargetKeyDeviceEvidence? = null,
    val walletAttestationEndpoint: String? = null,
    val earliestResponseReleaseAt: Instant? = null,
)

class TargetKeyDeviceEvidence(payload: ByteArray, signature: ByteArray) {
    private val payloadBytes = payload.copyOf()
    private val signatureBytes = signature.copyOf()
    internal val payload: ByteArray get() = payloadBytes.copyOf()
    internal val signature: ByteArray get() = signatureBytes.copyOf()
}

data class IssuancePreparation(
    val requestDigest: String,
    val processId: String,
    val kind: IssuanceKind,
    val unit: UnitRecord,
    val nonce: IssuerNonce,
    val targetKeys: List<DeviceKey>,
    val enforceUnitKeyIsolation: Boolean = false,
    val requireCommitOpen: () -> Unit = {},
    val poaNonce: PoaIssuerNonce? = null,
    val pidNonce: PidIssuerNonce? = null,
    val requireReplayOpen: () -> Unit = requireCommitOpen,
)

data class IssuanceCommit(val process: IssuanceProcess, val result: IssuanceResult)

data class CleanupCommand(
    val commandDigest: String,
    val runId: String,
    val issuanceId: String,
    val wiaDigest: String,
    val kaDigest: String,
) {
    internal fun canonicalBody(includeDigest: Boolean = true): ByteArray {
        val fields = mutableListOf(
            "issuance_id" to Json.quote(issuanceId),
            "ka_sha256" to Json.quote(kaDigest),
            "run_id" to Json.quote(runId),
            "wia_sha256" to Json.quote(wiaDigest),
        )
        if (includeDigest) fields += "command_sha256" to Json.quote(commandDigest)
        return Json.objectOf(*fields.toTypedArray()).toByteArray(Charsets.UTF_8)
    }
}

data class CleanupCommit(val compactReceipt: String, val newlyCommitted: Boolean)

class WalletProviderException(val code: String) : RuntimeException(code)
