package bg.openwallet.walletprovider

import java.time.Instant

enum class UnitState { INSTALLED, OPERATIONAL, VALID, REVOKED }

enum class BootstrapDisposition { OPEN, CANCELLED, ABANDONED, COMMITTED }

enum class IssuanceKind { PID_MDOC, PID_SD_JWT_VC, PROOF_OF_AGE }

data class P256PublicJwk(val x: String, val y: String) {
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
)

data class WebAuthnCredential(
    val credentialId: String,
    val publicKey: P256PublicJwk,
    val signCount: Long,
)

data class DeviceKey(val handle: String, val publicKey: P256PublicJwk)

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
    val usedKeyHandles: Set<String>,
    val completedKinds: Set<IssuanceKind>,
)

data class IssuanceResult(val processId: String, val wia: IssuedWia, val ka: IssuedKa)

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

data class ActivateCommand(
    val attemptId: String,
    val bindingSecret: String,
    val clientDataJson: ByteArray,
    val attestationObject: ByteArray,
    val deviceEvidence: ByteArray,
    val deviceEvidenceSignature: ByteArray,
)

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
    val sessionToken: String,
    val processId: String?,
    val kind: IssuanceKind,
    val nonceReceiptId: String,
    val targetKeyHandles: List<String>,
)

class WalletProviderException(val code: String) : RuntimeException(code)
