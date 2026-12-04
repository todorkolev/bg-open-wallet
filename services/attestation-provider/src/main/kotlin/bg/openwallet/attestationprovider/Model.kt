package bg.openwallet.attestationprovider

import java.time.Instant
import java.security.KeyPair

enum class FailureReason {
    WRONG_ENDPOINT, WRONG_KEY, WRONG_TIME, WRONG_ATH, WRONG_HEADER, WRONG_BODY, WRONG_RUN,
    INVALID_NONCE, INVALID_PROOF, SECOND_INVALID_NONCE, NONCE_CAPACITY, REPLAY, CONFLICT, EXPIRED, STATUS_UNAVAILABLE,
    SIGNER_UNAVAILABLE, TERMINAL_GONE,
}

open class ProtocolFailure(val reason: FailureReason) : RuntimeException(reason.name)

internal class InsufficientKeyAssurance : ProtocolFailure(FailureReason.WRONG_BODY)
internal class RevokedWia : ProtocolFailure(FailureReason.WRONG_KEY)

class ExactBytes(bytes: ByteArray) {
    private val value = bytes.copyOf()
    fun bytes(): ByteArray = value.copyOf()
    internal fun isEmpty(): Boolean = value.isEmpty()
    override fun equals(other: Any?): Boolean = other is ExactBytes && value.contentEquals(other.value)
    override fun hashCode(): Int = value.contentHashCode()
}

class TlsServerMaterial(val keyPair: KeyPair, certificateChainDer: List<ByteArray>) {
    private val chain = certificateChainDer.map(ByteArray::copyOf)
    init { if (chain.size != 2) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE) }
    fun certificateChainDer(): List<ByteArray> = chain.map(ByteArray::copyOf)
}

data class StatusReference(val ordinal: Int, val uri: String, val index: Int, val validUntil: Instant)
data class UpstreamStatus(val uri: String, val index: Int, val expiresAt: Instant)
data class StatusAssociation(
    val profileId: String,
    val runId: String,
    val associationId: String,
    val wia: UpstreamStatus,
    val ka: UpstreamStatus,
    val references: List<StatusReference>,
    val createdAt: Instant,
    val expiresAt: Instant,
    val retirementBinding: RetirementAuthorizationBinding? = null,
)

data class RetirementAuthorizationBinding(val familyDpopJkt: String, val successorGenerationId: Long)

data class StatusCommitEvidence(
    val commitDigest: String,
    val committedAt: Instant,
    val signature: ExactBytes,
    val retirementAuthorizationReceipt: String,
)

data class RetirementCommand(val runId: String, val generationId: Long, val references: List<StatusReference>)
data class RetirementEvidence(val commandDigest: String, val committedAt: Instant, val signature: ExactBytes)

interface StatusLifecycleCounterpart {
    fun resolveWiaStatus(runId: String, wiaDigest: String): UpstreamStatus
    fun findAllocationValidity(runId: String, associationId: String): Instant? =
        throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
    fun findAllocationReferences(runId: String, associationId: String): List<StatusReference>? = null
    fun allocate(runId: String, associationId: String, count: Int, validUntil: Instant): List<StatusReference>
    fun prepareAssociation(association: StatusAssociation, prior: RetirementCommand?): String
    fun commitAssociation(association: StatusAssociation, prior: RetirementCommand?, preparedRetirementReceipt: String): StatusCommitEvidence
    fun retire(command: RetirementCommand): RetirementEvidence
}

object UnavailableStatusLifecycle : StatusLifecycleCounterpart {
    override fun resolveWiaStatus(runId: String, wiaDigest: String): UpstreamStatus =
        throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
    override fun allocate(runId: String, associationId: String, count: Int, validUntil: Instant): List<StatusReference> =
        throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
    override fun prepareAssociation(association: StatusAssociation, prior: RetirementCommand?): String =
        throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
    override fun commitAssociation(association: StatusAssociation, prior: RetirementCommand?, preparedRetirementReceipt: String): StatusCommitEvidence =
        throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
    override fun retire(command: RetirementCommand): RetirementEvidence =
        throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
}

data class EpochTerminalizationCommand(
    val profileId: String, val runId: String, val epochId: String, val accessTokenJti: String,
    val grantJti: String, val wiaDigest: String, val kaDigest: String,
)
data class EpochTerminalizationEvidence(val commandDigest: String, val committedAt: Instant, val signature: ExactBytes)
interface EpochTerminalizer {
    fun terminalizePid(command: EpochTerminalizationCommand): EpochTerminalizationEvidence
    fun invalidateWalletAttestations(command: EpochTerminalizationCommand): EpochTerminalizationEvidence
}

object UnavailableEpochTerminalizer : EpochTerminalizer {
    override fun terminalizePid(command: EpochTerminalizationCommand): EpochTerminalizationEvidence =
        throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
    override fun invalidateWalletAttestations(command: EpochTerminalizationCommand): EpochTerminalizationEvidence =
        throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
}

data class CredentialRequest(
    val runId: String,
    val endpoint: String,
    val accessToken: String,
    val dpop: String,
    val paddedBody: ExactBytes,
)
data class IssuanceResult(
    val response: ExactBytes,
    val replay: Boolean,
    internal val grantJti: String? = null,
    internal val releaseDeadline: Instant? = null,
)
