package bg.openwallet.pidprovider

import java.time.Instant

enum class FailureReason {
    WRONG_ENDPOINT, WRONG_KEY, WRONG_JKT, WRONG_TIME, WRONG_ATH, WRONG_HEADER, WRONG_BODY,
    KEY_REUSE, MIXED_BATCH, REPLAY, WRONG_RUN, INVALID_NONCE, SECOND_INVALID_NONCE, NONCE_CAPACITY,
    AMBIGUOUS_FAILURE, WRONG_ORDER, EXPIRED, CONFLICT, PARTIAL_ACTIVATION, PENDING,
    WIA_REUSE, SIGNER_REPLACED, SIGNER_UNAVAILABLE,
    MATCHING_NO_MATCH, MATCHING_AMBIGUOUS, MATCHING_INSUFFICIENT, MATCHING_DISABLED,
    MATCHING_WRONG_PURPOSE, MATCHING_WRONG_PROFILE, MATCHING_TRANSACTION_BINDING_MISMATCH,
    MATCHING_SOURCE_NOT_ALLOWLISTED, MATCHING_REPLAY_MARKER_CONFLICT, MATCHING_STALE, MATCHING_SOURCE_UNAVAILABLE,
}

open class ProtocolFailure(
    val reason: FailureReason,
    internal open val errorCode: String? = null,
) : RuntimeException(reason.name)

class DpopNonceChallengeException(
    val dpopNonce: String,
    val resourceChallenge: Boolean,
) : RuntimeException("use_dpop_nonce")

internal class InsufficientKeyAssurance : ProtocolFailure(FailureReason.WRONG_BODY) {
    override val errorCode = "INSUFFICIENT_KEY_ASSURANCE"
}

enum class PairState {
    CREATED, PROOFING_PENDING, SOURCE_PENDING, READY_TO_ISSUE, ISSUED_PENDING_ACTIVATION,
    ACTIVE, CANCELLED, EXPIRED, REJECTED, REVOKED,
}

enum class PairStatus { VALID, SUSPENDED, INVALID }

enum class ReissuanceKind { INITIAL, ORDINARY_REISSUANCE, LOST_UNIT_REPLACEMENT }

enum class PredicateValue { TRUE, FALSE, UNKNOWN }

enum class PoaFamilyState { INACTIVE, ACTIVE, REVOKED_PENDING_CLEANUP, REVOKED }

enum class PidConfiguration { MDOC, SD_JWT }

class CredentialBytes(bytes: ByteArray) {
    private val value = bytes.copyOf()
    fun bytes(): ByteArray = value.copyOf()
    override fun equals(other: Any?): Boolean = other is CredentialBytes && value.contentEquals(other.value)
    override fun hashCode(): Int = value.contentHashCode()
}

data class StatusReference(val idx: Int, val uri: String)

internal fun hasPidClaims(keys: Set<String>): Boolean {
    val profile = CanonicalPidProfile.claimMapping.keys
    return keys == profile || keys == profile - "portrait"
}

class CanonicalPidRecord(
    val sourceId: String,
    val retrievedAt: Instant,
    val validFrom: Instant,
    val validUntil: Instant,
    val matchResult: String,
    claims: Map<String, Any>,
    provenance: Map<String, Map<String, String>>,
    /**
     * Credential validity (the SD-JWT `exp` upper bound), deliberately distinct from [validUntil]: [validUntil]
     * is the source decision's freshness window that bounds the issuance transaction premises (minutes for a
     * live eAuth/RegiX decision), whereas this bounds how long the issued credential itself is valid. Defaults
     * to [validUntil] for sources whose decision and credential validity coincide.
     */
    credentialValidUntil: Instant? = null,
) {
    val credentialValidUntil: Instant = credentialValidUntil ?: validUntil
    private val claimValues = copyClaims(claims)
    private val provenanceValues = provenance.mapValues { (_, value) -> value.toMap() }.toMap()
    val claims: Map<String, Any> get() = copyClaims(claimValues)
    val provenance: Map<String, Map<String, String>> get() = provenanceValues.mapValues { (_, value) -> value.toMap() }

    private fun copyClaims(source: Map<String, Any>): Map<String, Any> = source.mapValues { (_, value) -> copyValue(value) }.toMap()

    private fun copyValue(value: Any?): Any = when (value) {
        is ByteArray -> value.copyOf()
        is List<*> -> value.map(::copyValue)
        is Map<*, *> -> value.entries.associate { copyValue(it.key) to copyValue(it.value) }
        null -> throw IllegalArgumentException("canonical PID claims cannot contain null")
        else -> value
    }
}

data class IssuedCredential(
    val configuration: PidConfiguration,
    val targetJkt: String,
    val status: StatusReference,
    val encoded: CredentialBytes,
)

data class PairView(
    val issuanceId: String,
    val state: PairState,
    val issuedConfigurations: Set<PidConfiguration>,
    val usable: Boolean,
    val predecessorDisposition: String?,
    val statusOutboxCommit: String?,
    val status: PairStatus,
    val reissuanceKind: ReissuanceKind,
)

data class NonceResult(
    val nonce: String,
    val expiresAt: Instant,
    val dpopNonce: String? = null,
    val issuedAt: Instant = expiresAt.minusSeconds(300),
)
data class TokenResult(
    val accessToken: String,
    val expiresAt: Instant,
    val refreshToken: String = "",
    /** B-C2: the granted extended scope; null for the canonical PID pair token. */
    val scope: String? = null,
    val expiresInSeconds: Long = 900,
    val issuanceId: String? = null,
)
data class ActivationResult(val receipt: String, val activatedAt: Instant, val expiresAt: Instant, val idempotent: Boolean)

class ExactBytes(bytes: ByteArray) {
    private val value = bytes.copyOf()
    fun bytes(): ByteArray = value.copyOf()
    override fun equals(other: Any?): Boolean = other is ExactBytes && value.contentEquals(other.value)
    override fun hashCode(): Int = value.contentHashCode()
}

data class PoaTokenResult(
    val accessToken: String,
    val refreshToken: String,
    val expiresAt: Instant,
    val paddedBody: ExactBytes,
    val releaseDeadline: Instant,
)
data class PoaGrantResult(val paddedBody: ExactBytes, val granted: Boolean, val releaseDeadline: Instant)
