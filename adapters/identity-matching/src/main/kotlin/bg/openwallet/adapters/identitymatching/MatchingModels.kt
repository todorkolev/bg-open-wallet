package bg.openwallet.adapters.identitymatching

import java.net.URI
import java.time.Instant
import java.time.LocalDate

enum class MatchingOverlay { SYNTHETIC_E2E_V1, SYNTHETIC_FULL_V1 }

enum class MatchingPurpose { PID_ISSUANCE, OTHER }

enum class MatchingActor { SVC_PID, OTHER }

data class MatchingProfile(val id: String, val version: Int) {
    companion object {
        val FULL = MatchingProfile("synthetic-cross-border-match-v1", 1)
    }
}

data class MatchingBinding(val runId: String, val transactionReference: String, val issuerTransactionBindingDigest: String) {
    internal fun isValid(): Boolean =
        OPAQUE_ID.matches(runId) && OPAQUE_ID.matches(transactionReference) && SHA256.matches(issuerTransactionBindingDigest)

    private companion object {
        val OPAQUE_ID = Regex("[A-Za-z0-9_-]{21}[AQgw]")
        val SHA256 = Regex("[a-f0-9]{64}")
    }
}

enum class MatchingOutcome { MATCH, NO_MATCH, AMBIGUOUS, INSUFFICIENT }

enum class MatchingRefusalReason {
    UNSUPPORTED_IN_CURRENT_CONTEXT,
    WRONG_ACTOR,
    WRONG_PURPOSE,
    WRONG_PROFILE,
    MATCHING_TRANSACTION_BINDING_MISMATCH,
    MATCHING_SOURCE_NOT_ALLOWLISTED,
    MATCHING_REPLAY_MARKER_CONFLICT,
    STALE_REQUEST,
    STALE_PROVENANCE,
    SOURCE_UNAVAILABLE,
}

class MatchingRefusal(val reason: MatchingRefusalReason) : RuntimeException(reason.name)

data class MatchingProvenance(val countryPair: String, val endpoint: URI, val observedAt: Instant)

class MatchingResult internal constructor(
    val binding: MatchingBinding,
    val profile: MatchingProfile,
    val outcome: MatchingOutcome,
    val provenance: MatchingProvenance,
    val decidedAt: Instant,
    val validUntil: Instant,
    val replayMarkerDigest: String,
    val replayMarkerExpiresAt: Instant,
) {
    val issuanceContinuationPermitted: Boolean get() = outcome == MatchingOutcome.MATCH

    fun remediation(): MatchingRemediation? = if (issuanceContinuationPermitted) null else MatchingRemediation(outcome)
}

class MatchingRemediation internal constructor(val blockedOutcome: MatchingOutcome) {
    // The caller must authenticate an independent proofing transaction after a separate user action.
    val newProofingRequiresSeparateAuthentication: Boolean get() = true
}

class MatchingAttributes(
    val givenNames: String?,
    val familyName: String?,
    val birthDate: LocalDate?,
    val birthPlace: String?,
) {
    override fun toString(): String = "MatchingAttributes(redacted)"
}

class MatchingRequest(
    val binding: MatchingBinding,
    val purpose: MatchingPurpose,
    val profile: MatchingProfile,
    val countryPair: String,
    val sourceEndpoint: URI,
    val submittedAt: Instant,
    val attributes: MatchingAttributes,
) {
    val rawInputDeletionDeadline: Instant get() = submittedAt.plusSeconds(MATCH_INPUT_TTL_SECONDS)
}

class MatchingSourceEvidence(
    val binding: MatchingBinding,
    val provenance: MatchingProvenance,
    val candidates: List<MatchingAttributes>,
)

fun interface MatchingFixtureSource {
    fun read(endpoint: URI, binding: MatchingBinding): MatchingSourceEvidence
}
