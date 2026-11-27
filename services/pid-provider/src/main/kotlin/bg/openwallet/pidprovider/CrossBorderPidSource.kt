package bg.openwallet.pidprovider

import bg.openwallet.adapters.identitymatching.CountryPairFixture
import bg.openwallet.adapters.identitymatching.GeneratedCountryPairSource
import bg.openwallet.adapters.identitymatching.MATCHING_COUNTRY_PAIR
import bg.openwallet.adapters.identitymatching.MATCHING_SOURCE_ENDPOINT
import bg.openwallet.adapters.identitymatching.MatchingActor
import bg.openwallet.adapters.identitymatching.MatchingAttributes
import bg.openwallet.adapters.identitymatching.MatchingBinding
import bg.openwallet.adapters.identitymatching.MatchingOutcome
import bg.openwallet.adapters.identitymatching.MatchingOverlay
import bg.openwallet.adapters.identitymatching.MatchingProfile
import bg.openwallet.adapters.identitymatching.MatchingPurpose
import bg.openwallet.adapters.identitymatching.MatchingRefusal
import bg.openwallet.adapters.identitymatching.MatchingRefusalReason
import bg.openwallet.adapters.identitymatching.MatchingRequest
import bg.openwallet.adapters.identitymatching.SyntheticIdentityMatcher
import java.time.Clock
import java.time.Instant
import java.time.LocalDate

/** A source selected by trusted FULL composition after independent identity proofing. */
class CrossBorderPidSource(
    private val pidSource: CanonicalPidSource,
    private val matcher: SyntheticIdentityMatcher,
    private val proofedRequest: (MatchingBinding) -> MatchingRequest?,
) : CanonicalPidSource {
    override fun exactDecision(issuanceId: String): CanonicalPidDecision =
        throw ProtocolFailure(FailureReason.MATCHING_TRANSACTION_BINDING_MISMATCH)

    internal fun exactDecision(transaction: Transaction, clock: Clock): MatchedPidDecision {
        if (matcher.overlay != MatchingOverlay.SYNTHETIC_FULL_V1) throw ProtocolFailure(FailureReason.MATCHING_DISABLED)
        val binding = MatchingBinding(transaction.runId, transaction.issuanceId, sha256Hex(Jcs.encode(
            JSON.createObjectNode().put("domain", "CTR-032:PID_ISSUANCE")
                .put("run_id", transaction.runId)
                .put("transaction_reference", transaction.issuanceId)
                .put("request_uri", transaction.requestUri)
                .put("authorization_code_commitment", transaction.authorizationCodeCommitment),
        )))
        val result = try {
            val request = proofedRequest(binding) ?: throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
            matcher.match(MatchingActor.SVC_PID, binding, request)
        } catch (failure: MatchingRefusal) {
            throw ProtocolFailure(failure.reason.toPidReason())
        }
        if (result.binding != binding) throw ProtocolFailure(FailureReason.MATCHING_TRANSACTION_BINDING_MISMATCH)
        if (result.profile != MatchingProfile.FULL) throw ProtocolFailure(FailureReason.MATCHING_WRONG_PROFILE)
        val now = clock.instant()
        if (result.decidedAt > now || now >= result.validUntil) {
            throw ProtocolFailure(FailureReason.MATCHING_STALE)
        }
        when (result.outcome) {
            MatchingOutcome.MATCH -> {
                val decision = pidSource.exactDecision(transaction.issuanceId)
                if (clock.instant() >= result.validUntil) throw ProtocolFailure(FailureReason.MATCHING_STALE)
                return MatchedPidDecision(decision, result.validUntil)
            }
            MatchingOutcome.NO_MATCH -> throw ProtocolFailure(FailureReason.MATCHING_NO_MATCH)
            MatchingOutcome.AMBIGUOUS -> throw ProtocolFailure(FailureReason.MATCHING_AMBIGUOUS)
            MatchingOutcome.INSUFFICIENT -> throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
        }
    }
}

internal data class MatchedPidDecision(val decision: CanonicalPidDecision, val validUntil: Instant)

private fun MatchingRefusalReason.toPidReason(): FailureReason = when (this) {
    MatchingRefusalReason.UNSUPPORTED_IN_CURRENT_CONTEXT -> FailureReason.MATCHING_DISABLED
    MatchingRefusalReason.WRONG_ACTOR, MatchingRefusalReason.WRONG_PURPOSE -> FailureReason.MATCHING_WRONG_PURPOSE
    MatchingRefusalReason.WRONG_PROFILE -> FailureReason.MATCHING_WRONG_PROFILE
    MatchingRefusalReason.MATCHING_TRANSACTION_BINDING_MISMATCH -> FailureReason.MATCHING_TRANSACTION_BINDING_MISMATCH
    MatchingRefusalReason.MATCHING_SOURCE_NOT_ALLOWLISTED -> FailureReason.MATCHING_SOURCE_NOT_ALLOWLISTED
    MatchingRefusalReason.MATCHING_REPLAY_MARKER_CONFLICT -> FailureReason.MATCHING_REPLAY_MARKER_CONFLICT
    MatchingRefusalReason.STALE_REQUEST, MatchingRefusalReason.STALE_PROVENANCE -> FailureReason.MATCHING_STALE
    MatchingRefusalReason.SOURCE_UNAVAILABLE -> FailureReason.MATCHING_SOURCE_UNAVAILABLE
}

internal fun configuredPidSource(
    environment: Map<String, String>,
    runId: String,
    clock: Clock,
    nationalSource: CanonicalPidSource,
): CanonicalPidSource {
    val overlay = MatchingOverlay.valueOf(environment["BGOW_EXECUTION_OVERLAY"] ?: MatchingOverlay.SYNTHETIC_E2E_V1.name)
    val configuredFixture = environment["BGOW_PID_MATCHING_FIXTURE"]
    if (overlay != MatchingOverlay.SYNTHETIC_FULL_V1) {
        require(configuredFixture == null) { "A cross-border fixture requires SYNTHETIC_FULL_V1" }
        return nationalSource
    }
    val fixture = configuredFixture?.let(CountryPairFixture::valueOf) ?: CountryPairFixture.TRANSLITERATION
    val source = GeneratedCountryPairSource(clock) { fixture }
    val matcher = SyntheticIdentityMatcher(overlay, runId, source, clock)
    return CrossBorderPidSource(nationalSource, matcher) { binding ->
        // Token admission supplies the binding only after the synthetic proofing step.
        MatchingRequest(binding, MatchingPurpose.PID_ISSUANCE, MatchingProfile.FULL, MATCHING_COUNTRY_PAIR,
            MATCHING_SOURCE_ENDPOINT, clock.instant(),
            MatchingAttributes("Élitsa Mariya", "Stoyanova", LocalDate.of(1990, 2, 3), "Sofiya"))
    }
}
