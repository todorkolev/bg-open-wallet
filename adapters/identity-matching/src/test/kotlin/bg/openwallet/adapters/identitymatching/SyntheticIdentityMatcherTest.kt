package bg.openwallet.adapters.identitymatching

import java.net.URI
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

private val start = Instant.parse("2026-07-22T12:00:00Z")
private val binding = MatchingBinding("AAAAAAAAAAAAAAAAAAAAAA", "BBBBBBBBBBBBBBBBBBBBBQ", "1".repeat(64))
private val attributes = MatchingAttributes("Élitsa Mariya", "Stoyanova", LocalDate.of(1990, 2, 3), "Sofiya")

fun main() {
    val tests = linkedMapOf<String, () -> Unit>(
        "transliteration-and-diacritics" to { fixtureOutcome(CountryPairFixture.TRANSLITERATION, MatchingOutcome.MATCH) },
        "multiple-given-names" to { fixtureOutcome(CountryPairFixture.MULTIPLE_NAMES, MatchingOutcome.MATCH) },
        "different-birth-date" to { fixtureOutcome(CountryPairFixture.DATE_VARIATION, MatchingOutcome.NO_MATCH) },
        "different-birth-place" to { fixtureOutcome(CountryPairFixture.PLACE_VARIATION, MatchingOutcome.NO_MATCH) },
        "homonyms" to { fixtureOutcome(CountryPairFixture.HOMONYMS, MatchingOutcome.AMBIGUOUS) },
        "missing-source-attributes" to { fixtureOutcome(CountryPairFixture.MISSING_FIELDS, MatchingOutcome.INSUFFICIENT) },
        "original-values-preserved" to ::preservesOriginalValues,
        "missing-request-attributes" to ::missingRequestAttributes,
        "incomplete-possible-homonym" to ::incompletePossibleHomonym,
        "e2e-disabled-before-source" to ::e2eDisabled,
        "wrong-actor-purpose-and-profile" to ::wrongActorPurposeAndProfile,
        "run-reference-and-issuer-binding" to ::wrongBinding,
        "pinned-source-allowlist" to ::wrongSource,
        "stale-request-and-provenance" to ::staleInputs,
        "source-outage-is-typed" to ::sourceOutage,
        "source-timeout-interrupts-lookup" to ::sourceTimeout,
        "duplicate-request-race" to ::duplicateRequestRace,
        "replay-marker-inline-prune-and-capacity" to ::replayMarkerInlinePruneAndCapacity,
        "bulgarian-precomposed-i-grave-short-i-and-length-bound" to ::bulgarianPrecomposedIGraveShortIAndLengthBound,
    )
    tests.forEach { (name, test) -> test(); println("PASS $name") }
    println("IDENTITY_MATCHER_TESTS passed=${tests.size}")
}

private fun fixtureOutcome(fixture: CountryPairFixture, expected: MatchingOutcome) {
    val clock = MutableClock()
    val source = GeneratedCountryPairSource(clock) { fixture }
    val matcher = matcher(clock, source)
    val result = matcher.match(MatchingActor.SVC_PID, binding, request())
    check(result.outcome == expected)
    check(result.issuanceContinuationPermitted == (expected == MatchingOutcome.MATCH))
    check(result.binding == binding && result.profile == MatchingProfile.FULL && result.decidedAt == start)
    check(result.validUntil == start.plusSeconds(900))
    check(result.provenance == MatchingProvenance(MATCHING_COUNTRY_PAIR, MATCHING_SOURCE_ENDPOINT, start))
    check(result.replayMarkerDigest.matches(Regex("[0-9a-f]{64}")))
    check(result.replayMarkerExpiresAt == start.plusSeconds(86_400))
    check(result.toString().contains("Élitsa").not() && result.toString().contains("София").not())
    val remediation = result.remediation()
    if (expected == MatchingOutcome.MATCH) {
        check(remediation == null)
    } else {
        check(remediation?.blockedOutcome == expected && remediation.newProofingRequiresSeparateAuthentication)
    }

    check(request().rawInputDeletionDeadline == start.plusSeconds(900))
    check(matcher.retainedReplayMarkers() == 1)
    clock.now = start.plusSeconds(86_399)
    refusal(MatchingRefusalReason.MATCHING_REPLAY_MARKER_CONFLICT) {
        matcher.match(MatchingActor.SVC_PID, binding, request(submittedAt = clock.now))
    }
    clock.now = start.plusSeconds(86_400)
    check(matcher.retainedReplayMarkers() == 0)
}

private fun preservesOriginalValues() {
    val original = MatchingAttributes("И\u0306ова  Éлица", "Стoянова", attributes.birthDate, "София")
    val normalized = NormalizedAttributes(original)
    check(normalized.original === original)
    check(original.givenNames == "И\u0306ова  Éлица" && original.birthPlace == "София")
    check(normalized.givenNames == "yova elitsa" && normalized.birthPlace == "sofiya")
    check("София" !in original.toString())
}

private fun missingRequestAttributes() {
    val clock = MutableClock()
    val matcher = matcher(clock, GeneratedCountryPairSource(clock) { CountryPairFixture.TRANSLITERATION })
    val incomplete = MatchingAttributes(attributes.givenNames, attributes.familyName, null, attributes.birthPlace)
    check(matcher.match(MatchingActor.SVC_PID, binding, request(attributes = incomplete)).outcome == MatchingOutcome.INSUFFICIENT)
}

private fun incompletePossibleHomonym() {
    val incomplete = MatchingAttributes(attributes.givenNames, attributes.familyName, attributes.birthDate, null)
    val matcher = matcher(source = MatchingFixtureSource { _, _ -> evidence(candidates = listOf(attributes, incomplete)) })
    check(matcher.match(MatchingActor.SVC_PID, binding, request()).outcome == MatchingOutcome.INSUFFICIENT)
}

private fun e2eDisabled() {
    val matcher = SyntheticIdentityMatcher(MatchingOverlay.SYNTHETIC_E2E_V1, binding.runId, noSource, MutableClock())
    refusal(MatchingRefusalReason.UNSUPPORTED_IN_CURRENT_CONTEXT) { matcher.match(MatchingActor.SVC_PID, binding, request()) }
    check(matcher.retainedReplayMarkers() == 0)
}

private fun wrongActorPurposeAndProfile() {
    val matcher = matcher(source = noSource)
    refusal(MatchingRefusalReason.WRONG_ACTOR) { matcher.match(MatchingActor.OTHER, binding, request()) }
    refusal(MatchingRefusalReason.WRONG_PURPOSE) {
        matcher.match(MatchingActor.SVC_PID, binding, request(purpose = MatchingPurpose.OTHER))
    }
    refusal(MatchingRefusalReason.WRONG_PROFILE) {
        matcher.match(MatchingActor.SVC_PID, binding, request(profile = MatchingProfile.FULL.copy(version = 2)))
    }
    check(matcher.retainedReplayMarkers() == 0)
}

private fun wrongBinding() {
    val matcher = matcher(source = noSource)
    val otherRun = binding.copy(runId = "CCCCCCCCCCCCCCCCCCCCCA")
    val otherTransaction = binding.copy(transactionReference = otherRun.runId)
    val otherIssuerBinding = binding.copy(issuerTransactionBindingDigest = "2".repeat(64))
    for (unbound in listOf(otherRun, otherTransaction, otherIssuerBinding)) {
        refusal(MatchingRefusalReason.MATCHING_TRANSACTION_BINDING_MISMATCH) {
            matcher.match(MatchingActor.SVC_PID, binding, request(binding = unbound))
        }
    }
    refusal(MatchingRefusalReason.MATCHING_TRANSACTION_BINDING_MISMATCH) {
        matcher.match(MatchingActor.SVC_PID, otherRun, request(binding = otherRun))
    }
    check(matcher.retainedReplayMarkers() == 0)
    refusal(MatchingRefusalReason.MATCHING_TRANSACTION_BINDING_MISMATCH) {
        matcher(source = MatchingFixtureSource { _, _ -> evidence(binding = otherIssuerBinding) })
            .match(MatchingActor.SVC_PID, binding, request())
    }
}

private fun wrongSource() {
    val wrongEndpoint = URI.create("https://other.bg-open-wallet.test/ctr-032/source_provenance")
    val matcher = matcher(source = noSource)
    refusal(MatchingRefusalReason.MATCHING_SOURCE_NOT_ALLOWLISTED) {
        matcher.match(MatchingActor.SVC_PID, binding, request(endpoint = wrongEndpoint))
    }
    refusal(MatchingRefusalReason.MATCHING_SOURCE_NOT_ALLOWLISTED) {
        matcher.match(MatchingActor.SVC_PID, binding, request(countryPair = "OTHER"))
    }
    check(matcher.retainedReplayMarkers() == 0)
    refusal(MatchingRefusalReason.MATCHING_SOURCE_NOT_ALLOWLISTED) {
        matcher(source = MatchingFixtureSource { _, _ -> evidence(endpoint = wrongEndpoint) })
            .match(MatchingActor.SVC_PID, binding, request())
    }
}

private fun staleInputs() {
    val matcher = matcher(source = noSource)
    refusal(MatchingRefusalReason.STALE_REQUEST) {
        matcher.match(MatchingActor.SVC_PID, binding, request(submittedAt = start.minusSeconds(900)))
    }
    refusal(MatchingRefusalReason.STALE_REQUEST) {
        matcher.match(MatchingActor.SVC_PID, binding, request(submittedAt = start.plusSeconds(1)))
    }
    check(matcher.retainedReplayMarkers() == 0)
    refusal(MatchingRefusalReason.STALE_PROVENANCE) {
        matcher(source = MatchingFixtureSource { _, _ -> evidence(observedAt = start.minusSeconds(900)) })
            .match(MatchingActor.SVC_PID, binding, request())
    }
    val clock = MutableClock()
    refusal(MatchingRefusalReason.STALE_REQUEST) {
        matcher(clock, MatchingFixtureSource { _, _ ->
            clock.now = start.plusSeconds(900)
            evidence(observedAt = clock.now)
        }).match(MatchingActor.SVC_PID, binding, request())
    }
}

private fun sourceOutage() {
    val matcher = matcher(source = MatchingFixtureSource { _, _ -> throw IllegalStateException("source response secret") })
    refusal(MatchingRefusalReason.SOURCE_UNAVAILABLE) { matcher.match(MatchingActor.SVC_PID, binding, request()) }
    refusal(MatchingRefusalReason.MATCHING_REPLAY_MARKER_CONFLICT) { matcher.match(MatchingActor.SVC_PID, binding, request()) }
}

private fun sourceTimeout() {
    val interrupted = CountDownLatch(1)
    val reading = CountDownLatch(1)
    val release = CountDownLatch(1)
    val source = MatchingFixtureSource { _, _ ->
        reading.countDown()
        try {
            release.await()
            evidence()
        } catch (failure: InterruptedException) {
            interrupted.countDown()
            throw failure
        }
    }
    val matcher = SyntheticIdentityMatcher(MatchingOverlay.SYNTHETIC_FULL_V1, binding.runId, source,
        MutableClock(), Duration.ofMillis(500))
    Executors.newSingleThreadExecutor().use { executor ->
        val result = executor.submit {
            refusal(MatchingRefusalReason.SOURCE_UNAVAILABLE) {
                matcher.match(MatchingActor.SVC_PID, binding, request())
            }
        }
        try {
            check(reading.await(3, TimeUnit.SECONDS))
            result.get(3, TimeUnit.SECONDS)
            check(interrupted.await(3, TimeUnit.SECONDS))
        } finally {
            release.countDown()
        }
    }
}

private fun duplicateRequestRace() {
    val reading = CountDownLatch(1)
    val release = CountDownLatch(1)
    val matcher = matcher(source = MatchingFixtureSource { _, _ ->
        reading.countDown()
        check(release.await(5, TimeUnit.SECONDS))
        evidence()
    })
    Executors.newSingleThreadExecutor().use { executor ->
        val first = executor.submit<MatchingResult> { matcher.match(MatchingActor.SVC_PID, binding, request()) }
        try {
            check(reading.await(5, TimeUnit.SECONDS))
            val rebound = binding.copy(issuerTransactionBindingDigest = "2".repeat(64))
            refusal(MatchingRefusalReason.MATCHING_REPLAY_MARKER_CONFLICT) {
                matcher.match(MatchingActor.SVC_PID, rebound, request(binding = rebound))
            }
        } finally {
            release.countDown()
        }
        check(first.get(5, TimeUnit.SECONDS).outcome == MatchingOutcome.MATCH)
    }
}

private fun replayMarkerInlinePruneAndCapacity() {
    val clock = MutableClock()
    val matcher = SyntheticIdentityMatcher(
        MatchingOverlay.SYNTHETIC_FULL_V1,
        binding.runId,
        MatchingFixtureSource { _, currentBinding -> evidence(binding = currentBinding, observedAt = clock.now) },
        clock,
        Duration.ofSeconds(5),
        maxReplayMarkers = 2,
    )
    fun bindingFor(prefix: Char): MatchingBinding = binding.copy(transactionReference = "${prefix}".repeat(21) + "A")
    val b1 = bindingFor('1')
    val b2 = bindingFor('2')
    val b3 = bindingFor('3')
    check(matcher.match(MatchingActor.SVC_PID, b1, request(binding = b1, submittedAt = clock.now)).outcome == MatchingOutcome.MATCH)
    check(matcher.match(MatchingActor.SVC_PID, b2, request(binding = b2, submittedAt = clock.now)).outcome == MatchingOutcome.MATCH)
    check(matcher.retainedReplayMarkers() == 2)
    refusal(MatchingRefusalReason.SOURCE_UNAVAILABLE) {
        matcher.match(MatchingActor.SVC_PID, b3, request(binding = b3, submittedAt = clock.now))
    }
    clock.now = start.plusSeconds(MATCH_REPLAY_TTL_SECONDS)
    check(matcher.match(MatchingActor.SVC_PID, b3, request(binding = b3, submittedAt = clock.now)).outcome == MatchingOutcome.MATCH)
    check(matcher.retainedReplayMarkers() == 1)
}

private fun bulgarianPrecomposedIGraveShortIAndLengthBound() {
    // Precomposed Bulgarian ѝ (U+045D) and Ѝ (U+040D) must decompose to и and transliterate to "i",
    // while й/Й (and decomposed и+U+0306 / И+U+0306) must map to "y".
    val iGraveSample = NormalizedAttributes(
        MatchingAttributes("Иван ѝ", "Българиѝ", attributes.birthDate, "Софиѝ"),
    )
    check(iGraveSample.givenNames == "ivan i") { "expected 'ivan i', got '${iGraveSample.givenNames}'" }
    check(iGraveSample.familyName == "balgarii") { "expected 'balgarii', got '${iGraveSample.familyName}'" }
    check(iGraveSample.birthPlace == "sofii") { "expected 'sofii', got '${iGraveSample.birthPlace}'" }

    val upperIGraveAndShortI = NormalizedAttributes(
        MatchingAttributes("Йордан И\u0306ордан", "Ѝванов", attributes.birthDate, "и\u0300зток"),
    )
    check(upperIGraveAndShortI.givenNames == "yordan yordan") {
        "expected 'yordan yordan', got '${upperIGraveAndShortI.givenNames}'"
    }
    check(upperIGraveAndShortI.familyName == "ivanov") {
        "expected 'ivanov', got '${upperIGraveAndShortI.familyName}'"
    }
    check(upperIGraveAndShortI.birthPlace == "iztok") {
        "expected 'iztok', got '${upperIGraveAndShortI.birthPlace}'"
    }

    // End-to-end match between precomposed ѝ and Latin "i".
    val matcher = matcher(source = MatchingFixtureSource { _, _ ->
        evidence(candidates = listOf(MatchingAttributes("Иван ѝ", "Йорданов", attributes.birthDate, "Софиѝ")))
    })
    val result = matcher.match(
        MatchingActor.SVC_PID,
        binding,
        request(attributes = MatchingAttributes("Ivan i", "Yordanov", attributes.birthDate, "Sofii")),
    )
    check(result.outcome == MatchingOutcome.MATCH) { "expected MATCH for ѝ/й transliteration, got ${result.outcome}" }

    // Oversized attribute exceeds MAX_ATTRIBUTE_LENGTH and fails before normalization.
    val oversized = MatchingAttributes("а".repeat(MAX_ATTRIBUTE_LENGTH + 1), "Ivanov", attributes.birthDate, "Sofiya")
    check(runCatching { NormalizedAttributes(oversized) }.exceptionOrNull() is IllegalArgumentException) {
        "expected IllegalArgumentException for oversized attribute"
    }
}

private class MutableClock(var now: Instant = start) : Clock() {
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = fixed(now, zone)
    override fun instant(): Instant = now
}

private val noSource = MatchingFixtureSource { _, _ -> throw AssertionError("unexpected source invocation") }

private fun matcher(clock: Clock = MutableClock(), source: MatchingFixtureSource) =
    SyntheticIdentityMatcher(MatchingOverlay.SYNTHETIC_FULL_V1, binding.runId, source, clock)

private fun request(
    binding: MatchingBinding = bg.openwallet.adapters.identitymatching.binding,
    purpose: MatchingPurpose = MatchingPurpose.PID_ISSUANCE,
    profile: MatchingProfile = MatchingProfile.FULL,
    countryPair: String = MATCHING_COUNTRY_PAIR,
    endpoint: URI = MATCHING_SOURCE_ENDPOINT,
    submittedAt: Instant = start,
    attributes: MatchingAttributes = bg.openwallet.adapters.identitymatching.attributes,
) = MatchingRequest(binding, purpose, profile, countryPair, endpoint, submittedAt, attributes)

private fun evidence(
    binding: MatchingBinding = bg.openwallet.adapters.identitymatching.binding,
    endpoint: URI = MATCHING_SOURCE_ENDPOINT,
    observedAt: Instant = start,
    candidates: List<MatchingAttributes> = listOf(attributes),
) = MatchingSourceEvidence(binding, MatchingProvenance(MATCHING_COUNTRY_PAIR, endpoint, observedAt), candidates)

private fun refusal(reason: MatchingRefusalReason, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull() as? MatchingRefusal
    check(failure?.reason == reason && failure.cause == null) { "expected ${reason.name}, got ${failure?.reason}" }
}
