package bg.openwallet.adapters.identitymatching

import java.net.URI
import java.security.MessageDigest
import java.text.Normalizer
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.util.HexFormat
import java.util.Locale
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

const val MATCHING_COUNTRY_PAIR = "ctr_032_country_pair_fixture"
val MATCHING_SOURCE_ENDPOINT: URI = URI.create("https://contracts.bg-open-wallet.test/ctr-032/source_provenance")
internal const val MATCH_INPUT_TTL_SECONDS = 15L * 60
internal const val MATCH_REPLAY_TTL_SECONDS = 24L * 60 * 60
internal const val DEFAULT_MAX_REPLAY_MARKERS = 4096
private val DEFAULT_SOURCE_TIMEOUT = Duration.ofSeconds(5)

class SyntheticIdentityMatcher internal constructor(
    val overlay: MatchingOverlay,
    private val activeRunId: String,
    private val source: MatchingFixtureSource,
    private val clock: Clock,
    private val sourceTimeout: Duration,
    private val maxReplayMarkers: Int = DEFAULT_MAX_REPLAY_MARKERS,
) {
    constructor(overlay: MatchingOverlay, activeRunId: String, source: MatchingFixtureSource, clock: Clock) :
        this(overlay, activeRunId, source, clock, DEFAULT_SOURCE_TIMEOUT, DEFAULT_MAX_REPLAY_MARKERS)

    init {
        require(!sourceTimeout.isNegative && !sourceTimeout.isZero)
        require(maxReplayMarkers > 0)
    }

    // Only digests of one-time references are retained, in memory, with no raw inputs or backups.
    private val replayMarkers = mutableMapOf<String, Instant>()

    fun match(actor: MatchingActor, expected: MatchingBinding, request: MatchingRequest): MatchingResult {
        if (overlay != MatchingOverlay.SYNTHETIC_FULL_V1) refuse(MatchingRefusalReason.UNSUPPORTED_IN_CURRENT_CONTEXT)
        if (actor != MatchingActor.SVC_PID) refuse(MatchingRefusalReason.WRONG_ACTOR)
        if (request.purpose != MatchingPurpose.PID_ISSUANCE) refuse(MatchingRefusalReason.WRONG_PURPOSE)
        if (request.profile != MatchingProfile.FULL) refuse(MatchingRefusalReason.WRONG_PROFILE)
        if (!expected.isValid() || expected.runId != activeRunId || request.binding != expected) {
            refuse(MatchingRefusalReason.MATCHING_TRANSACTION_BINDING_MISMATCH)
        }
        if (request.countryPair != MATCHING_COUNTRY_PAIR || request.sourceEndpoint != MATCHING_SOURCE_ENDPOINT) {
            refuse(MatchingRefusalReason.MATCHING_SOURCE_NOT_ALLOWLISTED)
        }

        val admittedAt = clock.instant()
        requireFreshRequest(request, admittedAt)
        val marker = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(
            "CTR-032 replay\u0000${expected.runId}\u0000${expected.transactionReference}".toByteArray(Charsets.US_ASCII),
        ))
        val markerExpiry = reserve(marker, admittedAt)

        val evidence = readEvidence(expected, Duration.between(admittedAt, request.rawInputDeletionDeadline))
        if (evidence.binding != expected) refuse(MatchingRefusalReason.MATCHING_TRANSACTION_BINDING_MISMATCH)
        if (evidence.provenance.endpoint != MATCHING_SOURCE_ENDPOINT || evidence.provenance.countryPair != MATCHING_COUNTRY_PAIR) {
            refuse(MatchingRefusalReason.MATCHING_SOURCE_NOT_ALLOWLISTED)
        }
        requireFreshEvidence(evidence.provenance, clock.instant())
        val outcome = compare(request.attributes, evidence.candidates)
        val decidedAt = clock.instant()
        requireFreshRequest(request, decidedAt)
        requireFreshEvidence(evidence.provenance, decidedAt)
        val validUntil = minOf(request.rawInputDeletionDeadline, evidence.provenance.observedAt.plusSeconds(MATCH_INPUT_TTL_SECONDS))
        return MatchingResult(expected, request.profile, outcome, evidence.provenance, decidedAt, validUntil, marker, markerExpiry)
    }

    private fun readEvidence(binding: MatchingBinding, remaining: Duration): MatchingSourceEvidence {
        // The source task receives only the reference, so a stalled source cannot retain the submitted attributes.
        val lookup = FutureTask { source.read(MATCHING_SOURCE_ENDPOINT, binding) }
        val inputExpiresFirst = remaining <= sourceTimeout
        val timeout = minOf(remaining, sourceTimeout)
        Thread.startVirtualThread(lookup)
        return try {
            lookup.get(timeout.toNanos(), TimeUnit.NANOSECONDS)
        } catch (_: TimeoutException) {
            refuse(if (inputExpiresFirst) MatchingRefusalReason.STALE_REQUEST else MatchingRefusalReason.SOURCE_UNAVAILABLE)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            refuse(MatchingRefusalReason.SOURCE_UNAVAILABLE)
        } catch (_: ExecutionException) {
            refuse(MatchingRefusalReason.SOURCE_UNAVAILABLE)
        } finally {
            lookup.cancel(true)
        }
    }

    private fun reserve(marker: String, now: Instant): Instant {
        val markers = replayMarkers
        return synchronized(markers) {
            expireMarkers(now)
            if (markers[marker]?.isAfter(now) == true) refuse(MatchingRefusalReason.MATCHING_REPLAY_MARKER_CONFLICT)
            if (markers.size >= maxReplayMarkers) refuse(MatchingRefusalReason.SOURCE_UNAVAILABLE)
            val expiresAt = now.plusSeconds(MATCH_REPLAY_TTL_SECONDS)
            markers[marker] = expiresAt
            expiresAt
        }
    }

    internal fun retainedReplayMarkers(): Int = synchronized(replayMarkers) {
        expireMarkers(clock.instant())
        replayMarkers.size
    }

    private fun expireMarkers(now: Instant) {
        replayMarkers.values.removeIf { it <= now }
    }
}

private fun requireFreshRequest(request: MatchingRequest, now: Instant) {
    if (request.submittedAt > now || request.submittedAt <= now.minusSeconds(MATCH_INPUT_TTL_SECONDS)) {
        refuse(MatchingRefusalReason.STALE_REQUEST)
    }
}

private fun requireFreshEvidence(provenance: MatchingProvenance, now: Instant) {
    if (provenance.observedAt > now || provenance.observedAt <= now.minusSeconds(MATCH_INPUT_TTL_SECONDS)) {
        refuse(MatchingRefusalReason.STALE_PROVENANCE)
    }
}

private fun refuse(reason: MatchingRefusalReason): Nothing = throw MatchingRefusal(reason)

private fun compare(attributes: MatchingAttributes, candidates: List<MatchingAttributes>): MatchingOutcome {
    val subject = NormalizedAttributes(attributes)
    if (!subject.complete) return MatchingOutcome.INSUFFICIENT
    var exact = 0
    var possibleIncomplete = false
    for (original in candidates) {
        val candidate = NormalizedAttributes(original)
        if (!candidate.compatibleWith(subject)) continue
        if (!candidate.complete) {
            possibleIncomplete = true
        } else if (++exact > 1) {
            return MatchingOutcome.AMBIGUOUS
        }
    }
    return when {
        possibleIncomplete -> MatchingOutcome.INSUFFICIENT
        exact == 1 -> MatchingOutcome.MATCH
        else -> MatchingOutcome.NO_MATCH
    }
}

internal class NormalizedAttributes(val original: MatchingAttributes) {
    val givenNames = normalize(original.givenNames)
    val familyName = normalize(original.familyName)
    val birthDate: LocalDate? = original.birthDate
    val birthPlace = normalize(original.birthPlace)
    val complete: Boolean get() = givenNames != null && familyName != null && birthDate != null && birthPlace != null

    fun compatibleWith(subject: NormalizedAttributes): Boolean =
        (givenNames == null || givenNames == subject.givenNames) &&
            (familyName == null || familyName == subject.familyName) &&
            (birthDate == null || birthDate == subject.birthDate) &&
            (birthPlace == null || birthPlace == subject.birthPlace)
}

internal const val MAX_ATTRIBUTE_LENGTH = 512

private val cyrillicToLatin = "абвгдежзийклмнопрстуфхцчшщъьюя"
    .asIterable().zip("a b v g d e zh z i y k l m n o p r s t u f h ts ch sh sht a y yu ya".split(' ')).toMap()
private val combiningMarks = Regex("\\p{M}+")
private val whitespace = Regex("[\\p{Z}\\s]+")

private fun normalize(value: String?): String? = value?.let {
    require(it.length <= MAX_ATTRIBUTE_LENGTH) { "matching attribute exceeds maximum length of $MAX_ATTRIBUTE_LENGTH" }
    val composed = Normalizer.normalize(it.lowercase(Locale.ROOT), Normalizer.Form.NFC)
    val preservedShortI = composed.replace("й", "y").replace("и\u0306", "y")
    val stripped = Normalizer.normalize(preservedShortI, Normalizer.Form.NFD).replace(combiningMarks, "")
    val transliterated = buildString(stripped.length) {
        for (character in stripped) append(cyrillicToLatin[character] ?: character)
    }
    transliterated.replace(whitespace, " ").trim().takeIf(String::isNotEmpty)
}
