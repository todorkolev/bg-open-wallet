package bg.openwallet.infra.keys

import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import java.util.Base64

internal enum class TemporalPhase {
    EMPTY, PREPARED, BOUND, SIGNING, SIGNED, RETIRING, VERIFIED,
    NEXT_STAGING, NEXT, CUTOVER_PENDING, CUTOVER, FINAL_PENDING, SEALED, ABORTED;

    /** A verified horizon: private use and anchored time are possible (subject to the phase gates). */
    val isVerified: Boolean get() = this in VERIFIED_PHASES

    /** The one final operation is reserved (FINAL_PENDING) or committed (SEALED). */
    val isFinal: Boolean get() = this == FINAL_PENDING || this == SEALED

    /** The trust successor signs: the committed cutover and the final phases that follow it. */
    val isPostCutover: Boolean get() = this == CUTOVER || isFinal

    /** The trust successor key object exists on the token: NEXT and every committed phase after it. */
    val hasStagedSuccessor: Boolean get() = this == NEXT || isPostCutover

    private companion object {
        val VERIFIED_PHASES = setOf(VERIFIED, NEXT, CUTOVER, FINAL_PENDING, SEALED)
    }
}

/** The trust projection signer is replaced exactly once, at run start plus 24 hours (the cutover second). */
private val TRUST_ROTATION_AFTER: Duration = Duration.ofHours(24)

private fun RunHorizon.trustCutoverAt(): Instant = runStart.plus(TRUST_ROTATION_AFTER)

/** The largest accepted distance between a freshly delivered anchor's signed `issued_at` and the platform clock. */
private val ANCHOR_MAX_SKEW: Duration = Duration.ofMinutes(5)

internal data class RetainedReference(
    val maxExpiry: Instant?,
    val indefiniteRelease: Boolean,
    val artefactDigests: Set<String>,
)

/** An op 29 issuance: burned with its subject SPKI digest and serial before the token signs, its DER digest after. */
internal data class IssuedCertificate(val spkiSha256: String, val serial: String, val derSha256: String?)

/**
 * Pre-run time only: the platform kernel UTC clock, advanced between reads by the
 * monotonic clock, refusing a wall step of more than one second. It gates the
 * window before any signed anchor can exist (prospective preparation, the exact
 * bootstrap second, retirement, NEXT staging); after the horizon is verified the
 * only time authority is a signed trusted-time anchor plus the monotonic delta.
 */
internal class MonotonicTrustedClock(
    private val wall: () -> Instant = Instant::now,
    private val monotonicNanos: () -> Long = System::nanoTime,
) {
    private val seedWall = wall()
    private val seedNanos = monotonicNanos()

    @Synchronized fun now(): Instant {
        val projected = seedWall.plusNanos(monotonicNanos() - seedNanos)
        if (Duration.between(projected, wall()).abs() > Duration.ofSeconds(1)) {
            throw KeyBrokerRefusalException(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        }
        return projected
    }
}

/**
 * A boot-scoped kernel elapsed-time reading for retention only. /proc/uptime includes suspension,
 * is independent of UTC wall-clock changes, and has centisecond precision.
 */
internal fun readRetentionClock(): Pair<String, Long>? = runCatching {
    val bootId = Files.readString(Path.of("/proc/sys/kernel/random/boot_id")).trim()
    require(java.util.UUID.fromString(bootId).toString() == bootId)
    val nanos = Files.readString(Path.of("/proc/uptime")).substringBefore(' ').toBigDecimal()
        .movePointRight(9).longValueExact()
    require(nanos >= 0)
    bootId to nanos
}.getOrNull()

/**
 * One token-volume run-state record. An uncertain interrupted transition is
 * deliberately terminal for this run; it can never resume private use by
 * guessing whether an external signature or token deletion happened.
 */
internal class TemporalRunState(
    private val directory: Path,
    private val runId: String,
    private val domain: String,
    preRunClock: () -> Instant,
    private val monotonicNanos: () -> Long = System::nanoTime,
    private val retentionClock: () -> Pair<String, Long>? = ::readRetentionClock,
    private val maxStateBytes: Int = MAX_TEMPORAL_STATE_BYTES,
) {
    private val source = preRunClock

    /** A signed anchor seeded into this process: signed UTC at acceptance plus the monotonic delta since. */
    private class LiveAnchor(val utcAtAccept: Instant, val expiresAt: Instant, val monotonicAtAccept: Long) {
        /** The anchored reading at [nanos], or null when the monotonic clock ran backwards. */
        fun at(nanos: Long): Instant? = (nanos - monotonicAtAccept).takeIf { it >= 0 }?.let(utcAtAccept::plusNanos)
    }

    // The signed anchor and the monotonic reading taken at acceptance are process
    // memory only: a restart has no time until a strictly newer anchor arrives.
    private var anchor: LiveAnchor? = null
    private var lastObserved: Instant? = null
    private val file = directory.resolve("run-state.json")
    private val hex = Regex("[0-9a-f]{64}")
    private var state = load()
    private var closed = false

    @Synchronized fun close() {
        closed = true
    }

    private fun requireOpen() {
        if (closed) denied(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
    }

    // Run timestamps are canonical UTC seconds. A real system clock normally
    // has a subsecond component; compare its signed second, not Instant equality.
    // An exact-second boundary (run start, cutover) holds only while BOTH the unexpired
    // anchored clock and the platform clock read that second.
    private fun atSecond(expected: Instant): Boolean =
        trustedNow().epochSecond == expected.epochSecond && source().epochSecond == expected.epochSecond
    private fun preRunAtSecond(expected: Instant): Boolean = preRunNow().epochSecond == expected.epochSecond

    /** Pre-run windows (bootstrap, retirement, NEXT staging) close at run start on the pre-run clock. */
    private fun beforeRunStart(): Boolean = preRunNow() < binding().horizon.runStart

    // Time is never a request field. A reading below the durable high-water
    // mark of an accepted transition is a rollback and refuses without change.
    private fun preRunNow(): Instant {
        requireOpen()
        return source().also {
            // Before the first signed anchor, refuse rollback below a durable observation.
            val highWater = state.timeHighWater
            if (state.timeSequence == null && highWater != null && it < highWater) {
                denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
            }
            lastObserved = it
        }
    }

    // After the horizon is verified the only time is the signed anchor plus the
    // monotonic delta since it was accepted (SIGNED_UTC_PLUS_MONOTONIC_DELTA).
    private fun anchoredNow(): Pair<LiveAnchor, Instant> {
        requireOpen()
        val current = anchor ?: denied(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME)
        return current to (current.at(monotonicNanos()) ?: denied(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME))
    }

    /** Ordinary trusted time: the anchored reading while its anchor is still valid. */
    private fun trustedNow(): Instant {
        val (current, now) = anchoredNow()
        if (now >= current.expiresAt) denied(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME)
        lastObserved = now
        return now
    }

    // A reference check is a validity test of signed input, never private-use authority:
    // before the first anchor the pre-run clock serves it, and never at or after run start.
    private fun referenceNow(): Instant {
        if (anchor != null) return trustedNow()
        return preRunNow().also {
            if (it >= binding().horizon.runStart) denied(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME)
        }
    }

    internal data class Snapshot(
        val phase: TemporalPhase = TemporalPhase.EMPTY,
        val prospective: RunHorizon? = null,
        val prospectiveLockSha256: String? = null,
        val binding: BootstrapBinding? = null,
        val bootstrapJws: String? = null,
        val references: Map<String, RetainedReference> = emptyMap(),
        val nextVersionId: String? = null,
        val nextSpkiBase64: String? = null,
        val initialProjectionDigest: String? = null,
        val cutoverAt: Instant? = null,
        val finalUsed: Map<String, String> = emptyMap(),
        val finalSetDigest: String? = null,
        val timeHighWater: Instant? = null,
        val timeSequence: Long? = null,
        val timeDigest: String? = null,
        val timeIssuedAt: Instant? = null,
        val genesis: Map<String, String> = emptyMap(),
        val certificates: Map<String, IssuedCertificate> = emptyMap(),
        val projection: SignedProjection? = null,
        val trustDestructionAuthorized: Boolean = false,
        val finalAnchorReceipt: Pair<String, Long>? = null,
        val confirmedPidSnapshot: SignedPidSnapshot? = null,
        val nextPrepublicationDigest: String? = null,
        val pendingPidSnapshot: SignedPidSnapshot? = null,
    )

    internal data class SignedPidSnapshot(
        val sequence: Long, val digest: String, val issuedAt: Instant, val inputDigest: String, val signature: String,
    )

    internal data class SignedProjection(
        val head: ProjectionChainHead, val inputDigest: String, val signatureBase64: String,
    )

    @Synchronized fun phase(): TemporalPhase = state.phase
    @Synchronized fun prospective(): RunHorizon = state.prospective
        ?: denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
    @Synchronized fun binding(): BootstrapBinding = state.binding
        ?: denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
    @Synchronized fun acceptedBootstrapJws(): String = state.bootstrapJws
        ?: denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
    @Synchronized fun nextVersionId(): String? = state.nextVersionId
    @Synchronized fun nextPublicSpki(): ByteArray = state.nextSpkiBase64?.let { Base64.getDecoder().decode(it) }
        ?: denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
    @Synchronized fun retained(keyVersionId: String): RetainedReference? = state.references[keyVersionId]

    @Synchronized fun prepareProspective(horizon: RunHorizon, lockSha256: String) {
        if (state.phase != TemporalPhase.EMPTY) denied(KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        horizon.validate()
        if (horizon.runId != runId || preRunNow() > horizon.generatedAt || !lockSha256.matches(hex)) {
            denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
        }
        persist(state.copy(phase = TemporalPhase.PREPARED, prospective = horizon,
            prospectiveLockSha256 = lockSha256))
    }

    @Synchronized fun bindBootstrapInputs(binding: BootstrapBinding) {
        if (state.phase != TemporalPhase.PREPARED || binding.horizon != state.prospective ||
            binding.lockSha256 != state.prospectiveLockSha256 ||
            !binding.trustRootRowsSha256.matches(hex) ||
            binding.signerSpki.isEmpty() || preRunNow() > binding.horizon.generatedAt) {
            denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
        }
        // Where this broker's own run key signed a sequence-zero object through op 26, the bootstrap may bind
        // only that digest, never a burned one. An artefact this broker never signed is not compared: no
        // anchor can then exist for it, so the run stays without authenticated time (a dead run, not a bypass).
        if (state.genesis.any { (artefact, digest) ->
                digest == PENDING_GENESIS || binding.sequenceZeroDigests[artefact] != digest }) {
            denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
        }
        persist(state.copy(phase = TemporalPhase.BOUND,
            binding = binding.copy(signerSpki = binding.signerSpki.clone())))
    }

    /** Burns the one-use genesis signature before the token signs; a crash keeps it burned. */
    @Synchronized fun beginGenesis(artefact: String) {
        val horizon = state.prospective
        if (state.phase != TemporalPhase.PREPARED || horizon == null || state.genesis.containsKey(artefact)) {
            denied(KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        }
        if (preRunNow() > horizon.generatedAt) denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        persist(state.copy(genesis = state.genesis + (artefact to PENDING_GENESIS)))
    }

    @Synchronized fun commitGenesis(artefact: String, compact: String) {
        if (state.phase != TemporalPhase.PREPARED || state.genesis[artefact] != PENDING_GENESIS) {
            denied(KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        }
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest(compact.toByteArray(Charsets.US_ASCII)).joinToString("") { "%02x".format(it.toInt() and 0xff) }
        persist(state.copy(genesis = state.genesis + (artefact to digest)))
    }

    /**
     * Burns one plan subject before the token signs its certificate (the genesis pattern): only in PREPARED, never after
     * generated_at, once per subject, and never a subject SPKI or serial this broker already certified.
     */
    @Synchronized fun beginCertificate(subject: String, spkiSha256: String, serial: String) {
        val horizon = state.prospective
        if (state.phase != TemporalPhase.PREPARED || horizon == null || state.certificates.containsKey(subject)) {
            denied(KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        }
        if (preRunNow() > horizon.generatedAt) denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        if (state.certificates.values.any { it.spkiSha256 == spkiSha256 || it.serial == serial }) {
            denied(KeyBrokerRefusalReason.WRONG_OPERATION)
        }
        persist(state.copy(certificates = state.certificates + (subject to IssuedCertificate(spkiSha256, serial, null))))
    }

    @Synchronized fun commitCertificate(subject: String, derSha256: String) {
        val burned = state.certificates[subject]
        if (state.phase != TemporalPhase.PREPARED || burned == null || burned.derSha256 != null) {
            denied(KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        }
        persist(state.copy(certificates = state.certificates + (subject to burned.copy(derSha256 = derSha256))))
    }

    @Synchronized fun beginBootstrapSigning() {
        val horizon = binding().horizon
        if (domain != "trust-bootstrap" || state.phase != TemporalPhase.BOUND ||
            !preRunAtSecond(horizon.generatedAt) || !beforeRunStart()) {
            denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        }
        // Burn the one-use authorization before token signing. A crash requires a new run.
        persist(state.copy(phase = TemporalPhase.SIGNING))
    }

    @Synchronized fun requireBootstrapSigningSecond() {
        val horizon = binding().horizon
        if (domain != "trust-bootstrap" || state.phase != TemporalPhase.SIGNING ||
            !preRunAtSecond(horizon.generatedAt) || !beforeRunStart()) {
            denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        }
    }

    @Synchronized fun commitBootstrapJws(compact: String) {
        if (state.phase != TemporalPhase.SIGNING) denied(KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        try { RunBootstrapJws.verify(compact, binding()) }
        catch (failure: Exception) { denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON, failure) }
        persist(state.copy(phase = TemporalPhase.SIGNED, bootstrapJws = compact))
    }

    @Synchronized fun beginBootstrapRetirement(compact: String) {
        if (domain != "trust-bootstrap" || state.phase != TemporalPhase.SIGNED ||
            state.bootstrapJws != compact) {
            denied(KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        }
        if (preRunNow().epochSecond <= binding().horizon.generatedAt.epochSecond || !beforeRunStart()) {
            denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        }
        persist(state.copy(phase = TemporalPhase.RETIRING))
    }

    @Synchronized fun requireBootstrapRetirementWindow() {
        if (domain != "trust-bootstrap" || state.phase != TemporalPhase.RETIRING ||
            preRunNow().epochSecond <= binding().horizon.generatedAt.epochSecond || !beforeRunStart()) {
            denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        }
    }

    @Synchronized fun finishBootstrapRetirement() {
        if (state.phase != TemporalPhase.RETIRING ||
            preRunNow().epochSecond <= binding().horizon.generatedAt.epochSecond ||
            !beforeRunStart()) denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        persist(state.copy(phase = TemporalPhase.VERIFIED))
    }

    @Synchronized fun acceptSignedBootstrap(compact: String) {
        if (domain == "trust-bootstrap" || state.phase != TemporalPhase.BOUND ||
            !beforeRunStart()) denied(KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        try { requireIssuedCertificates(RunBootstrapJws.verify(compact, binding())) }
        catch (failure: Exception) { denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON, failure) }
        persist(state.copy(phase = TemporalPhase.VERIFIED, bootstrapJws = compact))
    }

    /**
     * Op 17 of a broker that issued certificates: every one it signed (cross-domain leaves included) has exactly one
     * key_history row, and every root one trust_roots row, with its DER and SPKI digests and valid_from/valid_until
     * equal to the certificate's notBefore/notAfter. A burned but unsigned subject fails the run closed.
     */
    private fun requireIssuedCertificates(payload: ByteArray) {
        if (state.certificates.isEmpty()) return
        val horizon = binding().horizon
        val body = StrictJson.parse(payload).objectValue()
        fun rows(name: String) = body.members.getValue(name).arrayValue().values.map(JsonValue::objectValue)
        val roots = rows("trust_roots")
        val history = rows("key_history")
        for ((subject, issued) in state.certificates) {
            val row = requireNotNull(RunCertificatePlan.row(subject))
            val window = listOf(horizon.runStart.toString(), row.notAfter(horizon).toString())
            val der = requireNotNull(issued.derSha256) { "burned certificate was never committed" }
            val keyRow = history.single { it.text("logical_key_id") == subject }
            require(listOf(keyRow.text("certificate_der_sha256"), keyRow.text("spki_sha256"), keyRow.text("valid_from"),
                keyRow.text("valid_until")) == listOf(der, issued.spkiSha256) + window)
            if (row.root) {
                val rootRow = roots.single { it.text("root_logical_key_id") == subject }
                require(listOf(rootRow.text("root_der_sha256"), rootRow.text("root_spki_sha256"),
                    rootRow.text("valid_from"), rootRow.text("valid_until")) == listOf(der, issued.spkiSha256) + window)
            }
        }
    }

    /**
     * Seeds trusted time from a contiguous run of signed chain links (SIGNED_UTC_PLUS_MONOTONIC_DELTA).
     * Intermediate links are verified with their time predicates deferred (chain, digest, monotonic
     * issued_at, exact validity and the key row's signing interval); only the last link must be
     * unexpired and within the profile skew of the pre-run clock, and the run never accepts one before run start.
     * The head and the seed advance together or not at all.
     */
    @Synchronized fun acceptTimeChain(links: List<String>) {
        requireVerifiedRun()
        // Freeze the live signing clock and, for trusted-time, its reserved predecessor.
        val sealedTrust = domain == "trust" && state.phase == TemporalPhase.SEALED
        if (domain == "trust-bootstrap" || state.phase == TemporalPhase.SEALED && !sealedTrust ||
            (state.phase == TemporalPhase.FINAL_PENDING && (domain == "trusted-time" || anchor != null)) || links.isEmpty() ||
            links.size > MAX_CHAIN_LINKS || links.sumOf { it.length } > MAX_CHAIN_BYTES) {
            denied(KeyBrokerRefusalReason.WRONG_OPERATION)
        }
        val horizon = binding().horizon
        if (sealedTrust && state.timeIssuedAt == horizon.expiresAt) {
            if (anchor != null || links.size != 1 ||
                RunCertificatePlan.sha256(links.single().toByteArray(Charsets.US_ASCII)) != state.timeDigest) {
                denied(KeyBrokerRefusalReason.WRONG_OPERATION)
            }
            seedTime(VerifiedTimeAnchor(requireNotNull(state.timeSequence), horizon.expiresAt,
                horizon.expiresAt.plus(ChainWindow.finalHeadValidity), requireNotNull(state.timeDigest)))
            return
        }
        val bootstrap = try {
            StrictJson.parse(RunBootstrapJws.verify(acceptedBootstrapJws(), binding())).objectValue()
        } catch (failure: Exception) { denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON, failure) }
        // Restart recovery for the trusted-time producer itself: after restarting with no live seed,
        // accept the already-verified current anchor to re-seed monotonic time (still-fresh for ordinary
        // operation, or at the exact teardown second after >24h early shutdown to authorize final signing).
        if (domain == "trusted-time" && anchor == null && links.size == 1 &&
            state.timeSequence != null && state.timeDigest != null && state.timeIssuedAt != null &&
            RunCertificatePlan.sha256(links.single().toByteArray(Charsets.US_ASCII)) == state.timeDigest) {
            val head = try {
                TimeAnchorJws.verify(links.single(), bootstrap, binding(), state.timeSequence,
                    state.timeDigest, state.timeIssuedAt, allowCurrentReseed = true)
            } catch (failure: Exception) { denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON, failure) }
            reseedTrustedTime(head)
            return
        }
        var sequence = state.timeSequence
        var digest = state.timeDigest
        var issued = state.timeIssuedAt
        var last: VerifiedTimeAnchor? = null
        // The bootstrap is verified once for the whole chain, not once per link.
        for (link in links) {
            last = try {
                TimeAnchorJws.verify(link, bootstrap, binding(), sequence, digest, issued)
            } catch (failure: Exception) { denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON, failure) }
            sequence = last.sequence; digest = last.digest; issued = last.issuedAt
        }
        val head = last ?: denied(KeyBrokerRefusalReason.WRONG_OPERATION)
        if (sealedTrust && head.issuedAt != horizon.expiresAt) denied(KeyBrokerRefusalReason.WRONG_OPERATION)
        seedTime(head)
    }

    private fun reseedTrustedTime(head: VerifiedTimeAnchor) {
        val horizon = binding().horizon
        val wall = preRunNow()
        if (wall < horizon.runStart || wall < head.issuedAt ||
            state.timeHighWater?.let { wall < it } == true ||
            wall.epochSecond > horizon.expiresAt.epochSecond) {
            denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        }
        // Installing an expired head strictly before teardown (or at teardown) keeps trustedNow()
        // refusing UNAUTHENTICATED_TIME (so refresh proofs and non-recovery uses remain blocked),
        // while permitting one bounded recovery successor anchor before teardown (or final anchor at teardown).
        installAnchor(head, wall, holdHighWater = true)
    }

    /**
     * Seeds the live anchor. A delayed anchor (up to the profile skew) never pulls effective time behind the
     * platform clock; with [holdHighWater] (the final head, a reseed) it also never re-opens a second behind the
     * durable high-water mark of an accepted transition.
     */
    private fun installAnchor(head: VerifiedTimeAnchor, wall: Instant, holdHighWater: Boolean) {
        val effectiveTime = maxOf(head.issuedAt, wall, state.timeHighWater?.takeIf { holdHighWater } ?: head.issuedAt)
        anchor = LiveAnchor(effectiveTime, head.expiresAt, monotonicNanos())
        lastObserved = effectiveTime
    }

    private fun seedTime(head: VerifiedTimeAnchor) {
        val wall = preRunNow()
        val horizon = binding().horizon
        if (wall < horizon.runStart) denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        val delayedProducerDelivery = domain == "trusted-time" &&
            state.timeSequence != null &&
            head.issuedAt <= wall &&
            wall.epochSecond <= horizon.expiresAt.epochSecond &&
            state.timeHighWater?.let { wall < it } != true
        if (!delayedProducerDelivery) {
            // Head freshness: an expired head, including the final head, never seeds consumer time.
            if (head.expiresAt <= wall) denied(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME)
            if (Duration.between(wall, head.issuedAt).abs() > ANCHOR_MAX_SKEW) {
                denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
            }
        }
        val receipt = if (domain == "trust" && head.issuedAt == horizon.expiresAt) {
            state.finalAnchorReceipt ?: retentionClock()
        } else null
        persist(state.copy(timeSequence = head.sequence, timeDigest = head.digest, timeIssuedAt = head.issuedAt,
            finalAnchorReceipt = receipt))
        installAnchor(head, wall, holdHighWater = delayedProducerDelivery || head.issuedAt == horizon.expiresAt)
    }

    @Synchronized fun acceptTimeAnchor(compact: String) = acceptTimeChain(listOf(compact))

    @Synchronized fun requireVerifiedRun() {
        requireOpen()
        if (!state.phase.isVerified) denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
        val compact = acceptedBootstrapJws()
        try { RunBootstrapJws.verify(compact, binding()) }
        catch (failure: Exception) { denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON, failure) }
    }

    /**
     * The ordinary private-use window of every run key, the six temporal signers included: a verified, unsealed,
     * non-final phase, and trusted time inside `[run_start, expires_at)`. A delayed anchor can lag the platform
     * clock, so every upper boundary (teardown, the trust cutover second, the pre-start trust window) is tested
     * against the later of both readings: a lagging anchor never re-opens a window the platform clock has closed.
     */
    @Synchronized fun requireOrdinaryPrivateUse(keyId: String) {
        requireVerifiedRun()
        if (keyId == "synthetic-run-bootstrap-signer" || state.phase.isFinal || state.phase == TemporalPhase.CUTOVER_PENDING) {
            denied(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
        }
        val now = trustedNow()
        val upperNow = maxOf(now, source())
        val horizon = binding().horizon
        if (now < horizon.runStart || upperNow >= horizon.expiresAt) denied(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
        if (domain != "trust") return
        when (state.phase) {
            TemporalPhase.NEXT -> if (upperNow >= horizon.trustCutoverAt()) denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
            TemporalPhase.VERIFIED -> if (upperNow >= horizon.runStart) denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
            else -> Unit
        }
    }

    @Synchronized fun retainReference(
        keyVersionId: String, artefactDigest: String, expiresAt: Instant?, release: Boolean,
    ) {
        requireVerifiedRun()
        if (!artefactDigest.matches(hex) || !keyVersionId.matches(Regex("[A-Za-z0-9_.-]{1,220}")) ||
            (release && expiresAt != null) || (!release && (expiresAt == null || expiresAt <= referenceNow())) ||
            state.phase == TemporalPhase.SEALED) {
            denied(KeyBrokerRefusalReason.INVALID_REFERENCE)
        }
        val old = state.references[keyVersionId]
        if (old?.artefactDigests?.contains(artefactDigest) == true) denied(KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        val next = RetainedReference(
            maxOfNotNull(old?.maxExpiry, expiresAt),
            release || old?.indefiniteRelease == true,
            old?.artefactDigests.orEmpty() + artefactDigest,
        )
        val candidate = state.copy(references = state.references + (keyVersionId to next))
        val headroom = minOf(REFERENCE_HEADROOM_BYTES, maxStateBytes / 4)
        val projected = encode(candidate.copy(timeHighWater = maxOfNotNull(candidate.timeHighWater, lastObserved)))
        if (projected.size > maxStateBytes - headroom) {
            denied(KeyBrokerRefusalReason.INVALID_REFERENCE)
        }
        persist(candidate)
    }

    @Synchronized fun requireReferenceExpired(keyVersionId: String) {
        requireVerifiedRun()
        val entry = state.references[keyVersionId] ?: denied(KeyBrokerRefusalReason.UNPROVEN_VERIFICATION_HORIZON)
        if (entry.indefiniteRelease || entry.maxExpiry == null || referenceNow() < entry.maxExpiry) {
            denied(KeyBrokerRefusalReason.REFERENCE_HORIZON_ACTIVE)
        }
    }

    @Synchronized fun beginNextStaging() {
        requireVerifiedRun()
        if (domain != "trust" || state.phase != TemporalPhase.VERIFIED ||
            !beforeRunStart()) denied(KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        persist(state.copy(phase = TemporalPhase.NEXT_STAGING))
    }

    @Synchronized fun finishNextStaging(versionId: String, publicSpki: ByteArray) {
        if (state.phase != TemporalPhase.NEXT_STAGING || versionId != spkiVersionId("trust-projection-signer", publicSpki) ||
            publicSpki.isEmpty() || versionId == RunBootstrapJws.initialTrustVersionId(acceptedBootstrapJws(), binding())) {
            denied(KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        }
        if (!beforeRunStart()) denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        persist(state.copy(phase = TemporalPhase.NEXT, nextVersionId = versionId,
            nextSpkiBase64 = Base64.getEncoder().encodeToString(publicSpki)))
    }

    @Synchronized fun recordInitialProjection(digest: String, nextFingerprint: String) {
        requireVerifiedRun()
        if (domain != "trust" || state.phase != TemporalPhase.NEXT ||
            !atSecond(binding().horizon.runStart) || !digest.matches(hex) || !nextFingerprint.matches(hex) ||
            state.initialProjectionDigest != null) denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        state.projection?.let { recorded ->
            if (recorded.head.sequence != 0L || recorded.head.digest != digest ||
                state.nextPrepublicationDigest != nextFingerprint) {
                denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
            }
        }
        persist(state.copy(initialProjectionDigest = digest, nextPrepublicationDigest = nextFingerprint))
    }

    @Synchronized fun beginCutover(expectedVersionId: String) {
        requireVerifiedRun()
        val boundary = binding().horizon.trustCutoverAt()
        if (domain != "trust" || state.phase != TemporalPhase.NEXT ||
            state.nextVersionId != expectedVersionId || !atSecond(boundary) ||
            state.initialProjectionDigest == null || state.nextPrepublicationDigest == null ||
            boundary >= binding().horizon.expiresAt) denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        persist(state.copy(phase = TemporalPhase.CUTOVER_PENDING, cutoverAt = boundary))
    }

    @Synchronized fun requireCutoverSecond() {
        val boundary = binding().horizon.trustCutoverAt()
        if (domain != "trust" || state.phase != TemporalPhase.CUTOVER_PENDING || !atSecond(boundary)) {
            denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        }
    }

    @Synchronized fun finishCutover() {
        val boundary = binding().horizon.trustCutoverAt()
        if (state.phase != TemporalPhase.CUTOVER_PENDING || !atSecond(boundary)) {
            denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        }
        persist(state.copy(phase = TemporalPhase.CUTOVER))
    }

    private fun projectionHead(): ProjectionChainHead? = state.projection?.head
        ?: state.initialProjectionDigest?.let { ProjectionChainHead(0, it, binding().horizon.runStart) }

    internal data class ReplayedProjection(val keyVersionId: String, val spki: ByteArray, val signature: ByteArray)

    @Synchronized fun replayTrustProjection(input: ByteArray): ReplayedProjection? {
        requireOpen()
        if (state.phase !in setOf(TemporalPhase.NEXT, TemporalPhase.CUTOVER)) return null
        val signed = state.projection?.takeIf { it.inputDigest == RunCertificatePlan.sha256(input) } ?: return null
        val cutover = state.cutoverAt
        fun inReplaySecond(expected: Instant): Boolean =
            source().epochSecond == expected.epochSecond &&
                (anchor == null || trustedNow().epochSecond == expected.epochSecond)
        if (signed.head.sequence == 0L && !inReplaySecond(binding().horizon.runStart)) {
            denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        }
        if (cutover != null && signed.head.issuedAt == cutover && !inReplaySecond(cutover)) {
            denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        }
        val signature = Base64.getDecoder().decode(signed.signatureBase64)
        if (cutover != null && signed.head.issuedAt >= cutover) {
            return ReplayedProjection(requireNotNull(state.nextVersionId), nextPublicSpki(), signature)
        }
        val version = initialTrustVersion()
        val key = bootstrapKeyHistory().single { it.text("key_version_id") == version }
        val spki = ReferenceProof.fromJwk(key.members.getValue("public_jwk").objectValue(), "ES256").encoded
        return ReplayedProjection(version, spki, signature)
    }

    /** The payload of the accepted (already verified and persisted) run bootstrap JWS. */
    private fun acceptedBootstrapPayload(): JsonObject = canonicalJwsSegment(acceptedBootstrapJws().split('.')[1])

    private fun bootstrapKeyHistory(): List<JsonObject> =
        acceptedBootstrapPayload().members.getValue("key_history").arrayValue().values.map(JsonValue::objectValue)

    private fun initialTrustVersion(): String =
        acceptedBootstrapPayload().text("initial_trust_projection_signer_key_version_id")

    private fun signedProjection(input: ByteArray, projection: ProjectionSuccessor, signature: ByteArray): SignedProjection {
        val head = ProjectionChainHead(projection.sequence, compactJwsDigest(input, signature),
            projection.issuedAt, projection.decisionDigest)
        return SignedProjection(head, RunCertificatePlan.sha256(input), Base64.getEncoder().encodeToString(signature))
    }

    @Synchronized fun signTrustProjection(
        input: ByteArray,
        keyVersion: String,
        currentSpki: ByteArray? = null,
        sign: () -> ByteArray,
    ): ByteArray {
        requireOrdinaryPrivateUse("trust-projection-signer")
        val cutover = state.cutoverAt
        val projection = try {
            TrustProjectionJws.requireSuccessorInput(input, keyVersion, binding().horizon, acceptedBootstrapJws(),
                projectionHead(), final = false, successorVersion = state.nextVersionId,
                predecessorVersion = cutover?.let { initialTrustVersion() }, prepublishedNext = state.nextPrepublicationDigest)
        } catch (failure: Exception) { denied(KeyBrokerRefusalReason.WRONG_OPERATION, failure) }
        if (projection == null) {
            val runStart = binding().horizon.runStart
            val nextVersion = state.nextVersionId ?: denied(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
            val resolvedCurrentSpki = currentSpki ?: run {
                val bootstrap = canonicalJwsSegment(acceptedBootstrapJws().split('.')[1])
                val keyRow = bootstrap.members.getValue("key_history").arrayValue().values.map(JsonValue::objectValue)
                    .single { it.text("key_version_id") == keyVersion }
                ReferenceProof.fromJwk(keyRow.members.getValue("public_jwk").objectValue(), "ES256").encoded
            }
            val initialInfo = try {
                TrustProjectionJws.validateInitialInput(input, binding(), acceptedBootstrapJws(),
                    keyVersion, resolvedCurrentSpki, nextVersion, nextPublicSpki())
            } catch (failure: Exception) { denied(KeyBrokerRefusalReason.WRONG_OPERATION, failure) }
            if (state.phase != TemporalPhase.NEXT || keyVersion != initialTrustVersion() || !atSecond(runStart))
                denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
            val signature = sign()
            if (!atSecond(runStart)) denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
            val head = ProjectionChainHead(0L, compactJwsDigest(input, signature), runStart, initialInfo.decisionDigest)
            persist(state.copy(
                projection = SignedProjection(head, RunCertificatePlan.sha256(input),
                    Base64.getEncoder().encodeToString(signature)),
                nextPrepublicationDigest = initialInfo.nextFingerprint,
            ))
            return signature
        }
        val issued = projection.issuedAt
        val now = trustedNow()
        val firstPostCutover = cutover != null && state.projection?.head?.issuedAt?.let { it >= cutover } != true
        if (issued > now || cutover == null && state.nextPrepublicationDigest == null ||
            cutover != null && (issued < cutover || firstPostCutover && issued != cutover)
        ) denied(KeyBrokerRefusalReason.WRONG_OPERATION)
        if (firstPostCutover && !atSecond(cutover)) denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        val signature = sign()
        if (firstPostCutover && !atSecond(cutover)) denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        persist(state.copy(projection = signedProjection(input, projection, signature)))
        return signature
    }

    @Synchronized fun validateOrdinaryTimeInput(input: ByteArray, version: String) {
        requireVerifiedRun()
        if (domain != "trusted-time" || state.phase.isFinal || state.phase == TemporalPhase.CUTOVER_PENDING) {
            denied(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
        }
        val horizon = binding().horizon
        if (!TimeAnchorJws.isTimeAnchorInput(input)) {
            requireOrdinaryPrivateUse("trusted-time-signer")
            TimeAnchorJws.requireOrdinaryInput(input, version, horizon, trustedNow(), state.timeSequence,
                state.timeDigest, state.timeIssuedAt)
            return
        }
        val (current, anchored) = anchoredNow()
        val wall = source()
        val upperNow = maxOf(anchored, wall)
        if (anchored < horizon.runStart || wall < horizon.runStart || upperNow >= horizon.expiresAt) {
            denied(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
        }
        if (anchored < current.expiresAt) {
            lastObserved = anchored
            TimeAnchorJws.requireOrdinaryInput(input, version, horizon, anchored, state.timeSequence,
                state.timeDigest, state.timeIssuedAt)
            return
        }
        // Bounded recovery after >24h outage strictly before planned teardown: requires the anchored
        // monotonic clock and platform clock to agree and never backdates below high-water or prior head.
        val floor = maxOfNotNull(state.timeIssuedAt, state.timeHighWater)
        if ((floor != null && (wall < floor || anchored < floor)) ||
            Duration.between(wall, anchored).abs() > ANCHOR_MAX_SKEW) {
            denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        }
        TimeAnchorJws.requireOrdinaryInput(
            input = input,
            keyVersionId = version,
            horizon = horizon,
            now = upperNow,
            headSequence = state.timeSequence,
            headDigest = state.timeDigest,
            headIssuedAt = state.timeIssuedAt,
            minIssuedAt = floor,
            requireFreshSuccessorAt = upperNow,
        )
        lastObserved = maxOfNotNull(lastObserved, upperNow)
    }

    private fun confirmedPidHead(): Triple<Long, String, Instant> {
        val prior = state.confirmedPidSnapshot
        return Triple(
            prior?.sequence ?: 0L,
            prior?.digest ?: binding().sequenceZeroDigests.getValue("STATUS_PID_PAIR_SNAPSHOT"),
            prior?.issuedAt ?: binding().horizon.runStart,
        )
    }

    private fun requirePidSuccessor(link: PidSnapshotLink, requireNoPending: Boolean) {
        if (requireNoPending) require(state.pendingPidSnapshot == null)
        val (sequence, digest, issuedAt) = confirmedPidHead()
        require(link.sequence == Math.addExact(sequence, 1) && link.previousDigest == digest && link.issuedAt >= issuedAt)
    }

    @Synchronized fun requireFinalPidSuccessor(link: PidSnapshotLink) =
        requirePidSuccessor(link, requireNoPending = true)

    @Synchronized fun recordPublishedPidSnapshot(compact: String) {
        requireVerifiedRun()
        if (domain != "pid-status" || state.phase != TemporalPhase.VERIFIED ||
            compact.length !in 1..MAX_COMPACT_CHAIN_BYTES || compact.any { it.code !in 33..126 }) {
            denied(KeyBrokerRefusalReason.WRONG_OPERATION)
        }
        val digest = RunCertificatePlan.sha256(compact.toByteArray(Charsets.US_ASCII))
        val pending = state.pendingPidSnapshot
        if (pending != null && pending.digest == digest) {
            persist(state.copy(confirmedPidSnapshot = pending, pendingPidSnapshot = null))
            return
        }
        val (_, confirmedDigest, _) = confirmedPidHead()
        if (digest == confirmedDigest) {
            // Idempotent confirmation of the still-public predecessor N resolves any lost unconfirmed N+1.
            if (state.pendingPidSnapshot != null) {
                persist(state.copy(pendingPidSnapshot = null))
            }
            return
        }
        denied(KeyBrokerRefusalReason.WRONG_OPERATION)
    }

    @Synchronized fun signOrdinaryStatus(input: ByteArray, version: String, sign: () -> ByteArray): ByteArray {
        requireOrdinaryPrivateUse(requireNotNull(finalSignerForDomain(domain)))
        val link = requireOrdinaryStatusInput(input, domain, version, binding().horizon, trustedNow())
            ?: return sign()
        val inputDigest = RunCertificatePlan.sha256(input)
        state.pendingPidSnapshot?.takeIf { it.inputDigest == inputDigest }?.let {
            return Base64.getDecoder().decode(it.signature)
        }
        state.confirmedPidSnapshot?.takeIf { it.inputDigest == inputDigest }?.let {
            return Base64.getDecoder().decode(it.signature)
        }
        requirePidSuccessor(link, requireNoPending = false)
        val signature = sign()
        persist(state.copy(pendingPidSnapshot = SignedPidSnapshot(link.sequence, compactJwsDigest(input, signature),
            link.issuedAt, inputDigest, Base64.getEncoder().encodeToString(signature))))
        return signature
    }

    @Synchronized fun requireFinalOperationAvailable(keyId: String) {
        requireVerifiedRun()
        val requiredPhase = if (domain == "trust") TemporalPhase.CUTOVER else TemporalPhase.VERIFIED
        if (keyId != finalSignerForDomain(domain) || state.finalUsed.containsKey(keyId) || state.phase != requiredPhase) {
            denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        }
    }

    @Synchronized fun hasSealedTrustReplay(): Boolean =
        domain == "trust" && state.phase == TemporalPhase.SEALED && state.projection?.head?.issuedAt == binding().horizon.expiresAt

    @Synchronized fun replayFinalTrustProjection(input: ByteArray): ByteArray? {
        if (!hasSealedTrustReplay()) return null
        requireFinalSecond()
        val projection = requireNotNull(state.projection)
        if (projection.inputDigest != RunCertificatePlan.sha256(input)) denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        return Base64.getDecoder().decode(projection.signatureBase64)
    }

    @Synchronized fun statusCertificateDigest(keyId: String): String? =
        bootstrapKeyHistory().singleOrNull { it.text("logical_key_id") == keyId }?.text("certificate_der_sha256")

    @Synchronized fun validateAndReserveFinalOperation(
        keyId: String, keyVersionId: String, payloadDigest: String, signingInput: ByteArray? = null,
    ) {
        requireFinalOperationAvailable(keyId)
        if (!payloadDigest.matches(hex)) denied(KeyBrokerRefusalReason.WRONG_OPERATION)
        val horizon = binding().horizon
        try {
            when (domain) {
                "trusted-time" -> {
                    require(state.timeIssuedAt != horizon.expiresAt)
                    TimeAnchorJws.requireFinalHeadInput(requireNotNull(signingInput), keyVersionId, horizon,
                        state.timeSequence, state.timeDigest)
                }
                "trust" -> {
                    val prior = requireNotNull(state.projection).head
                    require(keyVersionId == state.nextVersionId && prior.issuedAt >= requireNotNull(state.cutoverAt))
                    TrustProjectionJws.requireSuccessorInput(requireNotNull(signingInput), keyVersionId, horizon,
                        acceptedBootstrapJws(), prior, final = true, successorVersion = state.nextVersionId,
                        predecessorVersion = initialTrustVersion(), prepublishedNext = state.nextPrepublicationDigest)
                }
            }
        } catch (failure: Exception) { denied(KeyBrokerRefusalReason.WRONG_OPERATION, failure) }
        requireFinalSecond()
        // A crash after this point cannot authorize a second final operation, including a batch.
        persist(state.copy(phase = TemporalPhase.FINAL_PENDING,
            finalUsed = state.finalUsed + (keyId to payloadDigest)))
    }

    /**
     * The teardown second: both the anchored and the platform clock read `expires_at`'s second. The anchor may
     * have expired (an early shutdown longer than its validity): its signed UTC plus the monotonic delta still
     * proves the exact second, and nothing after that second can pass.
     */
    @Synchronized fun requireFinalSecond() {
        val teardown = binding().horizon.expiresAt
        val (_, now) = anchoredNow()
        if (now.epochSecond != teardown.epochSecond || source().epochSecond != teardown.epochSecond) {
            denied(KeyBrokerRefusalReason.MISSED_EXACT_TIME)
        }
        lastObserved = now
    }

    @Synchronized fun sealFinalSet(finalSetDigest: String, trustResult: Pair<ByteArray, ByteArray>? = null) {
        if (state.phase != TemporalPhase.FINAL_PENDING || state.finalUsed.size != 1 ||
            !finalSetDigest.matches(hex)) denied(KeyBrokerRefusalReason.TEMPORAL_REPLAY)
        requireFinalSecond()
        val projection = trustResult?.let { (input, signature) ->
            val validated = requireNotNull(TrustProjectionJws.requireSuccessorInput(input, requireNotNull(state.nextVersionId),
                binding().horizon, acceptedBootstrapJws(), requireNotNull(state.projection).head, final = true,
                successorVersion = state.nextVersionId, predecessorVersion = initialTrustVersion(), prepublishedNext = state.nextPrepublicationDigest))
            signedProjection(input, validated, signature)
        } ?: state.projection
        persist(state.copy(phase = TemporalPhase.SEALED, finalSetDigest = finalSetDigest, projection = projection))
        requireFinalSecond()
    }

    @Synchronized fun abort() {
        if (state.phase == TemporalPhase.SEALED || state.phase == TemporalPhase.ABORTED) {
            denied(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
        }
        persist(state.copy(phase = TemporalPhase.ABORTED))
    }

    @Synchronized fun trustDestructionAuthorized(): Boolean = state.trustDestructionAuthorized

    @Synchronized fun authorizeExpiredFinalSignerDestruction(): Boolean {
        requireOpen()
        if (finalSignerForDomain(domain) == null || state.bootstrapJws == null ||
            domain == "trust" && !state.phase.isPostCutover) return false
        if (state.trustDestructionAuthorized) return true
        val deadline = binding().horizon.expiresAt.plus(ChainWindow.finalHeadValidity)
        val receipt = state.finalAnchorReceipt
        val currentReceipt = retentionClock()
        val expired = if (receipt != null && currentReceipt?.first == receipt.first) {
            currentReceipt.second - receipt.second - 10_000_000L >= ChainWindow.finalHeadValidity.toNanos() ||
                anchor?.let { it.utcAtAccept.plusNanos(monotonicNanos() - it.monotonicAtAccept) >= deadline } == true
        } else {
            // The token volume authenticates the deadline. The lifecycle clock is used only
            // for terminal erasure when a monotonic receipt is unavailable or from another boot.
            val observed = source()
            observed >= deadline && observed >= (state.timeHighWater ?: deadline)
        }
        if (!expired) return false
        lastObserved = deadline
        persist(state.copy(trustDestructionAuthorized = true))
        return true
    }

    private fun persist(next: Snapshot) {
        requireOpen()
        val stamped = next.copy(timeHighWater = maxOfNotNull(next.timeHighWater, lastObserved))
        val encoded = encode(stamped)
        if (encoded.size > maxStateBytes) {
            denied(KeyBrokerRefusalReason.AUTHENTICATION_FAILED)
        }
        try {
            replaceDurably(file, encoded, "run-state-")
            state = stamped
        } catch (failure: Exception) { denied(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
    }

    private fun load(): Snapshot {
        if (!Files.exists(file)) return Snapshot()
        try {
            if (Files.isSymbolicLink(directory) || Files.isSymbolicLink(file) ||
                Files.getPosixFilePermissions(file) != OWNER_FILE_MODE || Files.size(file) > maxStateBytes) {
                error("invalid temporal state file")
            }
            val bytes = Files.readAllBytes(file)
            val root = StrictJson.parse(bytes).objectValue()
            if (!CanonicalJson.bytes(root).contentEquals(bytes) ||
                root.members.keys - setOf("projection_head", "trust_destruction_authorized", "final_anchor_receipt", "pid_snapshot", "pending_pid_snapshot", "next_prepublication_digest", "pid_snapshot_confirmed") != setOf("schema", "run_id", "domain", "phase", "prospective",
                    "prospective_lock_sha256", "binding", "bootstrap_jws",
                    "references", "next_version_id", "next_spki", "initial_projection_digest",
                    "cutover_at", "final_used", "final_set_digest", "time_high_water",
                    "time_sequence", "time_digest", "time_issued_at", "genesis", "certificates") ||
                root.text("schema") != "BGOW-TEMPORAL-5" ||
                root.text("run_id") != runId || root.text("domain") != domain) error("temporal state binding")
            val phase = TemporalPhase.valueOf(root.text("phase"))
            val prospective = root.members.getValue("prospective").let {
                if (it == JsonNull) null else decodeHorizon(it.objectValue())
            }
            val binding = root.members.getValue("binding").let { if (it == JsonNull) null else decodeBinding(it.objectValue()) }
            val jws = root.optionalText("bootstrap_jws")
            val references = root.members.getValue("references").objectValue().members.mapValues { (_, value) ->
                val row = value.objectValue()
                require(row.members.keys == setOf("max_expiry", "indefinite_release", "artefact_digests"))
                RetainedReference(row.optionalText("max_expiry")?.let(Instant::parse),
                    (row.members.getValue("indefinite_release") as JsonBoolean).value,
                    row.members.getValue("artefact_digests").arrayValue().values.map { it.stringValue() }.toSet())
            }
            val finalUsed = root.members.getValue("final_used").objectValue().members.mapValues { it.value.stringValue() }
            fun decodePidSnapshot(value: JsonValue): SignedPidSnapshot {
                val row = value.objectValue()
                require(domain == "pid-status" && row.members.keys == setOf("sequence", "digest", "issued_at", "input_digest", "signature"))
                return SignedPidSnapshot(row.members.getValue("sequence").integerValue(), row.text("digest"),
                    ChainWindow.timestamp(row.text("issued_at")), row.text("input_digest"), row.text("signature"))
                    .also {
                        require(it.sequence in 1..9_007_199_254_740_991L && it.digest.matches(hex) && it.inputDigest.matches(hex) &&
                            prospective != null && it.issuedAt >= prospective.runStart && it.issuedAt < prospective.expiresAt)
                        RunBootstrapJws.derToJose(Base64.getDecoder().decode(it.signature))
                    }
            }
            val storedPidSnapshot = root.members["pid_snapshot"]?.let(::decodePidSnapshot)
            val storedPidConfirmed = root.members["pid_snapshot_confirmed"]?.let {
                require(it == JsonBoolean(true) && storedPidSnapshot != null)
                true
            } ?: false
            val storedPendingPid = root.members["pending_pid_snapshot"]?.let(::decodePidSnapshot)
            val confirmedPid = if (storedPidConfirmed) storedPidSnapshot else null
            val pendingPid = when {
                storedPendingPid != null -> {
                    require(storedPidSnapshot == null || storedPidConfirmed)
                    if (confirmedPid != null) {
                        require(storedPendingPid.sequence == Math.addExact(confirmedPid.sequence, 1) &&
                            storedPendingPid.issuedAt >= confirmedPid.issuedAt)
                    } else {
                        require(storedPendingPid.sequence == 1L)
                    }
                    storedPendingPid
                }
                !storedPidConfirmed && storedPidSnapshot != null -> storedPidSnapshot
                else -> null
            }
            val result = Snapshot(phase, prospective, root.optionalText("prospective_lock_sha256"),
                binding, jws, references, root.optionalText("next_version_id"),
                root.optionalText("next_spki"), root.optionalText("initial_projection_digest"),
                root.optionalText("cutover_at")?.let(Instant::parse), finalUsed,
                root.optionalText("final_set_digest"),
                root.optionalText("time_high_water")?.let(Instant::parse),
                (root.members.getValue("time_sequence") as? JsonInteger)?.value,
                root.optionalText("time_digest"),
                root.optionalText("time_issued_at")?.let(Instant::parse),
                root.members.getValue("genesis").objectValue().members.mapValues { it.value.stringValue() },
                root.members.getValue("certificates").objectValue().members.mapValues { (subject, value) ->
                    val row = value.objectValue()
                    require(RunCertificatePlan.row(subject) != null &&
                        row.members.keys == setOf("spki_sha256", "serial", "certificate_der_sha256"))
                    IssuedCertificate(row.text("spki_sha256"), row.text("serial"), row.optionalText("certificate_der_sha256"))
                        .also { require(it.spkiSha256.matches(hex) && it.serial.matches(Regex("[1-9a-f][0-9a-f]{29,31}")) &&
                            it.derSha256?.matches(hex) != false) }
                }, root.members["projection_head"]?.let { value ->
                    val row = value.objectValue()
                    require(domain == "trust" && row.members.keys ==
                        setOf("sequence", "digest", "issued_at", "decision_digest", "input_digest", "signature"))
                    val head = ProjectionChainHead(row.members.getValue("sequence").integerValue(),
                        row.text("digest"), ChainWindow.timestamp(row.text("issued_at")),
                        row.text("decision_digest").also { require(it.matches(hex)) })
                    val inputDigest = row.text("input_digest")
                    val signature = row.text("signature")
                    require(head.sequence >= 0 && head.digest.matches(hex) && inputDigest.matches(hex) &&
                        prospective != null && head.issuedAt >= prospective.runStart && head.issuedAt <= prospective.expiresAt &&
                        (head.sequence > 0L || head.issuedAt == prospective.runStart) &&
                        (head.issuedAt < prospective.expiresAt || phase == TemporalPhase.SEALED))
                    RunBootstrapJws.derToJose(Base64.getDecoder().decode(signature))
                    SignedProjection(head, inputDigest, signature)
                }, root.members["trust_destruction_authorized"]?.let {
                    require(finalSignerForDomain(domain) != null &&
                        (domain != "trust" || phase.isPostCutover) &&
                        it == JsonBoolean(true))
                    true
                } ?: false, root.members["final_anchor_receipt"]?.let {
                    val receipt = it.objectValue()
                    require(domain == "trust" && receipt.members.keys == setOf("boot_id", "uptime_nanos") &&
                        root.optionalText("time_issued_at") == prospective?.expiresAt.toString())
                    val boot = receipt.text("boot_id")
                    val nanos = receipt.members.getValue("uptime_nanos").integerValue()
                    require(java.util.UUID.fromString(boot).toString() == boot && nanos >= 0)
                    boot to nanos
                }, confirmedPid, root.members["next_prepublication_digest"]?.let {
                    require(domain == "trust" && (root.optionalText("initial_projection_digest") != null ||
                        root.members["projection_head"] != null))
                    it.stringValue().also { digest -> require(digest.matches(hex)) }
                }, pendingPid)
            if (phase != TemporalPhase.EMPTY) {
                require(prospective != null && prospective.runId == runId)
                prospective.validate()
                if (phase != TemporalPhase.PREPARED) {
                    require(binding != null && binding.horizon == prospective &&
                        binding.lockSha256 == result.prospectiveLockSha256)
                    if (jws != null) RunBootstrapJws.verify(jws, binding)
                }
            }
            if (result.nextVersionId != null || result.nextSpkiBase64 != null) {
                val spki = Base64.getDecoder().decode(requireNotNull(result.nextSpkiBase64))
                require(result.nextVersionId == spkiVersionId("trust-projection-signer", spki))
            }
            return result
        } catch (failure: Exception) { denied(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
    }

    private fun encode(value: Snapshot): ByteArray = CanonicalJson.bytes(JsonObject(linkedMapOf(
        "schema" to JsonString("BGOW-TEMPORAL-5"),
        "run_id" to JsonString(runId),
        "domain" to JsonString(domain),
        "phase" to JsonString(value.phase.name),
        "prospective" to (value.prospective?.let(::encodeHorizon) ?: JsonNull),
        "prospective_lock_sha256" to optional(value.prospectiveLockSha256),
        "binding" to (value.binding?.let(::encodeBinding) ?: JsonNull),
        "bootstrap_jws" to optional(value.bootstrapJws),
        "references" to JsonObject(LinkedHashMap(value.references.mapValues { (_, row) ->
            JsonObject(linkedMapOf(
                "max_expiry" to optional(row.maxExpiry?.toString()),
                "indefinite_release" to JsonBoolean(row.indefiniteRelease),
                "artefact_digests" to JsonArray(row.artefactDigests.sorted().map(::JsonString).toMutableList()),
            ))
        })),
        "next_version_id" to optional(value.nextVersionId),
        "next_spki" to optional(value.nextSpkiBase64),
        "initial_projection_digest" to optional(value.initialProjectionDigest),
        "cutover_at" to optional(value.cutoverAt?.toString()),
        "final_used" to JsonObject(LinkedHashMap(value.finalUsed.mapValues { JsonString(it.value) })),
        "final_set_digest" to optional(value.finalSetDigest),
        "time_high_water" to optional(value.timeHighWater?.toString()),
        "time_sequence" to (value.timeSequence?.let(::JsonInteger) ?: JsonNull),
        "time_digest" to optional(value.timeDigest),
        "time_issued_at" to optional(value.timeIssuedAt?.toString()),
        "genesis" to JsonObject(LinkedHashMap(value.genesis.mapValues { JsonString(it.value) })),
        "certificates" to JsonObject(LinkedHashMap(value.certificates.mapValues { (_, issued) ->
            JsonObject(linkedMapOf(
                "spki_sha256" to JsonString(issued.spkiSha256),
                "serial" to JsonString(issued.serial),
                "certificate_der_sha256" to optional(issued.derSha256),
            ))
        })),
    ).apply {
        if (value.trustDestructionAuthorized) put("trust_destruction_authorized", JsonBoolean(true))
        value.nextPrepublicationDigest?.let { put("next_prepublication_digest", JsonString(it)) }
        fun encodePid(head: SignedPidSnapshot) = JsonObject(linkedMapOf(
            "sequence" to JsonInteger(head.sequence), "digest" to JsonString(head.digest),
            "issued_at" to JsonString(head.issuedAt.toString()), "input_digest" to JsonString(head.inputDigest),
            "signature" to JsonString(head.signature)))
        value.confirmedPidSnapshot?.let { head ->
            put("pid_snapshot", encodePid(head))
            put("pid_snapshot_confirmed", JsonBoolean(true))
        }
        value.pendingPidSnapshot?.let { head ->
            put("pending_pid_snapshot", encodePid(head))
        }
        value.finalAnchorReceipt?.let { (boot, uptime) ->
            put("final_anchor_receipt", JsonObject(linkedMapOf(
                "boot_id" to JsonString(boot), "uptime_nanos" to JsonInteger(uptime))))
        }
        value.projection?.let { projection ->
            put("projection_head", JsonObject(linkedMapOf(
                "sequence" to JsonInteger(projection.head.sequence),
                "digest" to JsonString(projection.head.digest),
                "issued_at" to JsonString(projection.head.issuedAt.toString()),
                "decision_digest" to JsonString(requireNotNull(projection.head.decisionDigest)),
                "input_digest" to JsonString(projection.inputDigest),
                "signature" to JsonString(projection.signatureBase64),
            )))
        }
    }))

    private fun encodeHorizon(value: RunHorizon): JsonObject = JsonObject(linkedMapOf(
        "profile_id" to JsonString(value.profileId),
        "execution_overlay" to JsonString(value.executionOverlay),
        "run_id" to JsonString(value.runId),
        "generated_at" to JsonString(value.generatedAt.toString()),
        "run_start" to JsonString(value.runStart.toString()),
        "expires_at" to JsonString(value.expiresAt.toString()),
    ))

    private fun encodeBinding(value: BootstrapBinding): JsonObject = JsonObject(linkedMapOf(
        "profile_id" to JsonString(value.horizon.profileId),
        "execution_overlay" to JsonString(value.horizon.executionOverlay),
        "run_id" to JsonString(value.horizon.runId),
        "generated_at" to JsonString(value.horizon.generatedAt.toString()),
        "run_start" to JsonString(value.horizon.runStart.toString()),
        "expires_at" to JsonString(value.horizon.expiresAt.toString()),
        "signer_version_id" to JsonString(value.signerVersionId),
        "signer_spki" to JsonString(Base64.getEncoder().encodeToString(value.signerSpki)),
        "trust_root_rows_sha256" to JsonString(value.trustRootRowsSha256),
        "lock_sha256" to JsonString(value.lockSha256),
        "sequence_zero_digests" to JsonObject(LinkedHashMap(value.sequenceZeroDigests.mapValues { JsonString(it.value) })),
    ))

    private fun decodeHorizon(row: JsonObject): RunHorizon {
        require(row.members.keys == setOf("profile_id", "execution_overlay", "run_id", "generated_at",
            "run_start", "expires_at"))
        return RunHorizon(row.text("profile_id"), row.text("execution_overlay"), row.text("run_id"),
            Instant.parse(row.text("generated_at")), Instant.parse(row.text("run_start")),
            Instant.parse(row.text("expires_at")))
    }

    private fun decodeBinding(row: JsonObject): BootstrapBinding {
        require(row.members.keys == setOf("profile_id", "execution_overlay", "run_id", "generated_at",
            "run_start", "expires_at", "signer_version_id", "signer_spki",
            "trust_root_rows_sha256", "lock_sha256", "sequence_zero_digests"))
        return BootstrapBinding(
            RunHorizon(row.text("profile_id"), row.text("execution_overlay"), row.text("run_id"),
                Instant.parse(row.text("generated_at")), Instant.parse(row.text("run_start")),
                Instant.parse(row.text("expires_at"))),
            row.text("signer_version_id"),
            Base64.getDecoder().decode(row.text("signer_spki")),
            row.text("trust_root_rows_sha256"), row.text("lock_sha256"),
            row.members.getValue("sequence_zero_digests").objectValue().members.mapValues { it.value.stringValue() })
    }

    private fun JsonObject.optionalText(name: String): String? = members.getValue(name).let {
        if (it == JsonNull) null else it.stringValue()
    }
    private fun optional(value: String?): JsonValue = value?.let(::JsonString) ?: JsonNull
    private fun maxOfNotNull(a: Instant?, b: Instant?): Instant? = when {
        a == null -> b
        b == null -> a
        else -> maxOf(a, b)
    }
    private fun denied(reason: KeyBrokerRefusalReason, cause: Throwable? = null): Nothing =
        throw KeyBrokerRefusalException(reason, cause)
}

private const val PENDING_GENESIS = "PENDING"
private const val MAX_TEMPORAL_STATE_BYTES = 2_000_000
private const val REFERENCE_HEADROOM_BYTES = 65_536
// Complete restart recovery (conformance-profile: from genesis or the exact local head, every required page, no
// partial acceptance) is one chain, so the bound is the longest legal chain, not the publisher's page size of 120:
// a 30-day run (RunHorizon) at the 15-minute heartbeat is 2 880 intervals, plus its genesis and its final head.
// Nothing legal is larger than 4 MiB (an anchor is under 1 KiB); BrokerRpc keeps the same two numbers.
private const val MAX_CHAIN_LINKS = 2_882
private const val MAX_CHAIN_BYTES = 4 shl 20

internal fun finalSignerForDomain(domain: String): String? = when (domain) {
    "wia-status", "ka-status", "pid-status", "poa-status", "trusted-time" -> "$domain-signer"
    "trust" -> "trust-projection-signer"
    else -> null
}
