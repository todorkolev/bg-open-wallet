package bg.openwallet.attestationprovider

import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.time.Clock
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock

internal enum class BatchPhase { PREPARED, ASSOCIATED, COMMITTED, TERMINAL }

internal enum class NoncePurpose { POA, EXTENDED }

internal data class NonceState(
    val value: String, val issuedAt: Instant, val expiresAt: Instant, var requestDigest: String? = null,
    /** Normalized admission bucket (exact IPv4 or IPv6 /64) that requested this nonce, if known. */
    val source: String? = null,
    val purpose: NoncePurpose = NoncePurpose.POA,
)

/**
 * Per-source nonce admission bucket for a connecting peer: the exact IPv4 address, or the IPv6 /64 prefix
 * so one subscriber allocation cannot rotate interface identifiers to escape its cap.
 */
internal fun attestationNonceSource(address: java.net.InetAddress?): String? = when (address) {
    null -> null
    is java.net.Inet6Address -> {
        val raw = address.address
        val mapped = raw.copyOfRange(0, 10).all { it == 0.toByte() } && raw[10] == 0xff.toByte() && raw[11] == 0xff.toByte()
        if (mapped) {
            java.net.InetAddress.getByAddress(raw.copyOfRange(12, 16)).hostAddress
        } else {
            java.net.InetAddress.getByAddress(raw.copyOf().also { it.fill(0, 8, 16) }).hostAddress + "/64"
        }
    }
    else -> address.hostAddress
}

/** One CIDR block; the literal must be an IP address and the prefix length must fit its family. */
private class NonceSourceCidr(value: String) {
    private val network: ByteArray
    private val prefix: Int

    init {
        val parts = value.split('/')
        require(parts.size == 2 && parts[1].matches(Regex("^(0|[1-9][0-9]{0,2})$"))) { "not a CIDR block: $value" }
        network = try {
            java.net.InetAddress.ofLiteral(parts[0]).address
        } catch (failure: IllegalArgumentException) {
            throw IllegalArgumentException("not a CIDR block: $value", failure)
        }
        prefix = parts[1].toInt()
        require(prefix in 0..network.size * 8) { "CIDR prefix length is out of range: $value" }
    }

    fun contains(address: ByteArray): Boolean {
        if (address.size != network.size) return false
        val whole = prefix / 8
        if ((0 until whole).any { address[it] != network[it] }) return false
        val remaining = prefix % 8
        if (remaining == 0) return true
        val mask = (0xff shl (8 - remaining)) and 0xff
        return (address[whole].toInt() and mask) == (network[whole].toInt() and mask)
    }
}

/**
 * Decides whether the connecting peer is the real client. TLS is terminated here on a raw stream, so behind an L4
 * proxy, load balancer or SNAT every wallet arrives from the proxy's address; a per-source cap keyed on that address
 * would let one actor exhaust nonce issuance for everybody. For such peers [source] is `null`, which leaves only the
 * global capacity. Any other peer is a direct client and gets its own bucket.
 */
internal class NonceSourcePolicy private constructor(private val proxies: List<NonceSourceCidr>) {
    fun source(peer: java.net.InetAddress?): String? {
        val address = peer?.address ?: return null
        return if (proxies.any { it.contains(address) }) null else attestationNonceSource(peer)
    }

    companion object {
        /** Peers that cannot be told apart from an in-cluster proxy: loopback, private, CGNAT, link-local and ULA. */
        private val NON_PUBLIC = listOf(
            "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
            "::1/128", "fc00::/7", "fe80::/10",
        )
        val DEFAULT = NonceSourcePolicy(NON_PUBLIC.map(::NonceSourceCidr))

        /** Every peer is a direct client (no proxy in front of this listener). */
        val DIRECT = NonceSourcePolicy(emptyList())

        /** `BGOW_ATTEST_TRUSTED_PROXY_CIDRS`: unset means [DEFAULT], `none` means [DIRECT], else a CIDR list. */
        fun fromEnvironment(value: String?): NonceSourcePolicy {
            val text = value?.trim() ?: return DEFAULT
            if (text == "none") return DIRECT
            val blocks = text.split(',').map(String::trim)
            require(blocks.size <= 64 && blocks.none(String::isEmpty)) {
                "BGOW_ATTEST_TRUSTED_PROXY_CIDRS must be 'none' or 1..64 comma-separated CIDR blocks"
            }
            return NonceSourcePolicy(blocks.map(::NonceSourceCidr))
        }
    }
}

/** `BGOW_ATTEST_MAX_NONCES_PER_SOURCE`: live nonces per direct client, within 1..global capacity. */
internal fun maxNoncesPerSourceFromEnvironment(value: String?): Int {
    if (value == null) return MAX_LIVE_NONCES_PER_SOURCE
    return requireNotNull(value.trim().takeIf { it.matches(Regex("^[1-9][0-9]{0,3}$")) }?.toInt()?.takeIf { it <= MAX_LIVE_NONCES }) {
        "BGOW_ATTEST_MAX_NONCES_PER_SOURCE must be an integer within 1..$MAX_LIVE_NONCES"
    }
}

internal data class AllocationIntent(
    val grantJti: String,
    val requestDigest: String,
    val associationId: String,
    val batchValidUntil: Instant?,
    val generationId: Long? = null,
    val createdAt: Instant? = null,
    val priorGenerationId: Long? = null,
    val preparationLocked: Boolean = false,
    val dpopJkt: String? = null,
    val grantExpiresAt: Instant? = null,
)

internal sealed interface BeginAllocationResult {
    data class Proceed(val intent: AllocationIntent) : BeginAllocationResult
    data class ExistingBatch(val record: BatchRecord) : BeginAllocationResult
}

internal data class BatchRecord(
    val bindingDigest: String,
    val requestDigest: String,
    val grantJti: String,
    val grantExpiresAt: Instant,
    val accessTokenJti: String,
    val accessTokenExpiresAt: Instant,
    val epochId: String,
    val wiaDigest: String,
    val kaDigest: String,
    val nonce: String,
    val nonceExpiresAt: Instant,
    val proofExpiresAt: Instant,
    val dpopJkt: String,
    val association: StatusAssociation,
    val generationId: Long,
    val credentials: List<ExactBytes>,
    var response: ExactBytes,
    var phase: BatchPhase,
    var statusEvidenceDigest: String? = null,
    var retirementReceipt: String = "NONE",
    var committedAt: Instant? = null,
    var replayed: Boolean = false,
    var cutoverAt: Instant? = null,
    var retiredAt: Instant? = null,
    val priorGenerationId: Long? = null,
    val deliveredAt: Instant? = null,
    val deliveryTracked: Boolean = true,
    val deliveryInitiatedAt: Instant? = null,
    val teardownErased: Boolean = false,
    val retirementReceiptDigest: String? = null,
) {
    val deliveryConfirmedAt: Instant? get() = deliveredAt
    fun copySafe(): BatchRecord = copy(credentials = credentials.map { ExactBytes(it.bytes()) }, response = ExactBytes(response.bytes()),
        association = association.copy(references = association.references.toList()))
}

internal data class InvalidNonceRecord(
    val familyJkt: String,
    val epochId: String,
    val grantJti: String,
    val accessTokenJti: String,
    val wiaDigest: String,
    val kaDigest: String,
    val pidCleaned: Boolean = false,
    val walletCleaned: Boolean = false,
    val isSecond: Boolean = false,
    val recordedAt: Instant? = null,
) {
    val key: String get() = "$familyJkt:$epochId"
    val complete: Boolean get() = pidCleaned && walletCleaned
    fun matchesCommand(command: EpochTerminalizationCommand): Boolean =
        epochId == command.epochId && grantJti == command.grantJti &&
            accessTokenJti == command.accessTokenJti && wiaDigest == command.wiaDigest &&
            kaDigest == command.kaDigest
    fun command(runId: String): EpochTerminalizationCommand = EpochTerminalizationCommand(
        CanonicalAttestationProfile.profileId, runId, epochId, accessTokenJti, grantJti, wiaDigest, kaDigest,
    )
}

internal data class FamilyRestartState(
    val familyJkt: String,
    val firstEpochId: String,
    val firstOccurredAt: Instant,
    val exhausted: Boolean = false,
)

private const val MAX_LIVE_NONCES = 4096
internal const val MAX_LIVE_NONCES_PER_SOURCE = 64
private const val MAX_DPOP_REPLAY = 4096
private const val RETAINED_NONCE_FACTOR = 4

internal fun BatchRecord.recoveryDeadline(): Instant = minOf(
    checkNotNull(committedAt).truncatedTo(java.time.temporal.ChronoUnit.MINUTES).plusSeconds(120),
    grantExpiresAt, accessTokenExpiresAt, nonceExpiresAt, proofExpiresAt,
)

internal data class RetirementCandidate(val batch: BatchRecord, val unclaimed: Boolean)

internal class AttestationStateStore(
    private val path: Path,
    private val clock: Clock = Clock.systemUTC(),
    private val maxLiveNonces: Int = MAX_LIVE_NONCES,
    private val maxDpopReplay: Int = MAX_DPOP_REPLAY,
    private val maxLiveNoncesPerSource: Int = MAX_LIVE_NONCES_PER_SOURCE,
) {
    private val absolutePath: Path = path.toAbsolutePath().normalize()
    private val lockPath: Path = absolutePath.resolveSibling("${absolutePath.fileName}.lock")
    private val nonces = linkedMapOf<String, NonceState>()
    private val batches = linkedMapOf<String, BatchRecord>()
    private val allocationIntents = linkedMapOf<String, AllocationIntent>()
    private val dpopReplay = linkedMapOf<String, Instant>()
    private val extendedTokenUses = linkedMapOf<String, Instant>()
    private val invalidNonceEpochs = linkedMapOf<String, InvalidNonceRecord>()
    private val familyRestartStates = linkedMapOf<String, FamilyRestartState>()
    private var lastGenerationId: Long = 0L
    private var teardownErased: Boolean = false
    private data class StateVersion(val key: Any, val modifiedAt: FileTime, val size: Long)
    private var loadedVersion: StateVersion? = null
    init {
        require(maxLiveNonces in 1..MAX_LIVE_NONCES)
        require(maxDpopReplay in 1..MAX_DPOP_REPLAY)
        require(maxLiveNoncesPerSource in 1..MAX_LIVE_NONCES)
        withLockedState(beforeReload = ::sweepStagingFiles) {
            if (Files.exists(absolutePath)) {
                val now = clock.instant()
                if (nonces.values.removeIf { !now.isBefore(it.expiresAt) }) persistUnlocked()
            }
        }
    }

    private fun stateVersion(): StateVersion? = try {
        val attributes = Files.readAttributes(absolutePath, BasicFileAttributes::class.java, NOFOLLOW_LINKS)
        attributes.fileKey()?.takeIf { attributes.isRegularFile }?.let {
            StateVersion(it, attributes.lastModifiedTime(), attributes.size())
        }
    } catch (_: IOException) {
        null
    }

    private fun <T> withLockedState(
        reuseLoaded: Boolean = false, beforeReload: () -> Unit = {}, action: () -> T,
    ): T {
        val jvmLock = LOCKS.computeIfAbsent(lockPath) { ReentrantLock() }
        jvmLock.lock()
        try {
            Files.createDirectories(lockPath.parent)
            FileChannel.open(lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE).use { lockChannel ->
                lockChannel.lock().use {
                    beforeReload()
                    val prior = loadedVersion
                    loadedVersion = null
                    if (!reuseLoaded || prior == null || stateVersion() != prior) reloadUnlocked()
                    val result = action()
                    loadedVersion = stateVersion()
                    return result
                }
            }
        } finally {
            jvmLock.unlock()
        }
    }

    @Synchronized fun createNonce(nonce: NonceState, teardown: Instant? = null) = withLockedState {
        val now = clock.instant()
        if (teardownErased || (teardown != null && !now.isBefore(teardown))) {
            throw ProtocolFailure(FailureReason.TERMINAL_GONE)
        }
        val live = nonces.filterTo(linkedMapOf()) { now.isBefore(it.value.expiresAt) }
        if (!now.isBefore(nonce.expiresAt) || nonce.value in live) throw ProtocolFailure(FailureReason.INVALID_NONCE)
        // Only unconsumed, unexpired nonces occupy admission capacity. Consumed (or request-bound) nonces are
        // retained until expiry purely for replay detection and must not block new issuance.
        val outstanding = live.values.filter { it.requestDigest == null }
        if (outstanding.size >= maxLiveNonces) throw ProtocolFailure(FailureReason.NONCE_CAPACITY)
        if (nonce.source != null && outstanding.count { it.source == nonce.source } >= maxLiveNoncesPerSource) {
            throw ProtocolFailure(FailureReason.NONCE_CAPACITY)
        }
        // Defence-in-depth memory ceiling for retained replay rows; unreachable without completing that many
        // authenticated, DPoP-reserved issuance requests inside a single nonce lifetime.
        if (live.size >= maxLiveNonces * RETAINED_NONCE_FACTOR) throw ProtocolFailure(FailureReason.NONCE_CAPACITY)

        live[nonce.value] = nonce.copy()
        persistUnlocked(nonceRows = live.values, beforePublish = {
            if (teardown != null && !clock.instant().isBefore(teardown)) {
                throw ProtocolFailure(FailureReason.TERMINAL_GONE)
            }
        })
        nonces.clear()
        nonces.putAll(live)
    }

    @Synchronized fun nonce(value: String): NonceState? = withLockedState { nonces[value]?.copy() }

    @Synchronized fun releaseUnusedNonce(value: String) = withLockedState {
        if (nonces[value]?.let { it.requestDigest == null } != true) return@withLockedState
        val staged = LinkedHashMap(nonces).apply { remove(value) }
        persistUnlocked(nonceRows = staged.values)
        nonces.remove(value)
    }

    /** Read-only precondition: the nonce is available and belongs to the requested issuance flow. */
    @Synchronized fun requireConsumableNonce(value: String, now: Instant, purpose: NoncePurpose) = withLockedState {
        requireConsumableNonceUnlocked(value, now, purpose)
    }

    private fun requireConsumableNonceUnlocked(value: String, now: Instant, purpose: NoncePurpose) {
        val state = nonces[value] ?: throw ProtocolFailure(FailureReason.INVALID_NONCE)
        if (state.purpose != purpose || state.requestDigest != null || !now.isBefore(state.expiresAt)) {
            throw ProtocolFailure(FailureReason.INVALID_NONCE)
        }
    }

    /** Read-only precondition: the DPoP proof identifier has not been reserved by a live entry. */
    @Synchronized fun requireUnreservedDpop(jkt: String, jti: String, now: Instant) = withLockedState {
        requireUnreservedDpopUnlocked(jkt, jti, now)
    }

    private fun requireUnreservedDpopUnlocked(jkt: String, jti: String, now: Instant) {
        val expiry = dpopReplay["$jkt:$jti"]
        if (expiry != null && now.isBefore(expiry)) throw ProtocolFailure(FailureReason.REPLAY)
    }

    /** Number of unexpired nonces that still occupy admission capacity (issued, neither consumed nor bound). */
    @Synchronized fun outstandingNonceCount(now: Instant = clock.instant()): Int = withLockedState {
        nonces.values.count { it.requestDigest == null && now.isBefore(it.expiresAt) }
    }

    @Synchronized fun dpopReserved(jkt: String, jti: String): Boolean = withLockedState {
        dpopReplay.containsKey("$jkt:$jti")
    }

    @Synchronized fun bindNonce(value: String, requestDigest: String) = withLockedState {
        val state = nonces[value] ?: throw ProtocolFailure(FailureReason.INVALID_NONCE)
        if (state.purpose != NoncePurpose.POA || clock.instant() >= state.expiresAt) {
            throw ProtocolFailure(FailureReason.INVALID_NONCE)
        }
        if (state.requestDigest == requestDigest) return@withLockedState
        if (state.requestDigest != null) throw ProtocolFailure(FailureReason.INVALID_NONCE)
        val updated = state.copy(requestDigest = requestDigest)
        val staged = LinkedHashMap(nonces).apply { put(value, updated) }
        persistUnlocked(nonceRows = staged.values)
        nonces[value] = updated
    }

    @Synchronized fun consumeSingleUseNonce(value: String, now: Instant, purpose: NoncePurpose) = withLockedState {
        requireConsumableNonceUnlocked(value, now, purpose)
        val consumed = nonces.getValue(value).copy(requestDigest = "CONSUMED")
        val staged = LinkedHashMap(nonces).apply { put(value, consumed) }
        persistUnlocked(nonceRows = staged.values)
        nonces[value] = consumed
    }

    @Synchronized fun reserveDpop(jkt: String, jti: String, expiresAt: Instant, now: Instant) = withLockedState {
        val live = dpopReplay.filterTo(linkedMapOf()) { now.isBefore(it.value) }
        val key = "$jkt:$jti"
        if (live.containsKey(key)) throw ProtocolFailure(FailureReason.REPLAY)
        if (live.size >= maxDpopReplay) throw ProtocolFailure(FailureReason.NONCE_CAPACITY)
        live[key] = expiresAt
        persistUnlocked(dpopReplayRows = live)
        dpopReplay.clear()
        dpopReplay.putAll(live)
    }

    @Synchronized fun requireUnusedExtendedToken(jti: String, now: Instant) = withLockedState {
        requireUnusedExtendedTokenUnlocked(jti, now)
    }

    private fun requireUnusedExtendedTokenUnlocked(jti: String, now: Instant) {
        if (extendedTokenUses[jti]?.isAfter(now) == true) throw ProtocolFailure(FailureReason.REPLAY)
    }

    @Synchronized fun consumeExtendedIssuance(
        tokenJti: String, tokenExpiresAt: Instant, dpopJkt: String, dpopJti: String, dpopExpiresAt: Instant,
        nonceValue: String, proofAndStatusDeadline: Instant,
    ) = withLockedState {
        val now = clock.instant()
        requireUnreservedDpopUnlocked(dpopJkt, dpopJti, now)
        requireConsumableNonceUnlocked(nonceValue, now, NoncePurpose.EXTENDED)
        requireUnusedExtendedTokenUnlocked(tokenJti, now)
        if (!now.isBefore(minOf(tokenExpiresAt, dpopExpiresAt, proofAndStatusDeadline))) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        val tokens = extendedTokenUses.filterTo(linkedMapOf()) { now.isBefore(it.value) }
        val replay = dpopReplay.filterTo(linkedMapOf()) { now.isBefore(it.value) }
        if (tokens.size >= MAX_DPOP_REPLAY || replay.size >= maxDpopReplay) throw ProtocolFailure(FailureReason.NONCE_CAPACITY)
        tokens[tokenJti] = tokenExpiresAt
        replay["$dpopJkt:$dpopJti"] = dpopExpiresAt
        val consumed = nonces.getValue(nonceValue).copy(requestDigest = "CONSUMED")
        val staged = LinkedHashMap(nonces).apply { put(nonceValue, consumed) }
        persistUnlocked(nonceRows = staged.values, dpopReplayRows = replay, extendedTokenRows = tokens)
        nonces[nonceValue] = consumed
        dpopReplay.clear()
        dpopReplay.putAll(replay)
        extendedTokenUses.clear()
        extendedTokenUses.putAll(tokens)
    }

    @Synchronized fun findByGrant(jti: String): BatchRecord? = withLockedState { batches[jti]?.copySafe() }

    @Synchronized fun findByGenerationId(generationId: Long): BatchRecord? = withLockedState {
        batches.values.singleOrNull { it.generationId == generationId }?.copySafe()
    }

    private fun nextGenerationUnlocked(): Long = maxOf(
        lastGenerationId,
        batches.values.maxOfOrNull(BatchRecord::generationId) ?: 0L,
        allocationIntents.values.mapNotNull(AllocationIntent::generationId).maxOrNull() ?: 0L,
    ) + 1L

    private fun requireSingleInFlightForFamilyUnlocked(grantJti: String, dpopJkt: String, now: Instant) {
        val otherIntent = allocationIntents.values.any { other ->
            other.grantJti != grantJti && other.dpopJkt == dpopJkt &&
                (other.grantExpiresAt == null || now.isBefore(other.grantExpiresAt))
        }
        val otherBatch = batches.values.any { other ->
            other.grantJti != grantJti && other.dpopJkt == dpopJkt &&
                ((other.phase == BatchPhase.PREPARED || other.phase == BatchPhase.ASSOCIATED) ||
                    (other.phase == BatchPhase.TERMINAL && other.retiredAt == null))
        }
        if (otherIntent || otherBatch) throw ProtocolFailure(FailureReason.CONFLICT)
    }

    @Synchronized fun expiredInFlight(now: Instant, dpopJkt: String? = null): List<BatchRecord> = withLockedState {
        batches.values.filter { record ->
            (dpopJkt == null || record.dpopJkt == dpopJkt) &&
                (record.phase == BatchPhase.PREPARED || record.phase == BatchPhase.ASSOCIATED) &&
                !now.isBefore(record.grantExpiresAt)
        }.map(BatchRecord::copySafe)
    }

    @Synchronized fun dueRetirements(now: Instant): List<RetirementCandidate> = withLockedState(reuseLoaded = true) {
        purgeRawUnlocked { it.phase == BatchPhase.COMMITTED && now >= it.recoveryDeadline() && !isUnclaimed(it) }
        batches.values.mapNotNull { record ->
            if (record.retiredAt != null) return@mapNotNull null
            val unclaimed = when (record.phase) {
                BatchPhase.PREPARED, BatchPhase.ASSOCIATED ->
                    if (now >= record.grantExpiresAt) true else return@mapNotNull null
                BatchPhase.COMMITTED -> when {
                    record.cutoverAt?.plusSeconds(120)?.let { now >= it } == true -> false
                    now >= record.recoveryDeadline() && isUnclaimed(record) -> true
                    else -> return@mapNotNull null
                }
                BatchPhase.TERMINAL -> false
            }
            RetirementCandidate(record.copySafe(), unclaimed)
        }
    }

    private fun isUnclaimed(record: BatchRecord): Boolean {
        // Only a confirmed END_STREAM delivery (deliveredAt/deliveryConfirmedAt) or confirmed cutover
        // protects a tracked batch. An in-flight/partial deliveryInitiatedAt without confirmation must
        // be invalidated once the recovery horizon expires.
        if (!record.deliveryTracked || record.deliveredAt != null || record.cutoverAt != null) return false
        // Confirming a predecessor's drain also confirms its already-committed successor cut over.
        val priorId = record.priorGenerationId ?: return true
        val committedAt = record.committedAt ?: return true
        return batches.values.none { prior ->
            prior.generationId == priorId && prior.dpopJkt == record.dpopJkt &&
                prior.cutoverAt?.let { !it.isBefore(committedAt) } == true
        }
    }

    @Synchronized fun unretiredTerminal(dpopJkt: String? = null): List<BatchRecord> = withLockedState {
        batches.values.filter { record ->
            (dpopJkt == null || record.dpopJkt == dpopJkt) &&
                record.phase == BatchPhase.TERMINAL &&
                record.retiredAt == null
        }.map(BatchRecord::copySafe)
    }

    @Synchronized fun beginAllocation(
        intent: AllocationIntent,
        now: Instant = clock.instant(),
        epochId: String? = null,
    ): BeginAllocationResult = withLockedState {
        if (epochId != null) requireEpochOpen(checkNotNull(intent.dpopJkt), epochId)
        batches[intent.grantJti]?.let { existingBatch ->
            return@withLockedState BeginAllocationResult.ExistingBatch(existingBatch.copySafe())
        }
        val existing = allocationIntents[intent.grantJti]
        if (existing != null && existing.requestDigest != intent.requestDigest) throw ProtocolFailure(FailureReason.CONFLICT)
        val familyJkt = intent.dpopJkt ?: existing?.dpopJkt
        if (existing != null && existing.dpopJkt != null && intent.dpopJkt != null && existing.dpopJkt != intent.dpopJkt) {
            throw ProtocolFailure(FailureReason.CONFLICT)
        }
        if (familyJkt != null) requireSingleInFlightForFamilyUnlocked(intent.grantJti, familyJkt, now)
        if (existing == null) {
            checkNotNull(intent.batchValidUntil)
            val assignedGeneration = intent.generationId ?: nextGenerationUnlocked()
            val nextLastGeneration = maxOf(lastGenerationId, assignedGeneration)
            val copied = intent.copy(generationId = assignedGeneration)
            val staged = LinkedHashMap(allocationIntents).apply { put(copied.grantJti, copied) }
            persistUnlocked(allocationIntentRows = staged.values, storedLastGenerationId = nextLastGeneration)
            allocationIntents[copied.grantJti] = copied
            lastGenerationId = nextLastGeneration
            return@withLockedState BeginAllocationResult.Proceed(copied.copy())
        }
        val updatedValidity = if (existing.batchValidUntil == null && existing.associationId == intent.associationId) {
            checkNotNull(intent.batchValidUntil)
            intent.batchValidUntil
        } else {
            existing.batchValidUntil
        }
        val updatedGeneration = existing.generationId ?: intent.generationId ?: nextGenerationUnlocked()
        val updated = existing.copy(
            batchValidUntil = updatedValidity,
            generationId = updatedGeneration,
            dpopJkt = existing.dpopJkt ?: intent.dpopJkt,
            grantExpiresAt = existing.grantExpiresAt ?: intent.grantExpiresAt,
        )
        if (updated != existing) {
            val nextLastGeneration = maxOf(lastGenerationId, updatedGeneration)
            val staged = LinkedHashMap(allocationIntents).apply { put(updated.grantJti, updated) }
            persistUnlocked(allocationIntentRows = staged.values, storedLastGenerationId = nextLastGeneration)
            allocationIntents[updated.grantJti] = updated
            lastGenerationId = nextLastGeneration
        }
        BeginAllocationResult.Proceed(allocationIntents.getValue(intent.grantJti).copy())
    }

    @Synchronized fun beginAssociationPrepare(
        grantJti: String,
        requestDigest: String,
        dpopJkt: String,
        now: Instant,
    ): Pair<AllocationIntent, BatchRecord?> = withLockedState {
        val existing = allocationIntents[grantJti] ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (existing.requestDigest != requestDigest) throw ProtocolFailure(FailureReason.CONFLICT)
        if (existing.dpopJkt != null && existing.dpopJkt != dpopJkt) throw ProtocolFailure(FailureReason.CONFLICT)
        requireSingleInFlightForFamilyUnlocked(grantJti, dpopJkt, now)
        val generationId = existing.generationId ?: nextGenerationUnlocked()
        if (existing.preparationLocked) {
            val prior = existing.priorGenerationId?.let { priorId ->
                batches.values.singleOrNull { it.generationId == priorId }?.copySafe()
                    ?: throw ProtocolFailure(FailureReason.CONFLICT)
            }
            return@withLockedState existing.copy() to prior
        }
        val prior = batches.values
            .filter { it.phase == BatchPhase.COMMITTED && it.dpopJkt == dpopJkt && it.generationId < generationId && it.retiredAt == null }
            .maxByOrNull(BatchRecord::generationId)
        val updated = existing.copy(
            generationId = generationId,
            createdAt = existing.createdAt ?: Instant.ofEpochSecond(now.epochSecond),
            priorGenerationId = prior?.generationId,
            preparationLocked = true,
            dpopJkt = dpopJkt,
        )
        val nextLastGeneration = maxOf(lastGenerationId, generationId)
        val staged = LinkedHashMap(allocationIntents).apply { put(grantJti, updated) }
        persistUnlocked(allocationIntentRows = staged.values, storedLastGenerationId = nextLastGeneration)
        allocationIntents[grantJti] = updated
        lastGenerationId = nextLastGeneration
        updated.copy() to prior?.copySafe()
    }

    @Synchronized fun allocationIntent(jti: String): AllocationIntent? = withLockedState { allocationIntents[jti]?.copy() }

    @Synchronized fun prepare(record: BatchRecord) = withLockedState {
        if (batches.containsKey(record.grantJti) || batches.values.any { it.generationId == record.generationId }) {
            throw ProtocolFailure(FailureReason.CONFLICT)
        }
        val copied = record.copySafe()
        val nextLastGeneration = maxOf(lastGenerationId, copied.generationId)
        val stagedBatches = LinkedHashMap(batches).apply { put(copied.grantJti, copied) }
        val stagedIntents = LinkedHashMap(allocationIntents).apply { remove(copied.grantJti) }
        persistUnlocked(
            allocationIntentRows = stagedIntents.values,
            batchRowsMap = stagedBatches,
            storedLastGenerationId = nextLastGeneration,
        )
        batches[copied.grantJti] = copied
        allocationIntents.remove(copied.grantJti)
        lastGenerationId = nextLastGeneration
    }

    @Synchronized fun associate(
        jti: String,
        evidenceDigest: String,
        retirementReceipt: String,
        response: ExactBytes? = null,
    ) = withLockedState {
        val record = batches[jti] ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (record.phase != BatchPhase.PREPARED && record.phase != BatchPhase.ASSOCIATED) throw ProtocolFailure(FailureReason.CONFLICT)
        if (record.statusEvidenceDigest != null && record.statusEvidenceDigest != evidenceDigest) throw ProtocolFailure(FailureReason.CONFLICT)
        val updated = record.copy(
            statusEvidenceDigest = evidenceDigest,
            retirementReceipt = retirementReceipt,
            response = response?.let { ExactBytes(it.bytes()) } ?: record.response,
            phase = BatchPhase.ASSOCIATED,
        )
        val stagedBatches = LinkedHashMap(batches).apply { put(jti, updated) }
        persistUnlocked(batchRowsMap = stagedBatches)
        batches[jti] = updated
    }

    @Synchronized fun commit(jti: String, teardown: Instant) = withLockedState {
        val record = batches[jti] ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (record.phase != BatchPhase.ASSOCIATED || record.statusEvidenceDigest == null) throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        requireEpochOpen(record.dpopJkt, record.epochId)
        val deadline = minOf(teardown, record.accessTokenExpiresAt, record.grantExpiresAt, record.nonceExpiresAt, record.proofExpiresAt)
        fun requireCommitTime(): Instant = clock.instant().also {
            if (it >= deadline) throw ProtocolFailure(FailureReason.TERMINAL_GONE)
        }
        val committed = record.copy(phase = BatchPhase.COMMITTED, committedAt = requireCommitTime())
        val stagedBatches = LinkedHashMap(batches).apply { put(jti, committed) }
        val stagedRestarts = LinkedHashMap(familyRestartStates).apply { remove(record.dpopJkt) }
        persistUnlocked(
            batchRowsMap = stagedBatches,
            familyRestartRows = stagedRestarts,
            beforePublish = { requireCommitTime() },
        )
        batches[jti] = committed
        familyRestartStates.remove(record.dpopJkt)
    }

    @Synchronized fun terminalIfUnclaimed(jti: String, expectedPhase: BatchPhase): Boolean = withLockedState {
        val record = batches[jti] ?: return@withLockedState false
        if (record.phase != expectedPhase || record.retiredAt != null || !isUnclaimed(record)) {
            return@withLockedState false
        }
        val purged = record.copy(
            phase = BatchPhase.TERMINAL,
            replayed = true,
            response = ExactBytes(ByteArray(0)),
            credentials = emptyList(),
        )
        val stagedBatches = LinkedHashMap(batches).apply { put(jti, purged) }
        persistUnlocked(batchRowsMap = stagedBatches)
        batches[jti] = purged
        true
    }

    @Synchronized fun markReplayed(jti: String) = withLockedState {
        val record = batches[jti] ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (record.replayed) throw ProtocolFailure(FailureReason.TERMINAL_GONE)
        val replayed = record.copy(
            replayed = true,
            response = ExactBytes(ByteArray(0)),
            credentials = emptyList(),
        )
        val stagedBatches = LinkedHashMap(batches).apply { put(jti, replayed) }
        persistUnlocked(batchRowsMap = stagedBatches)
        batches[jti] = replayed
    }

    @Synchronized fun purgeAtTeardown() = withLockedState(reuseLoaded = true, beforeReload = ::sweepStagingFiles) {
        val hasTransient = nonces.isNotEmpty() || dpopReplay.isNotEmpty() || extendedTokenUses.isNotEmpty() ||
            allocationIntents.isNotEmpty() || invalidNonceEpochs.isNotEmpty() || familyRestartStates.isNotEmpty()
        val hasUnerasedBatch = batches.values.any { !it.teardownErased }
        if (!hasTransient && !hasUnerasedBatch && teardownErased) return@withLockedState
        val erasedBatches = linkedMapOf<String, BatchRecord>()
        batches.values.forEach { record ->
            val receiptDigest = record.retirementReceiptDigest ?: record.retirementReceipt
                .takeIf { it.isNotEmpty() && it != "NONE" }
                ?.let { sha256Hex(it.toByteArray(java.nio.charset.StandardCharsets.US_ASCII)) }
            val erased = record.copy(
                grantJti = "",
                grantExpiresAt = Instant.EPOCH,
                accessTokenJti = "",
                accessTokenExpiresAt = Instant.EPOCH,
                epochId = "",
                wiaDigest = "",
                kaDigest = "",
                nonce = "",
                nonceExpiresAt = Instant.EPOCH,
                proofExpiresAt = Instant.EPOCH,
                dpopJkt = "",
                association = StatusAssociation(
                    record.association.profileId,
                    record.association.runId,
                    "",
                    UpstreamStatus("", 0, Instant.EPOCH),
                    UpstreamStatus("", 0, Instant.EPOCH),
                    emptyList(),
                    Instant.EPOCH,
                    Instant.EPOCH,
                ),
                credentials = emptyList(),
                response = ExactBytes(ByteArray(0)),
                retirementReceipt = "",
                replayed = true,
                teardownErased = true,
                retirementReceiptDigest = receiptDigest,
            )
            erasedBatches["erased:${record.generationId}"] = erased
        }
        persistUnlocked(
            nonceRows = emptyList(),
            dpopReplayRows = emptyMap(),
            allocationIntentRows = emptyList(),
            invalidNonceEpochRows = emptyMap(),
            familyRestartRows = emptyMap(),
            batchRowsMap = erasedBatches,
            extendedTokenRows = emptyMap(),
            storedTeardownErased = true,
        )
        nonces.clear()
        dpopReplay.clear()
        extendedTokenUses.clear()
        allocationIntents.clear()
        invalidNonceEpochs.clear()
        familyRestartStates.clear()
        batches.clear()
        batches.putAll(erasedBatches)
        teardownErased = true
    }

    private fun purgeRawUnlocked(shouldPurge: (BatchRecord) -> Boolean) {
        val updates = batches.filterValues {
            shouldPurge(it) && (it.credentials.isNotEmpty() || !it.response.isEmpty())
        }.mapValues { (_, record) ->
            // The replay allowance is exhausted. This flag also lets older readers decode erased bodies.
            record.copy(replayed = true, credentials = emptyList(), response = ExactBytes(ByteArray(0)))
        }
        if (updates.isEmpty()) return
        persistUnlocked(batchRowsMap = batches + updates)
        batches.putAll(updates)
    }

    @Synchronized fun beginDelivery(jti: String, requireReleaseOpen: () -> Unit) =
        withLockedState(reuseLoaded = true) {
            val record = batches[jti] ?: throw ProtocolFailure(FailureReason.CONFLICT)
            if (record.phase != BatchPhase.COMMITTED || record.retiredAt != null) {
                throw ProtocolFailure(FailureReason.TERMINAL_GONE)
            }
            requireReleaseOpen()
            if (record.deliveryInitiatedAt == null && record.deliveredAt == null) {
                saveDelivery(jti, record.copy(deliveryInitiatedAt = clock.instant(), deliveryTracked = true))
                try {
                    requireReleaseOpen()
                } catch (failure: Exception) {
                    saveDelivery(jti, record)
                    throw failure
                }
            }
        }

    @Synchronized fun confirmDelivery(jti: String) = withLockedState(reuseLoaded = true) {
        // Reload after streaming so confirmation cannot restore bytes erased by teardown or replay.
        val current = batches[jti] ?: return@withLockedState
        if (current.phase == BatchPhase.COMMITTED && current.deliveryInitiatedAt != null && current.deliveredAt == null) {
            saveDelivery(jti, current.copy(deliveredAt = clock.instant()))
        }
    }

    private fun saveDelivery(jti: String, record: BatchRecord) {
        persistUnlocked(batchRowsMap = LinkedHashMap(batches).apply { put(jti, record) })
        batches[jti] = record
    }

    @Synchronized fun cutover(generationId: Long, now: Instant) = withLockedState {
        val record = batches.values.singleOrNull { it.generationId == generationId && it.phase == BatchPhase.COMMITTED }
            ?: throw ProtocolFailure(FailureReason.CONFLICT)
        val existing = record.cutoverAt
        if (existing != null && existing != now) {
            // An older replica that dropped sub-second companion fields preserved the ceiling whole second;
            // accept the original fractional cutover idempotently without lowering the retirement barrier.
            val ceilingMatch = existing.nano == 0 && now.nano > 0 && ceilEpochSecond(now) == existing.epochSecond
            if (!ceilingMatch) throw ProtocolFailure(FailureReason.CONFLICT)
            return@withLockedState
        }
        val updated = record.copy(cutoverAt = now)
        val stagedBatches = LinkedHashMap(batches).apply { put(record.grantJti, updated) }
        persistUnlocked(batchRowsMap = stagedBatches)
        batches[record.grantJti] = updated
    }

    @Synchronized fun markRetired(generationId: Long, at: Instant) = withLockedState {
        val record = batches.values.singleOrNull { it.generationId == generationId } ?: throw ProtocolFailure(FailureReason.CONFLICT)
        val updated = record.copy(retiredAt = at)
        val stagedBatches = LinkedHashMap(batches).apply { put(record.grantJti, updated) }
        persistUnlocked(batchRowsMap = stagedBatches)
        batches[record.grantJti] = updated
    }

    @Synchronized fun committedGenerations(): List<BatchRecord> = withLockedState {
        batches.values.filter { it.phase == BatchPhase.COMMITTED }.map(BatchRecord::copySafe)
    }
    @Synchronized fun snapshot(): List<BatchRecord> = withLockedState { batches.values.map(BatchRecord::copySafe) }
    @Synchronized fun nonceCount(): Int = withLockedState { nonces.size }
    @Synchronized fun dpopReplayCount(): Int = withLockedState { dpopReplay.size }

    @Synchronized fun requireFirstInvalidNonce(familyJkt: String, epochId: String) = withLockedState {
        requireEpochOpen(familyJkt, epochId)
    }

    @Synchronized fun findInvalidNonceEpoch(familyJkt: String, epochId: String): InvalidNonceRecord? = withLockedState {
        invalidNonceEpochs["$familyJkt:$epochId"]
    }

    @Synchronized fun familyRestartState(familyJkt: String): FamilyRestartState? = withLockedState {
        familyRestartStates[familyJkt]
    }

    @Synchronized fun incompleteInvalidNonceRecords(familyJkt: String? = null): List<InvalidNonceRecord> = withLockedState {
        invalidNonceEpochs.values.filter { !it.complete && (familyJkt == null || it.familyJkt == familyJkt) }
    }

    private fun sameUtcDay(left: Instant, right: Instant): Boolean =
        left.atZone(java.time.ZoneOffset.UTC).toLocalDate() == right.atZone(java.time.ZoneOffset.UTC).toLocalDate()

    private fun requireEpochOpen(familyJkt: String, epochId: String) {
        if (invalidNonceEpochs.containsKey("$familyJkt:$epochId")) throw ProtocolFailure(FailureReason.SECOND_INVALID_NONCE)
    }

    @Synchronized fun recordInvalidNonceCleanup(
        familyJkt: String,
        command: EpochTerminalizationCommand,
        now: Instant,
    ): InvalidNonceRecord = withLockedState {
        val key = "$familyJkt:${command.epochId}"
        val existing = invalidNonceEpochs[key]
        if (existing != null) {
            if (!existing.complete && existing.matchesCommand(command)) {
                return@withLockedState existing
            }
            throw ProtocolFailure(FailureReason.SECOND_INVALID_NONCE)
        }
        if (command.grantJti in batches || command.grantJti in allocationIntents) throw ProtocolFailure(FailureReason.CONFLICT)
        val activeRestart = familyRestartStates[familyJkt]?.takeIf { sameUtcDay(it.firstOccurredAt, now) }
        val isSecond = activeRestart != null
        val record = InvalidNonceRecord(
            familyJkt = familyJkt,
            epochId = command.epochId,
            grantJti = command.grantJti,
            accessTokenJti = command.accessTokenJti,
            wiaDigest = command.wiaDigest,
            kaDigest = command.kaDigest,
            pidCleaned = false,
            walletCleaned = false,
            isSecond = isSecond,
            recordedAt = now,
        )
        val nextRestart = if (activeRestart != null) {
            activeRestart.copy(exhausted = true)
        } else {
            FamilyRestartState(familyJkt, command.epochId, now, exhausted = false)
        }
        val stagedEpochs = LinkedHashMap(invalidNonceEpochs).apply { put(key, record) }
        val stagedRestarts = LinkedHashMap(familyRestartStates).apply { put(familyJkt, nextRestart) }
        persistUnlocked(invalidNonceEpochRows = stagedEpochs, familyRestartRows = stagedRestarts)
        invalidNonceEpochs[key] = record
        familyRestartStates[familyJkt] = nextRestart
        record
    }

    @Synchronized fun markInvalidNonceCleanupStep(
        familyJkt: String,
        epochId: String,
        pidCleaned: Boolean? = null,
        walletCleaned: Boolean? = null,
    ): InvalidNonceRecord = withLockedState {
        val key = "$familyJkt:$epochId"
        val current = invalidNonceEpochs[key] ?: throw ProtocolFailure(FailureReason.CONFLICT)
        val updated = current.copy(
            pidCleaned = pidCleaned ?: current.pidCleaned,
            walletCleaned = walletCleaned ?: current.walletCleaned,
        )
        if (updated == current) return@withLockedState current
        val staged = LinkedHashMap(invalidNonceEpochs).apply { put(key, updated) }
        persistUnlocked(invalidNonceEpochRows = staged)
        invalidNonceEpochs[key] = updated
        updated
    }

    @Synchronized fun terminalizeInvalidNonce(familyJkt: String, epochId: String, grantJti: String) = withLockedState {
        requireEpochOpen(familyJkt, epochId)
        if (grantJti in batches || grantJti in allocationIntents) throw ProtocolFailure(FailureReason.CONFLICT)
        val now = clock.instant()
        val key = "$familyJkt:$epochId"
        val activeRestart = familyRestartStates[familyJkt]?.takeIf { sameUtcDay(it.firstOccurredAt, now) }
        val record = InvalidNonceRecord(
            familyJkt = familyJkt,
            epochId = epochId,
            grantJti = grantJti,
            accessTokenJti = "",
            wiaDigest = "",
            kaDigest = "",
            pidCleaned = true,
            walletCleaned = true,
            isSecond = activeRestart != null,
            recordedAt = now,
        )
        val nextRestart = activeRestart?.copy(exhausted = true)
            ?: FamilyRestartState(familyJkt, epochId, now, exhausted = false)
        val staged = LinkedHashMap(invalidNonceEpochs).apply { put(key, record) }
        val stagedRestarts = LinkedHashMap(familyRestartStates).apply { put(familyJkt, nextRestart) }
        persistUnlocked(invalidNonceEpochRows = staged, familyRestartRows = stagedRestarts)
        invalidNonceEpochs[key] = record
        familyRestartStates[familyJkt] = nextRestart
    }

    private val stagingPrefix get() = ".${absolutePath.fileName}.attestation-"

    private fun sweepStagingFiles() {
        val parent = absolutePath.parent
        var removed = false
        Files.newDirectoryStream(parent).use { entries ->
            for (file in entries) {
                val name = file.fileName.toString()
                val isStaging = name.startsWith(stagingPrefix) ||
                    (name.startsWith(".attestation-") && (name.endsWith(".new") || name.endsWith(".tmp"))) ||
                    name == "${absolutePath.fileName}.tmp" || name == ".${absolutePath.fileName}.tmp"
                if (isStaging && Files.isRegularFile(file, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                    removed = Files.deleteIfExists(file) || removed
                }
            }
        }
        if (removed) FileChannel.open(parent, StandardOpenOption.READ).use { it.force(true) }
    }

    private fun persistUnlocked(
        nonceRows: Collection<NonceState> = nonces.values,
        dpopReplayRows: Map<String, Instant> = dpopReplay,
        allocationIntentRows: Collection<AllocationIntent> = allocationIntents.values,
        invalidNonceEpochRows: Map<String, InvalidNonceRecord> = invalidNonceEpochs,
        familyRestartRows: Map<String, FamilyRestartState> = familyRestartStates,
        batchRowsMap: Map<String, BatchRecord> = batches,
        extendedTokenRows: Map<String, Instant> = extendedTokenUses,
        storedLastGenerationId: Long = lastGenerationId,
        storedTeardownErased: Boolean = teardownErased,
        beforePublish: () -> Unit = {},
    ) {
        val parent = Files.createDirectories(absolutePath.parent)
        val bytes = Jcs.encode(toNode(nonceRows, dpopReplayRows, allocationIntentRows, invalidNonceEpochRows,
            familyRestartRows, batchRowsMap, extendedTokenRows, storedLastGenerationId, storedTeardownErased))
        val temporary = Files.createTempFile(parent, stagingPrefix, ".new")
        try {
            FileChannel.open(temporary, StandardOpenOption.WRITE).use { file ->
                val buffer = java.nio.ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) file.write(buffer)
                file.force(true)
            }
            FileChannel.open(parent, StandardOpenOption.READ).use { directory ->
                beforePublish()
                Files.move(temporary, absolutePath, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                directory.force(true)
            }
        } finally {
            Files.deleteIfExists(temporary)
        }
    }

    private fun reloadUnlocked() {
        val loadedNonces = linkedMapOf<String, NonceState>()
        val loadedBatches = linkedMapOf<String, BatchRecord>()
        val loadedAllocationIntents = linkedMapOf<String, AllocationIntent>()
        val loadedDpopReplay = linkedMapOf<String, Instant>()
        val loadedExtendedTokenUses = linkedMapOf<String, Instant>()
        val loadedInvalidNonceEpochs = linkedMapOf<String, InvalidNonceRecord>()
        val loadedFamilyRestarts = linkedMapOf<String, FamilyRestartState>()
        var loadedLastGenerationId = 0L
        var loadedTeardownErased = false
        if (Files.exists(absolutePath)) {
            val bytes = Files.readAllBytes(absolutePath)
            val root = JSON.readTree(bytes.copyOf()) as? ObjectNode ?: error("invalid attestation state")
            Jcs.requireExact(bytes, root)
            loadedLastGenerationId = root["last_generation_id"]?.takeUnless(JsonNodeNull::isNull)?.longValue() ?: 0L
            loadedTeardownErased = root["teardown_erased"]?.takeUnless(JsonNodeNull::isNull)?.asBoolean() ?: false
            root["nonces"].forEach { rawRow ->
                val row = rawRow as ObjectNode
                val value = row["value"].asString()
                val requestDigest = row["request_digest"]?.takeUnless(JsonNodeNull::isNull)?.asString()
                val purpose = row["purpose"]?.asString()?.let(NoncePurpose::valueOf) ?: when {
                    '.' in value || requestDigest == "CONSUMED" -> NoncePurpose.EXTENDED
                    requestDigest != null -> NoncePurpose.POA
                    // An outstanding opaque nonce from an earlier version could belong to either route.
                    else -> return@forEach
                }
                val nonce = NonceState(value, requiredTime(row, "issued_at"), requiredTime(row, "expires_at"), requestDigest,
                    row["source"]?.takeUnless(JsonNodeNull::isNull)?.asString(), purpose)
                loadedNonces[nonce.value] = nonce
            }
            root["dpop_replay"].forEach { rawRow ->
                val row = rawRow as ObjectNode
                loadedDpopReplay[row["key"].asString()] = requiredTime(row, "expires_at")
            }
            root["extended_token_uses"]?.forEach { rawRow ->
                val row = rawRow as ObjectNode
                loadedExtendedTokenUses[row["jti"].asString()] = requiredTime(row, "expires_at")
            }
            val allocationValidity = root["allocation_intent_validity"]
            val allocationMeta = root["allocation_intent_meta"]
            root["allocation_intents"].forEach { row ->
                val grantJti = row["grant_jti"].asString()
                val meta = allocationMeta?.get(grantJti) as? ObjectNode
                val value = AllocationIntent(
                    grantJti = grantJti,
                    requestDigest = row["request_digest"].asString(),
                    associationId = row["association_id"].asString(),
                    batchValidUntil = allocationValidity?.get(grantJti)?.let(::instant),
                    generationId = meta?.get("generation_id")?.takeUnless(JsonNodeNull::isNull)?.longValue(),
                    createdAt = meta?.let { time(it, "created_at") },
                    priorGenerationId = meta?.get("prior_generation_id")?.takeUnless(JsonNodeNull::isNull)?.longValue(),
                    preparationLocked = meta?.get("preparation_locked")?.takeUnless(JsonNodeNull::isNull)?.asBoolean() ?: false,
                    dpopJkt = meta?.let { text(it, "dpop_jkt") },
                    grantExpiresAt = meta?.let { time(it, "grant_expires_at") },
                )
                loadedAllocationIntents[grantJti] = value
            }
            root["invalid_nonce_epochs"].forEach { rawRow ->
                val row = rawRow as ObjectNode
                val key = row["epoch_id"].asString()
                val familyJkt = text(row, "family_jkt") ?: key.substringBefore(':')
                val epochPart = text(row, "epoch") ?: key.substringAfter(':')
                val pidCleaned = row["pid_cleaned"]?.takeUnless(JsonNodeNull::isNull)?.asBoolean() ?: true
                val walletCleaned = row["wallet_cleaned"]?.takeUnless(JsonNodeNull::isNull)?.asBoolean() ?: true
                val isSecond = row["is_second"]?.takeUnless(JsonNodeNull::isNull)?.asBoolean() ?: (row["count"]?.asInt() == 2)
                loadedInvalidNonceEpochs[key] = InvalidNonceRecord(
                    familyJkt = familyJkt,
                    epochId = epochPart,
                    grantJti = text(row, "grant_jti") ?: "",
                    accessTokenJti = text(row, "access_token_jti") ?: "",
                    wiaDigest = text(row, "wia_digest") ?: "",
                    kaDigest = text(row, "ka_digest") ?: "",
                    pidCleaned = pidCleaned,
                    walletCleaned = walletCleaned,
                    isSecond = isSecond,
                    recordedAt = time(row, "recorded_at"),
                )
            }
            root["family_restart_states"]?.forEach { rawRow ->
                val row = rawRow as ObjectNode
                val familyJkt = row["family_jkt"].asString()
                loadedFamilyRestarts[familyJkt] = FamilyRestartState(
                    familyJkt = familyJkt,
                    firstEpochId = row["first_epoch_id"].asString(),
                    firstOccurredAt = requiredTime(row, "first_occurred_at"),
                    exhausted = row["exhausted"]?.takeUnless(JsonNodeNull::isNull)?.asBoolean() ?: false,
                )
            }
            root["batches"].forEach { rawRow ->
                val row = rawRow as ObjectNode
                val phase = BatchPhase.valueOf(row["phase"].asString())
                val replayed = row["replayed"].asBoolean()
                if (row["teardown_erased"]?.takeUnless(JsonNodeNull::isNull)?.asBoolean() == true) {
                    val generationId = row["generation_id"].asLong()
                    val association = StatusAssociation(
                        text(row, "profile_id") ?: CanonicalAttestationProfile.profileId,
                        text(row, "run_id") ?: "",
                        "",
                        UpstreamStatus("", 0, Instant.EPOCH),
                        UpstreamStatus("", 0, Instant.EPOCH),
                        emptyList(),
                        Instant.EPOCH,
                        Instant.EPOCH,
                    )
                    val record = BatchRecord(
                        bindingDigest = row["binding_digest"].asString(),
                        requestDigest = row["request_digest"].asString(),
                        grantJti = "",
                        grantExpiresAt = Instant.EPOCH,
                        accessTokenJti = "",
                        accessTokenExpiresAt = Instant.EPOCH,
                        epochId = "",
                        wiaDigest = "",
                        kaDigest = "",
                        nonce = "",
                        nonceExpiresAt = Instant.EPOCH,
                        proofExpiresAt = Instant.EPOCH,
                        dpopJkt = "",
                        association = association,
                        generationId = generationId,
                        credentials = emptyList(),
                        response = ExactBytes(ByteArray(0)),
                        phase = phase,
                        statusEvidenceDigest = text(row, "status_evidence_digest"),
                        retirementReceipt = "",
                        committedAt = time(row, "committed_at"),
                        replayed = true,
                        cutoverAt = time(row, "cutover_at"),
                        retiredAt = time(row, "retired_at"),
                        priorGenerationId = row["prior_generation_id"]?.takeUnless(JsonNodeNull::isNull)?.longValue(),
                        deliveredAt = time(row, "delivered_at"),
                        deliveryTracked = true,
                        deliveryInitiatedAt = time(row, "delivery_initiated_at"),
                        teardownErased = true,
                        retirementReceiptDigest = text(row, "retirement_receipt_digest"),
                    )
                    loadedBatches["erased:$generationId"] = record
                    return@forEach
                }
                val associationNode = row["association"]
                fun upstream(prefix: String) = UpstreamStatus(associationNode["${prefix}_status_uri"].asString(),
                    associationNode["${prefix}_status_index"].asInt(), instant(associationNode["${prefix}_status_exp"]))
                val referenceNodes = associationNode["proof_of_age_status_references"]
                val refs = (0 until referenceNodes.size()).map { index -> referenceNodes[index].let {
                    StatusReference(it["credential_ordinal"].asInt(), it["list_uri"].asString(), it["status_index"].asInt(), instant(it["credential_valid_until"]))
                } }
                val association = StatusAssociation(associationNode["profile_id"].asString(), associationNode["run_id"].asString(),
                    associationNode["association_id"].asString(), upstream("wia"), upstream("ka"), refs,
                    instant(associationNode["created_at"]), instant(associationNode["expires_at"]))
                val rawResponse = row["response"].asString()
                val response = when {
                    rawResponse.isEmpty() && (phase == BatchPhase.TERMINAL || replayed) -> ExactBytes(ByteArray(0))
                    else -> ExactBytes(decodeBase64Url(rawResponse))
                }
                val record = BatchRecord(row["binding_digest"].asString(), row["request_digest"].asString(), row["grant_jti"].asString(),
                    requiredTime(row, "grant_expires_at"), row["access_token_jti"].asString(),
                    requiredTime(row, "access_token_expires_at"), row["epoch_id"].asString(),
                    row["wia_digest"].asString(), row["ka_digest"].asString(), row["nonce"].asString(),
                    requiredTime(row, "nonce_expires_at"), requiredTime(row, "proof_expires_at"), row["dpop_jkt"].asString(), association,
                    row["generation_id"].asLong(), (0 until row["credentials"].size()).map { ExactBytes(decodeBase64Url(row["credentials"][it].asString())) },
                    response, phase,
                    text(row, "status_evidence_digest"), row["retirement_receipt"].asString(), time(row, "committed_at"),
                    replayed, time(row, "cutover_at"), time(row, "retired_at"),
                    row["prior_generation_id"]?.takeUnless(JsonNodeNull::isNull)?.longValue(), time(row, "delivered_at"),
                    deliveryTracked = phase != BatchPhase.COMMITTED || row.has("delivery_initiated_at"),
                    deliveryInitiatedAt = time(row, "delivery_initiated_at"),
                    teardownErased = false,
                    retirementReceiptDigest = text(row, "retirement_receipt_digest"))
                loadedBatches[record.grantJti] = record
            }
        }
        nonces.clear(); nonces.putAll(loadedNonces)
        batches.clear(); batches.putAll(loadedBatches)
        allocationIntents.clear(); allocationIntents.putAll(loadedAllocationIntents)
        dpopReplay.clear(); dpopReplay.putAll(loadedDpopReplay)
        extendedTokenUses.clear(); extendedTokenUses.putAll(loadedExtendedTokenUses)
        invalidNonceEpochs.clear(); invalidNonceEpochs.putAll(loadedInvalidNonceEpochs)
        familyRestartStates.clear(); familyRestartStates.putAll(loadedFamilyRestarts)
        teardownErased = loadedTeardownErased
        lastGenerationId = maxOf(
            loadedLastGenerationId,
            loadedBatches.values.maxOfOrNull(BatchRecord::generationId) ?: 0L,
            loadedAllocationIntents.values.mapNotNull(AllocationIntent::generationId).maxOrNull() ?: 0L,
        )
    }

    private fun toNode(
        storedNonces: Collection<NonceState>,
        storedDpopReplay: Map<String, Instant>,
        storedAllocationIntents: Collection<AllocationIntent>,
        storedInvalidNonceEpochs: Map<String, InvalidNonceRecord>,
        storedFamilyRestarts: Map<String, FamilyRestartState>,
        storedBatches: Map<String, BatchRecord>,
        storedExtendedTokens: Map<String, Instant>,
        storedLastGenerationId: Long,
        storedTeardownErased: Boolean,
    ): ObjectNode {
        val root = JSON.createObjectNode(); val nonceRows = JSON.createArrayNode()
        if (storedTeardownErased) root.put("teardown_erased", true)
        storedNonces.forEach { nonce ->
            val row = JSON.createObjectNode().putInstant("expires_at", nonce.expiresAt).putInstant("issued_at", nonce.issuedAt)
                .put("request_digest", nonce.requestDigest).put("purpose", nonce.purpose.name)
            nonce.source?.let { row.put("source", it) }
            nonceRows.add(row.put("value", nonce.value))
        }
        root.set("nonces", nonceRows)
        val replayRows = JSON.createArrayNode(); storedDpopReplay.forEach { (key, expiry) -> replayRows.add(JSON.createObjectNode().putInstant("expires_at", expiry).put("key", key)) }
        root.set("dpop_replay", replayRows)
        root.set("extended_token_uses", JSON.createArrayNode().also { rows ->
            storedExtendedTokens.forEach { (jti, expiry) ->
                rows.add(JSON.createObjectNode().put("jti", jti).putInstant("expires_at", expiry))
            }
        })
        val allocationValidity = JSON.createObjectNode()
        val allocationMeta = JSON.createObjectNode()
        root.set("allocation_intents", JSON.createArrayNode().also { rows ->
            storedAllocationIntents.forEach { intent ->
                rows.add(JSON.createObjectNode().put("association_id", intent.associationId).put("grant_jti", intent.grantJti)
                    .put("request_digest", intent.requestDigest))
                intent.batchValidUntil?.let { allocationValidity.put(intent.grantJti, it.epochSecond) }
                if (intent.generationId != null || intent.createdAt != null || intent.priorGenerationId != null ||
                    intent.preparationLocked || intent.dpopJkt != null || intent.grantExpiresAt != null
                ) {
                    val meta = JSON.createObjectNode()
                    intent.generationId?.let { meta.put("generation_id", it) }
                    intent.createdAt?.let { meta.putInstant("created_at", it) }
                    intent.priorGenerationId?.let { meta.put("prior_generation_id", it) }
                    if (intent.preparationLocked) meta.put("preparation_locked", true)
                    intent.dpopJkt?.let { meta.put("dpop_jkt", it) }
                    intent.grantExpiresAt?.let { meta.putInstant("grant_expires_at", it) }
                    allocationMeta.set(intent.grantJti, meta)
                }
            }
        })
        // Keep the canonical intent row shape and persist its expiry and preparation metadata in the same atomic write.
        root.set("allocation_intent_validity", allocationValidity)
        root.set("allocation_intent_meta", allocationMeta)
        root.put("last_generation_id", storedLastGenerationId)
        root.set("invalid_nonce_epochs", JSON.createArrayNode().also { rows ->
            storedInvalidNonceEpochs.forEach { (key, record) ->
                val node = JSON.createObjectNode()
                    .put("count", if (record.isSecond) 2 else 1)
                    .put("epoch_id", key)
                    .put("family_jkt", record.familyJkt)
                    .put("epoch", record.epochId)
                    .put("grant_jti", record.grantJti)
                    .put("access_token_jti", record.accessTokenJti)
                    .put("wia_digest", record.wiaDigest)
                    .put("ka_digest", record.kaDigest)
                    .put("pid_cleaned", record.pidCleaned)
                    .put("wallet_cleaned", record.walletCleaned)
                    .put("is_second", record.isSecond)
                record.recordedAt?.let { node.putInstant("recorded_at", it) }
                rows.add(node)
            }
        })
        if (storedFamilyRestarts.isNotEmpty()) {
            root.set("family_restart_states", JSON.createArrayNode().also { rows ->
                storedFamilyRestarts.values.forEach { state ->
                    rows.add(
                        JSON.createObjectNode()
                            .put("family_jkt", state.familyJkt)
                            .put("first_epoch_id", state.firstEpochId)
                            .putInstant("first_occurred_at", state.firstOccurredAt)
                            .put("exhausted", state.exhausted),
                    )
                }
            })
        }
        val batchRows = JSON.createArrayNode()
        storedBatches.values.forEach { record ->
            if (record.teardownErased) {
                val erasedNode = JSON.createObjectNode()
                    .put("teardown_erased", true)
                    .put("profile_id", record.association.profileId)
                    .put("run_id", record.association.runId)
                    .put("generation_id", record.generationId)
                    .put("phase", record.phase.name)
                    .put("binding_digest", record.bindingDigest)
                    .put("request_digest", record.requestDigest)
                    .put("status_evidence_digest", record.statusEvidenceDigest)
                    .putInstant("committed_at", record.committedAt)
                    .putCeilingInstant("cutover_at", record.cutoverAt)
                    .putInstant("retired_at", record.retiredAt)
                    .put("replayed", true)
                    .put("response", "")
                    .set("credentials", JSON.createArrayNode())
                record.retirementReceiptDigest?.let { erasedNode.put("retirement_receipt_digest", it) }
                record.priorGenerationId?.let { erasedNode.put("prior_generation_id", it) }
                if (record.deliveredAt != null) erasedNode.putCeilingInstant("delivered_at", record.deliveredAt)
                if (record.deliveryInitiatedAt != null) erasedNode.putCeilingInstant("delivery_initiated_at", record.deliveryInitiatedAt)
                batchRows.add(erasedNode)
                return@forEach
            }
            val association = JSON.createObjectNode().put("association_id", record.association.associationId)
                .put("created_at", record.association.createdAt.epochSecond).put("expires_at", record.association.expiresAt.epochSecond)
                .put("profile_id", record.association.profileId).put("run_id", record.association.runId)
                .put("wia_status_uri", record.association.wia.uri).put("wia_status_index", record.association.wia.index)
                .put("wia_status_exp", record.association.wia.expiresAt.epochSecond)
                .put("ka_status_uri", record.association.ka.uri).put("ka_status_index", record.association.ka.index)
                .put("ka_status_exp", record.association.ka.expiresAt.epochSecond)
                .set("proof_of_age_status_references", JSON.createArrayNode().also { rows -> record.association.references.forEach { ref ->
                    rows.add(JSON.createObjectNode().put("credential_ordinal", ref.ordinal).put("credential_valid_until", ref.validUntil.epochSecond)
                        .put("list_uri", ref.uri).put("status_index", ref.index))
                } })
            val batchNode = JSON.createObjectNode().put("binding_digest", record.bindingDigest).putInstant("committed_at", record.committedAt)
                .putCeilingInstant("cutover_at", record.cutoverAt).put("dpop_jkt", record.dpopJkt).put("generation_id", record.generationId)
                .putInstant("access_token_expires_at", record.accessTokenExpiresAt).put("access_token_jti", record.accessTokenJti)
                .put("epoch_id", record.epochId)
                .putInstant("grant_expires_at", record.grantExpiresAt).put("grant_jti", record.grantJti).put("ka_digest", record.kaDigest)
                .put("nonce", record.nonce).putInstant("nonce_expires_at", record.nonceExpiresAt).put("phase", record.phase.name)
                .putInstant("proof_expires_at", record.proofExpiresAt).put("replayed", record.replayed).put("request_digest", record.requestDigest)
                .put("response", B64.encodeToString(record.response.bytes())).putInstant("retired_at", record.retiredAt)
                .put("retirement_receipt", record.retirementReceipt).put("status_evidence_digest", record.statusEvidenceDigest)
                .put("wia_digest", record.wiaDigest).set("association", association)
                .set("credentials", JSON.createArrayNode().also { a -> record.credentials.forEach { a.add(B64.encodeToString(it.bytes())) } })
            // Older sweepers treat an absent confirmation field conservatively during dispatch.
            if (record.deliveredAt != null || (record.deliveryTracked && record.deliveryInitiatedAt == null)) {
                batchNode.putCeilingInstant("delivered_at", record.deliveredAt)
            }
            if (record.deliveryTracked) batchNode.putCeilingInstant("delivery_initiated_at", record.deliveryInitiatedAt)
            record.priorGenerationId?.let { batchNode.put("prior_generation_id", it) }
            batchRows.add(batchNode)
        }
        root.set("batches", batchRows)
        return root
    }

    private fun ceilEpochSecond(value: Instant): Long =
        if (value.nano > 0) value.epochSecond + 1L else value.epochSecond

    private fun ObjectNode.putCeilingInstant(name: String, value: Instant?): ObjectNode {
        if (value == null) return putNull(name)
        if (value.nano == 0) {
            put(name, value.epochSecond)
        } else {
            // Store the ceiling whole second under the canonical field and use distinct exact
            // companion field names (`_exact_epoch_second` + `_exact_nanos`, omitting `_nanos`)
            // so both pre-fc717e1c readers (which ignore companion fields) and fc717e1c readers
            // (which add `<name>_nanos` directly onto `<name>`) decode the safe ceiling whole
            // second without shifting +1s, while upgraded readers recover exact fractional precision.
            put(name, ceilEpochSecond(value))
            put("${name}_exact_epoch_second", value.epochSecond)
            put("${name}_exact_nanos", value.nano)
        }
        return this
    }

    private fun ObjectNode.putInstant(name: String, value: Instant?): ObjectNode {
        if (value == null) return putNull(name)
        // Always persist whole epoch seconds under the canonical field name so older replicas calling longValue()
        // stay rolling-upgrade compatible; carry sub-second precision in an optional companion integer field.
        put(name, value.epochSecond)
        if (value.nano != 0) put("${name}_nanos", value.nano)
        return this
    }

    private fun instant(node: tools.jackson.databind.JsonNode): Instant = when {
        node.isIntegralNumber -> Instant.ofEpochSecond(node.longValue())
        node.isString -> Instant.parse(node.asString())
        else -> error("invalid persisted instant")
    }
    private fun requiredTime(node: ObjectNode, name: String): Instant =
        time(node, name) ?: error("missing persisted instant: $name")
    private fun text(node: ObjectNode, name: String): String? = node[name]?.takeUnless { it.isNull }?.asString()
    private fun time(node: ObjectNode, name: String): Instant? {
        val raw = node[name]?.takeUnless { it.isNull } ?: return null
        if (raw.isIntegralNumber) {
            val exactEpochNode = node["${name}_exact_epoch_second"]?.takeUnless { it.isNull }
            val exactNanosNode = node["${name}_exact_nanos"]?.takeUnless { it.isNull }
                ?: if (exactEpochNode != null) node["${name}_nanos"]?.takeUnless { it.isNull } else null
            if (exactEpochNode != null || exactNanosNode != null) {
                require(exactEpochNode != null && exactEpochNode.isIntegralNumber) { "invalid persisted exact epoch second" }
                require(exactNanosNode != null && exactNanosNode.isIntegralNumber && exactNanosNode.canConvertToInt()) {
                    "invalid persisted exact instant nanos"
                }
                val nanos = exactNanosNode.intValue()
                require(nanos in 0..999_999_999) { "persisted instant nanos out of range" }
                return Instant.ofEpochSecond(exactEpochNode.longValue(), nanos.toLong())
            }
            val nanosNode = node["${name}_nanos"]?.takeUnless { it.isNull }
            if (nanosNode != null) {
                require(nanosNode.isIntegralNumber && nanosNode.canConvertToInt()) { "invalid persisted instant nanos" }
                val nanos = nanosNode.intValue()
                require(nanos in 0..999_999_999) { "persisted instant nanos out of range" }
                return Instant.ofEpochSecond(raw.longValue(), nanos.toLong())
            }
            return Instant.ofEpochSecond(raw.longValue())
        }
        if (raw.isString) return Instant.parse(raw.asString())
        error("invalid persisted instant")
    }
    private object JsonNodeNull { fun isNull(node: tools.jackson.databind.JsonNode): Boolean = node.isNull }

    private companion object {
        val LOCKS = ConcurrentHashMap<Path, ReentrantLock>()
    }
}
