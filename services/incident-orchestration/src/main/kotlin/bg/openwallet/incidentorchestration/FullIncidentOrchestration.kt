package bg.openwallet.incidentorchestration

import bg.openwallet.adapters.incidentnotif.GovernedHandoff
import bg.openwallet.adapters.incidentnotif.GovernedNotice
import bg.openwallet.adapters.incidentnotif.GovernedNotificationPort
import bg.openwallet.adapters.incidentnotif.Recipient
import java.io.IOException
import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import java.util.UUID

enum class IncidentApprovalRole { MAKER, CHECKER }
enum class IncidentFinding { POSSIBLE_COMPROMISE, CONTROL_DEGRADATION }
enum class ContainmentDecision { ISOLATE_SYNTHETIC_CONTROL, KEEP_MONITORING }
enum class IncidentPhase { INTAKE, TRIAGE, PROPOSAL, APPROVAL, CONTAINMENT, DISPATCH }
enum class IncidentProgressState { PENDING, FAILED, COMMITTED }
enum class IncidentProgressReason {
    UNKNOWN_CASE, CAPACITY, INVALID_TRANSITION, MISSING_AUTHORITY, ROLE_DENIED, SAME_PERSON, SAME_KEY,
    APPROVAL_EXPIRED, REPLAY_CONFLICT, BACKEND_TIMEOUT, RETRYABLE_FAILURE, FINAL_FAILURE, DEADLINE_EXPIRED,
}

data class VerifiedIncidentPrincipal(
    val subject: String,
    val keyThumbprint: String,
    val role: IncidentApprovalRole,
    val expiresAt: Instant,
)

/** The IAM connector must verify the exact command binding, audience, principal and approval key. */
fun interface IncidentAuthority {
    fun verify(commandDigest: String, proof: String): VerifiedIncidentPrincipal?
}

fun interface SyntheticContainmentPort {
    /** Replays of the same execution ID reconcile the original action. */
    fun execute(executionId: UUID, decision: ContainmentDecision): ActionOutcome
}

fun interface IncidentDeliveryReceipts {
    /** Checks the receiver's durable receipt for the original dispatch without sending a notice. */
    fun received(dispatchId: UUID, recipient: Recipient): Boolean
}

internal fun isTerminalActionOutcome(state: String?, reason: String?): Boolean =
    state == IncidentProgressState.COMMITTED.name || reason == IncidentProgressReason.FINAL_FAILURE.name ||
        reason == IncidentProgressReason.DEADLINE_EXPIRED.name

data class IncidentProgress(
    val caseId: UUID,
    val phase: IncidentPhase,
    val state: IncidentProgressState,
    val reason: IncidentProgressReason? = null,
)

sealed interface FullIncidentResult {
    data class Recorded(val progress: IncidentProgress, val replayed: Boolean = false) : FullIncidentResult
    data class Refused(val reason: IncidentProgressReason) : FullIncidentResult
}

data class FullIncidentAudit(
    val caseId: UUID,
    val phase: IncidentPhase,
    val state: IncidentProgressState,
    val occurredAt: Instant,
    val reference: String,
)

/** FULL-profile case workflow with durable intent recorded before each external side effect. */
class FullIncidentOrchestration(
    statePath: Path,
    private val runId: String,
    private val clock: () -> Instant,
    private val authority: IncidentAuthority,
    private val containment: SyntheticContainmentPort,
    private val notifications: GovernedNotificationPort,
    private val receipts: IncidentDeliveryReceipts = IncidentDeliveryReceipts { _, _ -> false },
) : AutoCloseable {
    private val namespace = digestStrings("SYNTHETIC_FULL_V1", "incident-orchestration", runId)
    private val store: IncidentStateStore

    init {
        require(runId.matches(Regex("[A-Za-z0-9_-]{16,64}")))
        store = IncidentStateStore(statePath)
        try {
            require(store.entries().all { it.metadata["namespace"] == namespace }) { "wrong incident profile or run" }
        } catch (failure: Throwable) {
            try { store.close() } catch (closeFailure: Throwable) { failure.addSuppressed(closeFailure) }
            throw failure
        }
    }

    @Synchronized
    override fun close() = store.close()

    @Synchronized
    fun intake(commandId: UUID, finding: IncidentFinding): FullIncidentResult {
        val digest = digestStrings(IncidentPhase.INTAKE.name, finding.name)
        existing(commandId)?.let { return replay(it, digest) }
        val detectedAt = clock()
        return append(UUID.randomUUID(), commandId, digest, IncidentPhase.INTAKE, IncidentProgressState.COMMITTED,
            mapOf("finding" to finding.name, "deadline" to detectedAt.plus(Duration.ofHours(24)).toString()), detectedAt)
    }

    @Synchronized
    fun triage(commandId: UUID, caseId: UUID, impact: ReliabilityImpact, proof: String): FullIncidentResult {
        val entries = case(caseId) ?: return refused(IncidentProgressReason.UNKNOWN_CASE)
        val digest = binding(IncidentPhase.TRIAGE, caseId, commandId, impact.name)
        val reviewer = principal(digest, proof) ?: return refused(IncidentProgressReason.MISSING_AUTHORITY)
        if (!clock().isBefore(reviewer.expiresAt)) return refused(IncidentProgressReason.APPROVAL_EXPIRED)
        val actor = actorDigest(reviewer)
        existing(commandId)?.let { return replay(it, digest, actor) }
        if (entries.any { it.kind == IncidentPhase.TRIAGE.name }) return refused(IncidentProgressReason.INVALID_TRANSITION)
        return append(caseId, commandId, digest, IncidentPhase.TRIAGE, IncidentProgressState.COMMITTED,
            mapOf("impact" to impact.name, "actor" to actor))
    }

    @Synchronized
    fun propose(commandId: UUID, caseId: UUID, decision: ContainmentDecision, proof: String): FullIncidentResult {
        val entries = case(caseId) ?: return refused(IncidentProgressReason.UNKNOWN_CASE)
        val digest = binding(IncidentPhase.PROPOSAL, caseId, commandId, decision.name)
        val maker = principal(digest, proof) ?: return refused(IncidentProgressReason.MISSING_AUTHORITY)
        if (maker.role != IncidentApprovalRole.MAKER) return refused(IncidentProgressReason.ROLE_DENIED)
        if (!clock().isBefore(maker.expiresAt)) return refused(IncidentProgressReason.APPROVAL_EXPIRED)
        val actor = actorDigest(maker)
        val key = keyDigest(maker)
        existing(commandId)?.let { return replay(it, digest, actor, key) }
        if (entries.none { it.kind == IncidentPhase.TRIAGE.name } || entries.any { it.kind == IncidentPhase.PROPOSAL.name }) {
            return refused(IncidentProgressReason.INVALID_TRANSITION)
        }
        return append(caseId, commandId, digest, IncidentPhase.PROPOSAL, IncidentProgressState.PENDING,
            mapOf("decision" to decision.name, "actor" to actor, "key" to key, "authority_expiry" to maker.expiresAt.toString()))
    }

    @Synchronized
    fun approve(commandId: UUID, caseId: UUID, proposalId: UUID, proof: String): FullIncidentResult {
        val entries = case(caseId) ?: return refused(IncidentProgressReason.UNKNOWN_CASE)
        val proposal = existing(proposalId)?.takeIf { it.caseId == caseId.toString() && it.kind == IncidentPhase.PROPOSAL.name }
            ?: return refused(IncidentProgressReason.INVALID_TRANSITION)
        val digest = binding(IncidentPhase.APPROVAL, caseId, commandId, proposal.contentHash)
        val checker = principal(digest, proof) ?: return refused(IncidentProgressReason.MISSING_AUTHORITY)
        if (checker.role != IncidentApprovalRole.CHECKER) return refused(IncidentProgressReason.ROLE_DENIED)
        val actor = actorDigest(checker)
        val key = keyDigest(checker)
        if (proposal.metadata["actor"] == actor) return refused(IncidentProgressReason.SAME_PERSON)
        if (proposal.metadata["key"] == key) return refused(IncidentProgressReason.SAME_KEY)
        val now = clock()
        if (!now.isBefore(checker.expiresAt)) return refused(IncidentProgressReason.APPROVAL_EXPIRED)
        existing(commandId)?.let { return replay(it, digest, actor, key) }
        if (!now.isBefore(Instant.parse(proposal.metadata.getValue("authority_expiry")))) {
            return refused(IncidentProgressReason.APPROVAL_EXPIRED)
        }
        if (entries.any { it.kind == IncidentPhase.APPROVAL.name }) return refused(IncidentProgressReason.INVALID_TRANSITION)
        return append(caseId, commandId, digest, IncidentPhase.APPROVAL, IncidentProgressState.COMMITTED,
            mapOf("proposal" to proposal.contentHash, "actor" to actor, "key" to key,
                "decision" to proposal.metadata.getValue("decision")))
    }

    @Synchronized
    fun contain(commandId: UUID, caseId: UUID): FullIncidentResult {
        val entries = case(caseId) ?: return refused(IncidentProgressReason.UNKNOWN_CASE)
        val approval = entries.singleOrNull { it.kind == IncidentPhase.APPROVAL.name }
            ?: return refused(IncidentProgressReason.INVALID_TRANSITION)
        val decision = ContainmentDecision.valueOf(approval.metadata.getValue("decision"))
        if (decision != ContainmentDecision.ISOLATE_SYNTHETIC_CONTROL) return refused(IncidentProgressReason.INVALID_TRANSITION)
        return execute(
            caseId, commandId, IncidentPhase.CONTAINMENT, approval.contentHash,
            entries.firstOrNull { it.kind == IncidentPhase.CONTAINMENT.name },
        ) { hopId ->
            when (containment.execute(hopId, decision)) {
                ActionOutcome.PENDING -> IncidentProgress(caseId, IncidentPhase.CONTAINMENT, IncidentProgressState.PENDING)
                ActionOutcome.SUCCEEDED -> IncidentProgress(caseId, IncidentPhase.CONTAINMENT, IncidentProgressState.COMMITTED)
                ActionOutcome.FAILED_RETRYABLE -> failed(caseId, IncidentPhase.CONTAINMENT, IncidentProgressReason.RETRYABLE_FAILURE)
                ActionOutcome.FAILED_FINAL -> failed(caseId, IncidentPhase.CONTAINMENT, IncidentProgressReason.FINAL_FAILURE)
            }
        }
    }

    @Synchronized
    fun dispatch(commandId: UUID, caseId: UUID, recipient: Recipient): FullIncidentResult {
        val entries = case(caseId) ?: return refused(IncidentProgressReason.UNKNOWN_CASE)
        val detection = entries.firstOrNull { it.kind == IncidentPhase.INTAKE.name }
        val contained = entries.lastOrNull {
            it.kind == IncidentPhase.CONTAINMENT.name && it.metadata["state"] == IncidentProgressState.COMMITTED.name
        }
        val deadline = detection?.metadata?.get("deadline")?.let(Instant::parse)
        return execute(
            caseId, commandId, IncidentPhase.DISPATCH, recipient.name,
            entries.firstOrNull { it.kind == IncidentPhase.DISPATCH.name && it.metadata["target"] == recipient.name },
            requirePrerequisites = {
                when {
                    detection == null || deadline == null -> IncidentProgressReason.DEADLINE_EXPIRED
                    contained == null -> IncidentProgressReason.INVALID_TRANSITION
                    else -> null
                }
            },
        ) { hopId ->
            checkNotNull(detection)
            checkNotNull(contained)
            checkNotNull(deadline)
            if (receipts.received(hopId, recipient)) {
                return@execute IncidentProgress(caseId, IncidentPhase.DISPATCH, IncidentProgressState.COMMITTED)
            }
            if (!clock().isBefore(deadline)) return@execute failed(caseId, IncidentPhase.DISPATCH, IncidentProgressReason.DEADLINE_EXPIRED)
            when (val handoff = notifications.dispatch(GovernedNotice(hopId, recipient, 1, detection.occurredAt, contained.occurredAt, deadline))) {
                is GovernedHandoff.Pending -> IncidentProgress(caseId, IncidentPhase.DISPATCH, IncidentProgressState.PENDING)
                GovernedHandoff.Committed -> IncidentProgress(caseId, IncidentPhase.DISPATCH, IncidentProgressState.COMMITTED)
                is GovernedHandoff.Failed -> failed(caseId, IncidentPhase.DISPATCH,
                    if (handoff.retryable) IncidentProgressReason.RETRYABLE_FAILURE else IncidentProgressReason.FINAL_FAILURE)
            }
        }
    }

    @Synchronized
    fun audit(): List<FullIncidentAudit> = store.entries().map {
        val progress = progress(it)
        FullIncidentAudit(progress.caseId, progress.phase, progress.state, it.occurredAt, it.contentHash)
    }

    @Synchronized
    fun purgeExpiredData() = store.purge(clock())

    private fun execute(
        caseId: UUID,
        commandId: UUID,
        phase: IncidentPhase,
        target: String,
        priorIntent: JournalEntry?,
        requirePrerequisites: () -> IncidentProgressReason? = { null },
        operation: (UUID) -> IncidentProgress,
    ): FullIncidentResult {
        val digest = binding(phase, caseId, commandId, target)
        val id = localCommand(commandId)
        val intent = existing(commandId)
        if (intent != null && intent.metadata["binding"] != digest || priorIntent != null && priorIntent.commandId != id) {
            return refused(IncidentProgressReason.REPLAY_CONFLICT)
        }
        val history = store.entries().filter { it.metadata["intent"] == id }
        if (history.any { it.caseId != caseId.toString() || it.metadata["binding"] != digest }) return refused(IncidentProgressReason.REPLAY_CONFLICT)
        val previous = history.lastOrNull()?.let(::progress)
        if (previous != null && isTerminalActionOutcome(previous.state.name, previous.reason?.name)) {
            return FullIncidentResult.Recorded(previous, replayed = true)
        }
        requirePrerequisites()?.let { return refused(it) }
        if (intent != null && !store.hasOutcomeSlot()) return refused(IncidentProgressReason.CAPACITY)
        val hopId = intent?.metadata?.get("hop")?.let(UUID::fromString) ?: UUID.randomUUID().also {
            val created = append(caseId, commandId, digest, phase, IncidentProgressState.PENDING,
                mapOf("hop" to it.toString(), "target" to target))
            if (created is FullIncidentResult.Refused) return created
        }
        val result = try {
            operation(hopId)
        } catch (_: IOException) {
            failed(caseId, phase, IncidentProgressReason.BACKEND_TIMEOUT)
        }
        if (previous == result) return FullIncidentResult.Recorded(result, replayed = true)
        val details = mapOf("intent" to id) + (result.reason?.let { mapOf("reason" to it.name) } ?: emptyMap())
        val recorded = append(caseId, UUID.randomUUID(), digest, phase, result.state, details)
        // At capacity the intent already records an initial pending result.
        return if (recorded == refused(IncidentProgressReason.CAPACITY) &&
            previous == null && result.state == IncidentProgressState.PENDING
        ) FullIncidentResult.Recorded(result, replayed = intent != null) else recorded
    }

    private fun append(
        caseId: UUID,
        commandId: UUID,
        binding: String,
        phase: IncidentPhase,
        state: IncidentProgressState,
        metadata: Map<String, String>,
        now: Instant = clock(),
    ): FullIncidentResult = when (val result = store.append(
        caseId.toString(), localCommand(commandId), phase.name, now,
        metadata + mapOf("namespace" to namespace, "binding" to binding, "state" to state.name),
    )) {
        is CommandResult.Accepted -> FullIncidentResult.Recorded(progress(result.entry))
        is CommandResult.Replayed -> FullIncidentResult.Recorded(progress(result.entry), replayed = true)
        is CommandResult.Refused -> refused(
            if (result.reason == IncidentRefusal.CAPACITY) IncidentProgressReason.CAPACITY
            else IncidentProgressReason.REPLAY_CONFLICT,
        )
    }

    private fun replay(entry: JournalEntry, binding: String, actor: String? = null, key: String? = null): FullIncidentResult =
        if (entry.metadata["binding"] == binding && entry.metadata["actor"] == actor && entry.metadata["key"] == key) {
            FullIncidentResult.Recorded(progress(entry), replayed = true)
        } else refused(IncidentProgressReason.REPLAY_CONFLICT)

    private fun progress(entry: JournalEntry) = IncidentProgress(
        UUID.fromString(entry.caseId), IncidentPhase.valueOf(entry.kind),
        IncidentProgressState.valueOf(entry.metadata.getValue("state")),
        entry.metadata["reason"]?.let(IncidentProgressReason::valueOf),
    )

    private fun principal(digest: String, proof: String): VerifiedIncidentPrincipal? =
        authority.verify(digest, proof)?.takeIf { it.subject.isNotBlank() && it.keyThumbprint.isNotBlank() }

    private fun actorDigest(principal: VerifiedIncidentPrincipal) = digestStrings(namespace, "actor", principal.subject)
    private fun keyDigest(principal: VerifiedIncidentPrincipal) = digestStrings(namespace, "key", principal.keyThumbprint)
    private fun case(caseId: UUID) = store.entries().filter { it.caseId == caseId.toString() }.takeIf { it.isNotEmpty() }
    private fun existing(commandId: UUID) = store.entries().firstOrNull { it.commandId == localCommand(commandId) }
    private fun localCommand(commandId: UUID) = digestStrings(namespace, "orchestration-command", commandId.toString())
    private fun refused(reason: IncidentProgressReason) = FullIncidentResult.Refused(reason)
    private fun failed(caseId: UUID, phase: IncidentPhase, reason: IncidentProgressReason) =
        IncidentProgress(caseId, phase, IncidentProgressState.FAILED, reason)

    companion object {
        fun binding(phase: IncidentPhase, caseId: UUID, commandId: UUID, target: String): String =
            digestStrings("BGOW_FULL_INCIDENT_COMMAND_V1", phase.name, caseId.toString(), commandId.toString(), target)
    }
}
