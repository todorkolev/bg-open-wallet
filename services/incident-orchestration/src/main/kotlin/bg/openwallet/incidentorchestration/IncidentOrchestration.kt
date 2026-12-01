package bg.openwallet.incidentorchestration

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.channels.OverlappingFileLockException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap

const val INCIDENT_PROFILE_ID: String = "SYNTHETIC_E2E_V1"
internal const val JOURNAL_LOCK_FILE = ".incident-journal.lock"
private const val LEGACY_STORE_MAGIC = "BGOW_INCIDENT_STATE_V1"
private const val SEGMENTED_STORE_MAGIC = "BGOW_INCIDENT_STATE_V2"
private const val STORE_MAGIC = "BGOW_INCIDENT_STATE_V3"
private const val MAX_SNAPSHOT_COUNT = 100_000
private const val ESCALATION_PREFIX = "escalation:"
private val HASH_PATTERN = Regex("[0-9a-f]{64}")
private const val ZERO_HASH = "0000000000000000000000000000000000000000000000000000000000000000"
private val PAYLOAD_RETENTION: Duration = Duration.ofHours(24)
private val METADATA_RETENTION: Duration = Duration.ofDays(30)

enum class WorkflowState { ASSESSING, MONITORING, DECISION_PENDING, SUSPENDED, REESTABLISHED, WITHDRAWAL_PENDING, WITHDRAWN }
enum class ReliabilityImpact { AFFECTED, NOT_AFFECTED, UNDETERMINED }
enum class SyntheticDecisionValue {
    SYNTHETIC_ONLY_NO_MEASURE,
    SYNTHETIC_ONLY_SUSPEND,
    SYNTHETIC_ONLY_REESTABLISH,
    SYNTHETIC_ONLY_WITHDRAW,
    SYNTHETIC_ONLY_ASSOCIATED_UNIT_REVOCATION,
}
enum class IncidentRefusal {
    UNKNOWN_CASE,
    CAPACITY,
    DUPLICATE_COMMAND_CONFLICT,
    MISSING_NAMED_AUTHORITY,
    FOUR_EYES_ROLE_COLLISION,
    FOUR_EYES_ACTOR_COLLISION,
    INVALID_WORKFLOW_TRANSITION,
    UNAUTHORIZED_ACTION,
    DELIVERY_STATUS_NOT_AUTHORITY_DECISION,
}
enum class ActionOutcome { PENDING, SUCCEEDED, FAILED_RETRYABLE, FAILED_FINAL }
enum class StatusWorkKind { SOLUTION_STATUS, ASSOCIATED_UNIT_REVOCATION }
enum class RecipientScope { NATIONAL_SPOC, COMMISSION, AFFECTED_USERS, REGISTERED_RPS }
enum class SyntheticDeliveryState { QUEUED, HANDED_OFF, RECEIVED, FAILED_RETRYABLE, FAILED_FINAL, EXPIRED, DELETED }
enum class DeadlineKind { RECIPIENT_NOTICE_24H, REMEDIATION_THREE_MONTHS, WITHDRAWAL_ACTION_72H }
enum class EscalationTaskKind { NOTICE_DEADLINE_OVERDUE, WITHDRAWAL_DECISION_REQUIRED, WITHDRAWAL_ACTION_OVERDUE }

data class NamedRole(val actor: String, val role: String)
data class FourEyesApproval(val decisionOwner: String, val maker: NamedRole, val checker: NamedRole)
data class IncidentAlert(val caseId: String, val affectedScope: String, val possibleCompromiseDescription: String)
data class IncidentAssessment(
    val reliabilityImpact: ReliabilityImpact,
    val affectedSolutionScope: String,
    val reviewer: NamedRole,
    val authorityReviewRequired: Boolean,
)

sealed interface IncidentAction {
    val actor: NamedRole
    val deadline: Instant
    val outcome: ActionOutcome
}
data class PortabilityAction(
    override val actor: NamedRole,
    override val deadline: Instant,
    override val outcome: ActionOutcome,
) : IncidentAction {
    val availabilityPreserved: Boolean get() = true
}
data class StatusAction(
    override val actor: NamedRole,
    override val deadline: Instant,
    override val outcome: ActionOutcome,
    val workKind: StatusWorkKind,
) : IncidentAction
data class ContainmentAction(
    override val actor: NamedRole,
    override val deadline: Instant,
    override val outcome: ActionOutcome,
    val controlReference: String,
) : IncidentAction
data class RecipientNoticeAction(
    override val actor: NamedRole,
    override val deadline: Instant,
    override val outcome: ActionOutcome,
    val recipient: RecipientScope,
    val packageVersion: Int,
) : IncidentAction

data class StoragePolicy(
    val payloadRetention: Duration = PAYLOAD_RETENTION,
    val metadataRetention: Duration = METADATA_RETENTION,
    val backupEnabled: Boolean = false,
    val archiveEnabled: Boolean = false,
)

class JournalEntry internal constructor(
    val sequence: Long,
    val caseId: String,
    val commandId: String,
    val commandDigest: String,
    val kind: String,
    val occurredAt: Instant,
    val previousHash: String,
    val contentHash: String,
    metadata: Map<String, String>,
) {
    private val storedMetadata = Collections.unmodifiableMap(metadata.toSortedMap())
    val metadata: Map<String, String> get() = storedMetadata.toMap()
}

data class AuditRecord(
    val sequence: Long,
    val caseDigest: String,
    val entryDigest: String,
    val eventKind: String,
    val occurredAt: Instant,
)
data class DeadlineEscalationTask(
    val caseId: String,
    val kind: EscalationTaskKind,
    val deadline: Instant,
    val authorityOutcome: String = "NONE_AUTOMATION_PROHIBITED",
)
data class DrillReport(
    val caseId: String,
    val noticeDeadline: Instant,
    val remediationDeadline: Instant,
    val withdrawalActionDeadline: Instant,
    val actionKinds: List<String>,
    val recipientPackageReferences: Map<RecipientScope, String>,
    val cirasShapedFields: List<String>,
    val authorityContacted: Boolean = false,
    val memberStateDecisionClaimed: Boolean = false,
)
sealed interface CommandResult {
    data class Accepted(val entry: JournalEntry) : CommandResult
    data class Replayed(val entry: JournalEntry) : CommandResult
    data class Refused(val reason: IncidentRefusal) : CommandResult
}

internal data class PayloadRecord(
    val caseId: String,
    val affectedScope: String,
    val possibleCompromiseDescription: String,
    val expiresAt: Instant,
)

internal data class ScheduledDeadline(val commandId: String, val kind: DeadlineKind, val dueAt: Instant)

internal data class PendingDeadline(
    val sourceHash: String,
    val caseId: String,
    val kind: DeadlineKind,
    val dueAt: Instant,
    val state: WorkflowState,
) {
    fun integrityHash() = digestStrings(sourceHash, caseId, kind.name, dueAt.toString(), state.name)
}

private sealed interface JournalSegment {
    val firstSequence: Long
    val lastSequence: Long
    val previousHash: String
    val contentHash: String
}

private data class RetainedEntry(val entry: JournalEntry) : JournalSegment {
    override val firstSequence get() = entry.sequence
    override val lastSequence get() = entry.sequence
    override val previousHash get() = entry.previousHash
    override val contentHash get() = entry.contentHash
}

/** Hash boundaries for a contiguous run of expired entries, without their case or event metadata. */
private data class PrunedRange(
    override val firstSequence: Long,
    override val lastSequence: Long,
    override val previousHash: String,
    override val contentHash: String,
) : JournalSegment

/** Atomic path snapshot of an in-memory append-only journal. There is no backup or replica surface. */
internal class IncidentStateStore(statePath: Path) : AutoCloseable {
    private val path = statePath.toAbsolutePath().normalize()
    private val parent: Path
    private val temporaryPrefix = ".${path.fileName}.stage-"
    private val journal = mutableListOf<JournalSegment>()
    private val payloads = linkedMapOf<String, PayloadRecord>()
    private val pendingDeadlines = linkedMapOf<String, PendingDeadline>()
    private val lockChannel: FileChannel

    init {
        require(path.fileName.toString() != JOURNAL_LOCK_FILE)
        parent = Files.createDirectories(path.parent).toRealPath()
        check(openRoots.add(parent)) { "incident journal root is already in use" }
        try {
            lockChannel = openJournalLock(parent)
            try {
                load()
                Files.newDirectoryStream(parent) { entry ->
                    entry.fileName.toString().startsWith(temporaryPrefix) && entry.fileName.toString().endsWith(".new")
                }.use { entries -> entries.forEach(Files::deleteIfExists) }
            } catch (failure: Throwable) {
                try { lockChannel.close() } catch (closeFailure: Throwable) { failure.addSuppressed(closeFailure) }
                throw failure
            }
        } catch (failure: Throwable) {
            openRoots.remove(parent)
            throw failure
        }
    }

    private fun openJournalLock(root: Path): FileChannel {
        val channel = FileChannel.open(root.resolve(JOURNAL_LOCK_FILE),
            StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)
        try {
            val rootLock = try { channel.tryLock() } catch (_: OverlappingFileLockException) { null }
            check(rootLock != null) { "incident journal root is already in use" }
            return channel
        } catch (failure: Throwable) {
            try { channel.close() } catch (closeFailure: Throwable) { failure.addSuppressed(closeFailure) }
            throw failure
        }
    }

    @Synchronized
    override fun close() {
        if (!lockChannel.isOpen) return
        try { lockChannel.close() } finally { openRoots.remove(parent) }
    }

    private companion object {
        // Opening and closing another descriptor can release POSIX locks owned by this JVM.
        val openRoots = ConcurrentHashMap.newKeySet<Path>()
    }

    private fun requireOpen() = check(lockChannel.isOpen) { "incident journal is closed" }

    @Synchronized
    fun append(
        caseId: String,
        commandId: String,
        kind: String,
        occurredAt: Instant,
        metadata: Map<String, String>,
        deadlines: List<ScheduledDeadline> = emptyList(),
        payload: PayloadRecord? = null,
        escalationOf: String? = null,
    ): CommandResult {
        requireOpen()
        val retained = entries().associateBy(JournalEntry::commandId)
        val commandDigest = digestStrings("command", caseId, kind, canonicalMetadata(metadata))
        retained[commandId]?.let { existing ->
            return if (existing.commandDigest == commandDigest) CommandResult.Replayed(existing)
            else CommandResult.Refused(IncidentRefusal.DUPLICATE_COMMAND_CONFLICT)
        }
        if (deadlines.any { it.commandId in retained } ||
            (escalationOf == null && commandId.startsWith(ESCALATION_PREFIX)) ||
            (escalationOf != null && escalationOf !in pendingDeadlines)
        ) return CommandResult.Refused(IncidentRefusal.DUPLICATE_COMMAND_CONFLICT)

        // The journaled intent reserves a slot until a terminal outcome settles it.
        val pendingOutcomes = mutableSetOf<String>()
        for (entry in retained.values) {
            if ("hop" in entry.metadata) pendingOutcomes += entry.commandId
            if (isTerminalActionOutcome(entry.metadata["state"], entry.metadata["reason"])) {
                entry.metadata["intent"]?.let(pendingOutcomes::remove)
            }
        }
        val neededSlots = 1 + deadlines.size
        val reserve = if ("hop" in metadata) 1 else 0
        val settlesReservation = metadata["intent"] in pendingOutcomes &&
            isTerminalActionOutcome(metadata["state"], metadata["reason"])
        val remainingSlots = MAX_SNAPSHOT_COUNT - journal.size
        val unreservedSlots = maxOf(0, remainingSlots - pendingOutcomes.size)
        val outcomeSlot = if (settlesReservation) 1 else 0
        if (neededSlots > remainingSlots || neededSlots + reserve > unreservedSlots + outcomeSlot) {
            return CommandResult.Refused(IncidentRefusal.CAPACITY)
        }

        val appended = mutableListOf<RetainedEntry>()
        fun stage(id: String, entryKind: String, fields: Map<String, String>): JournalEntry {
            val predecessor = appended.lastOrNull() ?: journal.lastOrNull()
            val prior = predecessor?.contentHash ?: ZERO_HASH
            val sequence = predecessor?.let { Math.incrementExact(it.lastSequence) } ?: 0L
            val digest = digestStrings("command", caseId, entryKind, canonicalMetadata(fields))
            val hash = entryHash(sequence, caseId, id, digest, entryKind, occurredAt, prior, fields)
            return JournalEntry(sequence, caseId, id, digest, entryKind, occurredAt, prior, hash, fields)
                .also { appended += RetainedEntry(it) }
        }

        val entry = stage(commandId, kind, metadata)
        deadlines.forEach { deadline ->
            stage(deadline.commandId, "DEADLINE", mapOf(
                "deadline" to deadline.dueAt.toString(),
                "deadline_kind" to deadline.kind.name,
                "project_state" to metadata.getValue("project_state"),
            ))
        }
        val nextDeadlines = pendingDeadlines.toMutableMap()
        appended.forEach { applyDeadlineEvent(nextDeadlines, it.entry) }
        val nextPayloads = payloads.toMutableMap()
        payload?.let { nextPayloads[it.caseId] = it }
        if (!persist(journal + appended, nextPayloads.values.toList(), nextDeadlines.values)) {
            return CommandResult.Refused(IncidentRefusal.CAPACITY)
        }
        journal += appended
        payloads.putAll(nextPayloads)
        pendingDeadlines.clear()
        pendingDeadlines.putAll(nextDeadlines)
        return CommandResult.Accepted(entry)
    }

    @Synchronized
    fun pending(): List<PendingDeadline> {
        requireOpen()
        return pendingDeadlines.values.sortedBy { it.dueAt }
    }

    @Synchronized
    fun state(caseId: String): WorkflowState? =
        entries().lastOrNull { it.caseId == caseId }?.metadata?.get("project_state")?.let(WorkflowState::valueOf)
            ?: pendingDeadlines.values.firstOrNull { it.caseId == caseId }?.state

    private fun applyDeadlineEvent(deadlines: MutableMap<String, PendingDeadline>, entry: JournalEntry) {
        val metadata = entry.metadata
        val state = metadata["project_state"]?.let(WorkflowState::valueOf) ?: return
        if (entry.kind == "DEADLINE") {
            deadlines[entry.contentHash] = PendingDeadline(
                entry.contentHash, entry.caseId, DeadlineKind.valueOf(metadata.getValue("deadline_kind")),
                Instant.parse(metadata.getValue("deadline")), state,
            )
        }
        if (entry.kind == "ESCALATION") deadlines.remove(entry.commandId.removePrefix(ESCALATION_PREFIX))
        if (entry.kind == "DECISION") {
            val discharged = when (metadata["decision_value"]) {
                SyntheticDecisionValue.SYNTHETIC_ONLY_REESTABLISH.name ->
                    setOf(DeadlineKind.REMEDIATION_THREE_MONTHS, DeadlineKind.WITHDRAWAL_ACTION_72H)
                SyntheticDecisionValue.SYNTHETIC_ONLY_WITHDRAW.name -> setOf(DeadlineKind.REMEDIATION_THREE_MONTHS)
                else -> emptySet()
            }
            deadlines.values.removeIf { it.caseId == entry.caseId && it.kind in discharged }
        }
        deadlines.replaceAll { _, deadline ->
            if (deadline.caseId == entry.caseId) deadline.copy(state = state) else deadline
        }
    }

    @Synchronized
    fun purge(now: Instant) {
        requireOpen()
        val nextPayloads = payloads.filterValues { now.isBefore(it.expiresAt) }
        var metadataExpired = false
        val nextJournal = buildList<JournalSegment> {
            journal.forEach { segment ->
                val retained = segment as? RetainedEntry
                val next = if (retained != null && !now.isBefore(retained.entry.occurredAt.plus(METADATA_RETENTION))) {
                    metadataExpired = true
                    PrunedRange(segment.firstSequence, segment.lastSequence, segment.previousHash, segment.contentHash)
                } else segment
                val prior = lastOrNull()
                if (prior is PrunedRange && next is PrunedRange) {
                    this[lastIndex] = prior.copy(lastSequence = next.lastSequence, contentHash = next.contentHash)
                } else {
                    add(next)
                }
            }
        }
        if (!metadataExpired && nextPayloads.size == payloads.size) return
        check(persist(nextJournal, nextPayloads.values.toList(), pendingDeadlines.values)) {
            "incident purge increased snapshot capacity"
        }
        payloads.clear()
        payloads.putAll(nextPayloads)
        journal.clear()
        journal.addAll(nextJournal)
    }

    @Synchronized fun entries(): List<JournalEntry> {
        requireOpen()
        return journal.filterIsInstance<RetainedEntry>().map { it.entry }
    }

    @Synchronized fun hasOutcomeSlot(): Boolean {
        requireOpen()
        return journal.size < MAX_SNAPSHOT_COUNT
    }

    @Synchronized fun payloadPresent(caseId: String): Boolean {
        requireOpen()
        return payloads.containsKey(caseId)
    }

    @Synchronized
    fun verifyLineage(): Boolean {
        requireOpen()
        var previous = ZERO_HASH
        var sequence = 0L
        for (segment in journal) {
            if (segment.firstSequence != sequence || segment.previousHash != previous ||
                segment.lastSequence < sequence || segment.lastSequence == Long.MAX_VALUE) return false
            when (segment) {
                is PrunedRange -> if (!HASH_PATTERN.matches(segment.contentHash)) return false
                is RetainedEntry -> {
                    val entry = segment.entry
                    val expected = entryHash(
                        entry.sequence, entry.caseId, entry.commandId, entry.commandDigest, entry.kind,
                        entry.occurredAt, entry.previousHash, entry.metadata,
                    )
                    if (entry.contentHash != expected) return false
                }
            }
            sequence = segment.lastSequence + 1
            previous = segment.contentHash
        }
        return true
    }

    private fun persist(
        entries: List<JournalSegment>,
        records: List<PayloadRecord>,
        deadlines: Collection<PendingDeadline>,
    ): Boolean {
        if (entries.size > MAX_SNAPSHOT_COUNT || records.size > MAX_SNAPSHOT_COUNT || deadlines.size > MAX_SNAPSHOT_COUNT) {
            return false
        }
        val temporary = Files.createTempFile(parent, temporaryPrefix, ".new")
        try {
            DataOutputStream(BufferedOutputStream(Files.newOutputStream(temporary))).use { output ->
                output.writeString(STORE_MAGIC)
                output.writeInt(entries.size)
                entries.forEach { segment ->
                    when (segment) {
                        is RetainedEntry -> {
                            output.writeByte(0)
                            output.writeJournalEntry(segment.entry)
                        }
                        is PrunedRange -> {
                            output.writeByte(1)
                            output.writeLong(segment.firstSequence)
                            output.writeLong(segment.lastSequence)
                            output.writeString(segment.previousHash)
                            output.writeString(segment.contentHash)
                        }
                    }
                }
                output.writeInt(records.size)
                records.sortedBy { it.caseId }.forEach { record ->
                    output.writeString(record.caseId)
                    output.writeString(record.affectedScope)
                    output.writeString(record.possibleCompromiseDescription)
                    output.writeLong(record.expiresAt.epochSecond)
                    output.writeInt(record.expiresAt.nano)
                }
                output.writeInt(deadlines.size)
                deadlines.forEach { deadline ->
                    output.writeString(deadline.sourceHash)
                    output.writeString(deadline.caseId)
                    output.writeString(deadline.kind.name)
                    output.writeString(deadline.dueAt.toString())
                    output.writeString(deadline.state.name)
                    output.writeString(deadline.integrityHash())
                }
            }
            FileChannel.open(temporary, StandardOpenOption.WRITE).use { it.force(true) }
            FileChannel.open(parent, StandardOpenOption.READ).use { directory ->
                Files.move(temporary, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                directory.force(true)
            }
        } finally {
            Files.deleteIfExists(temporary)
        }
        return true
    }

    private fun load() {
        if (!Files.exists(path)) return
        DataInputStream(BufferedInputStream(Files.newInputStream(path))).use { input ->
            val version = input.readString()
            check(version in setOf(STORE_MAGIC, SEGMENTED_STORE_MAGIC, LEGACY_STORE_MAGIC)) { "invalid incident state snapshot" }
            repeat(input.readBoundedCount()) {
                val tag = if (version == LEGACY_STORE_MAGIC) 0 else input.readUnsignedByte()
                journal += when (tag) {
                    0 -> RetainedEntry(input.readJournalEntry())
                    1 -> PrunedRange(input.readLong(), input.readLong(), input.readString(), input.readString())
                    else -> error("invalid incident journal segment")
                }
            }
            val payloadCount = input.readBoundedCount()
            repeat(payloadCount) {
                val record = PayloadRecord(
                    input.readString(), input.readString(), input.readString(),
                    Instant.ofEpochSecond(input.readLong(), input.readInt().toLong()),
                )
                payloads[record.caseId] = record
            }
            if (version == STORE_MAGIC) {
                repeat(input.readBoundedCount()) {
                    val deadline = PendingDeadline(
                        input.readString(), input.readString(), DeadlineKind.valueOf(input.readString()),
                        Instant.parse(input.readString()), WorkflowState.valueOf(input.readString()),
                    )
                    check(HASH_PATTERN.matches(deadline.sourceHash) && input.readString() == deadline.integrityHash() &&
                        pendingDeadlines.put(deadline.sourceHash, deadline) == null) { "invalid pending incident deadline" }
                }
            } else {
                journal.filterIsInstance<RetainedEntry>().forEach { applyDeadlineEvent(pendingDeadlines, it.entry) }
            }
            check(input.read() == -1) { "trailing incident state bytes" }
        }
        check(verifyLineage()) { "incident evidence lineage verification failed" }
    }
}

private fun DataOutputStream.writeJournalEntry(entry: JournalEntry) {
    writeLong(entry.sequence)
    writeString(entry.caseId)
    writeString(entry.commandId)
    writeString(entry.commandDigest)
    writeString(entry.kind)
    writeLong(entry.occurredAt.epochSecond)
    writeInt(entry.occurredAt.nano)
    writeString(entry.previousHash)
    writeString(entry.contentHash)
    writeInt(entry.metadata.size)
    entry.metadata.toSortedMap().forEach { (key, value) ->
        writeString(key)
        writeString(value)
    }
}

private fun DataInputStream.readJournalEntry(): JournalEntry {
    val sequence = readLong()
    val caseId = readString()
    val commandId = readString()
    val commandDigest = readString()
    val kind = readString()
    val occurredAt = Instant.ofEpochSecond(readLong(), readInt().toLong())
    val previousHash = readString()
    val contentHash = readString()
    val metadata = buildMap { repeat(readBoundedCount()) { put(readString(), readString()) } }
    return JournalEntry(sequence, caseId, commandId, commandDigest, kind, occurredAt, previousHash, contentHash, metadata)
}

class SyntheticIncidentOrchestration(statePath: Path, private val clock: () -> Instant) : AutoCloseable {
    val storagePolicy = StoragePolicy()
    private val store = IncidentStateStore(statePath)

    override fun close() = store.close()

    @Synchronized
    fun intake(commandId: String, alert: IncidentAlert): CommandResult {
        if (caseExists(alert.caseId)) {
            val existing = store.entries().firstOrNull { it.caseId == alert.caseId && it.kind == "DETECTION" }
                ?: return CommandResult.Refused(IncidentRefusal.DUPLICATE_COMMAND_CONFLICT)
            val sameAlert = existing.metadata["affected_scope_digest"] == digestStrings(alert.affectedScope) &&
                existing.metadata["description_digest"] == digestStrings(alert.possibleCompromiseDescription)
            return if (existing.commandId == commandId && sameAlert) {
                store.append(alert.caseId, commandId, "DETECTION", existing.occurredAt, existing.metadata)
            } else CommandResult.Refused(IncidentRefusal.DUPLICATE_COMMAND_CONFLICT)
        }
        val now = clock()
        return store.append(
            alert.caseId, commandId, "DETECTION", now,
            mapOf(
                "alert_class" to "POSSIBLE_COMPROMISE_ALERT",
                "affected_scope_digest" to digestStrings(alert.affectedScope),
                "description_digest" to digestStrings(alert.possibleCompromiseDescription),
                "legal_conclusion" to "NOT_DETERMINED",
                "project_state" to WorkflowState.ASSESSING.name,
            ),
            deadlines = listOf(ScheduledDeadline("$commandId:notice-24h", DeadlineKind.RECIPIENT_NOTICE_24H,
                now.plus(Duration.ofHours(24)))),
            payload = PayloadRecord(alert.caseId, alert.affectedScope, alert.possibleCompromiseDescription, now.plus(PAYLOAD_RETENTION)),
        )
    }

    @Synchronized
    fun assess(commandId: String, caseId: String, assessment: IncidentAssessment): CommandResult {
        if (!caseExists(caseId)) return CommandResult.Refused(IncidentRefusal.UNKNOWN_CASE)
        val state = if (assessment.authorityReviewRequired) WorkflowState.DECISION_PENDING else WorkflowState.MONITORING
        val metadata = mapOf(
            "affected_solution_scope_digest" to digestStrings(assessment.affectedSolutionScope),
            "reliability_impact" to assessment.reliabilityImpact.name,
            "reviewer_actor_digest" to digestStrings(assessment.reviewer.actor),
            "reviewer_role" to assessment.reviewer.role,
            "breach_verdict" to "NOT_REPRESENTABLE",
            "project_state" to state.name,
        )
        store.entries().firstOrNull { it.commandId == commandId }?.let { existing ->
            val sameAssessment = existing.kind == "ASSESSMENT" && existing.caseId == caseId &&
                existing.metadata == metadata
            return if (sameAssessment) store.append(caseId, commandId, existing.kind, existing.occurredAt, existing.metadata)
            else CommandResult.Refused(IncidentRefusal.DUPLICATE_COMMAND_CONFLICT)
        }
        if (assessment.reviewer.actor.isBlank() || assessment.reviewer.role.isBlank()) {
            return CommandResult.Refused(IncidentRefusal.MISSING_NAMED_AUTHORITY)
        }
        if (state(caseId) !in setOf(WorkflowState.ASSESSING, WorkflowState.MONITORING, WorkflowState.DECISION_PENDING)) {
            return CommandResult.Refused(IncidentRefusal.INVALID_WORKFLOW_TRANSITION)
        }
        return store.append(caseId, commandId, "ASSESSMENT", clock(), metadata)
    }

    @Synchronized
    fun decide(commandId: String, caseId: String, decisionId: String, value: SyntheticDecisionValue, approval: FourEyesApproval): CommandResult {
        if (!caseExists(caseId)) return CommandResult.Refused(IncidentRefusal.UNKNOWN_CASE)
        store.entries().firstOrNull { it.commandId == commandId }?.let { existing ->
            val sameDecision = existing.kind == "DECISION" && existing.caseId == caseId &&
                existing.metadata["decision_id"] == decisionId && existing.metadata["decision_value"] == value.name &&
                existing.metadata["decision_owner"] == approval.decisionOwner &&
                existing.metadata["maker_actor"] == approval.maker.actor && existing.metadata["maker_role"] == approval.maker.role &&
                existing.metadata["checker_actor"] == approval.checker.actor && existing.metadata["checker_role"] == approval.checker.role
            return if (sameDecision) store.append(caseId, commandId, existing.kind, existing.occurredAt, existing.metadata)
            else CommandResult.Refused(IncidentRefusal.DUPLICATE_COMMAND_CONFLICT)
        }
        validateApproval(approval)?.let { return CommandResult.Refused(it) }
        val current = state(caseId)
        val next = when (value) {
            SyntheticDecisionValue.SYNTHETIC_ONLY_NO_MEASURE ->
                if (current in setOf(WorkflowState.ASSESSING, WorkflowState.DECISION_PENDING)) WorkflowState.MONITORING else null
            SyntheticDecisionValue.SYNTHETIC_ONLY_SUSPEND ->
                if (current == WorkflowState.DECISION_PENDING) WorkflowState.SUSPENDED else null
            SyntheticDecisionValue.SYNTHETIC_ONLY_REESTABLISH ->
                if (current == WorkflowState.SUSPENDED) WorkflowState.REESTABLISHED else null
            SyntheticDecisionValue.SYNTHETIC_ONLY_WITHDRAW ->
                if (current in setOf(WorkflowState.SUSPENDED, WorkflowState.WITHDRAWAL_PENDING)) WorkflowState.WITHDRAWN else null
            SyntheticDecisionValue.SYNTHETIC_ONLY_ASSOCIATED_UNIT_REVOCATION -> current
        } ?: return CommandResult.Refused(IncidentRefusal.INVALID_WORKFLOW_TRANSITION)
        val now = clock()
        val deadlines = if (value == SyntheticDecisionValue.SYNTHETIC_ONLY_SUSPEND) {
            val threeMonths = now.atZone(ZoneOffset.UTC).plusMonths(3).toInstant()
            listOf(
                ScheduledDeadline("$commandId:remediation-3m", DeadlineKind.REMEDIATION_THREE_MONTHS, threeMonths),
                ScheduledDeadline("$commandId:withdrawal-72h", DeadlineKind.WITHDRAWAL_ACTION_72H, threeMonths.plus(Duration.ofHours(72))),
            )
        } else emptyList()
        return store.append(
            caseId, commandId, "DECISION", now,
            mapOf(
                "decision_id" to decisionId,
                "decision_owner" to approval.decisionOwner,
                "maker_actor" to approval.maker.actor,
                "maker_role" to approval.maker.role,
                "checker_actor" to approval.checker.actor,
                "checker_role" to approval.checker.role,
                "decision_value" to value.name,
                "authority_scope" to "SYNTHETIC_ONLY",
                "project_state" to next.name,
            ),
            deadlines = deadlines,
        )
    }

    @Synchronized
    fun recordPortability(commandId: String, caseId: String, decisionId: String, action: PortabilityAction): CommandResult =
        recordAction(commandId, caseId, decisionId, "ACTION_PORTABILITY", action, mapOf("available" to action.availabilityPreserved.toString()))
    @Synchronized
    fun recordStatus(commandId: String, caseId: String, decisionId: String, action: StatusAction): CommandResult {
        if (action.workKind == StatusWorkKind.ASSOCIATED_UNIT_REVOCATION) {
            val separateUnitDecision = store.entries().any {
                it.caseId == caseId && it.kind == "DECISION" && it.metadata["decision_id"] == decisionId &&
                    it.metadata["decision_value"] == SyntheticDecisionValue.SYNTHETIC_ONLY_ASSOCIATED_UNIT_REVOCATION.name
            }
            if (!separateUnitDecision) return CommandResult.Refused(IncidentRefusal.UNAUTHORIZED_ACTION)
        }
        return recordAction(commandId, caseId, decisionId, "ACTION_STATUS", action, mapOf("status_work" to action.workKind.name))
    }
    @Synchronized
    fun recordContainment(commandId: String, caseId: String, decisionId: String, action: ContainmentAction): CommandResult =
        recordAction(commandId, caseId, decisionId, "ACTION_CONTAINMENT", action, mapOf("control_ref" to action.controlReference))
    @Synchronized
    fun recordRecipientNotice(commandId: String, caseId: String, decisionId: String, action: RecipientNoticeAction): CommandResult =
        recordAction(
            commandId, caseId, decisionId, "ACTION_RECIPIENT_NOTICE", action,
            mapOf("recipient" to action.recipient.name, "package_version" to action.packageVersion.toString()),
        )

    @Synchronized
    fun attemptDeliveryStatusAsDecision(caseId: String, status: SyntheticDeliveryState): CommandResult {
        if (!caseExists(caseId)) return CommandResult.Refused(IncidentRefusal.UNKNOWN_CASE)
        require(status.name.isNotBlank())
        return CommandResult.Refused(IncidentRefusal.DELIVERY_STATUS_NOT_AUTHORITY_DECISION)
    }

    @Synchronized
    fun escalateDeadlines(): List<DeadlineEscalationTask> {
        val now = clock()
        val created = mutableListOf<DeadlineEscalationTask>()
        store.pending().takeWhile { !now.isBefore(it.dueAt) }.forEach { pending ->
            val deadline = pending.dueAt
            val taskKind = when (pending.kind) {
                DeadlineKind.RECIPIENT_NOTICE_24H -> EscalationTaskKind.NOTICE_DEADLINE_OVERDUE
                DeadlineKind.REMEDIATION_THREE_MONTHS -> EscalationTaskKind.WITHDRAWAL_DECISION_REQUIRED
                DeadlineKind.WITHDRAWAL_ACTION_72H -> EscalationTaskKind.WITHDRAWAL_ACTION_OVERDUE
            }
            val result = store.append(
                pending.caseId, ESCALATION_PREFIX + pending.sourceHash, "ESCALATION", now,
                mapOf(
                    "deadline" to deadline.toString(),
                    "task_kind" to taskKind.name,
                    "authority_outcome" to "NONE_AUTOMATION_PROHIBITED",
                    "project_state" to if (taskKind == EscalationTaskKind.WITHDRAWAL_DECISION_REQUIRED) {
                        WorkflowState.WITHDRAWAL_PENDING.name
                    } else state(pending.caseId).name,
                ),
                escalationOf = pending.sourceHash,
            )
            if (result is CommandResult.Accepted) created += DeadlineEscalationTask(pending.caseId, taskKind, deadline)
        }
        return created
    }

    @Synchronized
    fun runCompressedDrill(caseId: String, suspensionAt: Instant): DrillReport {
        require(caseExists(caseId))
        val threeMonths = suspensionAt.atZone(ZoneOffset.UTC).plusMonths(3).toInstant()
        val recipients = RecipientScope.entries.associateWith { digestStrings("recipient-package", caseId, it.name, "1") }
        return DrillReport(
            caseId,
            suspensionAt.plus(24, ChronoUnit.HOURS),
            threeMonths,
            threeMonths.plus(72, ChronoUnit.HOURS),
            listOf("PORTABILITY", "STATUS", "CONTAINMENT", "RECIPIENT_NOTICE"),
            recipients,
            listOf(
                "provider", "solution_id", "solution_version", "detection_time", "effective_time",
                "suspension_time", "contacts", "breach_description", "compromised_data_description",
                "approximate_affected_users", "impacts", "user_mitigations", "remedy", "deadline", "transition_plan",
            ),
        )
    }

    @Synchronized
    fun purgeExpiredData() = store.purge(clock())
    fun payloadPresent(caseId: String): Boolean = store.payloadPresent(caseId)
    fun journal(): List<JournalEntry> = store.entries()
    fun auditRecords(): List<AuditRecord> = store.entries().map {
        AuditRecord(it.sequence, digestStrings("case", it.caseId), it.contentHash, it.kind, it.occurredAt)
    }
    fun verifyEvidenceLineage(): Boolean = store.verifyLineage()
    fun state(caseId: String): WorkflowState = store.state(caseId)
        ?: throw IllegalArgumentException(IncidentRefusal.UNKNOWN_CASE.name)

    private fun recordAction(
        commandId: String,
        caseId: String,
        decisionId: String,
        kind: String,
        action: IncidentAction,
        specific: Map<String, String>,
    ): CommandResult {
        if (!caseExists(caseId)) return CommandResult.Refused(IncidentRefusal.UNKNOWN_CASE)
        val decision = store.entries().firstOrNull {
            it.caseId == caseId && it.kind == "DECISION" && it.metadata["decision_id"] == decisionId
        } ?: return CommandResult.Refused(IncidentRefusal.UNAUTHORIZED_ACTION)
        if (action.actor.actor.isBlank() || action.actor.role.isBlank()) {
            return CommandResult.Refused(IncidentRefusal.MISSING_NAMED_AUTHORITY)
        }
        return store.append(
            caseId, commandId, kind, clock(),
            mapOf(
                "actor" to action.actor.actor,
                "actor_role" to action.actor.role,
                "deadline" to action.deadline.toString(),
                "outcome" to action.outcome.name,
                "decision_hash" to decision.contentHash,
                "project_state" to state(caseId).name,
            ) + specific,
        )
    }

    private fun validateApproval(approval: FourEyesApproval): IncidentRefusal? {
        if (approval.decisionOwner.isBlank() || approval.maker.actor.isBlank() || approval.maker.role.isBlank() ||
            approval.checker.actor.isBlank() || approval.checker.role.isBlank()
        ) return IncidentRefusal.MISSING_NAMED_AUTHORITY
        if (approval.maker.role == approval.checker.role) return IncidentRefusal.FOUR_EYES_ROLE_COLLISION
        if (approval.maker.actor == approval.checker.actor) return IncidentRefusal.FOUR_EYES_ACTOR_COLLISION
        return null
    }

    private fun caseExists(caseId: String): Boolean = store.state(caseId) != null
}

private fun entryHash(
    sequence: Long,
    caseId: String,
    commandId: String,
    commandDigest: String,
    kind: String,
    occurredAt: Instant,
    previousHash: String,
    metadata: Map<String, String>,
): String = digestStrings(
    "BGOW_INCIDENT_EVIDENCE_V1", sequence.toString(), caseId, commandId, commandDigest, kind,
    occurredAt.toString(), previousHash, canonicalMetadata(metadata),
)

private fun canonicalMetadata(metadata: Map<String, String>): String = metadata.toSortedMap().entries.joinToString("\u001e") {
    "${it.key.length}:${it.key}${it.value.length}:${it.value}"
}

internal fun digestStrings(vararg values: String): String {
    val digest = MessageDigest.getInstance("SHA-256")
    values.forEach { value ->
        val bytes = value.toByteArray(Charsets.UTF_8)
        digest.update(ByteBuffer.allocate(Int.SIZE_BYTES).putInt(bytes.size).array())
        digest.update(bytes)
    }
    return digest.digest().joinToString("") { "%02x".format(it) }
}

private fun DataOutputStream.writeString(value: String) {
    val bytes = value.toByteArray(Charsets.UTF_8)
    require(bytes.size <= 1_048_576)
    writeInt(bytes.size)
    write(bytes)
}

private fun DataInputStream.readString(): String {
    val length = readInt()
    require(length in 0..1_048_576) { "invalid incident state string length" }
    return readNBytes(length).also { require(it.size == length) }.toString(Charsets.UTF_8)
}

private fun DataInputStream.readBoundedCount(): Int = readInt().also { require(it in 0..MAX_SNAPSHOT_COUNT) }
