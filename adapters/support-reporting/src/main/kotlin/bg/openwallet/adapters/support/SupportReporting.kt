package bg.openwallet.adapters.support

import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.Charset
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue

const val SUPPORT_PROFILE_ID: String = "synthetic-institutional-handoffs-v1"
const val SUPPORT_TEST_ENDPOINT: String = "https://support.bg-open-wallet.test"
const val MAX_SUPPORT_PAYLOAD_BYTES: Int = 1_048_576
const val DEFAULT_MAX_SUPPORT_ENTRIES: Int = 4096

/**
 * The coarse public-intake abuse window and its budget. Both are deliberately
 * blunt: the gateway keeps one absolute window index derived from the injected
 * clock plus one counter of admitted submissions, so a reporter profile, a
 * request timestamp or a cross-case correlator has nothing to be built from.
 */
val INTAKE_RATE_LIMIT_WINDOW: Duration = Duration.ofMinutes(5)
const val INTAKE_RATE_LIMIT_MAX_ADMITTED_PER_WINDOW: Int = 5

private val PAYLOAD_RETENTION: Duration = Duration.ofHours(24)
private val PAYLOAD_PURGE_WINDOW: Duration = Duration.ofHours(24)
private val METADATA_RETENTION: Duration = Duration.ofDays(30)
private const val SYNTHETIC_BAD_SIGNATURE =
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}${'$'}EICAR-STANDARD-ANTIVIRUS-TEST-FILE!${'$'}H+H*"
private val SYNTHETIC_EXIF_REGEX = Regex("EXIF\\{[^}]*}")
private const val MAX_METADATA_STRIP_ITERATIONS = 16

/** The canonical hand-off states. Their order is part of CTR-016. */
enum class HandoffState {
    QUEUED,
    HANDED_OFF,
    RECEIVED,
    FAILED_RETRYABLE,
    FAILED_FINAL,
    EXPIRED,
    DELETED,
}

/** RECEIVED can carry only this marker; no human, authority, action or resolution type exists. */
enum class SyntheticReceiptMeaning {
    TEST_SINK_PROTOCOL_ACCEPTED_ONLY,
}

enum class PipelineStage {
    PREVIEW_AND_ATTACHMENT_AUTHORIZATION,
    ALLOWLIST,
    SYNTHETIC_MALWARE_SCAN,
    REDACT,
    STRIP_METADATA,
    SECRET_CHECK,
    HANDLE_CREATED,
}

enum class SupportRefusal {
    REPLAY,
    OVERSIZE,
    PROHIBITED_CONTENT,
    HIDDEN_ATTACHMENT,
    WRONG_PROFILE_RUN,
    EXPIRED_HANDLE,
    REAL_PROVIDER_ROUTE_ABSENT,
    ATTACHMENT_AUTHORIZATION_REQUIRED,
    RATE_LIMITED,
}

class RequestRefused(val reason: SupportRefusal) : IllegalArgumentException(reason.name)

enum class SuppliedContentClass {
    USER_SELECTED_REPORT,
    USER_REPLY_CHANNEL,
    USER_SELECTED_ATTACHMENT,
    RECOVERY_SECRET,
    PRIVATE_KEY,
    FULL_CREDENTIAL,
    DEVICE_FINGERPRINT,
    AUTOMATIC_DIAGNOSTICS,
    PRESENTATION_HISTORY,
}

data class SuppliedField(
    val id: String,
    val contentClass: SuppliedContentClass,
    val value: String,
)

class SuppliedAttachment(
    val id: String,
    val mediaType: String,
    content: ByteArray,
    metadata: Map<String, String> = emptyMap(),
    val contentClass: SuppliedContentClass = SuppliedContentClass.USER_SELECTED_ATTACHMENT,
) {
    private val storedContent = content.clone()
    private val storedMetadata = metadata.toMap()

    fun content(): ByteArray = storedContent.clone()
    fun metadata(): Map<String, String> = storedMetadata.toMap()
    internal fun contentSize(): Int = storedContent.size
    internal fun metadataEntries(): Set<Map.Entry<String, String>> = storedMetadata.entries
}

data class SyntheticSupportNotice(
    val owner: String = "BG Open Wallet synthetic support fixture",
    val contact: String = SUPPORT_TEST_ENDPOINT,
    val status: String = "SYNTHETIC_ONLY",
    val expectedResponse: String = "NO_HUMAN_RESPONSE",
)

data class PreviewField(val id: String, val value: String)

data class PreviewAttachment(
    val id: String,
    val mediaType: String,
    val byteSize: Int,
)

@JvmInline
value class Sha256Digest(val value: String) {
    init {
        require(value.matches(Regex("^[0-9a-f]{64}${'$'}")))
    }
}

class AccessiblePreview internal constructor(
    val profileId: String,
    val runId: String,
    selectedFieldIds: Set<String>,
    selectedAttachmentIds: Set<String>,
    val digest: Sha256Digest,
    val notice: SyntheticSupportNotice,
    renderedFields: List<PreviewField>,
    renderedAttachments: List<PreviewAttachment>,
) {
    private val storedSelectedFieldIds = selectedFieldIds.toSet()
    private val storedSelectedAttachmentIds = selectedAttachmentIds.toSet()
    private val storedRenderedFields = renderedFields.toList()
    private val storedRenderedAttachments = renderedAttachments.toList()

    val selectedFieldIds: Set<String>
        get() = storedSelectedFieldIds.toSet()
    val selectedAttachmentIds: Set<String>
        get() = storedSelectedAttachmentIds.toSet()
    val renderedFields: List<PreviewField>
        get() = storedRenderedFields.toList()
    val renderedAttachments: List<PreviewAttachment>
        get() = storedRenderedAttachments.toList()
}

class AttachmentAuthorization internal constructor(
    val previewDigest: Sha256Digest,
    selectedAttachmentIds: Set<String>,
) {
    private val storedSelectedAttachmentIds = selectedAttachmentIds.toSet()
    val selectedAttachmentIds: Set<String>
        get() = storedSelectedAttachmentIds.toSet()
}

data class SubmissionRequest(
    val requestId: String,
    val profileId: String,
    val runId: String,
    val preview: AccessiblePreview,
    val attachmentAuthorization: AttachmentAuthorization,
    val fields: List<SuppliedField>,
    val attachments: List<SuppliedAttachment>,
)

class SupportHandle internal constructor(internal val opaqueValue: String) {
    init {
        require(opaqueValue.matches(Regex("^[A-Za-z0-9_-]{22}${'$'}")))
    }

    fun value(): String = opaqueValue

    override fun equals(other: Any?): Boolean = other is SupportHandle && opaqueValue == other.opaqueValue
    override fun hashCode(): Int = opaqueValue.hashCode()
    override fun toString(): String = "SupportHandle(opaque)"
}

data class SupportReference(val handle: SupportHandle)

sealed interface HandoffReceipt {
    val reference: SupportReference
    val state: HandoffState
}

data class QueuedReceipt(override val reference: SupportReference) : HandoffReceipt {
    override val state: HandoffState = HandoffState.QUEUED
}

data class HandedOffReceipt(override val reference: SupportReference) : HandoffReceipt {
    override val state: HandoffState = HandoffState.HANDED_OFF
}

data class ReceivedReceipt(
    override val reference: SupportReference,
    val meaning: SyntheticReceiptMeaning = SyntheticReceiptMeaning.TEST_SINK_PROTOCOL_ACCEPTED_ONLY,
) : HandoffReceipt {
    override val state: HandoffState = HandoffState.RECEIVED
}

data class FailedReceipt(
    override val reference: SupportReference,
    override val state: HandoffState,
) : HandoffReceipt {
    init {
        require(state == HandoffState.FAILED_RETRYABLE || state == HandoffState.FAILED_FINAL)
    }
}

data class ExpiredReceipt(override val reference: SupportReference) : HandoffReceipt {
    override val state: HandoffState = HandoffState.EXPIRED
}

data class DeletedReceipt(override val reference: SupportReference) : HandoffReceipt {
    override val state: HandoffState = HandoffState.DELETED
}

sealed interface SubmissionResult {
    data class Accepted(
        val handle: SupportHandle,
        val receipt: QueuedReceipt,
        val pipeline: List<PipelineStage>,
    ) : SubmissionResult

    data class Refused(
        val reason: SupportRefusal,
        val pipeline: List<PipelineStage>,
    ) : SubmissionResult
}

sealed interface HandoffResult {
    data class Accepted(val receipts: List<HandoffReceipt>) : HandoffResult
    data class Refused(val reason: SupportRefusal) : HandoffResult
}

sealed interface RouteAttempt {
    data class Refused(val reason: SupportRefusal, val attemptedEndpoint: URI) : RouteAttempt
}

enum class SyntheticSinkBehavior {
    ACCEPT_PROTOCOL,
    RETRYABLE_FAILURE,
    FINAL_FAILURE,
}

@JvmInline
value class TransitionId(val value: String)

/** Payload-free by construction: only an ID, two digests and a state transition are representable. */
data class AuditRecord(
    val transitionId: TransitionId,
    val requestDigest: Sha256Digest,
    val handleDigest: Sha256Digest,
    val fromState: HandoffState?,
    val toState: HandoffState,
)

/**
 * The purpose-local intake budget of the public support gateway.
 *
 * `window` is required to stay strictly shorter than the payload-retention
 * bound, so the limiter's own TTL cannot be configured into a value that could
 * be mistaken for, or silently extend, the 24-hour payload or 30-day metadata
 * bounds. Whole seconds only: a sub-second window would reintroduce the precise
 * request timing this limiter exists to avoid recording.
 */
data class IntakeRateLimit(
    val window: Duration = INTAKE_RATE_LIMIT_WINDOW,
    val maxAdmittedPerWindow: Int = INTAKE_RATE_LIMIT_MAX_ADMITTED_PER_WINDOW,
) {
    init {
        require(window.seconds > 0 && window.nano == 0) {
            "the intake window must be a whole positive number of seconds"
        }
        require(window < PAYLOAD_RETENTION) {
            "the intake window must stay shorter than the payload retention bound"
        }
        require(maxAdmittedPerWindow > 0) { "the intake budget must admit at least one submission" }
    }
}

data class StoragePolicy(
    val payloadRetention: Duration = PAYLOAD_RETENTION,
    val metadataRetention: Duration = METADATA_RETENTION,
    val purgeWithin: Duration = PAYLOAD_PURGE_WINDOW,
    val backupEnabled: Boolean = false,
    val archiveEnabled: Boolean = false,
    val credentialStorageEnabled: Boolean = false,
    val presentationHistoryStorageEnabled: Boolean = false,
    val automaticDiagnosticsEnabled: Boolean = false,
)

internal class StoredAttachment(
    val id: String,
    val mediaType: String,
    content: ByteArray,
) {
    private val storedContent = content.clone()
    fun content(): ByteArray = storedContent.clone()
}

internal data class SanitizedPayload(
    val fields: Map<String, String>,
    val attachments: List<StoredAttachment>,
)

internal data class RecordSnapshot(
    val state: HandoffState,
    val expiresAt: Instant,
    val purgeAt: Instant,
    val metadataExpiresAt: Instant,
    val payload: SanitizedPayload?,
)

private class StoredRecord(
    val requestKey: Sha256Digest,
    val requestDigest: Sha256Digest,
    val handle: SupportHandle,
    val handleDigest: Sha256Digest,
    val profileId: String,
    val runId: String,
    val expiresAt: Instant,
    val purgeAt: Instant,
    val metadataExpiresAt: Instant,
    var payload: SanitizedPayload?,
    var state: HandoffState,
    var consumed: Boolean,
)

private data class RedactionResult(
    val payload: SanitizedPayload,
    val prohibitedContentDetected: Boolean,
)

private object SyntheticTestSink {
    val endpoint: URI = URI.create(SUPPORT_TEST_ENDPOINT)

    fun accept(behavior: SyntheticSinkBehavior): HandoffState = when (behavior) {
        SyntheticSinkBehavior.ACCEPT_PROTOCOL -> HandoffState.RECEIVED
        SyntheticSinkBehavior.RETRYABLE_FAILURE -> HandoffState.FAILED_RETRYABLE
        SyntheticSinkBehavior.FINAL_FAILURE -> HandoffState.FAILED_FINAL
    }
}

/**
 * One run-scoped support sink. It has no HTTP/provider client, provider credential,
 * socket, backup or archive surface, so real delivery is absent by construction.
 */
class SyntheticSupportReporting(
    val profileId: String,
    val runId: String,
    private val clock: () -> Instant,
    val intakeRateLimit: IntakeRateLimit = IntakeRateLimit(),
    private val maxEntries: Int = DEFAULT_MAX_SUPPORT_ENTRIES,
) {
    val storagePolicy: StoragePolicy = StoragePolicy()
    val sinkEndpoint: URI = SyntheticTestSink.endpoint

    // This is deliberately constructed here with no seed and is not injectable by runtime callers.
    private val handleRandom = SecureRandom()
    private val records = ConcurrentHashMap<String, StoredRecord>()
    private val acceptedRequestKeys = ConcurrentHashMap<String, Sha256Digest>()
    private val audit = ConcurrentLinkedQueue<AuditRecord>()
    private val storeCapacityLock = Any()

    // The complete abuse-limit state: one absolute coarse window index and the
    // number of submissions admitted inside it. There is no per-reporter,
    // per-case or per-request key to grow, and the previous window is
    // overwritten rather than retained, so no cross-window identifier exists.
    private val intakeRateState = Any()
    private var intakeWindowIndex: Long? = null
    private var intakeWindowAdmitted: Int = 0

    init {
        require(profileId == SUPPORT_PROFILE_ID)
        require(runId.matches(Regex("^[A-Za-z0-9_-]{16,64}${'$'}")))
        require(maxEntries > 0) { "maxEntries must be positive" }
    }

    fun preview(
        fields: List<SuppliedField>,
        attachments: List<SuppliedAttachment>,
        selectedFieldIds: Set<String>,
        selectedAttachmentIds: Set<String>,
    ): AccessiblePreview {
        require(selectedFieldIds.isNotEmpty())
        require(fields.map { it.id }.toSet().containsAll(selectedFieldIds))
        require(attachments.map { it.id }.toSet().containsAll(selectedAttachmentIds))
        val selectedFields = fields.filter { it.id in selectedFieldIds }
        val selectedAttachments = attachments.filter { it.id in selectedAttachmentIds }
        return AccessiblePreview(
            profileId = profileId,
            runId = runId,
            selectedFieldIds = selectedFieldIds.toSet(),
            selectedAttachmentIds = selectedAttachmentIds.toSet(),
            digest = previewDigest(selectedFields, selectedAttachments),
            notice = SyntheticSupportNotice(),
            renderedFields = selectedFields.map { PreviewField(it.id, it.value) },
            renderedAttachments = selectedAttachments.map {
                PreviewAttachment(it.id, it.mediaType, it.content().size)
            },
        )
    }

    fun authorizeAttachments(preview: AccessiblePreview): AttachmentAuthorization = AttachmentAuthorization(
        previewDigest = preview.digest,
        selectedAttachmentIds = preview.selectedAttachmentIds,
    )

    fun submit(request: SubmissionRequest): SubmissionResult {
        val stages = mutableListOf<PipelineStage>()
        return try {
            requirePreviewAndAuthorization(request)
            stages += PipelineStage.PREVIEW_AND_ATTACHMENT_AUTHORIZATION

            // The public intake gateway checks the abuse limit here before any
            // content work so exhausted windows fail closed at stage 1, while
            // only genuinely admitted submissions spend the shared window budget.
            checkIntakeCapacity()

            enforceAllowlistAndSize(request)
            stages += PipelineStage.ALLOWLIST

            syntheticMalwareScan(request)
            stages += PipelineStage.SYNTHETIC_MALWARE_SCAN

            val redacted = redact(request)
            stages += PipelineStage.REDACT

            val stripped = stripMetadata(redacted)
            stages += PipelineStage.STRIP_METADATA

            secretCheck(stripped)
            stages += PipelineStage.SECRET_CHECK

            val requestKey = requestKey(request)
            val requestDigest = requestDigest(request)
            if (acceptedRequestKeys.putIfAbsent(requestKey.value, requestDigest) != null) {
                throw RequestRefused(SupportRefusal.REPLAY)
            }
            val handle = synchronized(storeCapacityLock) {
                if (records.size >= maxEntries) {
                    expireAndPurge()
                    if (records.size >= maxEntries) {
                        acceptedRequestKeys.remove(requestKey.value, requestDigest)
                        throw RequestRefused(SupportRefusal.RATE_LIMITED)
                    }
                }
                try {
                    admitIntake()
                } catch (refused: RequestRefused) {
                    acceptedRequestKeys.remove(requestKey.value, requestDigest)
                    throw refused
                }
                val allocatedHandle = createHandle()
                val now = clock()
                val record = StoredRecord(
                    requestKey = requestKey,
                    requestDigest = requestDigest,
                    handle = allocatedHandle,
                    handleDigest = digestStrings("handle", allocatedHandle.opaqueValue),
                    profileId = profileId,
                    runId = runId,
                    expiresAt = now.plus(PAYLOAD_RETENTION),
                    purgeAt = now.plus(PAYLOAD_RETENTION).plus(PAYLOAD_PURGE_WINDOW),
                    metadataExpiresAt = now.plus(METADATA_RETENTION),
                    payload = stripped.payload,
                    state = HandoffState.QUEUED,
                    consumed = false,
                )
                check(records.putIfAbsent(allocatedHandle.opaqueValue, record) == null)
                appendAudit(record, null, HandoffState.QUEUED)
                allocatedHandle
            }
            stages += PipelineStage.HANDLE_CREATED
            SubmissionResult.Accepted(handle, QueuedReceipt(SupportReference(handle)), stages.toList())
        } catch (refused: RequestRefused) {
            SubmissionResult.Refused(refused.reason, stages.toList())
        }
    }

    fun handoff(
        handle: SupportHandle,
        suppliedProfileId: String,
        suppliedRunId: String,
        behavior: SyntheticSinkBehavior = SyntheticSinkBehavior.ACCEPT_PROTOCOL,
    ): HandoffResult {
        val record = records[handle.opaqueValue] ?: return HandoffResult.Refused(SupportRefusal.EXPIRED_HANDLE)
        synchronized(record) {
            if (suppliedProfileId != record.profileId || suppliedRunId != record.runId) {
                return HandoffResult.Refused(SupportRefusal.WRONG_PROFILE_RUN)
            }
            if (!clock().isBefore(record.expiresAt)) {
                expire(record)
                return HandoffResult.Refused(SupportRefusal.EXPIRED_HANDLE)
            }
            if (record.consumed || record.state !in setOf(HandoffState.QUEUED, HandoffState.FAILED_RETRYABLE)) {
                return HandoffResult.Refused(SupportRefusal.REPLAY)
            }
            transition(record, HandoffState.HANDED_OFF)
            val reference = SupportReference(record.handle)
            val handedOff = HandedOffReceipt(reference)
            val sinkState = SyntheticTestSink.accept(behavior)
            transition(record, sinkState)
            record.consumed = sinkState != HandoffState.FAILED_RETRYABLE
            val exactReceipt: HandoffReceipt = when (sinkState) {
                HandoffState.RECEIVED -> ReceivedReceipt(reference)
                HandoffState.FAILED_RETRYABLE, HandoffState.FAILED_FINAL -> FailedReceipt(reference, sinkState)
                else -> error("synthetic sink returned an impossible state")
            }
            return HandoffResult.Accepted(listOf(handedOff, exactReceipt))
        }
    }

    fun expireAndPurge(): List<HandoffReceipt> {
        val now = clock()
        val receipts = mutableListOf<HandoffReceipt>()
        records.entries.forEach { entry ->
            val record = entry.value
            synchronized(record) {
                if (!now.isBefore(record.expiresAt) && record.state != HandoffState.EXPIRED && record.state != HandoffState.DELETED) {
                    expire(record)
                    receipts += ExpiredReceipt(SupportReference(record.handle))
                }
                if (!now.isBefore(record.purgeAt) && record.state == HandoffState.EXPIRED) {
                    transition(record, HandoffState.DELETED)
                    receipts += DeletedReceipt(SupportReference(record.handle))
                }
                if (!now.isBefore(record.metadataExpiresAt)) {
                    if (records.remove(entry.key, record)) {
                        acceptedRequestKeys.remove(record.requestKey.value, record.requestDigest)
                        audit.removeIf { it.handleDigest == record.handleDigest }
                    }
                }
            }
        }
        return receipts
    }

    fun attemptRealProvider(endpoint: URI): RouteAttempt =
        RouteAttempt.Refused(SupportRefusal.REAL_PROVIDER_ROUTE_ABSENT, endpoint)

    internal fun snapshot(handle: SupportHandle): RecordSnapshot? = records[handle.opaqueValue]?.let { record ->
        synchronized(record) {
            RecordSnapshot(
                state = record.state,
                expiresAt = record.expiresAt,
                purgeAt = record.purgeAt,
                metadataExpiresAt = record.metadataExpiresAt,
                payload = record.payload,
            )
        }
    }

    internal fun auditRecords(): List<AuditRecord> = audit.toList()
    internal fun metadataRecordCount(): Int = records.size

    /** How many coarse windows the limiter currently retains; one by construction. */
    internal fun intakeWindowsRetained(): Int = synchronized(intakeRateState) {
        if (intakeWindowIndex == null) 0 else 1
    }

    /**
     * Coarse fixed-window intake budget.
     *
     * The window index is derived from the injected clock against absolute
     * boundaries rather than anchored on any observed request, so no request
     * instant is recorded and repeated refusals cannot push the reset further
     * out. Transport identity is not rejected here but absent by construction:
     * a submission carries no address, user agent or transport fingerprint for
     * this adapter to key on, and the budget is a single purpose-local counter
     * rather than a per-reporter or per-case bucket.
     *
     * Only an admitted submission spends budget; a refusal costs nothing.
     */
    private fun checkIntakeCapacity() {
        val windowIndex = Math.floorDiv(clock().epochSecond, intakeRateLimit.window.seconds)
        synchronized(intakeRateState) {
            if (intakeWindowIndex == windowIndex && intakeWindowAdmitted >= intakeRateLimit.maxAdmittedPerWindow) {
                throw RequestRefused(SupportRefusal.RATE_LIMITED)
            }
        }
    }

    private fun admitIntake() {
        val windowIndex = Math.floorDiv(clock().epochSecond, intakeRateLimit.window.seconds)
        synchronized(intakeRateState) {
            if (intakeWindowIndex != windowIndex) {
                intakeWindowIndex = windowIndex
                intakeWindowAdmitted = 0
            }
            if (intakeWindowAdmitted >= intakeRateLimit.maxAdmittedPerWindow) {
                throw RequestRefused(SupportRefusal.RATE_LIMITED)
            }
            intakeWindowAdmitted += 1
        }
    }

    private fun requirePreviewAndAuthorization(request: SubmissionRequest) {
        // Deliberate accessible preview is required by the unforgeable factory-produced type.
        if (request.profileId != profileId || request.runId != runId ||
            request.preview.profileId != profileId || request.preview.runId != runId
        ) {
            throw RequestRefused(SupportRefusal.WRONG_PROFILE_RUN)
        }
        val authorization = request.attachmentAuthorization
        if (authorization.previewDigest != request.preview.digest ||
            authorization.selectedAttachmentIds != request.preview.selectedAttachmentIds
        ) {
            throw RequestRefused(SupportRefusal.ATTACHMENT_AUTHORIZATION_REQUIRED)
        }
    }

    private fun enforceAllowlistAndSize(request: SubmissionRequest) {
        var size = 0L
        for (field in request.fields) {
            size += utf8ByteLength(field.value)
            if (size > MAX_SUPPORT_PAYLOAD_BYTES) throw RequestRefused(SupportRefusal.OVERSIZE)
        }
        for (attachment in request.attachments) {
            size += attachment.contentSize().toLong()
            if (size > MAX_SUPPORT_PAYLOAD_BYTES) throw RequestRefused(SupportRefusal.OVERSIZE)
            for ((key, value) in attachment.metadataEntries()) {
                size += utf8ByteLength(key) + utf8ByteLength(value)
                if (size > MAX_SUPPORT_PAYLOAD_BYTES) throw RequestRefused(SupportRefusal.OVERSIZE)
            }
        }
        val submittedFieldIds = request.fields.map { it.id }
        val submittedAttachmentIds = request.attachments.map { it.id }
        if (submittedFieldIds.size != submittedFieldIds.toSet().size ||
            submittedAttachmentIds.size != submittedAttachmentIds.toSet().size
        ) {
            throw RequestRefused(SupportRefusal.REPLAY)
        }
        if (submittedAttachmentIds.toSet() != request.preview.selectedAttachmentIds) {
            throw RequestRefused(SupportRefusal.HIDDEN_ATTACHMENT)
        }
        if (submittedFieldIds.toSet() != request.preview.selectedFieldIds) {
            throw RequestRefused(SupportRefusal.PROHIBITED_CONTENT)
        }
        val allowedFieldClasses = mapOf(
            "category" to SuppliedContentClass.USER_SELECTED_REPORT,
            "summary" to SuppliedContentClass.USER_SELECTED_REPORT,
            "description" to SuppliedContentClass.USER_SELECTED_REPORT,
            "reply_channel" to SuppliedContentClass.USER_REPLY_CHANNEL,
        )
        if (request.fields.any { allowedFieldClasses[it.id] != it.contentClass }) {
            throw RequestRefused(SupportRefusal.PROHIBITED_CONTENT)
        }
        val allowedMediaTypes = setOf("text/plain", "image/jpeg", "image/png", "application/pdf")
        if (request.attachments.any {
                it.contentClass != SuppliedContentClass.USER_SELECTED_ATTACHMENT || it.mediaType !in allowedMediaTypes
            }
        ) {
            throw RequestRefused(SupportRefusal.PROHIBITED_CONTENT)
        }
        val suppliedText = buildList {
            request.fields.forEach { add(it.value) }
            request.attachments.forEach { attachment ->
                add(decodeAttachmentText(attachment.mediaType, attachment.content()).first)
                attachment.metadata().forEach { (key, value) ->
                    add(key)
                    add(value)
                }
            }
        }
        if (suppliedText.any(::containsProhibitedMarker)) {
            throw RequestRefused(SupportRefusal.PROHIBITED_CONTENT)
        }
        if (previewDigest(request.fields, request.attachments) != request.preview.digest) {
            throw RequestRefused(SupportRefusal.HIDDEN_ATTACHMENT)
        }
    }

    private fun syntheticMalwareScan(request: SubmissionRequest) {
        val signature = SYNTHETIC_BAD_SIGNATURE.toByteArray(Charsets.US_ASCII)
        val bad = request.fields.any { it.value.contains(SYNTHETIC_BAD_SIGNATURE) } ||
            request.attachments.any { attachment ->
                attachment.content().containsSequence(signature) ||
                    attachment.metadata().any { (key, value) ->
                        key.contains(SYNTHETIC_BAD_SIGNATURE) || value.contains(SYNTHETIC_BAD_SIGNATURE)
                    }
            }
        if (bad) throw RequestRefused(SupportRefusal.PROHIBITED_CONTENT)
    }

    private fun redact(request: SubmissionRequest): RedactionResult {
        var prohibitedContentDetected = false
        val fields = request.fields.associate { field ->
            prohibitedContentDetected = prohibitedContentDetected || containsProhibitedContent(field.value)
            val clean = if (field.contentClass == SuppliedContentClass.USER_SELECTED_REPORT) {
                redactText(field.value)
            } else {
                field.value
            }
            field.id to clean
        }
        val attachments = request.attachments.map { attachment ->
            val (original, _) = decodeAttachmentText(attachment.mediaType, attachment.content())
            prohibitedContentDetected = prohibitedContentDetected || containsProhibitedContent(original)
            attachment.metadata().forEach { (metadataKey, metadataValue) ->
                prohibitedContentDetected = prohibitedContentDetected ||
                    containsProhibitedContent(metadataKey) ||
                    containsProhibitedContent(metadataValue)
            }
            // Defer attachment text redaction until stripMetadata() removes EXIF{...} spans
            // and resolves the final charset so ISO-8859-1 fallback or .EXIF{...} matching cannot
            // corrupt UTF-8 sequences or swallow EXIF delimiters before stripping.
            StoredAttachment(attachment.id, attachment.mediaType, attachment.content())
        }
        return RedactionResult(SanitizedPayload(fields, attachments), prohibitedContentDetected)
    }

    private fun stripMetadata(redacted: RedactionResult): RedactionResult {
        val strippedAttachments = redacted.payload.attachments.map { attachment ->
            val (decoded, charset) = decodeAttachmentText(attachment.mediaType, attachment.content())
            var text = decoded
            var iterations = 0
            while (SYNTHETIC_EXIF_REGEX.containsMatchIn(text)) {
                if (iterations >= MAX_METADATA_STRIP_ITERATIONS) {
                    throw RequestRefused(SupportRefusal.PROHIBITED_CONTENT)
                }
                text = SYNTHETIC_EXIF_REGEX.replace(text, "")
                iterations += 1
            }
            if ("EXIF{" in text) {
                throw RequestRefused(SupportRefusal.PROHIBITED_CONTENT)
            }
            val (postStripText, finalCharset) = if (iterations > 0 && charset != Charsets.UTF_8) {
                decodeAttachmentText(attachment.mediaType, text.toByteArray(charset))
            } else {
                text to charset
            }
            val cleaned = redactText(postStripText, asciiOnly = finalCharset != Charsets.UTF_8)
            StoredAttachment(attachment.id, attachment.mediaType, cleaned.toByteArray(finalCharset))
        }
        return redacted.copy(payload = redacted.payload.copy(attachments = strippedAttachments))
    }

    private fun secretCheck(redacted: RedactionResult) {
        val residual = redacted.payload.fields.values.any { value ->
            containsProhibitedContent(value) || containsProhibitedMarker(value) || value.contains(SYNTHETIC_BAD_SIGNATURE)
        } || redacted.payload.attachments.any { attachment ->
            val (text, _) = decodeAttachmentText(attachment.mediaType, attachment.content())
            containsProhibitedContent(text) || containsProhibitedMarker(text) || text.contains(SYNTHETIC_BAD_SIGNATURE)
        }
        if (redacted.prohibitedContentDetected || residual) {
            throw RequestRefused(SupportRefusal.PROHIBITED_CONTENT)
        }
    }

    private fun decodeAttachmentText(mediaType: String, bytes: ByteArray): Pair<String, Charset> {
        if (mediaType != "text/plain") {
            return bytes.toString(Charsets.ISO_8859_1) to Charsets.ISO_8859_1
        }
        return try {
            val decoded = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
            decoded to Charsets.UTF_8
        } catch (_: CharacterCodingException) {
            bytes.toString(Charsets.ISO_8859_1) to Charsets.ISO_8859_1
        }
    }

    private fun createHandle(): SupportHandle {
        while (true) {
            val bytes = ByteArray(16)
            handleRandom.nextBytes(bytes)
            val candidate = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
            if (!records.containsKey(candidate)) return SupportHandle(candidate)
        }
    }

    private fun expire(record: StoredRecord) {
        record.payload = null
        if (record.state != HandoffState.EXPIRED && record.state != HandoffState.DELETED) {
            transition(record, HandoffState.EXPIRED)
        }
    }

    private fun transition(record: StoredRecord, next: HandoffState) {
        val prior = record.state
        val allowed = when (prior) {
            HandoffState.QUEUED -> next == HandoffState.HANDED_OFF || next == HandoffState.EXPIRED
            HandoffState.HANDED_OFF -> next == HandoffState.RECEIVED ||
                next == HandoffState.FAILED_RETRYABLE || next == HandoffState.FAILED_FINAL || next == HandoffState.EXPIRED
            HandoffState.FAILED_RETRYABLE -> next == HandoffState.HANDED_OFF || next == HandoffState.EXPIRED
            HandoffState.RECEIVED, HandoffState.FAILED_FINAL -> next == HandoffState.EXPIRED
            HandoffState.EXPIRED -> next == HandoffState.DELETED
            HandoffState.DELETED -> false
        }
        check(allowed) { "invalid synthetic support transition $prior -> $next" }
        record.state = next
        appendAudit(record, prior, next)
    }

    private fun appendAudit(record: StoredRecord, prior: HandoffState?, next: HandoffState) {
        audit += AuditRecord(
            transitionId = TransitionId(UUID.randomUUID().toString()),
            requestDigest = record.requestDigest,
            handleDigest = record.handleDigest,
            fromState = prior,
            toState = next,
        )
    }
}

private val prohibitedMarkers = listOf(
    "credentialsubject",
    "full_credential:",
    "device_fingerprint:",
    "device-fingerprint:",
    "automatic_diagnostics:",
    "automatic-diagnostics:",
    "presentation_history:",
    "presentation-history:",
)

private val prohibitedContentPatterns = listOf(
    Regex("(?i)(password|api[_-]?key|access[_-]?token)\\s*[:=]\\s*\\S+"),
    Regex("(?i)authorization\\s*:\\s*bearer\\s+[A-Za-z0-9._~+/-]+"),
    Regex("(?i)-----BEGIN (?:[A-Z0-9._-]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----"),
    Regex("(?i)(recovery|seed)\\s+(phrase|words?)\\s*[:=]"),
)

private fun isAsciiLetter(c: Char): Boolean = c in 'A'..'Z' || c in 'a'..'z'
private fun isAsciiDigit(c: Char): Boolean = c in '0'..'9'
private fun isEmailLetter(c: Char, asciiOnly: Boolean): Boolean =
    if (asciiOnly) isAsciiLetter(c) else Character.isLetter(c)
private fun isEmailLetterOrDigit(c: Char, asciiOnly: Boolean): Boolean =
    if (asciiOnly) isAsciiLetter(c) || isAsciiDigit(c) else Character.isLetterOrDigit(c)
private fun isEmailLocalChar(c: Char, asciiOnly: Boolean): Boolean =
    isEmailLetterOrDigit(c, asciiOnly) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'
private fun isEmailDomainChar(c: Char, asciiOnly: Boolean): Boolean =
    isEmailLetterOrDigit(c, asciiOnly) || c == '.' || c == '-'

private fun utf8ByteLength(value: String): Long {
    var bytes = 0L
    var index = 0
    while (index < value.length) {
        val codePoint = value.codePointAt(index)
        bytes += when {
            codePoint <= 0x7F -> 1L
            codePoint <= 0x7FF -> 2L
            codePoint <= 0xFFFF -> 3L
            else -> 4L
        }
        index += Character.charCount(codePoint)
    }
    return bytes
}

internal fun redactText(value: String, asciiOnly: Boolean = false): String {
    var searchFrom = 0
    var lastCopied = 0
    var builder: StringBuilder? = null
    while (searchFrom < value.length) {
        val at = value.indexOf('@', searchFrom)
        if (at < 0) break
        var localStart = at
        while (localStart > lastCopied && isEmailLocalChar(value[localStart - 1], asciiOnly)) {
            localStart--
        }
        var domainEnd = at + 1
        while (domainEnd < value.length && isEmailDomainChar(value[domainEnd], asciiOnly)) {
            domainEnd++
        }
        var matchEnd = -1
        if (localStart < at && domainEnd > at + 1) {
            var dot = domainEnd - 1
            while (dot > at + 1) {
                if (value[dot] == '.') {
                    val tldStart = dot + 1
                    if (value.regionMatches(tldStart, "xn--", 0, 4, ignoreCase = true)) {
                        var tldEnd = tldStart + 4
                        while (tldEnd < domainEnd && (isAsciiLetter(value[tldEnd]) || isAsciiDigit(value[tldEnd]) || value[tldEnd] == '-')) {
                            tldEnd++
                        }
                        while (tldEnd > tldStart + 4 && value[tldEnd - 1] == '-') {
                            tldEnd--
                        }
                        if (tldEnd > tldStart + 4) {
                            matchEnd = tldEnd
                            break
                        }
                    } else if (tldStart + 1 < domainEnd &&
                        isEmailLetter(value[tldStart], asciiOnly) && isEmailLetter(value[tldStart + 1], asciiOnly)
                    ) {
                        var tldEnd = tldStart + 2
                        while (tldEnd < domainEnd && isEmailLetter(value[tldEnd], asciiOnly)) {
                            tldEnd++
                        }
                        matchEnd = tldEnd
                        break
                    }
                }
                dot--
            }
        }
        if (matchEnd > 0) {
            val out = builder ?: StringBuilder(value.length).also { builder = it }
            out.append(value, lastCopied, localStart)
            out.append("[REDACTED]")
            lastCopied = matchEnd
            searchFrom = matchEnd
        } else {
            searchFrom = domainEnd.coerceAtLeast(at + 1)
        }
    }
    val out = builder ?: return value
    out.append(value, lastCopied, value.length)
    return out.toString()
}

private fun containsProhibitedContent(value: String): Boolean =
    prohibitedContentPatterns.any { it.containsMatchIn(value) }

private fun containsProhibitedMarker(value: String): Boolean {
    val lowered = value.lowercase()
    return prohibitedMarkers.any(lowered::contains)
}

private fun previewDigest(fields: List<SuppliedField>, attachments: List<SuppliedAttachment>): Sha256Digest {
    val parts = mutableListOf<ByteArray>()
    parts += "FIELDS".toByteArray(Charsets.US_ASCII)
    parts += fields.size.toString().toByteArray(Charsets.US_ASCII)
    fields.sortedBy { it.id }.forEach { field ->
        parts += "FIELD".toByteArray(Charsets.US_ASCII)
        parts += field.id.toByteArray(Charsets.UTF_8)
        parts += field.contentClass.name.toByteArray(Charsets.US_ASCII)
        parts += field.value.toByteArray(Charsets.UTF_8)
    }
    parts += "ATTACHMENTS".toByteArray(Charsets.US_ASCII)
    parts += attachments.size.toString().toByteArray(Charsets.US_ASCII)
    attachments.sortedBy { it.id }.forEach { attachment ->
        parts += "ATTACHMENT".toByteArray(Charsets.US_ASCII)
        parts += attachment.id.toByteArray(Charsets.UTF_8)
        parts += attachment.mediaType.toByteArray(Charsets.US_ASCII)
        parts += attachment.contentClass.name.toByteArray(Charsets.US_ASCII)
        parts += attachment.content()
        val metadata = attachment.metadata().toSortedMap()
        parts += "METADATA".toByteArray(Charsets.US_ASCII)
        parts += metadata.size.toString().toByteArray(Charsets.US_ASCII)
        metadata.forEach { (key, value) ->
            parts += key.toByteArray(Charsets.UTF_8)
            parts += value.toByteArray(Charsets.UTF_8)
        }
    }
    return framedDigest(parts)
}

private fun requestDigest(request: SubmissionRequest): Sha256Digest = digestStrings(
    "request",
    request.profileId,
    request.runId,
    request.requestId,
    request.preview.digest.value,
)

private fun requestKey(request: SubmissionRequest): Sha256Digest = digestStrings(
    "request-key",
    request.profileId,
    request.runId,
    request.requestId,
)

private fun digestStrings(vararg values: String): Sha256Digest =
    framedDigest(values.map { it.toByteArray(Charsets.UTF_8) })

private fun framedDigest(parts: List<ByteArray>): Sha256Digest {
    val digest = MessageDigest.getInstance("SHA-256")
    parts.forEach { part ->
        digest.update(ByteBuffer.allocate(Int.SIZE_BYTES).putInt(part.size).array())
        digest.update(part)
    }
    return Sha256Digest(digest.digest().joinToString("") { "%02x".format(it) })
}

private fun ByteArray.containsSequence(needle: ByteArray): Boolean {
    if (needle.isEmpty() || needle.size > size) return false
    return (0..size - needle.size).any { offset ->
        needle.indices.all { index -> this[offset + index] == needle[index] }
    }
}
