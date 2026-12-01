package bg.openwallet.adapters.incidentnotif

import java.net.URI
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

const val INCIDENT_NOTIFICATION_PROFILE_ID: String = "synthetic-institutional-handoffs-v1"
const val INCIDENT_TEST_ENDPOINT: String = "https://incident.bg-open-wallet.test"
const val DEFAULT_MAX_INCIDENT_ENTRIES: Int = 4096
private val PAYLOAD_RETENTION: Duration = Duration.ofHours(24)
private val PAYLOAD_PURGE_WINDOW: Duration = Duration.ofHours(24)
private val METADATA_RETENTION: Duration = Duration.ofDays(30)

/** The exact CTR-022 handoff states; none is an authority or lifecycle state. */
enum class HandoffState { QUEUED, HANDED_OFF, RECEIVED, FAILED_RETRYABLE, FAILED_FINAL, EXPIRED, DELETED }

/** RECEIVED proves only that the in-memory synthetic protocol accepted bytes. */
enum class SyntheticReceiptMeaning { TEST_SINK_PROTOCOL_ACCEPTED_ONLY }

enum class IncidentRefusal {
    UNKNOWN_RECIPIENT,
    MISSING_APPROVAL,
    SCHEMA_ERROR,
    EXPIRED_KEY,
    REJECTED_UPLOAD,
    TIMEOUT,
    MISSED_DEADLINE_RISK,
    REAL_PROVIDER_ROUTE_ABSENT,
    REPLAY_CONFLICT,
    INVALID_TRANSITION,
    EXPIRED_PACKAGE,
}

enum class Recipient { NATIONAL_SPOC, COMMISSION, AFFECTED_USERS, REGISTERED_RPS }
enum class NoticeKind { ORIGINAL, CORRECTION, SUPPLEMENT }
enum class SyntheticSinkBehavior { ACCEPT_PROTOCOL, RETRYABLE_FAILURE, FINAL_FAILURE, REJECT_UPLOAD, TIMEOUT }

data class NamedApproval(val approvedBy: String, val approvalRole: String, val approvalReference: String)

data class IncidentMinimumFields(
    val provider: String,
    val solutionId: String,
    val solutionVersion: String,
    val detectionTime: Instant,
    val effectiveTime: Instant,
    val suspensionTime: Instant,
    val contacts: String,
    val breachDescription: String,
    val compromisedDataDescription: String,
    val approximateAffectedUsers: Long,
    val impacts: String,
    val userMitigations: String,
    val remedy: String,
    val deadline: Instant,
    val transitionPlan: String,
)

data class PackageRequest(
    val requestId: String,
    val profileId: String,
    val runId: String,
    val recipientCode: String,
    val version: Int,
    val kind: NoticeKind,
    val originalPackageId: String?,
    val approval: NamedApproval?,
    val recipientKeyExpiresAt: Instant,
    val fields: IncidentMinimumFields,
)

class PackageHandle internal constructor(internal val opaqueValue: String) {
    init { require(opaqueValue.matches(Regex("^[A-Za-z0-9_-]{22}${'$'}"))) }
    fun value(): String = opaqueValue
    override fun equals(other: Any?): Boolean = other is PackageHandle && opaqueValue == other.opaqueValue
    override fun hashCode(): Int = opaqueValue.hashCode()
    override fun toString(): String = "PackageHandle(opaque)"
}

data class PackageReference(
    val handle: PackageHandle,
    val packageId: String,
    val originalPackageId: String,
    val recipient: Recipient,
    val version: Int,
)

sealed interface HandoffReceipt { val reference: PackageReference; val state: HandoffState }
data class QueuedReceipt(override val reference: PackageReference) : HandoffReceipt { override val state = HandoffState.QUEUED }
data class HandedOffReceipt(override val reference: PackageReference) : HandoffReceipt { override val state = HandoffState.HANDED_OFF }
data class ReceivedReceipt(
    override val reference: PackageReference,
    val meaning: SyntheticReceiptMeaning = SyntheticReceiptMeaning.TEST_SINK_PROTOCOL_ACCEPTED_ONLY,
) : HandoffReceipt { override val state = HandoffState.RECEIVED }
data class FailedReceipt(override val reference: PackageReference, override val state: HandoffState) : HandoffReceipt {
    init { require(state == HandoffState.FAILED_RETRYABLE || state == HandoffState.FAILED_FINAL) }
}
data class ExpiredReceipt(override val reference: PackageReference) : HandoffReceipt { override val state = HandoffState.EXPIRED }
data class DeletedReceipt(override val reference: PackageReference) : HandoffReceipt { override val state = HandoffState.DELETED }

data class SyntheticProtection(
    val classification: String,
    val schemaValidated: Boolean,
    val signatureDigest: String,
    val encryptedPayloadDigest: String,
)

sealed interface SubmissionResult {
    data class Accepted(
        val reference: PackageReference,
        val receipt: HandoffReceipt,
        val protection: SyntheticProtection,
        val replayed: Boolean,
    ) : SubmissionResult
    data class Refused(val reason: IncidentRefusal) : SubmissionResult
}

sealed interface HandoffResult {
    data class Accepted(val receipts: List<HandoffReceipt>) : HandoffResult
    data class Refused(val reason: IncidentRefusal, val receipts: List<HandoffReceipt> = emptyList()) : HandoffResult
}

sealed interface RouteAttempt {
    data class Refused(val reason: IncidentRefusal, val attemptedEndpoint: URI) : RouteAttempt
}

data class AuditRecord(
    val packageDigest: String,
    val handleDigest: String,
    val recipient: Recipient,
    val version: Int,
    val fromState: HandoffState?,
    val toState: HandoffState,
    val occurredAt: Instant,
)

data class StoragePolicy(
    val payloadRetention: Duration = PAYLOAD_RETENTION,
    val metadataRetention: Duration = METADATA_RETENTION,
    val purgeWithin: Duration = PAYLOAD_PURGE_WINDOW,
    val backupEnabled: Boolean = false,
    val archiveEnabled: Boolean = false,
    val providerCredentialStorageEnabled: Boolean = false,
    val alternateRouteEnabled: Boolean = false,
)

internal data class PackageSnapshot(
    val state: HandoffState,
    val recipient: Recipient,
    val version: Int,
    val packageId: String,
    val originalPackageId: String,
    val payloadPresent: Boolean,
    val payloadExpiresAt: Instant,
    val metadataExpiresAt: Instant,
    val protection: SyntheticProtection,
)

private class StoredPackage(
    val requestKey: String,
    val requestDigest: String,
    val reference: PackageReference,
    val packageDigest: String,
    val protection: SyntheticProtection,
    encryptedPayload: ByteArray,
    val payloadExpiresAt: Instant,
    val purgeAt: Instant,
    val metadataExpiresAt: Instant,
    val deadline: Instant,
    var state: HandoffState,
) {
    var encryptedPayload: ByteArray? = encryptedPayload.clone()
        private set
    fun clearPayload() { encryptedPayload?.fill(0); encryptedPayload = null }
}

private object SyntheticTestSink {
    val endpoint: URI = URI.create(INCIDENT_TEST_ENDPOINT)
    fun accept(behavior: SyntheticSinkBehavior): HandoffState = when (behavior) {
        SyntheticSinkBehavior.ACCEPT_PROTOCOL -> HandoffState.RECEIVED
        SyntheticSinkBehavior.RETRYABLE_FAILURE, SyntheticSinkBehavior.TIMEOUT -> HandoffState.FAILED_RETRYABLE
        SyntheticSinkBehavior.FINAL_FAILURE, SyntheticSinkBehavior.REJECT_UPLOAD -> HandoffState.FAILED_FINAL
    }
}

/**
 * In-memory synthetic handoff only. No HTTP/socket client, provider credential, official alternate,
 * lifecycle decision or authority operation is representable by this class.
 */
class SyntheticIncidentNotification private constructor(
    val profileId: String,
    val runId: String,
    private val clock: () -> Instant,
    private val governedFull: Boolean,
    private val maxEntries: Int = DEFAULT_MAX_INCIDENT_ENTRIES,
) {
    @JvmOverloads
    constructor(
        profileId: String,
        runId: String,
        clock: () -> Instant,
        maxEntries: Int = DEFAULT_MAX_INCIDENT_ENTRIES,
    ) : this(profileId, runId, clock, false, maxEntries)

    internal companion object {
        fun full(runId: String, clock: () -> Instant, maxEntries: Int = DEFAULT_MAX_INCIDENT_ENTRIES) =
            SyntheticIncidentNotification(FULL_NOTIFICATION_PROFILE, runId, clock, true, maxEntries)
    }

    val sinkEndpoint: URI = SyntheticTestSink.endpoint
    val storagePolicy = StoragePolicy()

    // Runtime identifiers, nonces and in-memory protection keys always come from an unseeded in-class CSPRNG.
    private val secureRandom = SecureRandom()
    private val encryptionKey = ByteArray(32).also(secureRandom::nextBytes)
    private val signingKey = ByteArray(32).also(secureRandom::nextBytes)
    private val packages = ConcurrentHashMap<String, StoredPackage>()
    private val acceptedRequestKeys = ConcurrentHashMap<String, String>()
    private val packageIds = ConcurrentHashMap<String, StoredPackage>()
    private val audit = ConcurrentLinkedQueue<AuditRecord>()

    init {
        require(profileId == if (governedFull) FULL_NOTIFICATION_PROFILE else INCIDENT_NOTIFICATION_PROFILE_ID)
        require(runId.matches(Regex("^[A-Za-z0-9_-]{16,64}${'$'}")))
        require(maxEntries > 0) { "maxEntries must be positive" }
    }

    @Synchronized
    fun submit(request: PackageRequest): SubmissionResult {
        val recipient = Recipient.entries.firstOrNull { it.name == request.recipientCode }
            ?: return SubmissionResult.Refused(IncidentRefusal.UNKNOWN_RECIPIENT)
        val approval = request.approval ?: return SubmissionResult.Refused(IncidentRefusal.MISSING_APPROVAL)
        if (!validApproval(approval)) return SubmissionResult.Refused(IncidentRefusal.MISSING_APPROVAL)
        if (request.profileId != profileId || request.runId != runId || !validSchema(request)) {
            return SubmissionResult.Refused(IncidentRefusal.SCHEMA_ERROR)
        }
        val now = clock()
        if (!now.isBefore(request.recipientKeyExpiresAt)) return SubmissionResult.Refused(IncidentRefusal.EXPIRED_KEY)
        if (!now.isBefore(request.fields.deadline)) return SubmissionResult.Refused(IncidentRefusal.MISSED_DEADLINE_RISK)
        val originalId = when (request.kind) {
            NoticeKind.ORIGINAL -> if (request.originalPackageId == null) null else return SubmissionResult.Refused(IncidentRefusal.SCHEMA_ERROR)
            NoticeKind.CORRECTION, NoticeKind.SUPPLEMENT -> request.originalPackageId
                ?.takeIf { original -> packageIds[original]?.reference?.recipient == recipient }
                ?: return SubmissionResult.Refused(IncidentRefusal.SCHEMA_ERROR)
        }
        val canonicalPayload = canonicalPayload(request, recipient, originalId)
        val requestDigest = sha256(canonicalPayload)
        val requestKey = if (governedFull) request.requestId else "$recipient:${request.version}"
        acceptedRequestKeys[requestKey]?.let { priorDigest ->
            if (priorDigest != requestDigest) return SubmissionResult.Refused(IncidentRefusal.REPLAY_CONFLICT)
            val prior = packages.values.single { it.requestKey == requestKey }
            return SubmissionResult.Accepted(prior.reference, receiptFor(prior), prior.protection, replayed = true)
        }
        if (packages.size >= maxEntries) {
            expireAndPurge()
            if (packages.size >= maxEntries) {
                return SubmissionResult.Refused(IncidentRefusal.REJECTED_UPLOAD)
            }
        }
        val handle = createHandle()
        val packageId = createOpaqueId()
        val linkedOriginal = originalId ?: packageId
        val encrypted = encrypt(canonicalPayload)
        val encryptedDigest = sha256(encrypted)
        val signature = sign(recipient, request.version, requestDigest, encryptedDigest)
        val protection = SyntheticProtection("GENERATED_PROTECTED_INCIDENT", true, signature, encryptedDigest)
        val reference = PackageReference(handle, packageId, linkedOriginal, recipient, request.version)
        val record = StoredPackage(
            requestKey, requestDigest, reference, requestDigest, protection, encrypted,
            now.plus(PAYLOAD_RETENTION), now.plus(PAYLOAD_RETENTION).plus(PAYLOAD_PURGE_WINDOW),
            now.plus(METADATA_RETENTION), request.fields.deadline, HandoffState.QUEUED,
        )
        acceptedRequestKeys[requestKey] = requestDigest
        check(packages.putIfAbsent(handle.opaqueValue, record) == null)
        check(packageIds.putIfAbsent(packageId, record) == null)
        appendAudit(record, null, HandoffState.QUEUED)
        return SubmissionResult.Accepted(reference, QueuedReceipt(reference), protection, replayed = false)
    }

    @Synchronized
    fun handoff(
        handle: PackageHandle,
        suppliedProfileId: String,
        suppliedRunId: String,
        behavior: SyntheticSinkBehavior = SyntheticSinkBehavior.ACCEPT_PROTOCOL,
    ): HandoffResult {
        if (suppliedProfileId != profileId || suppliedRunId != runId) return HandoffResult.Refused(IncidentRefusal.SCHEMA_ERROR)
        val record = packages[handle.opaqueValue] ?: return HandoffResult.Refused(IncidentRefusal.EXPIRED_PACKAGE)
        synchronized(record) {
            val now = clock()
            if (!now.isBefore(record.payloadExpiresAt)) {
                expire(record)
                return HandoffResult.Refused(IncidentRefusal.EXPIRED_PACKAGE)
            }
            if (!now.isBefore(record.deadline)) return HandoffResult.Refused(IncidentRefusal.MISSED_DEADLINE_RISK)
            if (record.state !in setOf(HandoffState.QUEUED, HandoffState.FAILED_RETRYABLE)) {
                return HandoffResult.Refused(IncidentRefusal.REPLAY_CONFLICT)
            }
            val receipts = mutableListOf<HandoffReceipt>()
            transition(record, HandoffState.HANDED_OFF)
            receipts += HandedOffReceipt(record.reference)
            val sinkState = SyntheticTestSink.accept(behavior)
            transition(record, sinkState)
            receipts += when (sinkState) {
                HandoffState.RECEIVED -> ReceivedReceipt(record.reference)
                HandoffState.FAILED_RETRYABLE, HandoffState.FAILED_FINAL -> FailedReceipt(record.reference, sinkState)
                else -> error("in-memory sink returned impossible state")
            }
            return when (behavior) {
                SyntheticSinkBehavior.REJECT_UPLOAD -> HandoffResult.Refused(IncidentRefusal.REJECTED_UPLOAD, receipts)
                SyntheticSinkBehavior.TIMEOUT -> HandoffResult.Refused(IncidentRefusal.TIMEOUT, receipts)
                else -> HandoffResult.Accepted(receipts)
            }
        }
    }

    @Synchronized
    fun expireAndPurge(): List<HandoffReceipt> {
        val now = clock()
        val receipts = mutableListOf<HandoffReceipt>()
        packages.entries.forEach { entry ->
            val record = entry.value
            synchronized(record) {
                if (!now.isBefore(record.payloadExpiresAt) && record.state !in setOf(HandoffState.EXPIRED, HandoffState.DELETED)) {
                    expire(record)
                    receipts += ExpiredReceipt(record.reference)
                }
                if (!now.isBefore(record.purgeAt) && record.state == HandoffState.EXPIRED) {
                    transition(record, HandoffState.DELETED)
                    receipts += DeletedReceipt(record.reference)
                }
                if (!now.isBefore(record.metadataExpiresAt)) {
                    packages.remove(entry.key, record)
                    packageIds.remove(record.reference.packageId, record)
                    acceptedRequestKeys.remove(record.requestKey, record.requestDigest)
                    audit.removeIf { it.handleDigest == sha256(record.reference.handle.opaqueValue) }
                }
            }
        }
        return receipts
    }

    fun attemptRealProvider(endpoint: URI): RouteAttempt =
        RouteAttempt.Refused(IncidentRefusal.REAL_PROVIDER_ROUTE_ABSENT, endpoint)

    internal fun snapshot(handle: PackageHandle): PackageSnapshot? = packages[handle.opaqueValue]?.let { record ->
        synchronized(record) {
            PackageSnapshot(
                record.state, record.reference.recipient, record.reference.version, record.reference.packageId,
                record.reference.originalPackageId, record.encryptedPayload != null, record.payloadExpiresAt,
                record.metadataExpiresAt, record.protection,
            )
        }
    }
    internal fun auditRecords(): List<AuditRecord> = audit.toList()
    internal fun metadataCount(): Int = packages.size

    private fun validApproval(approval: NamedApproval): Boolean =
        approval.approvedBy.isNotBlank() && approval.approvalRole.isNotBlank() && approval.approvalReference.isNotBlank()

    private fun validSchema(request: PackageRequest): Boolean {
        val fields = request.fields
        val strings = listOf(
            request.requestId, fields.provider, fields.solutionId, fields.solutionVersion, fields.contacts,
            fields.breachDescription, fields.compromisedDataDescription, fields.impacts, fields.userMitigations,
            fields.remedy, fields.transitionPlan,
        )
        return request.version > 0 && strings.all { it.isNotBlank() } && fields.approximateAffectedUsers >= 0 &&
            !fields.effectiveTime.isBefore(fields.detectionTime) && !fields.suspensionTime.isBefore(fields.detectionTime)
    }

    private fun canonicalPayload(request: PackageRequest, recipient: Recipient, originalId: String?): ByteArray {
        val fields = request.fields
        val values = listOf(
            "BGOW_INCIDENT_PACKAGE_V1", profileId, runId, recipient.name, request.version.toString(), request.kind.name,
            originalId ?: "SELF", fields.provider, fields.solutionId, fields.solutionVersion,
            fields.detectionTime.toString(), fields.effectiveTime.toString(), fields.suspensionTime.toString(),
            fields.contacts, fields.breachDescription, fields.compromisedDataDescription,
            fields.approximateAffectedUsers.toString(), fields.impacts, fields.userMitigations, fields.remedy,
            fields.deadline.toString(), fields.transitionPlan,
        )
        val output = java.io.ByteArrayOutputStream()
        values.forEach { value ->
            val bytes = value.toByteArray(Charsets.UTF_8)
            output.write(ByteBuffer.allocate(Int.SIZE_BYTES).putInt(bytes.size).array())
            output.write(bytes)
        }
        return output.toByteArray()
    }

    private fun encrypt(payload: ByteArray): ByteArray {
        val nonce = ByteArray(12).also(secureRandom::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(encryptionKey, "AES"), GCMParameterSpec(128, nonce))
        return nonce + cipher.doFinal(payload)
    }

    private fun sign(recipient: Recipient, version: Int, requestDigest: String, encryptedDigest: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(signingKey, "HmacSHA256"))
        return mac.doFinal("BGOW_SYNTHETIC_INCIDENT_SIGNATURE_V1:$recipient:$version:$requestDigest:$encryptedDigest".toByteArray())
            .joinToString("") { "%02x".format(it) }
    }

    private fun createHandle(): PackageHandle {
        while (true) {
            val candidate = createOpaqueId()
            if (!packages.containsKey(candidate)) return PackageHandle(candidate)
        }
    }

    private fun createOpaqueId(): String = ByteArray(16).also(secureRandom::nextBytes).let {
        Base64.getUrlEncoder().withoutPadding().encodeToString(it)
    }

    private fun receiptFor(record: StoredPackage): HandoffReceipt = when (record.state) {
        HandoffState.QUEUED -> QueuedReceipt(record.reference)
        HandoffState.HANDED_OFF -> HandedOffReceipt(record.reference)
        HandoffState.RECEIVED -> ReceivedReceipt(record.reference)
        HandoffState.FAILED_RETRYABLE, HandoffState.FAILED_FINAL -> FailedReceipt(record.reference, record.state)
        HandoffState.EXPIRED -> ExpiredReceipt(record.reference)
        HandoffState.DELETED -> DeletedReceipt(record.reference)
    }

    private fun expire(record: StoredPackage) {
        record.clearPayload()
        if (record.state !in setOf(HandoffState.EXPIRED, HandoffState.DELETED)) transition(record, HandoffState.EXPIRED)
    }

    private fun transition(record: StoredPackage, next: HandoffState) {
        val prior = record.state
        val allowed = when (prior) {
            HandoffState.QUEUED -> next == HandoffState.HANDED_OFF || next == HandoffState.EXPIRED
            HandoffState.HANDED_OFF -> next in setOf(HandoffState.RECEIVED, HandoffState.FAILED_RETRYABLE, HandoffState.FAILED_FINAL, HandoffState.EXPIRED)
            HandoffState.FAILED_RETRYABLE -> next == HandoffState.HANDED_OFF || next == HandoffState.EXPIRED
            HandoffState.RECEIVED, HandoffState.FAILED_FINAL -> next == HandoffState.EXPIRED
            HandoffState.EXPIRED -> next == HandoffState.DELETED
            HandoffState.DELETED -> false
        }
        check(allowed) { IncidentRefusal.INVALID_TRANSITION.name }
        record.state = next
        appendAudit(record, prior, next)
    }

    private fun appendAudit(record: StoredPackage, prior: HandoffState?, next: HandoffState) {
        audit += AuditRecord(
            record.packageDigest,
            sha256(record.reference.handle.opaqueValue),
            record.reference.recipient,
            record.reference.version,
            prior,
            next,
            clock(),
        )
    }
}

private fun sha256(value: String): String = sha256(value.toByteArray(Charsets.UTF_8))
private fun sha256(value: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(value)
    .joinToString("") { "%02x".format(it) }
