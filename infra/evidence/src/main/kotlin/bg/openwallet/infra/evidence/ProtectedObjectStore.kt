package bg.openwallet.infra.evidence

import bg.openwallet.infra.keys.Digests
import bg.openwallet.infra.keys.KeyBrokerRefusalException
import bg.openwallet.infra.keys.KeyBrokerRefusalReason
import bg.openwallet.infra.keys.KeyStatus
import bg.openwallet.infra.keys.OpaqueWrappedObject
import bg.openwallet.infra.keys.TypedKeyBroker
import bg.openwallet.infra.keys.WorkloadSvid
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant

enum class ProtectedObjectClass(
    val wireName: String,
    val purpose: String,
    val maximumPlaintextBytes: Long,
    internal val allowedSpiffeIds: Set<String>,
) {
    PHYSICAL_IOS_IPA(
        wireName = "PHYSICAL_IOS_IPA",
        purpose = "IOS_PHYSICAL_QUALIFICATION_REVERIFY",
        maximumPlaintextBytes = 536_870_912,
        allowedSpiffeIds = setOf(
            "spiffe://bg-open-wallet.test/reviewer/mobile-release",
            "spiffe://bg-open-wallet.test/runner/ios-qualification",
        ),
    ),
    APPLE_TRUST_REVIEW_WORKFORCE_MAPPING(
        wireName = "APPLE_TRUST_REVIEW_WORKFORCE_MAPPING",
        purpose = "MOBILE_RELEASE_AUDITOR",
        maximumPlaintextBytes = 262_144,
        allowedSpiffeIds = setOf("spiffe://bg-open-wallet.test/reviewer/mobile-release"),
    );

    companion object {
        fun fromWireOrNull(value: String): ProtectedObjectClass? = entries.singleOrNull { it.wireName == value }
    }
}

sealed interface ProtectedRetention

class IpaProtectedRetention(
    val plannedTeardown: Instant,
    manifestExpiries: Collection<Instant>,
) : ProtectedRetention {
    private val storedManifestExpiries = manifestExpiries.toList()
    val manifestExpiries: List<Instant> get() = storedManifestExpiries.toList()

    init {
        require(storedManifestExpiries.isNotEmpty()) { "at least one referencing manifest expiry is required" }
    }
}

data object WorkforceMappingProtectedRetention : ProtectedRetention

enum class ProtectedObjectRejectionReason {
    UNKNOWN_PROTECTED_CLASS,
    WRONG_RETENTION_POLICY,
    DUPLICATE_CONTENT_ADDRESS,
    PLAINTEXT_DIGEST_MISMATCH,
    NOT_FOUND,
    WRONG_RUN,
    WRONG_PURPOSE,
    UNAUTHORISED_WORKLOAD,
    STALE_CAPABILITY,
    CUSTODY_UNAVAILABLE,
    INVALID_RESTORED_OBJECT,
}

class ProtectedObjectRejection(val reason: ProtectedObjectRejectionReason) :
    RuntimeException("protected evidence object rejected: ${reason.name}")

private fun rejectProtected(reason: ProtectedObjectRejectionReason): Nothing = throw ProtectedObjectRejection(reason)

class ProtectedObjectRecord(
    val objectClass: ProtectedObjectClass,
    val contentAddress: String,
    val runId: String,
    val createdAt: Instant,
    val retentionUntil: Instant,
    val plannedTeardown: Instant?,
    val lastManifestExpiry: Instant?,
    val wrappedObject: OpaqueWrappedObject,
) {
    val ciphertextDigest: String get() = Digests.sha256(wrappedObject.ciphertext)
    val wrappedDekDigest: String get() = Digests.sha256(wrappedObject.wrappedDek)
}

sealed interface ProtectedDeletionReceipt {
    val objectClass: ProtectedObjectClass
    val contentAddress: String
    val ciphertextDigest: String
    val wrappedDekDigest: String
    val custodyKeyVersionId: String
    val retentionUntil: Instant
    val deletedAt: Instant
    val objectDeleted: Boolean
    val ciphertextDeleted: Boolean
    val wrappedDekDeleted: Boolean
    val receiptDigest: String
}

private class VerifiedProtectedDeletionReceipt(
    override val objectClass: ProtectedObjectClass,
    override val contentAddress: String,
    override val ciphertextDigest: String,
    override val wrappedDekDigest: String,
    override val custodyKeyVersionId: String,
    override val retentionUntil: Instant,
    override val deletedAt: Instant,
) : ProtectedDeletionReceipt {
    override val objectDeleted: Boolean = true
    override val ciphertextDeleted: Boolean = true
    override val wrappedDekDeleted: Boolean = true
    override val receiptDigest: String = Digests.sha256(
        listOf(
            objectClass.wireName,
            contentAddress,
            ciphertextDigest,
            wrappedDekDigest,
            custodyKeyVersionId,
            Rfc3339.format(retentionUntil),
            Rfc3339.format(deletedAt),
            "OBJECT_CIPHERTEXT_WRAPPED_DEK_DELETED",
        ).joinToString("\u0000").toByteArray(Charsets.UTF_8),
    )
}

class ProtectedObjectSnapshot(
    activeRecords: Collection<ProtectedObjectRecord>,
    deletionReceipts: Collection<ProtectedDeletionReceipt>,
) {
    private val storedActiveRecords = activeRecords.toList()
    private val storedDeletionReceipts = deletionReceipts.toList()
    val activeRecords: List<ProtectedObjectRecord> get() = storedActiveRecords.toList()
    val deletionReceipts: List<ProtectedDeletionReceipt> get() = storedDeletionReceipts.toList()
}

class ProtectedRestoreOutcome internal constructor(
    val restored: List<String>,
    val refusedAsErased: List<String>,
)

class ProtectedRetentionOutcome internal constructor(
    val deleted: List<ProtectedDeletionReceipt>,
    val retained: List<String>,
)

class ProtectedAccessRequest(
    val svid: WorkloadSvid,
    val runId: String,
    val contentAddress: String,
    val purpose: String,
    val capabilityExpiresAt: Instant,
)

class ProtectedObjectResponse internal constructor(plaintext: ByteArray) : AutoCloseable {
    private val storedPlaintext = plaintext.clone()
    val cacheControl: String = "private,no-store"
    val contentType: String = "application/octet-stream"
    val contentLength: Int = storedPlaintext.size

    fun openStream(): InputStream = ByteArrayInputStream(storedPlaintext.clone())

    override fun close() {
        storedPlaintext.fill(0)
    }
}

class ConstantNotFoundResponse private constructor() {
    val status: Int = 404
    val cacheControl: String = "private,no-store"
    val contentLength: Int = 0

    companion object {
        val INSTANCE = ConstantNotFoundResponse()
    }
}

class ProtectedAccessAudit internal constructor(
    val workloadIdentity: String,
    val runId: String,
    val contentAddress: String,
    val purpose: String,
    val decision: String,
    val decidedAt: Instant,
)

/**
 * Separate protected namespace for the only two canon-authorised private
 * release objects. Active persistence contains encrypted records only; there
 * is no archive, cache, export, hold, backup or temporary-file surface.
 */
class ProtectedObjectStore(
    private val broker: TypedKeyBroker,
    private val evidenceSvid: WorkloadSvid,
    private val maxAuditEntries: Int = DEFAULT_MAX_AUDIT_ENTRIES,
) {
    init {
        require(maxAuditEntries > 0) { "maxAuditEntries must be positive" }
    }

    private val records = LinkedHashMap<String, ProtectedObjectRecord>()
    private val receipts = LinkedHashMap<String, ProtectedDeletionReceipt>()
    private val accessAudit = ArrayDeque<ProtectedAccessAudit>()

    @Synchronized
    fun submit(
        objectClass: String,
        runId: OpaqueReference,
        contentAddress: Sha256Digest,
        createdAt: Instant,
        retention: ProtectedRetention,
        plaintext: InputStream,
    ): ProtectedObjectRecord {
        val resolvedClass = ProtectedObjectClass.fromWireOrNull(objectClass)
            ?: rejectProtected(ProtectedObjectRejectionReason.UNKNOWN_PROTECTED_CLASS)
        if (contentAddress.value in records || contentAddress.value in receipts) {
            rejectProtected(ProtectedObjectRejectionReason.DUPLICATE_CONTENT_ADDRESS)
        }
        val retentionFields = retentionFields(resolvedClass, createdAt, retention)
        val keyId = keyId(contentAddress.value)
        val aad = authenticatedData(
            contentAddress.value,
            runId.value,
            resolvedClass,
            createdAt,
            retentionFields.retentionUntil,
            retentionFields.plannedTeardown,
            retentionFields.lastManifestExpiry,
        )
        val wrapped = try {
            broker.wrap(
                svid = evidenceSvid,
                keyId = keyId,
                purpose = CUSTODY_PURPOSE,
                domain = CUSTODY_DOMAIN,
                authenticatedData = aad,
                plaintext = plaintext,
                expectedPlaintextSha256 = contentAddress.value,
                maximumPlaintextBytes = resolvedClass.maximumPlaintextBytes,
            )
        } catch (failure: KeyBrokerRefusalException) {
            if (failure.reason == KeyBrokerRefusalReason.PLAINTEXT_DIGEST_MISMATCH) {
                rejectProtected(ProtectedObjectRejectionReason.PLAINTEXT_DIGEST_MISMATCH)
            }
            throw failure
        }
        val record = ProtectedObjectRecord(
            objectClass = resolvedClass,
            contentAddress = contentAddress.value,
            runId = runId.value,
            createdAt = createdAt,
            retentionUntil = retentionFields.retentionUntil,
            plannedTeardown = retentionFields.plannedTeardown,
            lastManifestExpiry = retentionFields.lastManifestExpiry,
            wrappedObject = wrapped,
        )
        records[record.contentAddress] = record
        return record
    }

    /** The public endpoint is deliberately independent of existence and caller state. */
    fun publicObject(@Suppress("UNUSED_PARAMETER") contentAddress: String): ConstantNotFoundResponse =
        ConstantNotFoundResponse.INSTANCE

    @Synchronized
    fun read(request: ProtectedAccessRequest, now: Instant): ProtectedObjectResponse {
        val identity = try {
            broker.verifiedWorkloadIdentity(request.svid)
        } catch (_: KeyBrokerRefusalException) {
            audit("UNAUTHORISED", "UNVERIFIED", request, now)
            rejectProtected(ProtectedObjectRejectionReason.UNAUTHORISED_WORKLOAD)
        }
        if (identity !in ALL_ALLOWED_SPIFFE_IDS) {
            audit("UNAUTHORISED", identity, request, now)
            rejectProtected(ProtectedObjectRejectionReason.UNAUTHORISED_WORKLOAD)
        }
        if (!now.isBefore(request.capabilityExpiresAt)) {
            rejectProtected(ProtectedObjectRejectionReason.STALE_CAPABILITY)
        }
        val record = records[request.contentAddress]
            ?: rejectProtected(ProtectedObjectRejectionReason.NOT_FOUND)
        if (identity !in record.objectClass.allowedSpiffeIds) {
            audit("UNAUTHORISED", identity, request, now)
            rejectProtected(ProtectedObjectRejectionReason.UNAUTHORISED_WORKLOAD)
        }
        if (!record.retentionUntil.isAfter(now)) {
            rejectProtected(ProtectedObjectRejectionReason.CUSTODY_UNAVAILABLE)
        }
        if (request.runId != record.runId) {
            audit("WRONG_RUN", identity, request, now)
            rejectProtected(ProtectedObjectRejectionReason.WRONG_RUN)
        }
        if (request.purpose != record.objectClass.purpose) {
            audit("WRONG_PURPOSE", identity, request, now)
            rejectProtected(ProtectedObjectRejectionReason.WRONG_PURPOSE)
        }
        val plaintext = try {
            broker.unwrap(
                svid = evidenceSvid,
                wrapped = record.wrappedObject,
                purpose = CUSTODY_PURPOSE,
                domain = CUSTODY_DOMAIN,
                authenticatedData = authenticatedData(
                    record.contentAddress,
                    record.runId,
                    record.objectClass,
                    record.createdAt,
                    record.retentionUntil,
                    record.plannedTeardown,
                    record.lastManifestExpiry,
                ),
                maximumPlaintextBytes = record.objectClass.maximumPlaintextBytes,
            )
        } catch (_: KeyBrokerRefusalException) {
            audit("CUSTODY_UNAVAILABLE", identity, request, now)
            rejectProtected(ProtectedObjectRejectionReason.CUSTODY_UNAVAILABLE)
        }
        if (Digests.sha256(plaintext) != record.contentAddress) {
            plaintext.fill(0)
            audit("DIGEST_MISMATCH", identity, request, now)
            rejectProtected(ProtectedObjectRejectionReason.CUSTODY_UNAVAILABLE)
        }
        audit("ALLOW", identity, request, now)
        return ProtectedObjectResponse(plaintext).also { plaintext.fill(0) }
    }

    @Synchronized
    fun snapshot(): ProtectedObjectSnapshot = ProtectedObjectSnapshot(records.values, receipts.values)

    /**
     * Validates every encrypted record before atomically publishing it. A
     * destroyed/missing custody key is authoritative even for a stale snapshot.
     */
    @Synchronized
    fun restore(snapshot: ProtectedObjectSnapshot): ProtectedRestoreOutcome {
        val candidateRecords = LinkedHashMap(records)
        snapshot.activeRecords.forEach { candidate ->
            val existing = candidateRecords[candidate.contentAddress]
            if (existing != null && !sameRecord(existing, candidate)) {
                rejectProtected(ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT)
            }
            candidateRecords.putIfAbsent(candidate.contentAddress, candidate)
        }

        val stagedReceipts = LinkedHashMap(receipts)
        snapshot.deletionReceipts.forEach { receipt ->
            validateReceipt(receipt, candidateRecords[receipt.contentAddress])
            val existing = stagedReceipts[receipt.contentAddress]
            if (existing != null && existing.receiptDigest != receipt.receiptDigest) {
                rejectProtected(ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT)
            }
            stagedReceipts.putIfAbsent(receipt.contentAddress, receipt)
        }

        val stagedRecords = LinkedHashMap(records)
        val restored = mutableListOf<String>()
        val refused = mutableListOf<String>()
        snapshot.activeRecords.forEach { candidate ->
            val receipt = stagedReceipts[candidate.contentAddress]
            if (receipt != null) {
                validateRecordMetadata(candidate)
                requireReceiptMatchesRecord(receipt, candidate)
                refused += candidate.contentAddress
                return@forEach
            }
            if (broker.status(candidate.wrappedObject.logicalKeyId) != KeyStatus.CURRENT) {
                validateRecordMetadata(candidate)
                refused += candidate.contentAddress
                return@forEach
            }
            validateRecord(candidate)
            if (candidate.contentAddress !in stagedRecords) {
                stagedRecords[candidate.contentAddress] = candidate
                restored += candidate.contentAddress
            }
        }
        records.clear()
        records.putAll(stagedRecords.filterKeys { it !in stagedReceipts })
        receipts.clear()
        receipts.putAll(stagedReceipts)
        return ProtectedRestoreOutcome(restored, refused)
    }

    @Synchronized
    fun reconcileRetention(now: Instant): ProtectedRetentionOutcome {
        val due = records.values.filter { !it.retentionUntil.isAfter(now) }
        val deleted = mutableListOf<ProtectedDeletionReceipt>()
        var firstFailure: Exception? = null
        for (record in due) {
            try {
                val status = broker.status(record.wrappedObject.logicalKeyId)
                if (status == KeyStatus.CURRENT) {
                    broker.destroyForCryptoErasure(
                        evidenceSvid,
                        record.wrappedObject.logicalKeyId,
                        CUSTODY_PURPOSE,
                        CUSTODY_DOMAIN,
                    )
                }
                val receipt = issueDeletionReceipt(record, now)
                records.remove(record.contentAddress)
                receipts.putIfAbsent(record.contentAddress, receipt)
                deleted += receipts.getValue(record.contentAddress)
            } catch (failure: Exception) {
                if (firstFailure == null) firstFailure = failure else firstFailure.addSuppressed(failure)
            }
        }
        firstFailure?.let { throw it }
        return ProtectedRetentionOutcome(deleted, records.keys.toList())
    }

    @Synchronized
    fun record(contentAddress: String): ProtectedObjectRecord? = records[contentAddress]

    @Synchronized
    fun receipt(contentAddress: String): ProtectedDeletionReceipt? = receipts[contentAddress]

    @Synchronized
    fun accessHistory(): List<ProtectedAccessAudit> = accessAudit.toList()

    /**
     * The sole receipt issuer derives every assertion from the live record and
     * runs only after both the retention boundary and actual crypto-erasure.
     */
    private fun issueDeletionReceipt(
        record: ProtectedObjectRecord,
        deletedAt: Instant,
    ): ProtectedDeletionReceipt {
        validateRecordMetadata(record)
        if (broker.status(record.wrappedObject.logicalKeyId) != KeyStatus.DESTROYED) {
            rejectProtected(ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT)
        }
        return VerifiedProtectedDeletionReceipt(
            objectClass = record.objectClass,
            contentAddress = record.contentAddress,
            ciphertextDigest = record.ciphertextDigest,
            wrappedDekDigest = record.wrappedDekDigest,
            custodyKeyVersionId = record.wrappedObject.keyVersionId,
            retentionUntil = record.retentionUntil,
            deletedAt = deletedAt,
        )
    }

    private fun validateRecord(candidate: ProtectedObjectRecord) {
        validateRecordMetadata(candidate)
        val plaintext = try {
            broker.unwrap(
                evidenceSvid,
                candidate.wrappedObject,
                CUSTODY_PURPOSE,
                CUSTODY_DOMAIN,
                authenticatedData(
                    candidate.contentAddress,
                    candidate.runId,
                    candidate.objectClass,
                    candidate.createdAt,
                    candidate.retentionUntil,
                    candidate.plannedTeardown,
                    candidate.lastManifestExpiry,
                ),
                candidate.objectClass.maximumPlaintextBytes,
            )
        } catch (_: KeyBrokerRefusalException) {
            rejectProtected(ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT)
        }
        val digestMatches = Digests.sha256(plaintext) == candidate.contentAddress
        plaintext.fill(0)
        if (!digestMatches) rejectProtected(ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT)
    }

    private fun validateRecordMetadata(candidate: ProtectedObjectRecord) {
        if (
            candidate.wrappedObject.logicalKeyId != keyId(candidate.contentAddress) ||
            !Regex("^[0-9a-f]{64}$").matches(candidate.contentAddress) ||
            OpaqueReference.ofOrNull(candidate.runId) == null
        ) {
            rejectProtected(ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT)
        }
        val expectedRetention = when (candidate.objectClass) {
            ProtectedObjectClass.PHYSICAL_IOS_IPA -> {
                val teardown = candidate.plannedTeardown
                    ?: rejectProtected(ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT)
                val manifest = candidate.lastManifestExpiry
                    ?: rejectProtected(ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT)
                maxOf(teardown.plus(IPA_AFTER_TEARDOWN), manifest)
            }
            ProtectedObjectClass.APPLE_TRUST_REVIEW_WORKFORCE_MAPPING -> {
                if (candidate.plannedTeardown != null || candidate.lastManifestExpiry != null) {
                    rejectProtected(ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT)
                }
                candidate.createdAt.plus(MAPPING_RETENTION)
            }
        }
        if (candidate.retentionUntil != expectedRetention) {
            rejectProtected(ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT)
        }
    }

    private fun validateReceipt(
        receipt: ProtectedDeletionReceipt,
        record: ProtectedObjectRecord?,
    ) {
        if (broker.status(keyId(receipt.contentAddress)) != KeyStatus.DESTROYED) {
            rejectProtected(ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT)
        }
        if (record != null) {
            validateRecordMetadata(record)
            requireReceiptMatchesRecord(receipt, record)
        }
    }

    private fun requireReceiptMatchesRecord(
        receipt: ProtectedDeletionReceipt,
        record: ProtectedObjectRecord,
    ) {
        if (
            receipt.objectClass != record.objectClass ||
            receipt.ciphertextDigest != record.ciphertextDigest ||
            receipt.wrappedDekDigest != record.wrappedDekDigest ||
            receipt.custodyKeyVersionId != record.wrappedObject.keyVersionId ||
            receipt.retentionUntil != record.retentionUntil
        ) {
            rejectProtected(ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT)
        }
    }

    private fun sameRecord(left: ProtectedObjectRecord, right: ProtectedObjectRecord): Boolean =
        left.objectClass == right.objectClass && left.contentAddress == right.contentAddress &&
            left.runId == right.runId && left.createdAt == right.createdAt &&
            left.retentionUntil == right.retentionUntil && left.plannedTeardown == right.plannedTeardown &&
            left.lastManifestExpiry == right.lastManifestExpiry &&
            left.wrappedObject.logicalKeyId == right.wrappedObject.logicalKeyId &&
            left.wrappedObject.keyVersionId == right.wrappedObject.keyVersionId &&
            MessageDigest.isEqual(left.wrappedObject.objectNonce, right.wrappedObject.objectNonce) &&
            MessageDigest.isEqual(left.wrappedObject.ciphertext, right.wrappedObject.ciphertext) &&
            MessageDigest.isEqual(left.wrappedObject.wrappingNonce, right.wrappedObject.wrappingNonce) &&
            MessageDigest.isEqual(left.wrappedObject.wrappedDek, right.wrappedObject.wrappedDek)

    private fun audit(
        decision: String,
        identity: String,
        request: ProtectedAccessRequest,
        now: Instant,
    ) {
        while (accessAudit.size >= maxAuditEntries) {
            accessAudit.removeFirst()
        }
        accessAudit.addLast(
            ProtectedAccessAudit(
                workloadIdentity = sanitizeAuditField(identity),
                runId = sanitizeAuditField(request.runId),
                contentAddress = sanitizeAuditField(request.contentAddress),
                purpose = sanitizeAuditField(request.purpose),
                decision = decision,
                decidedAt = now,
            ),
        )
    }

    private fun sanitizeAuditField(value: String): String {
        val bounded = if (value.length <= MAX_AUDIT_FIELD_LENGTH) value else value.substring(0, MAX_AUDIT_FIELD_LENGTH)
        return buildString(bounded.length) {
            for (ch in bounded) {
                if (ch.code in 0x20..0x7E) append(ch) else append('?')
            }
        }
    }

    private data class RetentionFields(
        val retentionUntil: Instant,
        val plannedTeardown: Instant?,
        val lastManifestExpiry: Instant?,
    )

    private fun retentionFields(
        objectClass: ProtectedObjectClass,
        createdAt: Instant,
        retention: ProtectedRetention,
    ): RetentionFields = when (objectClass) {
        ProtectedObjectClass.PHYSICAL_IOS_IPA -> {
            val ipa = retention as? IpaProtectedRetention
                ?: rejectProtected(ProtectedObjectRejectionReason.WRONG_RETENTION_POLICY)
            val lastManifest = ipa.manifestExpiries.maxOrNull()
                ?: rejectProtected(ProtectedObjectRejectionReason.WRONG_RETENTION_POLICY)
            RetentionFields(maxOf(ipa.plannedTeardown.plus(IPA_AFTER_TEARDOWN), lastManifest), ipa.plannedTeardown, lastManifest)
        }
        ProtectedObjectClass.APPLE_TRUST_REVIEW_WORKFORCE_MAPPING -> {
            if (retention !== WorkforceMappingProtectedRetention) {
                rejectProtected(ProtectedObjectRejectionReason.WRONG_RETENTION_POLICY)
            }
            RetentionFields(createdAt.plus(MAPPING_RETENTION), null, null)
        }
    }

    private fun authenticatedData(
        contentAddress: String,
        runId: String,
        objectClass: ProtectedObjectClass,
        createdAt: Instant,
        retentionUntil: Instant,
        plannedTeardown: Instant?,
        lastManifestExpiry: Instant?,
    ): ByteArray = listOf(
        contentAddress,
        runId,
        objectClass.wireName,
        createdAt.toString(),
        retentionUntil.toString(),
        plannedTeardown?.toString().orEmpty(),
        lastManifestExpiry?.toString().orEmpty(),
    ).joinToString("\u0000").toByteArray(Charsets.UTF_8)

    private fun keyId(contentAddress: String): String = "syn-evidence-object-$contentAddress"

    private companion object {
        const val CUSTODY_PURPOSE = "SYNTHETIC_EVIDENCE_OBJECT_ENCRYPTION_AND_CRYPTO_ERASURE"
        const val CUSTODY_DOMAIN = "evidence"
        const val DEFAULT_MAX_AUDIT_ENTRIES = 4096
        const val MAX_AUDIT_FIELD_LENGTH = 128
        val ALL_ALLOWED_SPIFFE_IDS: Set<String> =
            ProtectedObjectClass.entries.flatMapTo(HashSet()) { it.allowedSpiffeIds }
        val IPA_AFTER_TEARDOWN: Duration = Duration.ofDays(31)
        val MAPPING_RETENTION: Duration = Duration.ofDays(180)
    }
}
