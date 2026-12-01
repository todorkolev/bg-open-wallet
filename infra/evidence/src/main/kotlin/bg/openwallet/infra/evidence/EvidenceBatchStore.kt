package bg.openwallet.infra.evidence

import bg.openwallet.infra.keys.Digests
import bg.openwallet.infra.keys.TypedKeyBroker
import bg.openwallet.infra.keys.WorkloadSvid
import java.time.Instant

enum class EvidenceStoreRejectionReason {
    COUNTERPART_DECLARATION_ABSENT,
    COUNTERPART_ARTEFACT_UNAVAILABLE,
    UNKNOWN_PREDECESSOR,
    PREDECESSOR_ALREADY_SUPERSEDED,
    PREDECESSOR_RETENTION_EXPIRED,
    DUPLICATE_CONTENT_ADDRESS,
    SIGNATURE_SELF_CHECK_FAILED,
    WRONG_BATCH_CLASS,
    RESTORED_PAYLOAD_INVALID,
    CONTENT_ADDRESS_MISMATCH,
    RESTORED_METADATA_MISMATCH,
    PREDECESSOR_TIMESTAMP_AFTER_SUCCESSOR,
}

class EvidenceStoreRejection(val reason: EvidenceStoreRejectionReason) :
    RuntimeException("evidence batch rejected: ${reason.name}")

private fun refuse(reason: EvidenceStoreRejectionReason): Nothing = throw EvidenceStoreRejection(reason)

/** One immutable stored evidence object and its recovered signature material. */
class StoredEvidence internal constructor(
    val batchClass: EvidenceBatchClass,
    val contentAddress: String,
    val lineageId: String,
    val keyVersionId: String,
    val createdAt: Instant,
    val retentionUntil: Instant,
    val supersedesDigest: String,
    payloadBytes: ByteArray,
    envelopeBytes: ByteArray,
    signerSpki: ByteArray,
) {
    private val storedPayload = payloadBytes.clone()
    private val storedEnvelope = envelopeBytes.clone()
    private val storedSpki = signerSpki.clone()

    val payloadBytes: ByteArray get() = storedPayload.clone()
    val envelopeBytes: ByteArray get() = storedEnvelope.clone()
    val signerSpki: ByteArray get() = storedSpki.clone()

    val envelopeDigest: String get() = Digests.sha256(storedEnvelope)
}

class RetentionReconciliation internal constructor(
    val expired: List<String>,
    val retained: List<String>,
)

class RestoreOutcome internal constructor(
    val restored: List<String>,
    val refusedAsDeleted: List<String>,
)

/**
 * The generic immutable superseding evidence batch store.
 *
 * Both batch classes are served by this one implementation: signature,
 * supersession, lineage and retention are properties of the store, not of a
 * class-specific code path, which is what makes the rules generic rather than
 * duplicated per class.
 *
 * Three hazards are removed by construction rather than guarded:
 *
 *  - **Mixed-class supersession.** A store is bound to exactly one batch class
 *    and one workload identity, and the typed OPS-KEYS broker authorises one
 *    key for that identity, so a store cannot hold two classes and a chain
 *    cannot cross a class boundary. There is no check because there is no
 *    reachable state to check.
 *  - **Self-supersession.** The content address is the SHA-256 of the canonical
 *    payload and `supersedes_digest` is a member of that payload, so an object
 *    naming itself would have to be a SHA-256 fixed point. The addressing
 *    enforces this, not a comparison.
 *  - **Overwrite.** There is no update, delete or put-by-key operation on this
 *    surface at all. The only mutation is append, and appending an address that
 *    already exists or was already expired is refused.
 */
class EvidenceBatchStore(
    val batchClass: EvidenceBatchClass,
    private val broker: TypedKeyBroker,
    private val svid: WorkloadSvid,
    private val counterparts: CounterpartRegistry,
    // Supplied by the site's trusted key registry, independently of backup contents.
    historicalSigningKeys: Map<String, ByteArray> = emptyMap(),
) {
    private val trustedSigningKeys = (historicalSigningKeys + broker.signingPublicKeys(batchClass.keyId))
        .mapValues { (_, spki) -> spki.clone() }
    private val records = LinkedHashMap<String, StoredEvidence>()
    private val successors = LinkedHashMap<String, String>()
    private val deletionJournal = LinkedHashSet<String>()

    @Synchronized
    fun submit(submission: PublicEvidenceSubmission): StoredEvidence {
        if (batchClass.requiresCounterpartArtefact) {
            val declaration = counterparts.declaration(batchClass)
                ?: refuse(EvidenceStoreRejectionReason.COUNTERPART_DECLARATION_ABSENT)
            if (!declaration.satisfied) {
                refuse(EvidenceStoreRejectionReason.COUNTERPART_ARTEFACT_UNAVAILABLE)
            }
        }

        val payloadBytes = PublicEvidencePayload.canonicalBytes(submission)
        // Producing bytes and admitting bytes traverse one oracle: anything the
        // ingress would refuse can never be produced here either.
        PublicEvidencePayload.admit(payloadBytes)

        val predecessorAddress = submission.supersedes?.value
        val inheritedLineage = if (predecessorAddress == null) {
            null
        } else {
            if (predecessorAddress in deletionJournal) {
                refuse(EvidenceStoreRejectionReason.PREDECESSOR_RETENTION_EXPIRED)
            }
            val predecessor = records[predecessorAddress]
                ?: refuse(EvidenceStoreRejectionReason.UNKNOWN_PREDECESSOR)
            if (predecessorAddress in successors) {
                refuse(EvidenceStoreRejectionReason.PREDECESSOR_ALREADY_SUPERSEDED)
            }
            if (submission.createdAt.isBefore(predecessor.createdAt)) {
                refuse(EvidenceStoreRejectionReason.PREDECESSOR_TIMESTAMP_AFTER_SUCCESSOR)
            }
            predecessor.lineageId
        }

        val contentAddress = Digests.sha256(payloadBytes)
        if (contentAddress in records || contentAddress in deletionJournal) {
            refuse(EvidenceStoreRejectionReason.DUPLICATE_CONTENT_ADDRESS)
        }

        val signature = broker.sign(
            svid,
            batchClass.keyId,
            batchClass.keyPurpose,
            batchClass.keyDomain,
            Dsse.preAuthenticationEncoding(batchClass.payloadType, payloadBytes),
        )
        val envelopeBytes = Dsse.envelope(
            batchClass.payloadType,
            payloadBytes,
            signature.keyVersionId,
            signature.signature,
        )
        val verification = try {
            Dsse.verify(batchClass, envelopeBytes, signature.publicKeySpki)
        } catch (_: DsseRejection) {
            refuse(EvidenceStoreRejectionReason.SIGNATURE_SELF_CHECK_FAILED)
        }
        if (!verification.payload.contentEquals(payloadBytes)) {
            refuse(EvidenceStoreRejectionReason.SIGNATURE_SELF_CHECK_FAILED)
        }

        val stored = StoredEvidence(
            batchClass = batchClass,
            contentAddress = contentAddress,
            lineageId = inheritedLineage ?: contentAddress,
            keyVersionId = signature.keyVersionId,
            createdAt = submission.createdAt,
            retentionUntil = submission.retentionUntil,
            supersedesDigest = submission.supersedesDigest,
            payloadBytes = payloadBytes,
            envelopeBytes = envelopeBytes,
            signerSpki = signature.publicKeySpki,
        )
        records[contentAddress] = stored
        if (predecessorAddress != null) successors[predecessorAddress] = contentAddress
        return stored
    }

    @Synchronized
    fun record(contentAddress: String): StoredEvidence? = records[contentAddress]

    @Synchronized
    fun lineage(lineageId: String): List<StoredEvidence> =
        records.values.filter { it.lineageId == lineageId }

    /** Current is the latest non-superseded, non-expired object of the lineage. */
    @Synchronized
    fun current(lineageId: String): StoredEvidence? =
        lineage(lineageId).singleOrNull { it.contentAddress !in successors }

    @Synchronized
    fun isDeleted(contentAddress: String): Boolean = contentAddress in deletionJournal

    /**
     * Expires every object whose retention instant has passed. Immutable does
     * not mean unlimited retention: the object leaves the store and its address
     * enters the deletion journal, which is what a later restore reconciles
     * against.
     */
    @Synchronized
    fun reconcileRetention(now: Instant): RetentionReconciliation {
        val expired = records.values
            .filter { !it.retentionUntil.isAfter(now) }
            .map { it.contentAddress }
        val expiredSet = expired.toSet()
        expired.forEach { address ->
            records.remove(address)
            successors.remove(address)
            deletionJournal += address
        }
        if (expiredSet.isNotEmpty()) {
            successors.entries.removeIf { (_, successorAddress) -> successorAddress in expiredSet }
        }
        return RetentionReconciliation(expired, records.keys.toList())
    }

    /**
     * Restore reconciles against the deletion journal before restored objects
     * become visible, so a pre-deletion backup cannot resurrect an expired
     * object.
     */
    @Synchronized
    fun restore(snapshot: Collection<StoredEvidence>, now: Instant? = null): RestoreOutcome {
        val restored = mutableListOf<String>()
        val refused = mutableListOf<String>()
        val stagedRecords = LinkedHashMap(records)
        val stagedSuccessors = LinkedHashMap(successors)
        val stagedDeleted = LinkedHashSet(deletionJournal)
        val stagedExpired = LinkedHashMap<String, StoredEvidence>()
        val stagedExpiredSuccessors = LinkedHashSet<String>()
        stagedRecords.values.forEach { existing ->
            if (existing.supersedesDigest != EvidenceProfile.NO_SUPERSEDED_OBJECT) {
                stagedSuccessors.putIfAbsent(existing.supersedesDigest, existing.contentAddress)
            }
        }
        if (now != null) {
            val expiredExisting = stagedRecords.values.filter { !it.retentionUntil.isAfter(now) }
            expiredExisting.forEach { existing ->
                stagedRecords.remove(existing.contentAddress)
                stagedDeleted += existing.contentAddress
                stagedExpired[existing.contentAddress] = existing
                if (existing.supersedesDigest != EvidenceProfile.NO_SUPERSEDED_OBJECT) {
                    stagedSuccessors[existing.supersedesDigest] = existing.contentAddress
                    stagedExpiredSuccessors += existing.supersedesDigest
                }
            }
        }
        snapshot.forEach { candidate ->
            when {
                candidate.contentAddress in stagedDeleted -> {
                    val existingExpired = stagedExpired[candidate.contentAddress]
                    if (existingExpired != null) {
                        if (!sameStored(existingExpired, candidate)) {
                            refuse(EvidenceStoreRejectionReason.RESTORED_METADATA_MISMATCH)
                        }
                    } else {
                        val chainVerified = validateRestored(
                            candidate,
                            stagedRecords,
                            stagedSuccessors,
                            stagedDeleted,
                            stagedExpired,
                            stagedExpiredSuccessors,
                            allowPurgedPredecessor = true,
                        )
                        if (chainVerified) {
                            stagedExpired[candidate.contentAddress] = candidate
                            if (candidate.supersedesDigest != EvidenceProfile.NO_SUPERSEDED_OBJECT) {
                                stagedSuccessors[candidate.supersedesDigest] = candidate.contentAddress
                                stagedExpiredSuccessors += candidate.supersedesDigest
                            }
                        }
                    }
                    refused += candidate.contentAddress
                }
                candidate.contentAddress in stagedRecords -> {
                    if (!sameStored(stagedRecords.getValue(candidate.contentAddress), candidate)) {
                        refuse(EvidenceStoreRejectionReason.RESTORED_METADATA_MISMATCH)
                    }
                }
                else -> {
                    validateRestored(
                        candidate,
                        stagedRecords,
                        stagedSuccessors,
                        stagedDeleted,
                        stagedExpired,
                        stagedExpiredSuccessors,
                    )
                    if (now != null && !candidate.retentionUntil.isAfter(now)) {
                        stagedDeleted += candidate.contentAddress
                        stagedExpired[candidate.contentAddress] = candidate
                        if (candidate.supersedesDigest != EvidenceProfile.NO_SUPERSEDED_OBJECT) {
                            stagedSuccessors[candidate.supersedesDigest] = candidate.contentAddress
                            stagedExpiredSuccessors += candidate.supersedesDigest
                        }
                        refused += candidate.contentAddress
                    } else {
                        stagedRecords[candidate.contentAddress] = candidate
                        if (candidate.supersedesDigest != EvidenceProfile.NO_SUPERSEDED_OBJECT) {
                            stagedSuccessors[candidate.supersedesDigest] = candidate.contentAddress
                        }
                        restored += candidate.contentAddress
                    }
                }
            }
        }
        stagedSuccessors.entries.removeIf { (predecessorAddress, successorAddress) ->
            predecessorAddress in stagedDeleted || successorAddress in stagedDeleted
        }
        records.clear()
        records.putAll(stagedRecords)
        successors.clear()
        successors.putAll(stagedSuccessors)
        deletionJournal.addAll(stagedDeleted)
        return RestoreOutcome(restored, refused)
    }

    private fun validateRestored(
        candidate: StoredEvidence,
        stagedRecords: Map<String, StoredEvidence>,
        stagedSuccessors: Map<String, String>,
        stagedDeleted: Set<String>,
        stagedExpired: Map<String, StoredEvidence>,
        stagedExpiredSuccessors: Set<String>,
        allowPurgedPredecessor: Boolean = false,
    ): Boolean {
        if (candidate.batchClass != batchClass) refuse(EvidenceStoreRejectionReason.WRONG_BATCH_CLASS)
        if (batchClass.requiresCounterpartArtefact) {
            val declaration = counterparts.declaration(batchClass)
                ?: refuse(EvidenceStoreRejectionReason.COUNTERPART_DECLARATION_ABSENT)
            if (!declaration.satisfied) refuse(EvidenceStoreRejectionReason.COUNTERPART_ARTEFACT_UNAVAILABLE)
        }
        val admitted = try {
            PublicEvidencePayload.admit(candidate.payloadBytes)
        } catch (_: EvidenceRejection) {
            refuse(EvidenceStoreRejectionReason.RESTORED_PAYLOAD_INVALID)
        }
        if (Digests.sha256(candidate.payloadBytes) != candidate.contentAddress) {
            refuse(EvidenceStoreRejectionReason.CONTENT_ADDRESS_MISMATCH)
        }
        val verification = try {
            Dsse.verify(batchClass, candidate.envelopeBytes, trustedSigningKeys::get)
        } catch (_: DsseRejection) {
            refuse(EvidenceStoreRejectionReason.SIGNATURE_SELF_CHECK_FAILED)
        }
        if (
            !verification.payload.contentEquals(candidate.payloadBytes) ||
            verification.keyId != candidate.keyVersionId ||
            trustedSigningKeys[verification.keyId]?.contentEquals(candidate.signerSpki) != true ||
            admitted.createdAt != candidate.createdAt ||
            admitted.retentionUntil != candidate.retentionUntil ||
            admitted.supersedesDigest != candidate.supersedesDigest
        ) {
            refuse(EvidenceStoreRejectionReason.RESTORED_METADATA_MISMATCH)
        }
        if (candidate.supersedesDigest == EvidenceProfile.NO_SUPERSEDED_OBJECT) {
            if (candidate.lineageId != candidate.contentAddress) {
                refuse(EvidenceStoreRejectionReason.RESTORED_METADATA_MISMATCH)
            }
            return true
        }
        val predecessorAddress = candidate.supersedesDigest
        val predecessor = stagedRecords[predecessorAddress]
            ?: stagedExpired[predecessorAddress]
            ?: if (predecessorAddress in stagedDeleted) {
                if (allowPurgedPredecessor) return false
                refuse(EvidenceStoreRejectionReason.PREDECESSOR_RETENTION_EXPIRED)
            } else {
                refuse(EvidenceStoreRejectionReason.UNKNOWN_PREDECESSOR)
            }
        if (predecessorAddress in stagedSuccessors || predecessorAddress in stagedExpiredSuccessors) {
            refuse(EvidenceStoreRejectionReason.PREDECESSOR_ALREADY_SUPERSEDED)
        }
        if (candidate.createdAt.isBefore(predecessor.createdAt)) {
            refuse(EvidenceStoreRejectionReason.PREDECESSOR_TIMESTAMP_AFTER_SUCCESSOR)
        }
        if (candidate.lineageId != predecessor.lineageId) {
            refuse(EvidenceStoreRejectionReason.RESTORED_METADATA_MISMATCH)
        }
        return true
    }

    private fun sameStored(left: StoredEvidence, right: StoredEvidence): Boolean =
        left.batchClass == right.batchClass && left.contentAddress == right.contentAddress &&
            left.lineageId == right.lineageId && left.keyVersionId == right.keyVersionId &&
            left.createdAt == right.createdAt && left.retentionUntil == right.retentionUntil &&
            left.supersedesDigest == right.supersedesDigest &&
            left.payloadBytes.contentEquals(right.payloadBytes) &&
            left.envelopeBytes.contentEquals(right.envelopeBytes) &&
            left.signerSpki.contentEquals(right.signerSpki)
}
