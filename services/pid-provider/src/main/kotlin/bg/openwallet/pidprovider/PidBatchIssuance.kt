package bg.openwallet.pidprovider

import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.Instant
import java.util.UUID

typealias EcPublicKey = ECPublicKey

internal const val MAX_BATCH_SIZE = 12

data class PidBatchPolicy(
    val defaultBatchSize: Int = 10,
    val minBatchSize: Int = 1,
    val maxBatchSize: Int = MAX_BATCH_SIZE,
    val singleUseEnforced: Boolean = true,
) {
    init {
        require(minBatchSize >= 1) { "minBatchSize must be at least 1" }
        require(maxBatchSize in minBatchSize..MAX_BATCH_SIZE) { "maxBatchSize must be between minBatchSize and $MAX_BATCH_SIZE" }
        require(defaultBatchSize in minBatchSize..maxBatchSize) {
            "defaultBatchSize must be within minBatchSize..maxBatchSize"
        }
        require(singleUseEnforced) { "single-use enforcement is required for unlinkable batch PID issuance" }
    }
}

data class PidBatchRequest(
    val transactionId: String,
    val format: PidConfiguration,
    val holderPublicKeys: List<EcPublicKey>,
    val wiaThumbprint: String,
    val dpopThumbprint: String,
    val nonce: String,
)

data class BatchPidInstance(
    val instanceId: String,
    val keyThumbprint: String,
    val statusRef: StatusReference,
    val encodedCredential: CredentialBytes,
    val format: PidConfiguration,
    val maxUses: Int = 1,
)

data class PidBatchResponse(
    val batchId: String,
    val issuedCount: Int,
    val singleUse: Boolean = true,
    val credentials: List<BatchPidInstance>,
)

data class BatchRevocationResult(
    val batchId: String,
    val revokedStatusReferences: List<StatusReference>,
    val alreadyRevoked: Boolean,
)

/**
 * Issues batches of N single-use, unlinkable PID credentials (mDoc or SD-JWT VC).
 *
 * Unlinkability guarantees:
 * - Every credential instance is bound to a fresh, unique holder EC public key that is
 *   distinct from every other key in the batch, distinct from WIA and DPoP keys, and
 *   never previously issued in any prior batch.
 * - Every credential instance receives a distinct, randomized StatusReference (randomized
 *   status-list shard URI + randomized non-sequential index) to prevent status-list
 *   correlation across presentations.
 * - Every credential instance is independently signed with fresh per-instance random salts
 *   / IssuerSignedItem randomness, fresh digests, and distinct cryptographic signatures.
 */
class PidBatchIssuanceEngine(
    private val mdocIssuer: MdocIssuer,
    private val sdJwtIssuer: SdJwtIssuer,
    private val runId: String,
    private val clock: Clock = Clock.systemUTC(),
    val policy: PidBatchPolicy = PidBatchPolicy(),
    private val random: SecureRandom = SecureRandom(),
    private val statusListShards: Int = DEFAULT_STATUS_LIST_SHARDS,
    private val statusListCapacity: Int = CanonicalPidProfile.statusEntriesPerList,
    private val maxTrackedBatches: Int = DEFAULT_MAX_TRACKED_BATCHES,
) {
    private data class StoredInstance(
        val batchId: String,
        val instanceId: String,
        val keyThumbprint: String,
        val statusRef: StatusReference,
        val format: PidConfiguration,
        var revoked: Boolean = false,
    )

    private data class StoredBatch(
        val batchId: String,
        val transactionId: String,
        val format: PidConfiguration,
        val instanceIds: List<String>,
        val nonce: String,
        var revoked: Boolean = false,
    )

    private val issuedKeyThumbprints = mutableSetOf<String>()
    private val usedNonces = mutableSetOf<String>()
    private val allocatedStatuses = mutableSetOf<StatusReference>()
    private val batches = linkedMapOf<String, StoredBatch>()
    private val instances = linkedMapOf<String, StoredInstance>()

    init {
        require(runId.isNotBlank()) { "runId must not be blank" }
        require(statusListShards >= 1) { "statusListShards must be at least 1" }
        require(maxTrackedBatches >= 1) { "maxTrackedBatches must be at least 1" }
        require(statusListCapacity >= policy.maxBatchSize) {
            "statusListCapacity must be at least policy.maxBatchSize"
        }
    }

    @Synchronized
    fun issueBatch(
        record: CanonicalPidRecord,
        request: PidBatchRequest,
        preallocatedStatusRefs: List<StatusReference>? = null,
    ): PidBatchResponse {
        val now = clock.instant()
        validateRequest(request)
        validateRecord(record, now)
        // L3: this engine-only path is the sole authority for key/nonce reuse, so it fails closed rather than
        // forgetting tracked batches once the bounded tracking capacity is reached.
        if (batches.size >= maxTrackedBatches) throw ProtocolFailure(FailureReason.NONCE_CAPACITY)

        val holderJwks = request.holderPublicKeys.map { key ->
            val jwk = try {
                PublicJwk.fromKey(key)
            } catch (_: IllegalArgumentException) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
            if (jwk.crv != CanonicalPidProfile.deviceKeyCurve) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
            jwk
        }

        val thumbprints = holderJwks.map { it.thumbprint() }
        validateKeyUniqueness(thumbprints, request.wiaThumbprint, request.dpopThumbprint)

        val statusRefs = if (preallocatedStatusRefs != null) {
            if (preallocatedStatusRefs.size != holderJwks.size ||
                preallocatedStatusRefs.distinct().size != holderJwks.size ||
                preallocatedStatusRefs.any { it in allocatedStatuses }
            ) {
                throw ProtocolFailure(FailureReason.CONFLICT)
            }
            preallocatedStatusRefs
        } else {
            allocateRandomizedStatuses(request.format, holderJwks.size)
        }
        val batchId = "batch-${UUID.randomUUID()}"

        val issuedInstances = holderJwks.indices.map { index ->
            val jwk = holderJwks[index]
            val thumbprint = thumbprints[index]
            val statusRef = statusRefs[index]
            val encoded = when (request.format) {
                PidConfiguration.MDOC -> mdocIssuer.issue(record, jwk, statusRef, now)
                PidConfiguration.SD_JWT -> sdJwtIssuer.issue(record, jwk, statusRef, sdJwtInstanceTime(record, now))
            }
            BatchPidInstance(
                instanceId = "pid-${UUID.randomUUID()}",
                keyThumbprint = thumbprint,
                statusRef = statusRef,
                encodedCredential = encoded,
                format = request.format,
                maxUses = 1,
            )
        }

        // Commit state atomically only after all N credentials succeed.
        issuedKeyThumbprints.addAll(thumbprints)
        usedNonces.add(request.nonce)
        allocatedStatuses.addAll(statusRefs)

        val instanceIds = issuedInstances.map { instance ->
            instances[instance.instanceId] = StoredInstance(
                batchId = batchId,
                instanceId = instance.instanceId,
                keyThumbprint = instance.keyThumbprint,
                statusRef = instance.statusRef,
                format = instance.format,
            )
            instance.instanceId
        }
        batches[batchId] = StoredBatch(
            batchId = batchId,
            transactionId = request.transactionId,
            format = request.format,
            instanceIds = instanceIds,
            nonce = request.nonce,
        )

        return PidBatchResponse(
            batchId = batchId,
            issuedCount = issuedInstances.size,
            singleUse = policy.singleUseEnforced,
            credentials = issuedInstances.map { it.copy(encodedCredential = CredentialBytes(it.encodedCredential.bytes())) },
        )
    }

    internal fun buildBatchCredentials(
        record: CanonicalPidRecord,
        format: PidConfiguration,
        holderJwks: List<PublicJwk>,
        statusRefs: List<StatusReference>,
        issuedAt: Instant,
    ): List<BatchPidInstance> {
        validateRecord(record, issuedAt)
        require(holderJwks.size == statusRefs.size)
        return holderJwks.indices.map { index ->
            val jwk = holderJwks[index]
            val statusRef = statusRefs[index]
            val encoded = when (format) {
                PidConfiguration.MDOC -> mdocIssuer.issue(record, jwk, statusRef, issuedAt)
                PidConfiguration.SD_JWT -> sdJwtIssuer.issue(record, jwk, statusRef, sdJwtInstanceTime(record, issuedAt))
            }
            BatchPidInstance(
                instanceId = "pid-${UUID.randomUUID()}",
                keyThumbprint = jwk.thumbprint(),
                statusRef = statusRef,
                encodedCredential = encoded,
                format = format,
                maxUses = 1,
            )
        }
    }

    @Synchronized
    internal fun recordCommittedBatch(
        transactionId: String,
        format: PidConfiguration,
        nonce: String,
        issuedInstances: List<BatchPidInstance>,
    ): PidBatchResponse {
        val batchId = "batch-${UUID.randomUUID()}"
        issuedKeyThumbprints.addAll(issuedInstances.map { it.keyThumbprint })
        usedNonces.add(nonce)
        allocatedStatuses.addAll(issuedInstances.map { it.statusRef })
        val instanceIds = issuedInstances.map { instance ->
            instances[instance.instanceId] = StoredInstance(
                batchId = batchId,
                instanceId = instance.instanceId,
                keyThumbprint = instance.keyThumbprint,
                statusRef = instance.statusRef,
                format = instance.format,
            )
            instance.instanceId
        }
        batches[batchId] = StoredBatch(
            batchId = batchId,
            transactionId = transactionId,
            format = format,
            instanceIds = instanceIds,
            nonce = nonce,
        )
        // L3: committed batches are durably tracked by the state store (used keys, nonces, status rows), so
        // the in-memory index is a bounded cache: retire the oldest tracked batches beyond capacity.
        while (batches.size > maxTrackedBatches) retireOldestTrackedBatch()
        return PidBatchResponse(
            batchId = batchId,
            issuedCount = issuedInstances.size,
            singleUse = policy.singleUseEnforced,
            credentials = issuedInstances.map { it.copy(encodedCredential = CredentialBytes(it.encodedCredential.bytes())) },
        )
    }

    @Synchronized
    fun revokeBatch(batchId: String): BatchRevocationResult {
        val batch = batches[batchId] ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val wasAlreadyRevoked = batch.revoked
        val statusRefs = batch.instanceIds.map { instanceId ->
            val stored = instances.getValue(instanceId)
            stored.revoked = true
            stored.statusRef
        }
        batch.revoked = true
        return BatchRevocationResult(
            batchId = batchId,
            revokedStatusReferences = statusRefs,
            alreadyRevoked = wasAlreadyRevoked,
        )
    }

    @Synchronized
    fun revokeInstance(instanceId: String): StatusReference {
        val stored = instances[instanceId] ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        stored.revoked = true
        val batch = batches.getValue(stored.batchId)
        if (batch.instanceIds.all { instances.getValue(it).revoked }) {
            batch.revoked = true
        }
        return stored.statusRef
    }

    @Synchronized
    fun isInstanceRevoked(instanceId: String): Boolean =
        instances[instanceId]?.revoked ?: throw ProtocolFailure(FailureReason.WRONG_BODY)

    @Synchronized
    fun isBatchRevoked(batchId: String): Boolean =
        batches[batchId]?.revoked ?: throw ProtocolFailure(FailureReason.WRONG_BODY)

    @Synchronized
    fun statusReferencesForBatch(batchId: String): List<StatusReference> {
        val batch = batches[batchId] ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        return batch.instanceIds.map { instances.getValue(it).statusRef }
    }

    @Synchronized
    fun revokedStatusReferences(): Set<StatusReference> =
        instances.values.filter { it.revoked }.map { it.statusRef }.toSet()

    private fun retireOldestTrackedBatch() {
        val oldest = batches.entries.first().value
        batches.remove(oldest.batchId)
        oldest.instanceIds.forEach { instanceId ->
            instances.remove(instanceId)?.let { stored ->
                issuedKeyThumbprints.remove(stored.keyThumbprint)
                allocatedStatuses.remove(stored.statusRef)
            }
        }
        usedNonces.remove(oldest.nonce)
    }

    /**
     * Day-granular SD-JWT `iat`/`nbf`: always an exact UTC day boundary (`00:00:00Z`), so neither the
     * issuance second nor the time of day is ever exposed. The boundary is drawn uniformly among the last
     * [SD_JWT_BACKDATE_DAYS] boundaries not after `issuedAt` and not before the first boundary at or after
     * the record's `validFrom`. A record activated after the latest boundary (e.g. seconds before issuance)
     * has no such boundary and gets the issuance day's own boundary — still day-floored, never a
     * second-precision value that would fingerprint the activation/issuance time.
     */
    internal fun sdJwtInstanceTime(record: CanonicalPidRecord, issuedAt: Instant): Instant {
        val day = SD_JWT_TIME_GRANULARITY_SECONDS
        val actual = issuedAt.epochSecond
        val validFrom = record.validFrom.epochSecond
        val latestBoundary = actual - Math.floorMod(actual, day)
        val firstBoundaryAfterValidFrom = validFrom + Math.floorMod(-validFrom, day)
        val earliestBoundary = maxOf(
            minOf(firstBoundaryAfterValidFrom, latestBoundary),
            latestBoundary - (SD_JWT_BACKDATE_DAYS - 1) * day,
        )
        val choices = (latestBoundary - earliestBoundary) / day + 1
        return Instant.ofEpochSecond(earliestBoundary + random.nextLong(choices) * day)
    }

    @Synchronized internal fun trackedBatchCount(): Int = batches.size

    private fun validateRequest(request: PidBatchRequest) {
        if (request.transactionId.isBlank() ||
            request.wiaThumbprint.isBlank() ||
            request.dpopThumbprint.isBlank() ||
            request.nonce.isBlank()
        ) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        if (request.holderPublicKeys.size !in policy.minBatchSize..policy.maxBatchSize) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        if (request.nonce in usedNonces) {
            throw ProtocolFailure(FailureReason.REPLAY)
        }
    }

    private fun validateRecord(record: CanonicalPidRecord, now: Instant) {
        if (record.matchResult != "EXACT_MATCH" ||
            !hasPidClaims(record.claims.keys) ||
            record.provenance.keys != record.claims.keys ||
            record.retrievedAt.isAfter(now) ||
            record.validFrom.isAfter(now) ||
            !now.isBefore(record.validUntil)
        ) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
    }

    private fun validateKeyUniqueness(
        thumbprints: List<String>,
        wiaThumbprint: String,
        dpopThumbprint: String,
    ) {
        val seenInBatch = mutableSetOf<String>()
        for (thumbprint in thumbprints) {
            if (!seenInBatch.add(thumbprint)) {
                throw ProtocolFailure(FailureReason.KEY_REUSE)
            }
            if (thumbprint == wiaThumbprint || thumbprint == dpopThumbprint) {
                throw ProtocolFailure(FailureReason.KEY_REUSE)
            }
            if (thumbprint in issuedKeyThumbprints) {
                throw ProtocolFailure(FailureReason.KEY_REUSE)
            }
        }
    }

    private fun allocateRandomizedStatuses(format: PidConfiguration, count: Int): List<StatusReference> {
        val result = mutableListOf<StatusReference>()
        val batchIndices = mutableSetOf<Int>()
        val batchRefs = mutableSetOf<StatusReference>()
        val maxAttemptsPerSlot = 256

        repeat(count) {
            var allocated: StatusReference? = null
            repeat(maxAttemptsPerSlot) {
                if (allocated != null) return@repeat
                val shard = 1 + random.nextInt(statusListShards)
                val uri = pidStatusUri(runId, format, shard)
                val idx = random.nextInt(statusListCapacity)
                val candidate = StatusReference(idx = idx, uri = uri)
                if (idx !in batchIndices && candidate !in batchRefs && candidate !in allocatedStatuses) {
                    allocated = candidate
                }
            }
            val chosen = allocated ?: throw ProtocolFailure(FailureReason.CONFLICT)
            batchIndices.add(chosen.idx)
            batchRefs.add(chosen)
            result.add(chosen)
        }
        return result
    }

    companion object {
        const val DEFAULT_STATUS_LIST_SHARDS = 16
        const val DEFAULT_MAX_TRACKED_BATCHES = 1_024
        const val SD_JWT_TIME_GRANULARITY_SECONDS = 86_400L
        const val SD_JWT_BACKDATE_DAYS = 3L
    }
}
