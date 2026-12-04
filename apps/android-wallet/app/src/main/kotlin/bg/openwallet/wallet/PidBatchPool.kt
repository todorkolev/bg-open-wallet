package bg.openwallet.wallet

import bg.openwallet.wallet.storage.EncryptedWalletStorage
import java.time.Instant
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean

/** Single-use unlinkable PID credential instance bound to a dedicated hardware key alias. */
data class SingleUsePidInstance(
    val instanceId: String,
    val keyAlias: String,
    val statusIndex: Int,
    val encodedCredential: ByteArray,
    val validUntil: Instant = Instant.MAX,
    val statusUri: String? = null,
) {
    init {
        require(instanceId.isNotBlank()) { "instanceId must not be blank" }
        require(keyAlias.isNotBlank()) { "keyAlias must not be blank" }
        require(statusIndex >= 0) { "statusIndex must be non-negative" }
        require(encodedCredential.isNotEmpty()) { "encodedCredential must not be empty" }
    }

    fun isExpiredAt(now: Instant): Boolean = !validUntil.isAfter(now)

    fun wipe() {
        encodedCredential.fill(0)
    }

    override fun equals(other: Any?): Boolean =
        other is SingleUsePidInstance &&
            instanceId == other.instanceId &&
            keyAlias == other.keyAlias &&
            statusIndex == other.statusIndex &&
            statusUri == other.statusUri &&
            validUntil == other.validUntil &&
            encodedCredential.contentEquals(other.encodedCredential)

    override fun hashCode(): Int {
        var result = instanceId.hashCode()
        result = 31 * result + keyAlias.hashCode()
        result = 31 * result + statusIndex
        result = 31 * result + statusUri.hashCode()
        result = 31 * result + validUntil.hashCode()
        result = 31 * result + encodedCredential.contentHashCode()
        return result
    }
}

/** Receipt binding and companion SD-JWT stored atomically with the covered mdoc. */
@ConsistentCopyVisibility
data class PidPairBinding internal constructor(
    val issuanceId: String,
    val receiptDigest: String,
    val orderedPairDigest: String,
    val mdocId: String,
    val mdocAlias: String,
    val mdocDigest: String,
    val sdJwt: String,
    val sdJwtAlias: String,
) {
    internal fun covers(mdoc: SingleUsePidInstance): Boolean =
        mdocId == mdoc.instanceId && mdocAlias == mdoc.keyAlias &&
            mdocDigest == bg.openwallet.wallet.net.LivePidPairActivation.sha256Hex(mdoc.encodedCredential)
}

/** Durable metadata of the most recently admitted PID batch (survives exhaustion and restarts). */
data class PidBatchMetadata(
    val issuer: String? = null,
    val batchCount: Int,
    val issuedAtEpochSeconds: Long,
    val expiresAtEpochSeconds: Long,
    val batchGeneration: Long = 0L,
    val batchId: String? = null,
    val receiptDigest: String? = null,
)

/** Serializable snapshot of unconsumed PID instances plus durable burn-list across restarts. */
data class PidBatchPoolSnapshot(
    val available: List<SingleUsePidInstance>,
    val consumedInstanceIds: Set<String>,
    val consumedKeyAliases: Set<String>,
    val lastBatchIssuer: String? = null,
    val lastBatchCount: Int? = null,
    val lastBatchIssuedAtEpochSeconds: Long? = null,
    val lastBatchExpiresAtEpochSeconds: Long? = null,
    val lastBatchGeneration: Long? = null,
    val lastBatchId: String? = null,
    val lastBatchReceiptDigest: String? = null,
    val activatedPairs: List<PidPairBinding> = emptyList(),
    val pendingKeyDeletions: Set<String> = emptySet(),
    val poaEpochId: String? = null,
    val poaDrainingAliases: Set<String>? = null,
    val poaRetirementRecoveryBlocked: Boolean = false,
    val poaCutoverAtEpochMillis: Long? = null,
)

/** Persistence contract for durable PID pool + burn-list storage across app restarts. */
interface PidBatchPoolStore {
    fun load(): PidBatchPoolSnapshot?
    fun save(snapshot: PidBatchPoolSnapshot)
}

/** Encrypted at-rest [PidBatchPoolStore] backed by [EncryptedWalletStorage]. */
internal class EncryptedPidBatchPoolStore(
    private val storage: EncryptedWalletStorage,
) : PidBatchPoolStore {
    override fun load(): PidBatchPoolSnapshot? {
        val ciphertext = storage.read() ?: return null
        val plaintext = storage.open(ciphertext, AAD)
        return try {
            decode(objectOf(plaintext))
        } finally {
            plaintext.fill(0)
        }
    }

    override fun save(snapshot: PidBatchPoolSnapshot) {
        val payload = json(encode(snapshot))
        val sealed = storage.seal(payload, AAD)
        storage.write(sealed)
    }

    companion object {
        private val AAD = "bg.openwallet.pid.batch.pool.v1".toByteArray(Charsets.UTF_8)

        internal fun encodeInstance(item: SingleUsePidInstance): Map<String, Any> = buildMap {
            put("instance_id", item.instanceId)
            put("key_alias", item.keyAlias)
            put("status_index", item.statusIndex)
            put("encoded_credential", Base64.getEncoder().encodeToString(item.encodedCredential))
            put("valid_until", item.validUntil.toString())
            item.statusUri?.let { put("status_uri", it) }
        }

        internal fun decodeInstance(item: Map<*, *>): SingleUsePidInstance = SingleUsePidInstance(
            instanceId = item["instance_id"] as String,
            keyAlias = item["key_alias"] as String,
            statusIndex = (item["status_index"] as Number).toInt(),
            encodedCredential = Base64.getDecoder().decode(item["encoded_credential"] as String),
            validUntil = (item["valid_until"] as? String)?.takeIf(String::isNotBlank)?.let(Instant::parse) ?: Instant.MAX,
            statusUri = item["status_uri"] as? String,
        )

        internal fun encode(snapshot: PidBatchPoolSnapshot): Map<String, Any> {
            return buildMap {
                put("version", 1)
                put("available", snapshot.available.map(::encodeInstance))
                put("activated_pairs", snapshot.activatedPairs.map { pair ->
                    mapOf(
                        "issuance_id" to pair.issuanceId, "receipt_digest" to pair.receiptDigest,
                        "ordered_pair_digest" to pair.orderedPairDigest, "mdoc_id" to pair.mdocId,
                        "mdoc_alias" to pair.mdocAlias, "mdoc_digest" to pair.mdocDigest,
                        "sd_jwt" to pair.sdJwt, "sd_jwt_alias" to pair.sdJwtAlias,
                    )
                })
                put("consumed_instance_ids", snapshot.consumedInstanceIds.sorted())
                put("consumed_key_aliases", snapshot.consumedKeyAliases.sorted())
                put("pending_key_deletions", snapshot.pendingKeyDeletions.sorted())
                snapshot.poaEpochId?.let { put("poa_epoch_id", it) }
                snapshot.poaDrainingAliases?.let { put("poa_draining_aliases", it.sorted()) }
                if (snapshot.poaRetirementRecoveryBlocked) put("poa_retirement_recovery_blocked", true)
                snapshot.poaCutoverAtEpochMillis?.let { put("poa_cutover_at_millis", it) }
                snapshot.lastBatchIssuer?.let { put("last_batch_issuer", it) }
                snapshot.lastBatchCount?.let { put("last_batch_count", it) }
                snapshot.lastBatchIssuedAtEpochSeconds?.let { put("last_batch_issued_at", it) }
                snapshot.lastBatchExpiresAtEpochSeconds?.let { put("last_batch_expires_at", it) }
                snapshot.lastBatchGeneration?.let { put("last_batch_generation", it) }
                snapshot.lastBatchId?.let { put("last_batch_id", it) }
                snapshot.lastBatchReceiptDigest?.let { put("last_batch_receipt_digest", it) }
            }
        }

        internal fun decode(map: Map<String, Any>): PidBatchPoolSnapshot {
            val rawAvailable = (map["available"] as? List<*>).orEmpty().map { decodeInstance(it as Map<*, *>) }
            val activatedPairs = (map["activated_pairs"] as? List<*>).orEmpty().map { value ->
                val row = value as Map<*, *>
                PidPairBinding(
                    row["issuance_id"] as String, row["receipt_digest"] as String, row["ordered_pair_digest"] as String,
                    row["mdoc_id"] as String, row["mdoc_alias"] as String, row["mdoc_digest"] as String,
                    row["sd_jwt"] as String, row["sd_jwt_alias"] as String,
                )
            }
            val consumedIds = (map["consumed_instance_ids"] as? List<*>).orEmpty()
                .map { it as? String ?: throw IllegalArgumentException("Invalid consumed_instance_id") }
                .toSet()
            val consumedAliases = (map["consumed_key_aliases"] as? List<*>).orEmpty()
                .map { it as? String ?: throw IllegalArgumentException("Invalid consumed_key_alias") }
                .toSet()
            return PidBatchPoolSnapshot(
                available = rawAvailable,
                consumedInstanceIds = consumedIds,
                consumedKeyAliases = consumedAliases,
                lastBatchIssuer = map["last_batch_issuer"] as? String,
                lastBatchCount = (map["last_batch_count"] as? Number)?.toInt(),
                lastBatchIssuedAtEpochSeconds = (map["last_batch_issued_at"] as? Number)?.toLong(),
                lastBatchExpiresAtEpochSeconds = (map["last_batch_expires_at"] as? Number)?.toLong(),
                lastBatchGeneration = (map["last_batch_generation"] as? Number)?.toLong(),
                lastBatchId = map["last_batch_id"] as? String,
                lastBatchReceiptDigest = map["last_batch_receipt_digest"] as? String,
                activatedPairs = activatedPairs,
                pendingKeyDeletions = (map["pending_key_deletions"] as? List<*>).orEmpty().map { it as String }.toSet(),
                poaEpochId = map["poa_epoch_id"] as? String,
                poaDrainingAliases = (map["poa_draining_aliases"] as? List<*>)?.map { it as String }?.toSet(),
                poaRetirementRecoveryBlocked = map["poa_retirement_recovery_blocked"] == true,
                poaCutoverAtEpochMillis = (map["poa_cutover_at_millis"] as? Number)?.toLong(),
            )
        }
    }
}

/** Raised when no unused non-expired single-use PID instances remain in the pool. */
class PidBatchExhaustedException(message: String) : IllegalStateException(message)

/**
 * Active single-use PID presentation lease whose backing hardware key alias remains usable for
 * DeviceAuthentication signing until [close] wipes credential bytes and destroys the key alias.
 */
class ConsumedSingleUsePid internal constructor(
    val instance: SingleUsePidInstance,
    private val onDestroyKeyAlias: ((String) -> Unit)?,
) : AutoCloseable {
    private val closed = AtomicBoolean(false)

    val instanceId: String get() = instance.instanceId
    val keyAlias: String get() = instance.keyAlias
    val statusIndex: Int get() = instance.statusIndex
    val encodedCredential: ByteArray get() = instance.encodedCredential
    val validUntil: Instant get() = instance.validUntil

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            instance.wipe()
            runCatching { onDestroyKeyAlias?.invoke(instance.keyAlias) }
        }
    }
}

/**
 * Unlinkable single-use PID batch pool.
 *
 * Every presentation consumes and permanently burns one instance so no PID credential or key alias
 * can ever be presented twice (even across restarts when [store] is supplied), skips expired
 * instances, destroys spent key aliases via [onDestroyKeyAlias], and signals replenishment at or
 * below [lowWaterMark].
 */
class PidBatchPool(
    private val lowWaterMark: Int = DEFAULT_LOW_WATER_MARK,
    private val store: PidBatchPoolStore? = null,
    private val onDestroyKeyAlias: ((String) -> Unit)? = null,
    private val requiresPairActivation: Boolean = store != null,
) {
    companion object {
        const val DEFAULT_LOW_WATER_MARK: Int = 3
    }

    init {
        require(lowWaterMark >= 0) { "lowWaterMark must be non-negative" }
    }

    private val lock = Any()
    private val available = ArrayDeque<SingleUsePidInstance>()
    private val queuedInstanceIds = HashSet<String>()
    private val queuedKeyAliases = HashSet<String>()
    private val consumedInstanceIds = HashSet<String>()
    private val consumedKeyAliases = HashSet<String>()
    private var lastBatchIssuer: String? = null
    private var lastBatchCount: Int? = null
    private var lastBatchIssuedAtEpochSeconds: Long? = null
    private var lastBatchExpiresAtEpochSeconds: Long? = null
    private var lastBatchGeneration: Long = 0L
    private var lastBatchId: String? = null
    private var lastBatchReceiptDigest: String? = null
    private var activatedPairs: List<PidPairBinding> = emptyList()
    private var pendingKeyDeletions: Set<String> = emptySet()
    private var poaEpochId: String? = null
    private var poaDrainingAliases: Set<String>? = null
    @Volatile
    private var poaRetirementRecoveryBlocked: Boolean = false
    private var poaCutoverAtEpochMillis: Long? = null

    init {
        store?.load()?.let { restored ->
            synchronized(lock) {
                consumedInstanceIds.addAll(restored.consumedInstanceIds)
                consumedKeyAliases.addAll(restored.consumedKeyAliases)
                lastBatchIssuer = restored.lastBatchIssuer
                lastBatchCount = restored.lastBatchCount
                lastBatchIssuedAtEpochSeconds = restored.lastBatchIssuedAtEpochSeconds
                lastBatchExpiresAtEpochSeconds = restored.lastBatchExpiresAtEpochSeconds
                lastBatchGeneration = restored.lastBatchGeneration ?: if (restored.lastBatchCount != null) 1L else 0L
                lastBatchId = restored.lastBatchId
                lastBatchReceiptDigest = restored.lastBatchReceiptDigest
                activatedPairs = restored.activatedPairs
                pendingKeyDeletions = restored.pendingKeyDeletions
                poaEpochId = restored.poaEpochId
                poaDrainingAliases = restored.poaDrainingAliases
                poaRetirementRecoveryBlocked = restored.poaRetirementRecoveryBlocked
                poaCutoverAtEpochMillis = restored.poaCutoverAtEpochMillis
                for (item in restored.available) {
                    if (isAdmitted(item) && item.instanceId !in consumedInstanceIds &&
                        item.keyAlias !in consumedKeyAliases &&
                        item.instanceId !in queuedInstanceIds &&
                        item.keyAlias !in queuedKeyAliases
                    ) {
                        queuedInstanceIds.add(item.instanceId)
                        queuedKeyAliases.add(item.keyAlias)
                        available.addLast(item.copy(encodedCredential = item.encodedCredential.copyOf()))
                    } else {
                        item.wipe()
                    }
                }
            }
        }
    }

    fun retryPendingKeyDeletions() = synchronized(lock) {
        val delete = onDestroyKeyAlias ?: return@synchronized
        if (pendingKeyDeletions.isEmpty()) return@synchronized
        pendingKeyDeletions.forEach(delete)
        persistSnapshotLocked(available.toList(), consumedInstanceIds, consumedKeyAliases, keyDeletions = emptySet())
        pendingKeyDeletions = emptySet()
    }

    internal fun isPoaRetirementRecoveryBlocked(): Boolean = synchronized(lock) {
        poaRetirementRecoveryBlocked
    }

    internal fun poaCutoverAt(epochId: String): Instant? = synchronized(lock) {
        if (poaEpochId == epochId) poaCutoverAtEpochMillis?.let(Instant::ofEpochMilli) else null
    }

    internal fun markPoaRetirementRecoveryBlocked(blocked: Boolean) = synchronized(lock) {
        if (poaRetirementRecoveryBlocked == blocked) return@synchronized
        persistSnapshotLocked(
            available.toList(),
            consumedInstanceIds,
            consumedKeyAliases,
            retirementRecoveryBlocked = blocked,
        )
        poaRetirementRecoveryBlocked = blocked
    }

    internal fun finishPoaRetirement(epochId: String) = synchronized(lock) {
        check(poaEpochId == epochId)
        val draining = poaDrainingAliases
        val deletions = pendingKeyDeletions + draining.orEmpty()
        persistSnapshotLocked(
            available.toList(),
            consumedInstanceIds,
            consumedKeyAliases,
            keyDeletions = deletions,
            drainingAliases = null,
            retirementRecoveryBlocked = false,
            cutoverAtMillis = null,
        )
        poaRetirementRecoveryBlocked = false
        poaCutoverAtEpochMillis = null
        poaDrainingAliases = null
        pendingKeyDeletions = deletions
        retryPendingKeyDeletions()
    }

    private fun canPresent(item: SingleUsePidInstance): Boolean {
        if (!item.hasDocType(bg.openwallet.androidwallet.MdocIssuerSignedVerifier.AGE_DOC_TYPE)) return true
        if (poaRetirementRecoveryBlocked) return false
        return poaDrainingAliases?.contains(item.keyAlias) != true
    }

    private fun isAdmitted(item: SingleUsePidInstance) =
        !requiresPairActivation || item.hasDocType(bg.openwallet.androidwallet.MdocIssuerSignedVerifier.AGE_DOC_TYPE) ||
            activatedPairs.any { it.covers(item) }

    val remainingCount: Int
        get() = synchronized(lock) { available.size }

    val consumedCount: Int
        get() = synchronized(lock) { consumedInstanceIds.size }

    val needsReplenishment: Boolean
        get() = synchronized(lock) { available.size <= lowWaterMark }

    val latestValidUntil: Instant?
        get() = synchronized(lock) { available.maxOfOrNull { it.validUntil } }

    fun latestValidUntilFor(docType: String): Instant? = synchronized(lock) {
        available.filter { it.hasDocType(docType) }.maxOfOrNull { it.validUntil }
    }

    val lastAdmittedMetadata: PidBatchMetadata?
        get() = synchronized(lock) {
            val count = lastBatchCount ?: return@synchronized null
            val expires = lastBatchExpiresAtEpochSeconds ?: lastBatchIssuedAtEpochSeconds ?: return@synchronized null
            val issued = lastBatchIssuedAtEpochSeconds ?: expires
            PidBatchMetadata(
                issuer = lastBatchIssuer,
                batchCount = count,
                issuedAtEpochSeconds = issued,
                expiresAtEpochSeconds = expires,
                batchGeneration = lastBatchGeneration,
                batchId = lastBatchId,
                receiptDigest = lastBatchReceiptDigest,
            )
        }

    internal fun hasActivatedPair(issuanceId: String): Boolean =
        synchronized(lock) { activatedPairs.any { it.issuanceId == issuanceId } }

    fun snapshot(): PidBatchPoolSnapshot = synchronized(lock) { snapshotLocked() }

    /** Count of queued non-expired instances at [now], optionally filtered by [docType]. */
    fun availableCountAt(now: Instant = Instant.now(), docType: String? = null): Int = synchronized(lock) {
        available.count { !it.isExpiredAt(now) && it.hasDocType(docType) }
    }

    /** True when the number of non-expired instances at [now] is at or below [lowWaterMark]. */
    fun needsReplenishmentAt(now: Instant = Instant.now()): Boolean = synchronized(lock) {
        available.count { !it.isExpiredAt(now) } <= lowWaterMark
    }

    /** True when at least one non-expired instance is queued (checked before any consumption). */
    fun hasAvailableAt(now: Instant = Instant.now(), docType: String? = null): Boolean = synchronized(lock) {
        available.any { canPresent(it) && !it.isExpiredAt(now) && it.hasDocType(docType) }
    }

    /**
     * Runs [block] on a wiped-after copy of the next non-expired instance WITHOUT consuming it, so a
     * request can be validated against the credential before consent. Returns `null` when empty.
     */
    fun <T> peekNextAvailable(
        now: Instant = Instant.now(),
        docType: String? = null,
        block: (SingleUsePidInstance) -> T,
    ): T? {
        val copy = synchronized(lock) {
            available.firstOrNull { canPresent(it) && isAdmitted(it) && !it.isExpiredAt(now) && it.hasDocType(docType) }
                ?.let { it.copy(encodedCredential = it.encodedCredential.copyOf()) }
        } ?: return null
        return try {
            block(copy)
        } finally {
            copy.wipe()
        }
    }

    fun addBatch(
        instances: List<SingleUsePidInstance>,
        issuer: String? = null,
        issuedAt: Instant? = null,
        batchId: String? = null,
        receiptDigest: String? = null,
        verifiedPair: PidPairBinding? = null,
        supersedePid: Boolean = false,
        agePack: Boolean = false,
        epochId: String? = null,
        retirePoaBatch: Boolean = false,
        cutoverAt: Instant? = null,
    ): Int = synchronized(lock) {
        retryPendingKeyDeletions()
        require(instances.isNotEmpty()) { "PID batch must not be empty" }
        require(verifiedPair != null || instances.all(::isAdmitted)) { "A verified pair is required" }
        if (verifiedPair != null) {
            require(instances.size == 1 && verifiedPair.covers(instances.single())) { "PID mdoc is outside the verified pair" }
            activatedPairs.firstOrNull { it.issuanceId == verifiedPair.issuanceId }?.let {
                require(it == verifiedPair) { "Conflicting PID activation binding" }
                return@synchronized 1
            }
        }
        require(!supersedePid || verifiedPair != null)
        val ageType = bg.openwallet.androidwallet.MdocIssuerSignedVerifier.AGE_DOC_TYPE
        if (agePack) {
            require(verifiedPair == null && !supersedePid && instances.all { it.hasDocType(ageType) })
            if (epochId != null && poaEpochId == epochId) return@synchronized instances.size
            require(!poaRetirementRecoveryBlocked && poaDrainingAliases == null && (!retirePoaBatch || epochId != null))
        }
        val predecessorPairs = if (supersedePid) activatedPairs else emptyList()
        val supersedeExistingPoa = supersedePid || (agePack && !retirePoaBatch)
        val supersededPoa = if (supersedeExistingPoa) available.filter { it.hasDocType(ageType) } else emptyList()
        val draining = if (retirePoaBatch) available.filter { it.hasDocType(ageType) } else emptyList()
        val nextDraining = when {
            retirePoaBatch -> draining.map(SingleUsePidInstance::keyAlias).toSet()
            supersedePid -> null
            else -> poaDrainingAliases
        }
        val nextPoaEpoch = when {
            agePack -> epochId
            supersedePid -> null
            else -> poaEpochId
        }
        val nextCutoverAtMillis = when {
            agePack && retirePoaBatch -> (cutoverAt ?: Instant.now()).toEpochMilli()
            supersedePid || (agePack && !retirePoaBatch) -> null
            else -> poaCutoverAtEpochMillis
        }
        val nextRetirementBlocked = if (supersedePid || (agePack && !retirePoaBatch)) false else poaRetirementRecoveryBlocked
        val retired = available.filter { item -> predecessorPairs.any { it.covers(item) } } + draining + supersededPoa
        val remaining = available.filterNot(retired::contains)
        val retiredIds = retired.map(SingleUsePidInstance::instanceId)
        val retiredAliases = predecessorPairs.flatMap { listOf(it.mdocAlias, it.sdJwtAlias) } +
            supersededPoa.map(SingleUsePidInstance::keyAlias) +
            if (supersedePid) poaDrainingAliases.orEmpty() else emptySet()
        val nextPairs = if (supersedePid) listOf(checkNotNull(verifiedPair))
            else if (verifiedPair == null) activatedPairs else activatedPairs + verifiedPair
        val seenIds = HashSet<String>(instances.size)
        val seenAliases = HashSet<String>(instances.size)
        for (item in instances) {
            require(seenIds.add(item.instanceId)) { "Duplicate instanceId in PID batch: ${item.instanceId}" }
            require(seenAliases.add(item.keyAlias)) { "Duplicate keyAlias in PID batch: ${item.keyAlias}" }
            require(item.instanceId !in queuedInstanceIds && item.instanceId !in consumedInstanceIds) {
                "PID instanceId already registered or burned: ${item.instanceId}"
            }
            require(item.keyAlias !in queuedKeyAliases && item.keyAlias !in consumedKeyAliases) {
                "PID keyAlias already registered or burned: ${item.keyAlias}"
            }
        }
        val candidateCopies = instances.map { it.copy(encodedCredential = it.encodedCredential.copyOf()) }
        val nextIssuer = issuer ?: lastBatchIssuer
        val nextBatchCount = if (agePack) lastBatchCount else (if (supersedePid) 0 else lastBatchCount ?: 0) + instances.size
        val nextExpiresAt = if (agePack) lastBatchExpiresAtEpochSeconds else (remaining + candidateCopies)
            .filterNot { it.hasDocType(bg.openwallet.androidwallet.MdocIssuerSignedVerifier.AGE_DOC_TYPE) }
            .map { it.validUntil }
            .filter { it != Instant.MAX }
            .maxOrNull()?.epochSecond ?: lastBatchExpiresAtEpochSeconds
        val nextIssuedAt = issuedAt?.epochSecond ?: lastBatchIssuedAtEpochSeconds ?: nextExpiresAt
        val nextGeneration = if (agePack) lastBatchGeneration else lastBatchGeneration + 1L
        val nextBatchId = verifiedPair?.issuanceId ?: batchId ?: lastBatchId
        val nextReceiptDigest = verifiedPair?.receiptDigest ?: receiptDigest ?: lastBatchReceiptDigest
        try {
            persistSnapshotLocked(
                availableItems = remaining + candidateCopies,
                consumedIds = consumedInstanceIds + retiredIds,
                consumedAliases = consumedKeyAliases + retiredAliases + draining.map(SingleUsePidInstance::keyAlias),
                batchIssuer = nextIssuer,
                batchCount = nextBatchCount,
                batchIssuedAt = nextIssuedAt,
                batchExpiresAt = nextExpiresAt,
                batchGeneration = nextGeneration,
                batchId = nextBatchId,
                batchReceiptDigest = nextReceiptDigest,
                pairs = nextPairs,
                keyDeletions = pendingKeyDeletions + retiredAliases,
                ageEpoch = nextPoaEpoch, drainingAliases = nextDraining,
                retirementRecoveryBlocked = nextRetirementBlocked,
                cutoverAtMillis = nextCutoverAtMillis,
            )
        } catch (error: Throwable) {
            candidateCopies.forEach(SingleUsePidInstance::wipe)
            throw error
        }
        for (item in retired) {
            available.remove(item)
            queuedInstanceIds.remove(item.instanceId)
            queuedKeyAliases.remove(item.keyAlias)
            item.wipe()
        }
        consumedInstanceIds.addAll(retiredIds)
        consumedKeyAliases.addAll(retiredAliases)
        consumedKeyAliases.addAll(draining.map(SingleUsePidInstance::keyAlias))
        poaEpochId = nextPoaEpoch
        poaDrainingAliases = nextDraining
        poaCutoverAtEpochMillis = nextCutoverAtMillis
        poaRetirementRecoveryBlocked = nextRetirementBlocked
        for (copy in candidateCopies) {
            available.addLast(copy)
            queuedInstanceIds += copy.instanceId
            queuedKeyAliases += copy.keyAlias
        }
        lastBatchIssuer = nextIssuer
        lastBatchCount = nextBatchCount
        lastBatchIssuedAtEpochSeconds = nextIssuedAt
        lastBatchExpiresAtEpochSeconds = nextExpiresAt
        lastBatchGeneration = nextGeneration
        lastBatchId = nextBatchId
        lastBatchReceiptDigest = nextReceiptDigest
        activatedPairs = nextPairs
        pendingKeyDeletions = pendingKeyDeletions + retiredAliases
        retryPendingKeyDeletions()
        instances.size
    }

    /**
     * Atomically burns the next non-expired single-use PID instance and persists the burn-list
     * BEFORE invoking [block] (so hardware DeviceAuthentication signing can still use
     * `instance.keyAlias`), then wipes credential bytes and destroys `instance.keyAlias` in
     * `finally` immediately after [block] finishes.
     */
    fun <T> withNextForPresentation(
        now: Instant = Instant.now(),
        docType: String? = null,
        block: (SingleUsePidInstance) -> T,
    ): T {
        if (docType != bg.openwallet.androidwallet.MdocIssuerSignedVerifier.AGE_DOC_TYPE) {
            return consumeNextForPresentation(now, docType).use { block(it.instance) }
        }
        // The lock reserves the entry while the complete wire response is constructed. A failed
        // construction or process death before the durable burn leaves the entry available.
        return synchronized(lock) {
            retryPendingKeyDeletions()
            val selected = available.firstOrNull { canPresent(it) && !it.isExpiredAt(now) && it.hasDocType(docType) }
                ?: throw PidBatchExhaustedException("Proof-of-age pool is exhausted")
            val copy = selected.copy(encodedCredential = selected.encodedCredential.copyOf())
            val response = try { block(copy) } finally { copy.wipe() }
            removeLocked(listOf(selected), emptyList(), clearPid = false)
            response
        }
    }

    internal fun removeCredentials(docType: String) = synchronized(lock) {
        retryPendingKeyDeletions()
        val isPid = docType == bg.openwallet.androidwallet.MdocIssuerSignedVerifier.PID_DOC_TYPE
        val pairs = if (isPid) activatedPairs else emptyList()
        val removed = available.filter { it.hasDocType(docType) }
        val isAge = docType == bg.openwallet.androidwallet.MdocIssuerSignedVerifier.AGE_DOC_TYPE
        removeLocked(removed, pairs, clearPid = isPid, clearPoa = isAge)
    }

    private fun removeLocked(removed: List<SingleUsePidInstance>, pairs: List<PidPairBinding>, clearPid: Boolean, clearPoa: Boolean = false) {
        val aliases = removed.map(SingleUsePidInstance::keyAlias) + pairs.flatMap { listOf(it.mdocAlias, it.sdJwtAlias) }
        val ids = removed.map(SingleUsePidInstance::instanceId)
        val remaining = available.filterNot(removed::contains)
        val deletions = pendingKeyDeletions + aliases + if (clearPoa) poaDrainingAliases.orEmpty() else emptySet()
        persistSnapshotLocked(remaining, consumedInstanceIds + ids, consumedKeyAliases + aliases,
            batchIssuer = lastBatchIssuer.takeUnless { clearPid }, batchCount = lastBatchCount.takeUnless { clearPid },
            batchIssuedAt = lastBatchIssuedAtEpochSeconds.takeUnless { clearPid },
            batchExpiresAt = lastBatchExpiresAtEpochSeconds.takeUnless { clearPid },
            batchGeneration = lastBatchGeneration.takeUnless { clearPid || it == 0L },
            batchId = lastBatchId.takeUnless { clearPid }, batchReceiptDigest = lastBatchReceiptDigest.takeUnless { clearPid },
            pairs = if (clearPid) emptyList() else activatedPairs, keyDeletions = deletions,
            ageEpoch = poaEpochId.takeUnless { clearPoa }, drainingAliases = poaDrainingAliases.takeUnless { clearPoa },
            retirementRecoveryBlocked = if (clearPoa) false else poaRetirementRecoveryBlocked,
            cutoverAtMillis = poaCutoverAtEpochMillis.takeUnless { clearPoa })
        for (item in removed) {
            available.remove(item)
            queuedInstanceIds.remove(item.instanceId)
            queuedKeyAliases.remove(item.keyAlias)
            item.wipe()
        }
        consumedInstanceIds.addAll(ids)
        consumedKeyAliases.addAll(aliases)
        pendingKeyDeletions = deletions
        if (clearPoa) {
            poaDrainingAliases = null
            poaEpochId = null
            poaRetirementRecoveryBlocked = false
            poaCutoverAtEpochMillis = null
        }
        if (clearPid) {
            activatedPairs = emptyList()
            lastBatchIssuer = null
            lastBatchCount = null
            lastBatchIssuedAtEpochSeconds = null
            lastBatchExpiresAtEpochSeconds = null
            lastBatchGeneration = 0L
            lastBatchId = null
            lastBatchReceiptDigest = null
        }
        retryPendingKeyDeletions()
    }

    /**
     * Atomically burns the next non-expired single-use PID instance, immediately destroys any
     * skipped expired key aliases, and returns a [ConsumedSingleUsePid] lease whose [AutoCloseable.close]
     * zeroes credential bytes and destroys the selected instance's key alias after signing.
     */
    fun consumeNextForPresentation(now: Instant = Instant.now(), docType: String? = null): ConsumedSingleUsePid {
        val expiredAliases = mutableListOf<String>()
        val selected: SingleUsePidInstance? = synchronized(lock) {
            retryPendingKeyDeletions()
            // Expired instances met before the selection are burned; unexpired instances of another
            // docType stay queued for a request that asks for their docType.
            val burned = mutableListOf<SingleUsePidInstance>()
            var chosen: SingleUsePidInstance? = null
            val pendingConsumedIds = HashSet(consumedInstanceIds)
            val pendingConsumedAliases = HashSet(consumedKeyAliases)
            for (candidate in available) {
                if (!canPresent(candidate)) continue
                val expired = !isAdmitted(candidate) || candidate.isExpiredAt(now)
                if (!expired && !candidate.hasDocType(docType)) continue
                burned += candidate
                check(pendingConsumedIds.add(candidate.instanceId)) {
                    "PID instance already consumed: ${candidate.instanceId}"
                }
                check(pendingConsumedAliases.add(candidate.keyAlias)) {
                    "PID keyAlias already consumed: ${candidate.keyAlias}"
                }
                if (expired) {
                    expiredAliases += candidate.keyAlias
                } else {
                    chosen = candidate.copy(encodedCredential = candidate.encodedCredential.copyOf())
                    break
                }
            }
            if (burned.isNotEmpty()) {
                val remainingAfter = available.filterNot { item -> burned.any { it === item } }
                try {
                    persistSnapshotLocked(
                        availableItems = remainingAfter,
                        consumedIds = pendingConsumedIds,
                        consumedAliases = pendingConsumedAliases,
                    )
                } catch (error: Throwable) {
                    chosen?.wipe()
                    throw error
                }
                for (removed in burned) {
                    available.removeAll { it === removed }
                    queuedInstanceIds.remove(removed.instanceId)
                    queuedKeyAliases.remove(removed.keyAlias)
                    consumedInstanceIds.add(removed.instanceId)
                    consumedKeyAliases.add(removed.keyAlias)
                    removed.wipe()
                }
            }
            chosen
        }
        for (alias in expiredAliases) {
            runCatching { onDestroyKeyAlias?.invoke(alias) }
        }
        if (selected == null) {
            throw PidBatchExhaustedException("Single-use PID batch pool is exhausted; replenish before presentation")
        }
        return ConsumedSingleUsePid(selected, onDestroyKeyAlias)
    }

    fun isConsumed(instanceId: String): Boolean = synchronized(lock) {
        instanceId in consumedInstanceIds
    }

    fun clear() = synchronized(lock) {
        persistSnapshotLocked(
            availableItems = emptyList(),
            consumedIds = consumedInstanceIds,
            consumedAliases = consumedKeyAliases,
        )
        for (item in available) {
            item.wipe()
        }
        available.clear()
        queuedInstanceIds.clear()
        queuedKeyAliases.clear()
    }

    private fun snapshotLocked(): PidBatchPoolSnapshot = PidBatchPoolSnapshot(
        available = available.map { it.copy(encodedCredential = it.encodedCredential.copyOf()) },
        consumedInstanceIds = consumedInstanceIds.toSet(),
        consumedKeyAliases = consumedKeyAliases.toSet(),
        lastBatchIssuer = lastBatchIssuer,
        lastBatchCount = lastBatchCount,
        lastBatchIssuedAtEpochSeconds = lastBatchIssuedAtEpochSeconds,
        lastBatchExpiresAtEpochSeconds = lastBatchExpiresAtEpochSeconds,
        lastBatchGeneration = lastBatchGeneration.takeIf { it > 0L },
        lastBatchId = lastBatchId,
        lastBatchReceiptDigest = lastBatchReceiptDigest,
        activatedPairs = activatedPairs,
        pendingKeyDeletions = pendingKeyDeletions,
        poaEpochId = poaEpochId, poaDrainingAliases = poaDrainingAliases,
        poaRetirementRecoveryBlocked = poaRetirementRecoveryBlocked,
        poaCutoverAtEpochMillis = poaCutoverAtEpochMillis,
    )

    private fun persistSnapshotLocked(
        availableItems: List<SingleUsePidInstance>,
        consumedIds: Set<String>,
        consumedAliases: Set<String>,
        batchIssuer: String? = lastBatchIssuer,
        batchCount: Int? = lastBatchCount,
        batchIssuedAt: Long? = lastBatchIssuedAtEpochSeconds,
        batchExpiresAt: Long? = lastBatchExpiresAtEpochSeconds,
        batchGeneration: Long? = lastBatchGeneration.takeIf { it > 0L },
        batchId: String? = lastBatchId,
        batchReceiptDigest: String? = lastBatchReceiptDigest,
        pairs: List<PidPairBinding> = activatedPairs,
        keyDeletions: Set<String> = pendingKeyDeletions,
        ageEpoch: String? = poaEpochId,
        drainingAliases: Set<String>? = poaDrainingAliases,
        retirementRecoveryBlocked: Boolean = poaRetirementRecoveryBlocked,
        cutoverAtMillis: Long? = poaCutoverAtEpochMillis,
    ) {
        val currentStore = store ?: return
        val snap = PidBatchPoolSnapshot(
            available = availableItems.map { it.copy(encodedCredential = it.encodedCredential.copyOf()) },
            consumedInstanceIds = consumedIds.toSet(),
            consumedKeyAliases = consumedAliases.toSet(),
            lastBatchIssuer = batchIssuer,
            lastBatchCount = batchCount,
            lastBatchIssuedAtEpochSeconds = batchIssuedAt,
            lastBatchExpiresAtEpochSeconds = batchExpiresAt,
            lastBatchGeneration = batchGeneration,
            lastBatchId = batchId,
            lastBatchReceiptDigest = batchReceiptDigest,
            activatedPairs = pairs,
            pendingKeyDeletions = keyDeletions,
            poaEpochId = ageEpoch, poaDrainingAliases = drainingAliases,
            poaRetirementRecoveryBlocked = retirementRecoveryBlocked,
            poaCutoverAtEpochMillis = cutoverAtMillis,
        )
        try {
            currentStore.save(snap)
        } finally {
            snap.available.forEach(SingleUsePidInstance::wipe)
        }
    }
}

/**
 * Post-PID-activation batch issuance helper: admits a freshly issued batch of single-use
 * `eu.europa.ec.av.1` proof-of-age mdoc instances (derived from the active PID) into the
 * [PidBatchPool]. Every instance must carry a usable ISO/IEC 18013-5 `IssuerSigned` structure whose
 * MSO docType equals [expectedDocType]; otherwise nothing is added.
 */
object PidBatchIssuance {
    const val PID_MDOC_DOCTYPE = bg.openwallet.androidwallet.DisclosureMinimizer.AGE_DOCUMENT_TYPE

    /** Single-use proximity PID instances may carry the full PID or the age-verification docType. */
    val ADMITTED_DOC_TYPES = setOf(
        bg.openwallet.androidwallet.MdocIssuerSignedVerifier.PID_DOC_TYPE,
        bg.openwallet.androidwallet.MdocIssuerSignedVerifier.AGE_DOC_TYPE,
    )

    /**
     * Admits an issued batch only when every instance is cryptographically valid: issuerAuth
     * COSE_Sign1 over a trusted Document Signer chain, a current MSO validity window, matching value
     * digests, and an MSO deviceKey equal to the hardware key at the instance's key alias. Each
     * instance's expiry is clamped to the MSO `validUntil`. Any failure rejects the whole batch.
     */
    fun admitIssuedBatch(
        pool: PidBatchPool,
        instances: List<SingleUsePidInstance>,
        trustedIssuerRoots: List<java.security.cert.X509Certificate>,
        deviceKeyFor: (keyAlias: String) -> java.security.PublicKey?,
        admittedDocTypes: Set<String> = ADMITTED_DOC_TYPES,
        now: Instant = Instant.now(),
        issuer: String? = null,
        batchId: String? = null,
        receiptDigest: String? = null,
    ): Int {
        require(instances.isNotEmpty()) { "PID batch must not be empty" }
        require(instances.map { it.instanceId }.toSet().size == instances.size) { "PID batch has duplicate instance IDs" }
        require(instances.map { it.keyAlias }.toSet().size == instances.size) { "PID batch reuses a device key" }
        val admitted = instances.map { instance ->
            require(!instance.isExpiredAt(now)) { "Issued PID instance is already expired: ${instance.instanceId}" }
            val deviceKey = deviceKeyFor(instance.keyAlias)
                ?: throw IllegalArgumentException("Device key for issued PID instance is unavailable")
            val verified = bg.openwallet.androidwallet.MdocIssuerSignedVerifier.verify(
                issuerSigned = instance.encodedCredential,
                trustedIssuerRoots = trustedIssuerRoots,
                expectedDeviceKey = deviceKey,
                admittedDocTypes = admittedDocTypes,
                now = now,
            )
            require(instance.statusUri != null && verified.statusIndex == instance.statusIndex.toLong() &&
                verified.statusUri == instance.statusUri) { "Issued PID status reference does not match the MSO" }
            if (instance.validUntil.isAfter(verified.validUntil)) instance.copy(validUntil = verified.validUntil) else instance
        }
        return pool.addBatch(admitted, issuer = issuer, issuedAt = now, batchId = batchId, receiptDigest = receiptDigest)
    }
}

/**
 * Pre-consent proximity gate: refuses (status 20, no consent prompt) unless the verified request is
 * the exact age profile (`age_over_18` only, from `eu.europa.ec.av.1` or `eu.europa.ec.eudi.pid.1`)
 * and the next unexpired single-use instance of the requested docType can satisfy every requested
 * element. Nothing is consumed.
 */
object ProximityRequestGate {
    fun requireSatisfiable(
        request: bg.openwallet.androidwallet.ParsedMdocDeviceRequest,
        pool: PidBatchPool,
        now: Instant = Instant.now(),
    ) {
        bg.openwallet.androidwallet.MdocDeviceRequestVerifier.requireAgeProfile(request)
        // A PID instance may answer an eu.europa.ec.eudi.pid.1 age request, an av.1 instance an av.1 one.
        pool.peekNextAvailable(now, request.docType) { next ->
            bg.openwallet.androidwallet.MdocDeviceResponseBuilder.requireSatisfiable(request, next.encodedCredential)
        } ?: throw bg.openwallet.androidwallet.MdocRequestRefused(
            bg.openwallet.androidwallet.MdocRefusalReason.CREDENTIAL_UNAVAILABLE,
            "No single-use PID is available",
        )
    }
}

/** `true` when [docType] is unspecified or equals this instance's MSO docType. */
internal fun SingleUsePidInstance.hasDocType(docType: String?): Boolean = docType == null || runCatching {
    bg.openwallet.androidwallet.MdocDeviceResponseBuilder.issuerSignedDocType(encodedCredential) == docType
}.getOrDefault(false)
