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
            validUntil == other.validUntil &&
            encodedCredential.contentEquals(other.encodedCredential)

    override fun hashCode(): Int {
        var result = instanceId.hashCode()
        result = 31 * result + keyAlias.hashCode()
        result = 31 * result + statusIndex
        result = 31 * result + validUntil.hashCode()
        result = 31 * result + encodedCredential.contentHashCode()
        return result
    }
}

/** Serializable snapshot of unconsumed PID instances plus durable burn-list across restarts. */
data class PidBatchPoolSnapshot(
    val available: List<SingleUsePidInstance>,
    val consumedInstanceIds: Set<String>,
    val consumedKeyAliases: Set<String>,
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

        internal fun encode(snapshot: PidBatchPoolSnapshot): Map<String, Any> {
            val encoder = Base64.getEncoder()
            return mapOf(
                "version" to 1,
                "available" to snapshot.available.map { item ->
                    mapOf(
                        "instance_id" to item.instanceId,
                        "key_alias" to item.keyAlias,
                        "status_index" to item.statusIndex,
                        "encoded_credential" to encoder.encodeToString(item.encodedCredential),
                        "valid_until" to item.validUntil.toString(),
                    )
                },
                "consumed_instance_ids" to snapshot.consumedInstanceIds.sorted(),
                "consumed_key_aliases" to snapshot.consumedKeyAliases.sorted(),
            )
        }

        internal fun decode(map: Map<String, Any>): PidBatchPoolSnapshot {
            val decoder = Base64.getDecoder()
            val rawAvailable = (map["available"] as? List<*>).orEmpty().map { entry ->
                val obj = entry as? Map<*, *> ?: throw IllegalArgumentException("Malformed PID pool entry")
                val id = obj["instance_id"] as? String ?: throw IllegalArgumentException("Missing instance_id")
                val alias = obj["key_alias"] as? String ?: throw IllegalArgumentException("Missing key_alias")
                val statusIndex = (obj["status_index"] as? Number)?.toInt()
                    ?: throw IllegalArgumentException("Missing status_index")
                val credBase64 = obj["encoded_credential"] as? String
                    ?: throw IllegalArgumentException("Missing encoded_credential")
                val validUntilStr = obj["valid_until"] as? String
                val validUntil = if (validUntilStr.isNullOrBlank()) Instant.MAX else Instant.parse(validUntilStr)
                SingleUsePidInstance(
                    instanceId = id,
                    keyAlias = alias,
                    statusIndex = statusIndex,
                    encodedCredential = decoder.decode(credBase64),
                    validUntil = validUntil,
                )
            }
            val consumedIds = (map["consumed_instance_ids"] as? List<*>).orEmpty()
                .map { it as? String ?: throw IllegalArgumentException("Invalid consumed_instance_id") }
                .toSet()
            val consumedAliases = (map["consumed_key_aliases"] as? List<*>).orEmpty()
                .map { it as? String ?: throw IllegalArgumentException("Invalid consumed_key_alias") }
                .toSet()
            return PidBatchPoolSnapshot(rawAvailable, consumedIds, consumedAliases)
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

    init {
        store?.load()?.let { restored ->
            synchronized(lock) {
                consumedInstanceIds.addAll(restored.consumedInstanceIds)
                consumedKeyAliases.addAll(restored.consumedKeyAliases)
                for (item in restored.available) {
                    if (item.instanceId !in consumedInstanceIds &&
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

    val remainingCount: Int
        get() = synchronized(lock) { available.size }

    val consumedCount: Int
        get() = synchronized(lock) { consumedInstanceIds.size }

    val needsReplenishment: Boolean
        get() = synchronized(lock) { available.size <= lowWaterMark }

    fun snapshot(): PidBatchPoolSnapshot = synchronized(lock) { snapshotLocked() }

    fun addBatch(instances: List<SingleUsePidInstance>): Int = synchronized(lock) {
        require(instances.isNotEmpty()) { "PID batch must not be empty" }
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
        try {
            persistSnapshotLocked(
                availableItems = available + candidateCopies,
                consumedIds = consumedInstanceIds,
                consumedAliases = consumedKeyAliases,
            )
        } catch (error: Throwable) {
            candidateCopies.forEach(SingleUsePidInstance::wipe)
            throw error
        }
        for (copy in candidateCopies) {
            available.addLast(copy)
            queuedInstanceIds += copy.instanceId
            queuedKeyAliases += copy.keyAlias
        }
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
        block: (SingleUsePidInstance) -> T,
    ): T = consumeNextForPresentation(now).use { lease ->
        block(lease.instance)
    }

    /**
     * Atomically burns the next non-expired single-use PID instance, immediately destroys any
     * skipped expired key aliases, and returns a [ConsumedSingleUsePid] lease whose [AutoCloseable.close]
     * zeroes credential bytes and destroys the selected instance's key alias after signing.
     */
    fun consumeNextForPresentation(now: Instant = Instant.now()): ConsumedSingleUsePid {
        val expiredAliases = mutableListOf<String>()
        val selected: SingleUsePidInstance? = synchronized(lock) {
            var consumedFromHead = 0
            var chosen: SingleUsePidInstance? = null
            val pendingConsumedIds = HashSet(consumedInstanceIds)
            val pendingConsumedAliases = HashSet(consumedKeyAliases)
            val iterator = available.iterator()
            while (iterator.hasNext()) {
                val candidate = iterator.next()
                consumedFromHead++
                check(pendingConsumedIds.add(candidate.instanceId)) {
                    "PID instance already consumed: ${candidate.instanceId}"
                }
                check(pendingConsumedAliases.add(candidate.keyAlias)) {
                    "PID keyAlias already consumed: ${candidate.keyAlias}"
                }
                if (candidate.isExpiredAt(now)) {
                    expiredAliases += candidate.keyAlias
                } else {
                    chosen = candidate.copy(encodedCredential = candidate.encodedCredential.copyOf())
                    break
                }
            }
            if (consumedFromHead > 0) {
                val remainingAfter = available.drop(consumedFromHead)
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
                repeat(consumedFromHead) {
                    val removed = available.removeFirst()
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
    )

    private fun persistSnapshotLocked(
        availableItems: List<SingleUsePidInstance>,
        consumedIds: Set<String>,
        consumedAliases: Set<String>,
    ) {
        val currentStore = store ?: return
        val snap = PidBatchPoolSnapshot(
            available = availableItems.map { it.copy(encodedCredential = it.encodedCredential.copyOf()) },
            consumedInstanceIds = consumedIds.toSet(),
            consumedKeyAliases = consumedAliases.toSet(),
        )
        try {
            currentStore.save(snap)
        } finally {
            snap.available.forEach(SingleUsePidInstance::wipe)
        }
    }
}
