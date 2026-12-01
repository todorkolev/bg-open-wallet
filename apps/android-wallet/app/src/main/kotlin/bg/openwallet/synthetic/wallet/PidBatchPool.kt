package bg.openwallet.synthetic.wallet

/** Single-use unlinkable PID credential instance bound to a dedicated hardware key alias. */
data class SingleUsePidInstance(
    val instanceId: String,
    val keyAlias: String,
    val statusIndex: Int,
    val encodedCredential: ByteArray,
) {
    init {
        require(instanceId.isNotBlank()) { "instanceId must not be blank" }
        require(keyAlias.isNotBlank()) { "keyAlias must not be blank" }
        require(statusIndex >= 0) { "statusIndex must be non-negative" }
        require(encodedCredential.isNotEmpty()) { "encodedCredential must not be empty" }
    }

    fun wipe() {
        encodedCredential.fill(0)
    }

    override fun equals(other: Any?): Boolean =
        other is SingleUsePidInstance &&
            instanceId == other.instanceId &&
            keyAlias == other.keyAlias &&
            statusIndex == other.statusIndex &&
            encodedCredential.contentEquals(other.encodedCredential)

    override fun hashCode(): Int {
        var result = instanceId.hashCode()
        result = 31 * result + keyAlias.hashCode()
        result = 31 * result + statusIndex
        result = 31 * result + encodedCredential.contentHashCode()
        return result
    }
}

/** Raised when no unused single-use PID instances remain in the pool. */
class PidBatchExhaustedException(message: String) : IllegalStateException(message)

/**
 * Unlinkable single-use PID batch pool.
 *
 * Every presentation consumes and permanently burns one instance so no PID credential or key alias
 * can ever be presented twice, and signals replenishment at or below [lowWaterMark].
 */
class PidBatchPool(
    private val lowWaterMark: Int = DEFAULT_LOW_WATER_MARK,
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

    val remainingCount: Int
        get() = synchronized(lock) { available.size }

    val consumedCount: Int
        get() = synchronized(lock) { consumedInstanceIds.size }

    val needsReplenishment: Boolean
        get() = synchronized(lock) { available.size <= lowWaterMark }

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
        for (item in instances) {
            val copy = item.copy(encodedCredential = item.encodedCredential.copyOf())
            available.addLast(copy)
            queuedInstanceIds += copy.instanceId
            queuedKeyAliases += copy.keyAlias
        }
        instances.size
    }

    fun consumeNextForPresentation(): SingleUsePidInstance = synchronized(lock) {
        val next = available.removeFirstOrNull()
            ?: throw PidBatchExhaustedException("Single-use PID batch pool is exhausted; replenish before presentation")
        queuedInstanceIds.remove(next.instanceId)
        queuedKeyAliases.remove(next.keyAlias)
        check(consumedInstanceIds.add(next.instanceId)) { "PID instance already consumed: ${next.instanceId}" }
        check(consumedKeyAliases.add(next.keyAlias)) { "PID keyAlias already consumed: ${next.keyAlias}" }
        next
    }

    fun isConsumed(instanceId: String): Boolean = synchronized(lock) {
        instanceId in consumedInstanceIds
    }

    fun clear() = synchronized(lock) {
        for (item in available) {
            item.wipe()
        }
        available.clear()
        queuedInstanceIds.clear()
        queuedKeyAliases.clear()
    }
}
