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
            return buildMap {
                put("version", 1)
                put(
                    "available",
                    snapshot.available.map { item ->
                        mapOf(
                            "instance_id" to item.instanceId,
                            "key_alias" to item.keyAlias,
                            "status_index" to item.statusIndex,
                            "encoded_credential" to encoder.encodeToString(item.encodedCredential),
                            "valid_until" to item.validUntil.toString(),
                        ).let { entry -> item.statusUri?.let { entry + ("status_uri" to it) } ?: entry }
                    },
                )
                put("consumed_instance_ids", snapshot.consumedInstanceIds.sorted())
                put("consumed_key_aliases", snapshot.consumedKeyAliases.sorted())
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
                    statusUri = obj["status_uri"] as? String,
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

    val latestValidUntil: Instant?
        get() = synchronized(lock) { available.maxOfOrNull { it.validUntil } }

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
        available.any { !it.isExpiredAt(now) && it.hasDocType(docType) }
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
            available.firstOrNull { !it.isExpiredAt(now) && it.hasDocType(docType) }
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
    ): Int = synchronized(lock) {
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
        val nextIssuer = issuer ?: lastBatchIssuer
        val nextBatchCount = (lastBatchCount ?: 0) + instances.size
        val nextExpiresAt = (available + candidateCopies)
            .map { it.validUntil }
            .filter { it != Instant.MAX }
            .maxOrNull()?.epochSecond ?: lastBatchExpiresAtEpochSeconds
        val nextIssuedAt = issuedAt?.epochSecond ?: lastBatchIssuedAtEpochSeconds ?: nextExpiresAt
        val nextGeneration = lastBatchGeneration + 1L
        val nextBatchId = batchId ?: lastBatchId
        val nextReceiptDigest = receiptDigest ?: lastBatchReceiptDigest
        try {
            persistSnapshotLocked(
                availableItems = available + candidateCopies,
                consumedIds = consumedInstanceIds,
                consumedAliases = consumedKeyAliases,
                batchIssuer = nextIssuer,
                batchCount = nextBatchCount,
                batchIssuedAt = nextIssuedAt,
                batchExpiresAt = nextExpiresAt,
                batchGeneration = nextGeneration,
                batchId = nextBatchId,
                batchReceiptDigest = nextReceiptDigest,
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
        lastBatchIssuer = nextIssuer
        lastBatchCount = nextBatchCount
        lastBatchIssuedAtEpochSeconds = nextIssuedAt
        lastBatchExpiresAtEpochSeconds = nextExpiresAt
        lastBatchGeneration = nextGeneration
        lastBatchId = nextBatchId
        lastBatchReceiptDigest = nextReceiptDigest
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
    ): T = consumeNextForPresentation(now, docType).use { lease ->
        block(lease.instance)
    }

    /**
     * Atomically burns the next non-expired single-use PID instance, immediately destroys any
     * skipped expired key aliases, and returns a [ConsumedSingleUsePid] lease whose [AutoCloseable.close]
     * zeroes credential bytes and destroys the selected instance's key alias after signing.
     */
    fun consumeNextForPresentation(now: Instant = Instant.now(), docType: String? = null): ConsumedSingleUsePid {
        val expiredAliases = mutableListOf<String>()
        val selected: SingleUsePidInstance? = synchronized(lock) {
            // Expired instances met before the selection are burned; unexpired instances of another
            // docType stay queued for a request that asks for their docType.
            val burned = mutableListOf<SingleUsePidInstance>()
            var chosen: SingleUsePidInstance? = null
            val pendingConsumedIds = HashSet(consumedInstanceIds)
            val pendingConsumedAliases = HashSet(consumedKeyAliases)
            for (candidate in available) {
                val expired = candidate.isExpiredAt(now)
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
