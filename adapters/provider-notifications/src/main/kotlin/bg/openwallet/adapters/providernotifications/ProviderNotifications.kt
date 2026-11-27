package bg.openwallet.adapters.providernotifications

import bg.openwallet.services.catalogue.catalogueSha256
import bg.openwallet.services.providerregistry.ProviderEvent
import bg.openwallet.services.providerregistry.ProviderRegistry
import bg.openwallet.services.providerregistry.RegistryAction
import bg.openwallet.services.providerregistry.RegistryReason
import bg.openwallet.services.providerregistry.RegistryRefusal
import org.erdtman.jcs.JsonCanonicalizer
import java.io.IOException
import java.net.URI
import java.nio.file.Path
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

val SYNTHETIC_TS2_RECEIVER: URI = URI("https://ts2.receiver.bg-open-wallet.test")

enum class DeliveryState {
    QUEUED, SUBMITTED, ACCEPTED, SIMULATED_PUBLISHED, REJECTED, STALE_ETAG, AMBIGUOUS, DRIFT, SUPERSEDED, WITHDRAWN,
}

enum class NotificationReason { CATEGORY_NOT_ADMITTED, INVALID_ETAG, CONFLICT, EXPIRED, CAPACITY }
class NotificationRefusal(val reason: NotificationReason, val promotionGate: String? = null) : IllegalStateException(reason.name)

private enum class Ts2Category(val label: String, val schemaType: String) {
    WRP_REGISTRAR("WRP registrar", "WRPRegistrar"), WALLET_PROVIDER("Wallet Provider/solution", "WalletProvider"),
    PID_PROVIDER("PID Provider", "PIDProvider"), RP_ACCESS_CA("RP Access-CA", "WRPAccCertProvider"),
}

fun requireTs2Category(category: String) {
    if (Ts2Category.entries.none { it.label == category }) throw categoryRefusal(category)
}

private fun categoryRefusal(category: String) = NotificationRefusal(NotificationReason.CATEGORY_NOT_ADMITTED,
    if (category == "PubEAA") "REGULATION_2025_1569_ARTICLE_5_ANNEX_III_REAL_ACTOR" else "SEPARATE_REAL_ACTOR_PROMOTION")

class Ts2Package internal constructor(
    val providerId: String, val version: Long, val category: String, val digest: String, val idempotencyKey: String,
    bytes: ByteArray,
) {
    private val stored = bytes.copyOf()
    fun bytes() = stored.copyOf()
}

data class Ts2Receipt(
    val id: String, val providerId: String, val version: Long, val digest: String, val etag: String, val published: Boolean,
)

sealed interface Ts2Reply {
    data class Accepted(val receipt: Ts2Receipt) : Ts2Reply
    data object Rejected : Ts2Reply
    data object StaleEtag : Ts2Reply
    data object Timeout : Ts2Reply
}

/** The sole receiver trust boundary.  Transport supplies bounded timeouts and workload authentication. */
interface SyntheticTs2Receiver {
    fun submit(endpoint: URI, value: Ts2Package, expectedEtag: String): Ts2Reply
    fun current(endpoint: URI, providerId: String): Ts2Receipt?
}

data class Delivery(
    val version: Long, val digest: String, val state: DeliveryState, val attempts: Int, val receipt: Ts2Receipt?,
)

/** Supply [stateFile] for a durable queue that reconciles incomplete submissions when opened. */
class ProviderNotifications(
    private val registry: ProviderRegistry,
    private val receiver: SyntheticTs2Receiver,
    private val clock: Clock,
    private val teardown: Instant,
    private val maxAttempts: Int = 3,
    private val maxEntries: Int = 4096,
    stateFile: Path? = null,
    purgeInterval: Duration = Duration.ofMinutes(1),
) : AutoCloseable {
    private val entries = mutableMapOf<Pair<String, Long>, NotificationRow>()
    private val etagPattern = Regex("\"[A-Za-z0-9_-]{1,96}\"")
    private val state: NotificationStateFile?
    private val maintenance: ScheduledExecutorService?
    private var unavailable = false

    init {
        require(maxAttempts in 1..5 && maxEntries > 0)
        val purgeDelayMillis = purgeInterval.toMillis()
        require(purgeDelayMillis in 1..60_000)
        state = stateFile?.let(::NotificationStateFile)
        maintenance = state?.let {
            Executors.newSingleThreadScheduledExecutor { task ->
                Thread(task, "provider-notifications-purge").apply { isDaemon = true }
            }
        }
        try {
            state?.load(maxEntries)?.forEach { row ->
                check(entries.put(row.providerId to row.delivery.version, row) == null) { "duplicate notification row" }
            }
            purge()
            entries.filterValues { it.delivery.state in setOf(DeliveryState.SUBMITTED, DeliveryState.AMBIGUOUS) }
                .keys.toList().forEach { (providerId, version) -> reconcile(providerId, version) }
            maintenance?.scheduleWithFixedDelay(::purgeIfAvailable, purgeDelayMillis, purgeDelayMillis, TimeUnit.MILLISECONDS)
        } catch (failure: Throwable) {
            maintenance?.shutdown()
            state?.close()
            throw failure
        }
    }

    override fun close() {
        try {
            synchronized(this) {
                unavailable = true
                maintenance?.shutdown()
                state?.close()
            }
        } finally {
            maintenance?.close()
        }
    }

    @Synchronized
    fun queue(event: ProviderEvent, expectedEtag: String): Delivery {
        val now = clock.instant()
        purge()
        val projection = event.projection
        val category = projection.role.ts2Category ?: throw categoryRefusal("NON_QUALIFIED_EAA")
        if (!etagPattern.matches(expectedEtag)) fail(NotificationReason.INVALID_ETAG)
        val key = projection.providerId to projection.version
        val payload = packageFor(event, category)
        entries[key]?.let {
            if (it.delivery.digest != payload.digest || it.etag != expectedEtag) fail(NotificationReason.CONFLICT)
            return it.delivery
        }
        registry.requireDispatchAuthority(event)
        val payloadExpiresAt = minOf(event.createdAt.plusSeconds(86_400), projection.expiresAt, teardown)
        if (now >= payloadExpiresAt) fail(NotificationReason.EXPIRED)
        if (entries.size >= maxEntries) fail(NotificationReason.CAPACITY)
        val queued = Delivery(payload.version, payload.digest, DeliveryState.QUEUED, 0, null)
        entries[key] = NotificationRow(projection.providerId, event.action, minOf(now.plusSeconds(2_592_000), teardown),
            payloadExpiresAt, expectedEtag, payload, queued, event)
        persist()
        return queued
    }

    fun attempt(providerId: String, version: Long): Delivery {
        val (row, payload, submitted) = synchronized(this) {
            purge()
            val row = requireEntry(providerId, version)
            if (row.inFlight || row.delivery.state !in setOf(DeliveryState.QUEUED, DeliveryState.SUBMITTED)) {
                return row.delivery
            }
            val payload = row.payload ?: fail(NotificationReason.EXPIRED)
            when (dispatchAuthority(row, payload)) {
                DispatchAuthority.UNCONFIRMED -> return row.delivery
                DispatchAuthority.SUPERSEDED -> {
                    row.clearPayload()
                    row.delivery = row.delivery.copy(state = DeliveryState.SUPERSEDED)
                    persist()
                    return row.delivery
                }
                DispatchAuthority.CURRENT -> Unit
            }
            val submitted = row.delivery.copy(state = DeliveryState.SUBMITTED, attempts = row.delivery.attempts + 1)
            row.delivery = submitted
            persist()
            row.inFlight = true
            Triple(row, payload, submitted)
        }

        try {
            val result = try {
                receiver.submit(SYNTHETIC_TS2_RECEIVER, payload, row.etag)
            } catch (_: IOException) {
                Ts2Reply.Timeout
            }
            return synchronized(this) {
                purge()
                val current = requireEntry(providerId, version)
                if (current !== row || current.delivery !== submitted) return@synchronized current.delivery
                row.delivery = when (result) {
                    is Ts2Reply.Accepted -> {
                        val receipt = result.receipt
                        if (matches(row, receipt)) submitted.copy(state = DeliveryState.ACCEPTED,
                            receipt = receipt.copy(published = false)) else submitted.copy(state = DeliveryState.DRIFT)
                    }
                    Ts2Reply.Rejected -> submitted.copy(state = DeliveryState.REJECTED)
                    Ts2Reply.StaleEtag -> submitted.copy(state = DeliveryState.STALE_ETAG)
                    Ts2Reply.Timeout -> if (row.payload == null || submitted.attempts >= maxAttempts) {
                        submitted.copy(state = DeliveryState.AMBIGUOUS)
                    } else submitted
                }
                if (row.delivery.state != DeliveryState.SUBMITTED) row.clearPayload()
                persist()
                row.delivery
            }
        } finally {
            synchronized(this) { row.inFlight = false }
        }
    }

    fun reconcile(providerId: String, version: Long): Delivery {
        val (row, snapshot) = synchronized(this) {
            purge()
            val row = requireEntry(providerId, version)
            val delivery = row.delivery
            if (row.inFlight || delivery.state !in setOf(DeliveryState.SUBMITTED, DeliveryState.AMBIGUOUS, DeliveryState.ACCEPTED,
                    DeliveryState.SIMULATED_PUBLISHED, DeliveryState.WITHDRAWN)) return delivery
            row to delivery
        }

        val observed = try {
            receiver.current(SYNTHETIC_TS2_RECEIVER, providerId)
        } catch (_: IOException) {
            null
        }

        return synchronized(this) {
            purge()
            val current = requireEntry(providerId, version)
            if (current !== row || current.delivery !== snapshot || observed == null) {
                return@synchronized current.delivery
            }
            val state = when {
                observed.providerId != providerId -> DeliveryState.DRIFT
                observed.version > version -> DeliveryState.SUPERSEDED
                observed.version < version && snapshot.receipt == null -> return@synchronized snapshot
                !matches(row, observed) || snapshot.receipt?.id?.let { it != observed.id } == true -> DeliveryState.DRIFT
                observed.published && row.action == RegistryAction.WITHDRAW -> DeliveryState.WITHDRAWN
                observed.published -> DeliveryState.SIMULATED_PUBLISHED
                snapshot.state in setOf(DeliveryState.SIMULATED_PUBLISHED, DeliveryState.WITHDRAWN) -> DeliveryState.DRIFT
                else -> DeliveryState.ACCEPTED
            }
            row.clearPayload()
            row.delivery = snapshot.copy(state = state, receipt = when (state) {
                DeliveryState.ACCEPTED, DeliveryState.SIMULATED_PUBLISHED, DeliveryState.WITHDRAWN -> observed
                else -> snapshot.receipt
            })
            persist()
            row.delivery
        }
    }

    @Synchronized
    private fun purgeIfAvailable() {
        if (!unavailable) purge()
    }

    @Synchronized
    fun purge() {
        check(!unavailable) { "notification store unavailable" }
        val now = clock.instant()
        var changed = entries.entries.removeIf { now >= it.value.metadataExpiry }
        entries.values.forEach { row ->
            if (now >= row.payloadExpiry && row.payload != null) {
                row.clearPayload()
                changed = true
            }
            if (row.inFlight) return@forEach
            val next = when {
                row.delivery.state == DeliveryState.QUEUED && row.payload == null -> DeliveryState.REJECTED
                row.delivery.state == DeliveryState.SUBMITTED &&
                    (row.payload == null || row.delivery.attempts >= maxAttempts) -> DeliveryState.AMBIGUOUS
                else -> row.delivery.state
            }
            if (next != row.delivery.state) {
                row.clearPayload()
                row.delivery = row.delivery.copy(state = next)
                changed = true
            }
        }
        if (changed) persist()
    }

    private fun persist() {
        try {
            state?.save(entries.values)
        } catch (failure: Exception) {
            unavailable = true
            throw failure
        }
    }

    private fun NotificationRow.clearPayload() {
        event = null
        payload = null
    }

    private enum class DispatchAuthority { CURRENT, SUPERSEDED, UNCONFIRMED }

    private fun dispatchAuthority(row: NotificationRow, payload: Ts2Package): DispatchAuthority = synchronized(registry) {
        try {
            val event = row.event ?: restoredEvent(row, payload) ?: return@synchronized DispatchAuthority.UNCONFIRMED
            if (event.projection.version > row.delivery.version) return@synchronized DispatchAuthority.SUPERSEDED
            registry.requireDispatchAuthority(event)
            DispatchAuthority.CURRENT
        } catch (refusal: RegistryRefusal) {
            if (refusal.reason == RegistryReason.STALE_VERSION) DispatchAuthority.SUPERSEDED
            else DispatchAuthority.UNCONFIRMED
        }
    }

    private fun restoredEvent(row: NotificationRow, payload: Ts2Package): ProviderEvent? {
        var offset = 0
        while (true) {
            val events = registry.lifecycleEvents(offset, 100)
            for (event in events) {
                if (event.projection.providerId != row.providerId) continue
                if (event.projection.version > row.delivery.version) return event
                if (event.projection.version == row.delivery.version && event.action == row.action &&
                    event.projection.role.ts2Category == payload.category && packageFor(event, payload.category).digest == row.delivery.digest
                ) return event
            }
            if (events.size < 100) return null
            offset += events.size
        }
    }

    private fun matches(row: NotificationRow, receipt: Ts2Receipt): Boolean =
        receipt.providerId == row.providerId && receipt.version == row.delivery.version &&
            receipt.digest == row.delivery.digest && receipt.id.matches(Regex("[A-Za-z0-9_-]{22}")) && etagPattern.matches(receipt.etag)

    private fun requireEntry(providerId: String, version: Long): NotificationRow =
        entries[providerId to version] ?: fail(NotificationReason.EXPIRED)

    private fun packageFor(event: ProviderEvent, category: String): Ts2Package {
        val row = event.projection
        val schemaType = Ts2Category.entries.single { it.label == category }.schemaType
        val bytes = JsonCanonicalizer(
            """{"provider_id":"${row.providerId}","version":${row.version},"providerType":"$schemaType","endpoint":"${row.endpoint}","public_key_sha256":"${event.keyDigest}","state":"${row.state.name}"}"""
        ).encodedUTF8
        val digest = catalogueSha256(bytes)
        val idempotencyKey = Base64.getUrlEncoder().withoutPadding().encodeToString(java.util.HexFormat.of().parseHex(digest).copyOf(16))
        return Ts2Package(row.providerId, row.version, category, digest, idempotencyKey, bytes)
    }

    private fun fail(reason: NotificationReason): Nothing = throw NotificationRefusal(reason)
}
