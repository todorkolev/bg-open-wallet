package bg.openwallet.adapters.providernotifications

import bg.openwallet.services.catalogue.catalogueSha256
import bg.openwallet.services.providerregistry.ProviderEvent
import bg.openwallet.services.providerregistry.ProviderRegistry
import bg.openwallet.services.providerregistry.RegistryAction
import bg.openwallet.services.providerregistry.RegistryRefusal
import org.erdtman.jcs.JsonCanonicalizer
import java.net.URI
import java.time.Clock
import java.time.Instant
import java.util.Base64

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

class ProviderNotifications(
    private val registry: ProviderRegistry,
    private val receiver: SyntheticTs2Receiver,
    private val clock: Clock,
    private val teardown: Instant,
    private val maxAttempts: Int = 3,
    private val maxEntries: Int = 4096,
) {
    private data class Row(
        val providerId: String, val action: RegistryAction, val metadataExpiry: Instant, val payloadExpiry: Instant,
        var event: ProviderEvent?,
        val etag: String, var payload: Ts2Package?, var delivery: Delivery, var inFlight: Boolean = false,
    )
    private val entries = mutableMapOf<Pair<String, Long>, Row>()
    private val etagPattern = Regex("\"[A-Za-z0-9_-]{1,96}\"")

    init { require(maxAttempts in 1..5 && maxEntries > 0) }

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
        entries[key] = Row(projection.providerId, event.action, minOf(now.plusSeconds(2_592_000), teardown),
            payloadExpiresAt, event, expectedEtag, payload, queued)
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
            try {
                registry.requireDispatchAuthority(checkNotNull(row.event))
            } catch (_: RegistryRefusal) {
                row.clearPayload()
                row.delivery = row.delivery.copy(state = DeliveryState.SUPERSEDED)
                return row.delivery
            }
            val submitted = row.delivery.copy(state = DeliveryState.SUBMITTED, attempts = row.delivery.attempts + 1)
            row.delivery = submitted
            row.inFlight = true
            Triple(row, payload, submitted)
        }

        try {
            val result = try {
                receiver.submit(SYNTHETIC_TS2_RECEIVER, payload, row.etag)
            } catch (_: java.io.IOException) {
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
        } catch (_: java.io.IOException) {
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
            row.delivery
        }
    }

    @Synchronized
    fun purge() {
        val now = clock.instant()
        entries.entries.removeIf { now >= it.value.metadataExpiry }
        entries.values.filter { now >= it.payloadExpiry }.forEach { row ->
            row.clearPayload()
            if (!row.inFlight) {
                row.delivery = when (row.delivery.state) {
                    DeliveryState.QUEUED -> row.delivery.copy(state = DeliveryState.REJECTED)
                    DeliveryState.SUBMITTED -> row.delivery.copy(state = DeliveryState.AMBIGUOUS)
                    else -> row.delivery
                }
            }
        }
    }

    private fun Row.clearPayload() {
        event = null
        payload = null
    }

    private fun matches(row: Row, receipt: Ts2Receipt): Boolean =
        receipt.providerId == row.providerId && receipt.version == row.delivery.version &&
            receipt.digest == row.delivery.digest && receipt.id.matches(Regex("[A-Za-z0-9_-]{22}")) && etagPattern.matches(receipt.etag)

    private fun requireEntry(providerId: String, version: Long): Row =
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
