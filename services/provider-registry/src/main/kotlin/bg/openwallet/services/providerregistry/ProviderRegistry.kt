package bg.openwallet.services.providerregistry

import bg.openwallet.services.catalogue.CatalogueCache
import bg.openwallet.services.catalogue.CatalogueEnvelope
import bg.openwallet.services.catalogue.DetachedApproval
import bg.openwallet.services.catalogue.FourEyes
import bg.openwallet.services.catalogue.ProviderProjection
import bg.openwallet.services.catalogue.ProviderRole
import bg.openwallet.services.catalogue.ProviderState
import bg.openwallet.services.catalogue.catalogueSha256
import bg.openwallet.services.catalogue.syntheticHttpsEndpoint
import org.erdtman.jcs.JsonCanonicalizer
import java.time.Clock
import java.time.Instant

enum class RegistryReason {
    UNKNOWN_PROVIDER, NOT_ADMITTED, STALE_VERSION, ROLE_CONFLICT, INVALID_TRANSITION,
    REPLAY, UNAUTHORISED, EXPIRED, CAPACITY,
}

class RegistryRefusal(val reason: RegistryReason) : IllegalStateException(reason.name)

data class ProviderApplication(
    val providerId: String,
    val role: ProviderRole,
    val endpoint: String,
    val publicKeySha256: String,
) {
    init {
        require(providerId.matches(Regex("[A-Za-z0-9_-]{22}")))
        require(syntheticHttpsEndpoint(endpoint) && endpoint.matches(Regex("https://[a-z0-9.-]+(/[A-Za-z0-9/_-]*)?")))
        require(publicKeySha256.matches(Regex("[a-f0-9]{64}")))
    }
}

enum class RegistryAction { APPLY, APPROVE, SUSPEND, RESUME, ROLL_KEY, WITHDRAW }

data class RegistryCommand(
    val commandId: String,
    val action: RegistryAction,
    val expectedVersion: Long,
    val application: ProviderApplication,
) {
    init { require(commandId.matches(Regex("[A-Za-z0-9_-]{22}")) && expectedVersion >= 0) }
    fun digest(): String = catalogueSha256(JsonCanonicalizer(
        """{"domain":"BGOW_PROVIDER_REGISTRY_V1","command_id":"$commandId","action":"${action.name}","expected_version":$expectedVersion,"provider_id":"${application.providerId}","role":"${application.role.name}","endpoint":"${application.endpoint}","public_key_sha256":"${application.publicKeySha256}"}"""
    ).encodedUTF8)
}

class ProviderEvent internal constructor(
    val projection: ProviderProjection,
    val action: RegistryAction,
    val keyDigest: String,
    val createdAt: Instant,
)

class ProviderRegistry(
    private val catalogue: CatalogueCache,
    private val approvals: FourEyes,
    private val clock: Clock,
    private val teardown: Instant,
    private val catalogueWorkload: String,
    private val capacity: Int = 4096,
) {
    private data class Record(val event: ProviderEvent, val maker: String)
    private val records = mutableMapOf<String, Record>()
    private val events = mutableListOf<ProviderEvent>()
    private val consumed = mutableMapOf<String, Instant>()

    init {
        require(capacity > 0 && catalogueWorkload.startsWith("spiffe://"))
        require(teardown <= clock.instant().plusSeconds(2_592_000))
    }

    fun refreshPolicy(envelope: CatalogueEnvelope?) { catalogue.refresh(envelope) }

    @Synchronized
    fun apply(command: RegistryCommand, maker: DetachedApproval): ProviderEvent {
        val now = requireRun()
        val application = command.application
        if (command.action != RegistryAction.APPLY || command.expectedVersion != 0L) reject(RegistryReason.INVALID_TRANSITION)
        requireUnusedCommand(command.commandId, now)
        approvals.verifyMaker(command.digest(), maker, now)
        requirePolicy(application)
        if (application.providerId in records || records.values.any {
                it.event.projection.endpoint == application.endpoint && it.event.projection.role == application.role
            }) reject(RegistryReason.ROLE_CONFLICT)
        return commit(command, ProviderState.APPLIED, maker.principal, maker.expiresAt, now)
    }

    @Synchronized
    fun decide(command: RegistryCommand, maker: DetachedApproval, checker: DetachedApproval): ProviderEvent {
        val now = requireRun()
        approvals.verify(command.digest(), maker, checker, now)
        requireUnusedCommand(command.commandId, now)
        val prior = record(command.application.providerId)
        val projection = prior.event.projection
        if (projection.version != command.expectedVersion) reject(RegistryReason.STALE_VERSION)
        if (now >= projection.expiresAt) reject(RegistryReason.EXPIRED)
        if (projection.role != command.application.role || projection.endpoint != command.application.endpoint ||
            (command.action == RegistryAction.ROLL_KEY) == (prior.event.keyDigest == command.application.publicKeySha256)) {
            reject(RegistryReason.ROLE_CONFLICT)
        }
        if (command.action == RegistryAction.APPROVE && prior.maker != maker.principal) reject(RegistryReason.UNAUTHORISED)
        val state = when (command.action) {
            RegistryAction.APPROVE -> when (projection.state) {
                ProviderState.APPLIED -> ProviderState.REGISTERED
                else -> reject(RegistryReason.INVALID_TRANSITION)
            }
            RegistryAction.SUSPEND -> if (projection.state == ProviderState.REGISTERED) ProviderState.SUSPENDED
                else reject(RegistryReason.INVALID_TRANSITION)
            RegistryAction.RESUME -> if (projection.state == ProviderState.SUSPENDED) ProviderState.REGISTERED
                else reject(RegistryReason.INVALID_TRANSITION)
            RegistryAction.ROLL_KEY -> if (projection.state == ProviderState.REGISTERED) ProviderState.REGISTERED
                else reject(RegistryReason.INVALID_TRANSITION)
            RegistryAction.WITHDRAW -> if (projection.state in setOf(ProviderState.REGISTERED, ProviderState.SUSPENDED)) ProviderState.WITHDRAWN
                else reject(RegistryReason.INVALID_TRANSITION)
            RegistryAction.APPLY -> reject(RegistryReason.INVALID_TRANSITION)
        }
        if (state == ProviderState.REGISTERED) requirePolicy(command.application)
        return commit(command, state, maker.principal, maxOf(maker.expiresAt, checker.expiresAt), now)
    }

    @Synchronized
    fun catalogueProjection(authenticatedPeer: String, providerId: String): ProviderProjection {
        if (authenticatedPeer != catalogueWorkload) reject(RegistryReason.UNAUTHORISED)
        val now = requireRun()
        return record(providerId).event.projection.also {
            if (now >= it.expiresAt) reject(RegistryReason.EXPIRED)
            if (it.state == ProviderState.REGISTERED && it.role !in catalogue.current().providerRoles) {
                reject(RegistryReason.NOT_ADMITTED)
            }
        }
    }

    @Synchronized
    fun requireDispatchAuthority(event: ProviderEvent) {
        val now = requireRun()
        val projection = event.projection
        if (record(projection.providerId).event !== event) reject(RegistryReason.STALE_VERSION)
        if (now >= projection.expiresAt) reject(RegistryReason.EXPIRED)
        if (event.action == RegistryAction.APPLY || projection.role.ts2Category == null) reject(RegistryReason.NOT_ADMITTED)
    }

    @Synchronized
    fun lifecycleEvents(after: Int, limit: Int): List<ProviderEvent> {
        requireRun()
        require(after >= 0 && limit in 1..100)
        return events.drop(after).take(limit)
    }

    @Synchronized
    fun purge() {
        val now = clock.instant()
        if (now >= teardown) {
            records.clear()
            events.clear()
            consumed.clear()
        } else {
            consumed.entries.removeIf { now >= it.value }
            events.removeIf { now >= it.projection.expiresAt }
            // Retain the latest version as a watermark until teardown. Expired rows are unusable.
        }
    }

    private fun requirePolicy(application: ProviderApplication) {
        val policy = catalogue.current()
        if (application.role !in policy.providerRoles || application.role == ProviderRole.DEMO_MEMBERSHIP &&
            policy.membership?.issuer != application.endpoint) reject(RegistryReason.NOT_ADMITTED)
    }

    private fun commit(
        command: RegistryCommand, state: ProviderState, maker: String, expiry: Instant, now: Instant,
    ): ProviderEvent {
        if (events.size >= capacity || consumed.size >= capacity || (command.expectedVersion == 0L && records.size >= capacity)) {
            reject(RegistryReason.CAPACITY)
        }
        val application = command.application
        val recordExpiry = records[application.providerId]?.event?.projection?.expiresAt
            ?: minOf(now.plusSeconds(2_592_000), teardown)
        val projection = ProviderProjection(application.providerId, application.role, application.endpoint,
            command.expectedVersion + 1, state, recordExpiry)
        val event = ProviderEvent(projection, command.action, application.publicKeySha256, now)
        records[application.providerId] = Record(event, maker)
        events += event
        consumed[command.commandId] = expiry
        return event
    }

    private fun record(providerId: String): Record = records[providerId] ?: reject(RegistryReason.UNKNOWN_PROVIDER)

    private fun requireUnusedCommand(id: String, now: Instant) {
        consumed.entries.removeIf { now >= it.value }
        if (id in consumed) reject(RegistryReason.REPLAY)
    }

    private fun requireRun() = clock.instant().also { if (it >= teardown) reject(RegistryReason.EXPIRED) }
    private fun reject(reason: RegistryReason): Nothing = throw RegistryRefusal(reason)
}
