package bg.openwallet.trustpublication

import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.web.reactive.function.server.ServerRequest
import org.springframework.web.reactive.function.server.ServerResponse
import reactor.core.publisher.Mono
import reactor.core.scheduler.Schedulers
import tools.jackson.databind.node.ObjectNode
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/** B-H2: configuration of the read-only EU LOTL / member-state TSL endpoints; absent means "not configured" (503). */
data class EuTrustListSettings(
    val ojUrl: String,
    val ojCertificates: List<X509Certificate>,
    val lotlUrl: URI = URI.create(PUBLIC_EU_LOTL_URL),
    val cacheTtl: Duration = Duration.ofHours(1),
    /** L3: durable XML LOTL/TSL anti-rollback marks; `null` keeps them in memory for the process lifetime. */
    val sequenceStoreFile: Path? = null,
    /** First deployment only: create [sequenceStoreFile] when missing instead of failing closed. */
    val initializeSequenceStore: Boolean = false,
    /** M1: how long the last verified list may still be served after [cacheTtl] while upstream is failing (never past NextUpdate). */
    val staleGrace: Duration = Duration.ofHours(6),
    /** M1: first negative-cache backoff after an upstream failure; doubles per consecutive failure up to [failureBackoffMax]. */
    val failureBackoff: Duration = Duration.ofSeconds(30),
    val failureBackoffMax: Duration = Duration.ofMinutes(15),
) {
    init {
        require(ojUrl.startsWith("https://")) { "ojUrl must be https" }
        require(ojCertificates.isNotEmpty()) { "ojCertificates must not be empty" }
        require(!cacheTtl.isNegative && !cacheTtl.isZero && cacheTtl <= Duration.ofHours(24)) { "cacheTtl must be within (0, 24h]" }
        require(!staleGrace.isNegative && staleGrace <= Duration.ofDays(7)) { "staleGrace must be within [0, 7d]" }
        require(!failureBackoff.isNegative && !failureBackoff.isZero) { "failureBackoff must be positive" }
        require(failureBackoffMax >= failureBackoff && failureBackoffMax <= Duration.ofHours(24)) { "failureBackoffMax must be within [failureBackoff, 24h]" }
    }

    companion object {
        const val PROPERTY_OJ_URL: String = "bgow.trust.eu-lotl.oj-url"
        const val PROPERTY_OJ_CERTIFICATES_FILE: String = "bgow.trust.eu-lotl.oj-certificates-file"
        const val PROPERTY_LOTL_URL: String = "bgow.trust.eu-lotl.url"
        const val PROPERTY_CACHE_TTL: String = "bgow.trust.eu-lotl.cache-ttl"
        const val PROPERTY_SEQUENCE_STORE_FILE: String = "bgow.trust.eu-lotl.sequence-store-file"
        const val PROPERTY_SEQUENCE_STORE_INITIALIZE: String = "bgow.trust.eu-lotl.sequence-store-initialize"
        const val PROPERTY_RESTRICTED_EGRESS_WORKER: String = "bgow.trust.eu-lotl.restricted-egress-worker"

        /**
         * Returns settings ONLY when running in an explicit separately deployed restricted-egress
         * EU trust-list worker process. Synthetic read-API and active publisher modes never enable
         * live external EU LOTL retrieval.
         */
        fun fromRestrictedEgressWorkerProperties(property: (String) -> String?): EuTrustListSettings? {
            if (property(PROPERTY_RESTRICTED_EGRESS_WORKER)?.trim() != "true") return null
            if (property("bgow.trust.mode")?.trim()?.lowercase() != "eu-lotl-worker") return null
            return fromProperties(property)
        }

        /** Returns `null` (endpoints answer 503) unless both the OJ URL and the OJ certificate bundle are configured. */
        fun fromProperties(property: (String) -> String?): EuTrustListSettings? {
            val ojUrl = property(PROPERTY_OJ_URL)?.trim()?.takeIf(String::isNotEmpty) ?: return null
            val certificatesFile = property(PROPERTY_OJ_CERTIFICATES_FILE)?.trim()?.takeIf(String::isNotEmpty) ?: return null
            return EuTrustListSettings(
                ojUrl = ojUrl,
                ojCertificates = EuTrustChainResolver.parsePemCertificates(Files.readString(Path.of(certificatesFile))),
                lotlUrl = property(PROPERTY_LOTL_URL)?.trim()?.takeIf(String::isNotEmpty)?.let(URI::create) ?: URI.create(PUBLIC_EU_LOTL_URL),
                cacheTtl = property(PROPERTY_CACHE_TTL)?.trim()?.takeIf(String::isNotEmpty)?.let(Duration::parse) ?: Duration.ofHours(1),
                sequenceStoreFile = property(PROPERTY_SEQUENCE_STORE_FILE)?.trim()?.takeIf(String::isNotEmpty)?.let { Path.of(it) },
                initializeSequenceStore = property(PROPERTY_SEQUENCE_STORE_INITIALIZE)?.trim() == "true",
            )
        }
    }
}

/** Thrown when the EU trust-list endpoints are not configured. */
class EuTrustListNotConfigured : RuntimeException("EU trust list endpoints are not configured")

/**
 * B-H2 / M1: caching resolver behind the EU trust-list endpoints.
 *
 * - Per-key single flight: concurrent misses for one list (`EU` LOTL or a territory) share one fetch/parse/XMLDSig
 *   verification, which runs outside any service-wide lock, so cache hits and other territories never block.
 * - Negative caching: an upstream failure is remembered with bounded exponential backoff, so repeated
 *   unauthenticated requests cannot amplify outbound traffic.
 * - Stale-while-revalidate / stale-on-error: while a refresh is in flight or upstream is failing, the last verified
 *   list is served for at most [EuTrustListSettings.staleGrace] past its cache TTL and never after its NextUpdate.
 * - L3: accepted (sequence, digest) marks are recorded in an [XmlTslSequenceStore], so an older but still-unexpired
 *   signed list is refused after a newer one was accepted.
 */
class EuTrustListService(
    private val settings: EuTrustListSettings?,
    private val fetch: (URI) -> ByteArray,
    private val clock: Clock = Clock.systemUTC(),
    private val revocationPolicy: TrustRevocationPolicy = TrustRevocationPolicy.NONE,
    sequenceStore: XmlTslSequenceStore? = null,
) {
    private class Slot<T>(
        val value: T?,
        val freshUntil: Instant,
        val usableUntil: Instant,
        val failure: EuTrustChainException?,
        val consecutiveFailures: Int,
        val retryAfter: Instant,
    )

    private val sequenceStore: XmlTslSequenceStore = sequenceStore
        ?: settings?.sequenceStoreFile?.let { FileXmlTslSequenceStore(it, settings.initializeSequenceStore) }
        ?: InMemoryXmlTslSequenceStore()

    private val lotlSlot = ConcurrentHashMap<String, Slot<VerifiedEuLotl>>()
    private val memberStateSlots = ConcurrentHashMap<String, Slot<ResolvedEuTrustChain>>()
    private val inFlight = ConcurrentHashMap<String, CompletableFuture<Any>>()

    val isConfigured: Boolean get() = settings != null

    fun euLotl(): VerifiedEuLotl {
        val config = settings ?: throw EuTrustListNotConfigured()
        return cached(
            key = LOTL_KEY,
            slots = lotlSlot,
            failureCode = EuTrustChainFailure.LOTL_INVALID,
            isFresh = { true },
            isUsableStale = { true },
            nextUpdate = { it.lotl.document.schemeInformation.nextUpdate },
            config = config,
        ) { now ->
            val lotlBytes = try {
                fetch(config.lotlUrl)
            } catch (failure: Exception) {
                throw EuTrustChainException(EuTrustChainFailure.LOTL_INVALID, "failed to fetch the EU LOTL", failure)
            }
            EuTrustChainResolver.verifyEuLotl(
                lotlBytes, config.ojUrl, config.ojCertificates, fetch, now, revocationPolicy, sequenceStore = sequenceStore,
            )
        }
    }

    fun memberState(territory: String): ResolvedEuTrustChain {
        require(territory.matches(TERRITORY) && territory != "EU") { "invalid territory" }
        val config = settings ?: throw EuTrustListNotConfigured()
        val lotl = euLotl()
        return cached(
            key = territory,
            slots = memberStateSlots,
            failureCode = EuTrustChainFailure.MEMBER_STATE_TSL_INVALID,
            // A cached member-state list is fresh only for the LOTL it was resolved under...
            isFresh = { it.euLotl === lotl },
            // ...and served stale only while the current LOTL still pins the same signing certificates for it.
            isUsableStale = { samePointerSigners(it, lotl, territory) },
            nextUpdate = { it.memberStateTsl.document.schemeInformation.nextUpdate },
            config = config,
        ) { now ->
            EuTrustChainResolver.resolveMemberState(lotl, territory, fetch, now, revocationPolicy, sequenceStore)
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun <T : Any> cached(
        key: String,
        slots: ConcurrentHashMap<String, Slot<T>>,
        failureCode: EuTrustChainFailure,
        isFresh: (T) -> Boolean,
        isUsableStale: (T) -> Boolean,
        nextUpdate: (T) -> Instant,
        config: EuTrustListSettings,
        load: (Instant) -> T,
    ): T {
        val now = clock.instant()
        val slot = slots[key]
        slot?.freshValue(now, isFresh)?.let { return it }
        val stale = slot?.staleValue(now, isUsableStale)
        if (slot?.failure != null && now.isBefore(slot.retryAfter)) {
            // Negative cache: no upstream traffic until the backoff elapses.
            return stale ?: throw slot.failure
        }
        val mine = CompletableFuture<Any>()
        val leader = inFlight.putIfAbsent(key, mine)
        if (leader != null) {
            // Another request is already refreshing this list: serve stale if allowed, otherwise share its result.
            if (stale != null) return stale
            return awaitShared(leader) as T
        }
        try {
            // Re-check after winning the flight: a refresh may have completed in between.
            slots[key]?.freshValue(clock.instant(), isFresh)?.let {
                mine.complete(it)
                return it
            }
            val loadedAt = clock.instant()
            val value = try {
                load(loadedAt)
            } catch (failure: EuTrustChainException) {
                recordFailure(key, slots, failure, loadedAt, config)
                mine.completeExceptionally(failure)
                return stale ?: throw failure
            } catch (failure: RuntimeException) {
                val wrapped = EuTrustChainException(failureCode, "unexpected $key resolution failure", failure)
                recordFailure(key, slots, wrapped, loadedAt, config)
                mine.completeExceptionally(wrapped)
                return stale ?: throw wrapped
            }
            val listNextUpdate = nextUpdate(value)
            slots[key] = Slot(
                value = value,
                freshUntil = minOf(loadedAt.plus(config.cacheTtl), listNextUpdate),
                usableUntil = minOf(loadedAt.plus(config.cacheTtl).plus(config.staleGrace), listNextUpdate),
                failure = null,
                consecutiveFailures = 0,
                retryAfter = loadedAt,
            )
            mine.complete(value)
            return value
        } catch (failure: Throwable) {
            mine.completeExceptionally(failure)
            throw failure
        } finally {
            inFlight.remove(key, mine)
        }
    }

    private fun <T> recordFailure(
        key: String,
        slots: ConcurrentHashMap<String, Slot<T>>,
        failure: EuTrustChainException,
        at: Instant,
        config: EuTrustListSettings,
    ) {
        slots.compute(key) { _, previous ->
            val failures = (previous?.consecutiveFailures ?: 0).coerceAtMost(MAX_BACKOFF_DOUBLINGS) + 1
            val backoff = minOf(config.failureBackoff.multipliedBy(1L shl (failures - 1)), config.failureBackoffMax)
            Slot(
                value = previous?.value,
                freshUntil = previous?.freshUntil ?: at,
                usableUntil = previous?.usableUntil ?: at,
                failure = failure,
                consecutiveFailures = failures,
                retryAfter = at.plus(backoff),
            )
        }
    }

    private fun <T> Slot<T>.freshValue(now: Instant, isFresh: (T) -> Boolean): T? =
        value?.takeIf { now.isBefore(freshUntil) && isFresh(it) }

    private fun <T> Slot<T>.staleValue(now: Instant, isUsableStale: (T) -> Boolean): T? =
        value?.takeIf { now.isBefore(usableUntil) && isUsableStale(it) }

    private fun awaitShared(leader: CompletableFuture<Any>): Any = try {
        leader.get(SHARED_WAIT_SECONDS, TimeUnit.SECONDS)
    } catch (failure: ExecutionException) {
        throw (failure.cause as? RuntimeException) ?: EuTrustChainException(EuTrustChainFailure.LOTL_INVALID, "shared resolution failed", failure.cause)
    } catch (failure: TimeoutException) {
        throw EuTrustChainException(EuTrustChainFailure.LOTL_INVALID, "timed out waiting for a shared trust-list resolution", failure)
    } catch (failure: InterruptedException) {
        Thread.currentThread().interrupt()
        throw EuTrustChainException(EuTrustChainFailure.LOTL_INVALID, "interrupted waiting for a shared trust-list resolution", failure)
    }

    private fun samePointerSigners(cached: ResolvedEuTrustChain, lotl: VerifiedEuLotl, territory: String): Boolean {
        if (cached.euLotl === lotl) return true
        val current = lotl.lotl.document.schemeInformation.pointersForTerritory(territory).filter { it.isXmlTsl() }.singleOrNull() ?: return false
        val cachedSigners = cached.memberStatePointer.certificatesDer.map { it.toList() }.toSet()
        return current.tslLocation == cached.memberStatePointer.tslLocation &&
            current.certificatesDer.map { it.toList() }.toSet() == cachedSigners
    }

    companion object {
        private const val LOTL_KEY = "EU-LOTL"
        private const val MAX_BACKOFF_DOUBLINGS = 20
        private const val SHARED_WAIT_SECONDS = 120L
        private val TERRITORY = Regex("^[A-Z]{2}$")

        /**
         * Disabled instance for synthetic read-API / active publisher processes: holds no settings
         * and no external HTTPS fetcher, guaranteeing zero request-time outbound EU LOTL fetches.
         */
        fun disabled(): EuTrustListService = EuTrustListService(
            settings = null,
            fetch = { throw EuTrustListNotConfigured() },
        )
    }
}

/** B-H2: `GET /v1/trust/eu-lotl`, `/v1/trust/bg-tsl`, `/v1/trust/lote/{territory}`. */
class EuTrustListHttpHandler(private val service: EuTrustListService) {
    @Suppress("UNUSED_PARAMETER")
    fun euLotl(request: ServerRequest): Mono<ServerResponse> = respondAsync { render(Target.EU_LOTL, null) }

    @Suppress("UNUSED_PARAMETER")
    fun bgTsl(request: ServerRequest): Mono<ServerResponse> = respondAsync { render(Target.MEMBER_STATE, "BG") }

    fun lote(request: ServerRequest): Mono<ServerResponse> = respondAsync { render(Target.MEMBER_STATE, request.pathVariable("territory")) }

    enum class Target { EU_LOTL, MEMBER_STATE }

    /** Status code and canonical JSON body; separated from WebFlux for direct testing. */
    fun render(target: Target, territory: String?): Pair<Int, ByteArray> = try {
        when (target) {
            Target.EU_LOTL -> 200 to Jcs.encode(lotlJson(service.euLotl()))
            Target.MEMBER_STATE -> {
                val code = territory.orEmpty()
                if (!code.matches(Regex("^[A-Z]{2}$")) || code == "EU") {
                    400 to error("INVALID_TERRITORY")
                } else {
                    200 to Jcs.encode(memberStateJson(service.memberState(code)))
                }
            }
        }
    } catch (failure: EuTrustListNotConfigured) {
        503 to error("EU_TRUST_LIST_NOT_CONFIGURED")
    } catch (failure: EuTrustChainException) {
        502 to error(failure.failure.name)
    }

    private fun respondAsync(block: () -> Pair<Int, ByteArray>): Mono<ServerResponse> =
        Mono.fromCallable(block)
            .subscribeOn(Schedulers.boundedElastic())
            .flatMap { (status, body) ->
                ServerResponse.status(HttpStatus.valueOf(status))
                    .contentType(MediaType.APPLICATION_JSON)
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .bodyValue(body)
            }

    private fun error(code: String): ByteArray = Jcs.encode(JSON.createObjectNode().put("error", code))

    private fun listJson(verified: VerifiedXmlTsl): ObjectNode {
        val info = verified.document.schemeInformation
        val node = JSON.createObjectNode()
            .put("territory", info.schemeTerritory)
            .put("tsl_type", info.tslType)
            .put("sequence_number", info.tslSequenceNumber)
            .put("list_issue_date_time", info.listIssueDateTime.toString())
            .put("next_update", info.nextUpdate.toString())
            .put("operator", info.primaryOperatorName())
            .put("signer_subject", verified.signerCertificate.subjectX500Principal.name)
            .put("signature_algorithm", verified.signatureAlgorithmUri)
            .put("sha256", verified.sha256DigestHex)
        return node
    }

    private fun lotlJson(lotl: VerifiedEuLotl): ObjectNode {
        val node = listJson(lotl.lotl)
        val pivots = node.putArray("pivots")
        lotl.pivots.forEach { pivots.addObject().put("location", it.location).put("sequence_number", it.sequenceNumber).put("sha256", it.sha256DigestHex) }
        val pointers = node.putArray("pointers")
        lotl.lotl.document.schemeInformation.pointersToOtherTsl.forEach { pointer ->
            pointers.addObject()
                .put("territory", pointer.schemeTerritory)
                .put("location", pointer.tslLocation)
                .put("mime_type", pointer.mimeType ?: "")
                .put("signing_certificates", pointer.certificatesDer.size)
        }
        return node
    }

    private fun memberStateJson(resolved: ResolvedEuTrustChain): ObjectNode {
        val node = listJson(resolved.memberStateTsl)
        node.put("lotl_sequence_number", resolved.euLotl.lotl.document.schemeInformation.tslSequenceNumber)
        node.put("location", resolved.memberStatePointer.tslLocation)
        val providers = node.putArray("trust_service_providers")
        resolved.memberStateTsl.document.trustServiceProviders.forEach { tsp ->
            val provider = providers.addObject().put("name", tsp.primaryName())
            val tradeNames = provider.putArray("trade_names")
            tsp.tradeNames.forEach { tradeNames.add(it.value) }
            val services = provider.putArray("services")
            tsp.services.forEach { service ->
                services.addObject()
                    .put("name", service.primaryName())
                    .put("type", service.serviceTypeIdentifier)
                    .put("status", service.serviceStatus)
                    .put("history_entries", service.history.size)
                    .put("qualifications", service.extensions.qualifications.size)
                    .put("taken_over", service.extensions.takenOverBy.isNotEmpty())
                    .put("relied_on", !service.hasUnrecognizedCriticalExtension())
            }
        }
        return node
    }
}
