package bg.openwallet.integration.presentationonline

import bg.openwallet.androidwallet.BooleanDisclosureValue
import bg.openwallet.androidwallet.DisclosureAuthorization
import bg.openwallet.androidwallet.DisclosureValue
import bg.openwallet.androidwallet.LocalDisclosureCache
import bg.openwallet.androidwallet.MinimizedDisclosure
import bg.openwallet.androidwallet.OnlinePresentationClient
import bg.openwallet.androidwallet.TextDisclosureValue
import bg.openwallet.integration.truststatus.AtomicTrustStatusCache
import bg.openwallet.integration.truststatus.TrustStatusCacheSnapshot
import bg.openwallet.integration.truststatus.TrustStatusCandidate
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.Base64
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.zip.Inflater

enum class PresentationPeer { SVC_TRUST_TIME, SVC_STATUS, PID_ISSUER, SVC_VERIFIER, WALLET_PROVIDER, RP_REGISTRY, TELEMETRY }
enum class PresentationPhase { ACQUISITION, PRESENTATION }

data class PresentationLeg(val phase: PresentationPhase, val peer: PresentationPeer, val route: String)
data class PayloadFreeRouteResult(val status: Int, val code: String)

/** Records the phase of every connection opened by the integration driver. */
class PresentationConnectionLedger {
    private val legs = CopyOnWriteArrayList<PresentationLeg>()
    private val attempted = CopyOnWriteArrayList<String>()
    @Volatile private var phase = PresentationPhase.ACQUISITION

    fun <T> connect(peer: PresentationPeer, route: String, action: () -> T): T {
        require(route.isNotBlank()) { "CONNECTION_ROUTE_MISSING" }
        legs += PresentationLeg(phase, peer, route)
        return action()
    }

    fun beginPresentation() {
        require(phase == PresentationPhase.ACQUISITION) { "PRESENTATION_PHASE_ALREADY_STARTED" }
        phase = PresentationPhase.PRESENTATION
    }

    fun phase(): PresentationPhase = phase
    fun attempt(route: String) { attempted += route }
    fun acquisitionLegs(): List<PresentationLeg> = legs.filter { it.phase == PresentationPhase.ACQUISITION }
    fun presentationLegs(): List<PresentationLeg> = legs.filter { it.phase == PresentationPhase.PRESENTATION }
    fun attempts(): List<String> = attempted.toList()
}

class AbsentPresentationRoutes(private val ledger: PresentationConnectionLedger) {
    fun get(route: String): PayloadFreeRouteResult {
        ledger.attempt(route)
        return PayloadFreeRouteResult(404, "ROUTE_ABSENT")
    }
}

data class RegisteredPresentationPolicy(
    val profileId: String,
    val runId: String,
    val intendedUse: String,
    val policyVersion: String,
    val policyDigest: String,
)

data class CachedCredentialReference(val listUri: String, val statusIndex: Int)

/**
 * Integration-owned composition gate around the fixed wallet core. A failed
 * refresh never disables an already-committed, still-unexpired prior complete
 * snapshot; only an unpopulated or expired cache is refused, and no disclosure
 * callback is entered before every gate passes.
 */
class OnlinePresentationAuthorizationOrchestrator(
    private val policy: RegisteredPresentationPolicy,
    val connections: PresentationConnectionLedger = PresentationConnectionLedger(),
) {
    private val cacheAuthorizable = Collections.synchronizedMap(IdentityHashMap<AtomicTrustStatusCache, Boolean>())

    fun <T> acquire(peer: PresentationPeer, route: String, action: () -> T): T = connections.connect(peer, route, action)

    fun commitTrustStatus(
        cache: AtomicTrustStatusCache,
        candidate: TrustStatusCandidate,
    ): TrustStatusCacheSnapshot = try {
        cache.commit(candidate).also { cacheAuthorizable[cache] = true }
    } catch (failure: RuntimeException) {
        if (cache.current() == null) {
            cacheAuthorizable[cache] = false
        }
        throw failure
    }

    fun beginPresentation() = connections.beginPresentation()

    fun authorizeAndroid(
        wallet: OnlinePresentationClient,
        disclosureCache: LocalDisclosureCache,
        requestedAttributes: Set<String>,
        allowlistedAttributes: Set<String>,
        authorization: DisclosureAuthorization,
        trustStatusCache: AtomicTrustStatusCache,
        credentialReference: CachedCredentialReference,
        review: PreDisclosureReview,
        intendedUse: String,
        policyVersion: String,
        trustedNow: Instant,
        disclosureCount: Int,
    ): MinimizedDisclosure = authorize(
        trustStatusCache, credentialReference, review, intendedUse, policyVersion, trustedNow, disclosureCount,
    ) {
        wallet.authorize(
            disclosureCache,
            requestedAttributes,
            allowlistedAttributes,
            authorization,
            trustedNow.epochSecond,
        )
    }

    fun <T> authorizePayloadFreeIos(
        trustStatusCache: AtomicTrustStatusCache,
        credentialReference: CachedCredentialReference,
        review: PreDisclosureReview,
        intendedUse: String,
        policyVersion: String,
        trustedNow: Instant,
        disclosureCount: Int,
        acceptValidatedResult: () -> T,
    ): T = authorize(
        trustStatusCache, credentialReference, review, intendedUse, policyVersion, trustedNow, disclosureCount,
        acceptValidatedResult,
    )

    private fun <T> authorize(
        trustStatusCache: AtomicTrustStatusCache,
        credentialReference: CachedCredentialReference,
        review: PreDisclosureReview,
        intendedUse: String,
        policyVersion: String,
        trustedNow: Instant,
        disclosureCount: Int,
        disclose: () -> T,
    ): T {
        require(connections.phase() == PresentationPhase.PRESENTATION) { "PRESENTATION_PHASE_NOT_STARTED" }
        require(connections.presentationLegs().isEmpty()) { "PRESENTATION_CONNECTION_DETECTED" }
        val snapshot = requireCache(trustStatusCache, trustedNow)
        requireCredentialValid(snapshot, credentialReference)
        require(intendedUse == policy.intendedUse) { "PURPOSE_MISMATCH" }
        require(policyVersion == policy.policyVersion) { "POLICY_VERSION_MISMATCH" }
        review.requireComplete()
        review.requireAcknowledgedBeforeDisclosure(disclosureCount, policy.policyDigest)
        return disclose()
    }

    private fun requireCache(cache: AtomicTrustStatusCache, trustedNow: Instant): TrustStatusCacheSnapshot {
        val snapshot = cache.current()
        if (snapshot == null) {
            throw IllegalArgumentException(
                when {
                    cache.hasExpiredSnapshot() -> "TRUST_STATUS_CACHE_STALE"
                    cacheAuthorizable[cache] == false -> "TRUST_STATUS_CACHE_NOT_AUTHORIZABLE"
                    else -> "TRUST_STATUS_CACHE_UNAVAILABLE"
                },
            )
        }
        require(cacheAuthorizable[cache] == true) { "TRUST_STATUS_CACHE_NOT_AUTHORIZABLE" }
        require(snapshot.profileId == policy.profileId && snapshot.runId == policy.runId) { "TRUST_STATUS_CACHE_NAMESPACE_MISMATCH" }
        val compactValues = buildList {
            add(snapshot.trustCompact())
            add(snapshot.trustedTimeCompact())
            add(snapshot.pidSnapshotCompact())
            addAll(snapshot.pidMdocLists().values)
            addAll(snapshot.pidSdJwtVcLists().values)
        }
        require(compactValues.isNotEmpty() && compactValues.all { expiry(it).isAfter(trustedNow) }) {
            "TRUST_STATUS_CACHE_STALE"
        }
        return snapshot
    }

    private fun requireCredentialValid(snapshot: TrustStatusCacheSnapshot, reference: CachedCredentialReference) {
        require(reference.statusIndex in 0 until STATUS_ENTRY_COUNT) { "CACHED_CREDENTIAL_STATUS_REFERENCE_INVALID" }
        val compact = snapshot.pidMdocLists()[reference.listUri] ?: snapshot.pidSdJwtVcLists()[reference.listUri]
        requireNotNull(compact) { "CACHED_CREDENTIAL_STATUS_LIST_MISSING" }
        val body = payload(compact)
        require(body["sub"]?.asString() == reference.listUri) { "CACHED_CREDENTIAL_STATUS_LIST_MISMATCH" }
        val status = body["status_list"]?.takeIf(JsonNode::isObject)
            ?: throw IllegalArgumentException("CACHED_CREDENTIAL_STATUS_INVALID_WIRE")
        val bits = status["bits"]?.takeIf(JsonNode::isIntegralNumber)?.asInt()
            ?: throw IllegalArgumentException("CACHED_CREDENTIAL_STATUS_INVALID_WIRE")
        require(bits == PID_STATUS_BITS) { "CACHED_CREDENTIAL_STATUS_INVALID_WIRE" }
        val encoded = status["lst"]?.takeIf(JsonNode::isString)?.asString()
            ?: throw IllegalArgumentException("CACHED_CREDENTIAL_STATUS_INVALID_WIRE")
        val values = inflateStatus(encoded, bits)
        when (values[reference.statusIndex]) {
            STATUS_VALID -> Unit
            STATUS_REVOKED -> throw IllegalArgumentException("CACHED_CREDENTIAL_REVOKED")
            STATUS_SUSPENDED -> throw IllegalArgumentException("CACHED_CREDENTIAL_SUSPENDED")
            else -> throw IllegalArgumentException("CACHED_CREDENTIAL_STATUS_INVALID_WIRE")
        }
    }

    private fun payload(compact: ByteArray): JsonNode {
        val parts = compact.toString(StandardCharsets.US_ASCII).split('.')
        require(parts.size == 3) { "TRUST_STATUS_CACHE_INVALID_WIRE" }
        val decoded = runCatching { Base64.getUrlDecoder().decode(parts[1]) }
            .getOrElse { throw IllegalArgumentException("TRUST_STATUS_CACHE_INVALID_WIRE") }
        return runCatching { JSON.readTree(decoded) }
            .getOrElse { throw IllegalArgumentException("TRUST_STATUS_CACHE_INVALID_WIRE") }
    }

    private fun expiry(compact: ByteArray): Instant = payload(compact).expiry()

    private fun inflateStatus(encoded: String, bits: Int): IntArray {
        val compressed = runCatching { Base64.getUrlDecoder().decode(encoded) }
            .getOrElse { throw IllegalArgumentException("CACHED_CREDENTIAL_STATUS_INVALID_WIRE") }
        val expected = STATUS_ENTRY_COUNT * bits / Byte.SIZE_BITS
        val inflater = Inflater(false)
        return try {
            inflater.setInput(compressed)
            val packed = ByteArray(expected)
            var offset = 0
            while (!inflater.finished() && offset < packed.size) {
                val read = inflater.inflate(packed, offset, packed.size - offset)
                if (read == 0 && (inflater.needsInput() || inflater.needsDictionary())) break
                offset += read
            }
            require(inflater.finished() && !inflater.needsDictionary() && inflater.remaining == 0 && offset == expected) {
                "CACHED_CREDENTIAL_STATUS_INVALID_WIRE"
            }
            IntArray(STATUS_ENTRY_COUNT) { index ->
                val bit = index * bits
                (packed[bit / Byte.SIZE_BITS].toInt().ushr(bit % Byte.SIZE_BITS)) and ((1 shl bits) - 1)
            }
        } catch (failure: IllegalArgumentException) {
            throw failure
        } catch (failure: Exception) {
            throw IllegalArgumentException("CACHED_CREDENTIAL_STATUS_INVALID_WIRE", failure)
        } finally {
            inflater.end()
        }
    }

    private fun JsonNode.expiry(): Instant {
        val value = this["exp"] ?: this["expires_at"] ?: throw IllegalArgumentException("TRUST_STATUS_CACHE_INVALID_WIRE")
        return runCatching {
            if (value.isIntegralNumber) Instant.ofEpochSecond(value.asLong()) else Instant.parse(value.asString())
        }.getOrElse { throw IllegalArgumentException("TRUST_STATUS_CACHE_INVALID_WIRE") }
    }

    private companion object {
        val JSON = ObjectMapper()
        const val STATUS_ENTRY_COUNT = 16_384
        const val PID_STATUS_BITS = 2
        const val STATUS_VALID = 0
        const val STATUS_REVOKED = 1
        const val STATUS_SUSPENDED = 2
    }
}

/** Exact plaintext is derived only from the real minimizer output. */
object DisclosedOutputWire {
    fun encode(disclosure: MinimizedDisclosure): ByteArray = disclosure.attributes.entries
        .sortedBy { it.key }
        .joinToString(";") { (name, value) -> "$name=${value.wireValue()}" }
        .toByteArray(StandardCharsets.US_ASCII)

    private fun DisclosureValue.wireValue(): String = when (this) {
        is TextDisclosureValue -> value
        is BooleanDisclosureValue -> value.toString()
    }
}
