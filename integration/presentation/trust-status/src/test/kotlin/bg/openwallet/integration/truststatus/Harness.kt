package bg.openwallet.integration.truststatus

import bg.openwallet.statusservice.ExactBytes as StatusBytes
import bg.openwallet.infra.keys.FrozenFinalListLayout
import bg.openwallet.statusservice.IndexState
import bg.openwallet.statusservice.InMemoryPublishedObjectStore
import bg.openwallet.statusservice.InMemorySnapshotPersistence
import bg.openwallet.statusservice.PairSnapshotChain
import bg.openwallet.statusservice.PairSnapshotHeartbeatPublisher
import bg.openwallet.statusservice.PairSnapshotHead
import bg.openwallet.statusservice.PairSnapshotPublisher
import bg.openwallet.statusservice.PrivateOperationSeal
import bg.openwallet.statusservice.PidSnapshotConsumer
import bg.openwallet.statusservice.PublishedStatusList
import bg.openwallet.statusservice.R2dbcFinalPublicationReader
import bg.openwallet.statusservice.STATUS_ENTRY_COUNT
import bg.openwallet.statusservice.SnapshotPersistence
import bg.openwallet.statusservice.SnapshotListRow
import bg.openwallet.statusservice.StatusHttpHandler
import bg.openwallet.statusservice.StatusList
import bg.openwallet.statusservice.StatusListPublisher
import bg.openwallet.statusservice.StatusListType
import bg.openwallet.statusservice.StatusRuntimeInputs
import bg.openwallet.statusservice.StatusServiceConfiguration
import bg.openwallet.statusservice.TestAuthority as StatusAuthority
import bg.openwallet.statusservice.TestSigner as StatusSigner
import bg.openwallet.statusservice.UpstreamState
import bg.openwallet.statusservice.UpstreamStatusReader
import bg.openwallet.trustpublication.ChainRecovery
import bg.openwallet.trustpublication.FinalStatusPublicationSource
import bg.openwallet.trustpublication.Jcs as TrustJcs
import bg.openwallet.trustpublication.ProjectionHead
import bg.openwallet.trustpublication.RefusalCode as TrustRefusalCode
import bg.openwallet.trustpublication.TestEnvironment
import bg.openwallet.trustpublication.TrustRefusal
import bg.openwallet.trustpublication.TrustedTimeConsumer
import bg.openwallet.trustpublication.TrustedTimeState
import bg.openwallet.walletprovider.AccountApprovedAttestation
import bg.openwallet.walletprovider.AccountApprovedPublicKey
import bg.openwallet.walletprovider.Encoding as WalletEncoding
import bg.openwallet.walletprovider.HolderAssertion
import bg.openwallet.walletprovider.LifecycleReceiptAuthenticator
import bg.openwallet.walletprovider.LifecycleStore
import bg.openwallet.walletprovider.LifecycleUnit
import bg.openwallet.walletprovider.P256PublicJwk
import bg.openwallet.walletprovider.PoaStatusAssociation
import bg.openwallet.walletprovider.SecureValues
import bg.openwallet.walletprovider.StatusIndexKind
import bg.openwallet.walletprovider.StatusIndexRef
import bg.openwallet.walletprovider.TerminalCrashInjector
import bg.openwallet.walletprovider.TerminalOutboxStager
import bg.openwallet.walletprovider.UnitState
import bg.openwallet.walletprovider.WalletLifecycleService
import bg.openwallet.walletprovider.WebAuthnCredential
import bg.openwallet.walletprovider.InMemoryLifecycleStore
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.lang.reflect.Proxy
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

internal const val PROFILE_ID = "onboarding-synthetic-v1"
internal const val RUN_ID = "AAAAAAAAAAAAAAAAAAAAAA"
internal val RUN_START: Instant = Instant.parse("2026-08-27T12:00:00Z")
internal val PLANNED_TEARDOWN: Instant = Instant.parse("2026-08-29T12:00:00Z")

internal var currentTest = "<none>"
internal val assertionCounts = linkedMapOf<String, Int>()

internal fun checkThat(value: Boolean, message: String) {
    assertionCounts[currentTest] = (assertionCounts[currentTest] ?: 0) + 1
    if (!value) throw AssertionError("[$currentTest] $message")
}

internal inline fun <reified T : Throwable> expectFailure(
    reason: String,
    crossinline predicate: (T) -> Boolean = { true },
    block: () -> Unit,
) {
    val failure = runCatching(block).exceptionOrNull()
    checkThat(failure is T && predicate(failure), "$reason: got ${failure?.javaClass?.simpleName}:${failure?.message}")
}

internal class HarnessClock(@Volatile var now: Instant) : Clock() {
    override fun instant(): Instant = now
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = this
    fun advanceSeconds(seconds: Long) { now = now.plusSeconds(seconds) }
}

internal enum class ConnectionPeer { SVC_TRUST, SVC_STATUS, DEVICE }
internal data class ConnectionLeg(val peer: ConnectionPeer, val route: String)

internal class ConnectionLedger {
    private val count = AtomicInteger()
    private val observed = CopyOnWriteArrayList<ConnectionLeg>()
    private val attemptedRoutes = CopyOnWriteArrayList<String>()

    fun attempt(route: String) { attemptedRoutes += route }
    fun leg(peer: ConnectionPeer, route: String) {
        observed += ConnectionLeg(peer, route)
        count.incrementAndGet()
    }
    fun legs(): Int = count.get()
    fun legs(peer: ConnectionPeer): Int = observed.count { it.peer == peer }
    fun routesAttempted(): List<String> = attemptedRoutes.toList()
    fun snapshot(): Int = count.get()
}

internal data class RouteObservation(val status: Int, val code: String, val body: ByteArray = ByteArray(0))

/**
 * One in-process transport client for the exact SVC-TRUST and SVC-STATUS
 * publication routes used by this driver. Route lookup happens before a leg is
 * opened, so an absent route is an observed 404 without a leaked connection.
 */
internal class ObservedTrustStatusClient(
    private val ledger: ConnectionLedger,
    private val environment: TestEnvironment,
) {
    private var status: StatusPairFixture? = null
    private var finalReader: R2dbcFinalPublicationReader? = null

    fun bindStatus(fixture: StatusPairFixture) { status = fixture }
    fun bindFinalReader(reader: R2dbcFinalPublicationReader) { finalReader = reader }

    fun trustCurrent(): ProjectionHead = request(
        environment.profile.projection.currentPathTemplate.pathFor("run_id" to RUN_ID), ConnectionPeer.SVC_TRUST,
    ) { environment.projections.current() }

    fun trustChainPage(first: Long, target: Long): tools.jackson.databind.node.ObjectNode = request(
        environment.profile.projection.chainPagePathTemplate.pathFor(
            "run_id" to RUN_ID, "first_sequence" to first.toString(), "target_head_sequence" to target.toString(),
        ), ConnectionPeer.SVC_TRUST,
    ) { environment.projections.chainPage(first, target) }

    fun timeCurrent(): ProjectionHead = request(
        environment.profile.trustedTime.currentPathTemplate.pathFor("run_id" to RUN_ID), ConnectionPeer.SVC_TRUST,
    ) { environment.anchors.current() }

    fun refresh(requestBody: ByteArray): ByteArray = request(
        environment.profile.refreshPathTemplate.pathFor("run_id" to RUN_ID), ConnectionPeer.SVC_TRUST,
    ) { environment.refresh.refresh(requestBody).bytes() }

    fun statusCurrent(): RouteObservation {
        val fixture = requireNotNull(status)
        val route = "/pid-pair-snapshot/v1/$RUN_ID/current.jws"
        return request(route, ConnectionPeer.SVC_STATUS) {
            val response = fixture.handler.current(statusRequest(mapOf("run_id" to RUN_ID))).block()
            RouteObservation(response?.statusCode()?.value() ?: 500, "STATUS_CURRENT", fixture.chain.current().compact.bytes())
        }
    }

    fun statusChainPage(first: Long, target: Long): RouteObservation {
        val fixture = requireNotNull(status)
        val route = "/pid-pair-snapshot/v1/$RUN_ID/chain-page/$first/through/$target.json"
        return request(route, ConnectionPeer.SVC_STATUS) {
            val response = fixture.handler.chainPage(statusRequest(mapOf(
                "run_id" to RUN_ID, "first_sequence" to first.toString(), "target_head_sequence" to target.toString(),
            ))).block()
            RouteObservation(response?.statusCode()?.value() ?: 500, "STATUS_CHAIN")
        }
    }

    fun finalStatusObjects(): Map<String, StatusBytes> = request(
        "/final-status/v1/$RUN_ID/objects", ConnectionPeer.SVC_STATUS,
    ) { requireNotNull(finalReader).statusObjects() }

    fun finalPidSnapshot(): StatusBytes = request(
        "/final-status/v1/$RUN_ID/pid-pair-snapshot.jws", ConnectionPeer.SVC_STATUS,
    ) { requireNotNull(finalReader).pidSnapshot() }

    fun issueGet(route: String): RouteObservation {
        ledger.attempt(route)
        val trustCurrent = environment.profile.projection.currentPathTemplate.pathFor("run_id" to RUN_ID)
        val timeCurrent = environment.profile.trustedTime.currentPathTemplate.pathFor("run_id" to RUN_ID)
        val refresh = environment.profile.refreshPathTemplate.pathFor("run_id" to RUN_ID)
        val statusCurrent = "/pid-pair-snapshot/v1/$RUN_ID/current.jws"
        val statusPage = "/pid-pair-snapshot/v1/$RUN_ID/chain-page/0/through/0.json"
        return when (route) {
            trustCurrent -> {
                ledger.leg(ConnectionPeer.SVC_TRUST, route)
                RouteObservation(200, "TRUST_CURRENT", environment.projections.current().compact.bytes())
            }
            timeCurrent -> {
                ledger.leg(ConnectionPeer.SVC_TRUST, route)
                RouteObservation(200, "TIME_CURRENT", environment.anchors.current().compact.bytes())
            }
            refresh -> {
                ledger.leg(ConnectionPeer.SVC_TRUST, route)
                RouteObservation(405, "WRONG_METHOD")
            }
            statusCurrent -> statusCurrent().also { check(it.status == 200) }
            statusPage -> statusChainPage(0, 0).also { check(it.status == 200) }
            else -> RouteObservation(404, "ROUTE_ABSENT")
        }
    }

    private fun <T> request(route: String, peer: ConnectionPeer, action: () -> T): T {
        ledger.attempt(route)
        ledger.leg(peer, route)
        return action()
    }

    private fun String.pathFor(vararg variables: Pair<String, String>): String = variables.fold(this) { path, (name, value) ->
        path.replace("{$name}", value)
    }
}

internal data class StatusPairFixture(
    val signer: StatusSigner,
    val publisher: StatusListPublisher,
    val chain: PairSnapshotChain,
    val handler: StatusHttpHandler,
    val objectStore: InMemoryPublishedObjectStore,
    val mdocList: StatusList,
    val sdList: StatusList,
    val mdocPublished: PublishedStatusList,
    val sdPublished: PublishedStatusList,
    val head: PairSnapshotHead,
    val consumer: PidSnapshotConsumer,
    val mdocRows: List<SnapshotListRow>,
    val sdRows: List<SnapshotListRow>,
)

/** The final status profile's fixed count of valid decoys per list. */
private const val FINAL_VALID_DECOY_COUNT = 3_072

/**
 * The frozen per-index teardown layout of [this] list: assigned indices plus every fixed decoy at its exact value.
 * Status-service decoys are all invalid or suspended; the final profile's valid-decoy class publishes as VALID exactly
 * like an unused allocatable index, so it is drawn from the lowest unused indices and every index is still checked.
 */
internal fun StatusList.frozenFinalLayout(): FrozenFinalListLayout {
    val decoys = decoySnapshot().entries.groupBy({ it.value }, { it.key }).mapValues { it.value.toSet() }
    val indices = 0 until STATUS_ENTRY_COUNT
    return FrozenFinalListLayout(
        assignedIndices = indices.filterTo(HashSet()) { stateAt(it) == IndexState.ASSIGNED },
        decoyValidIndices = indices.asSequence().filter { stateAt(it) == IndexState.UNUSED_ALLOCATABLE }
            .take(FINAL_VALID_DECOY_COUNT).toSet(),
        decoyInvalidIndices = decoys[1].orEmpty(),
        decoySuspendedIndices = decoys[2].orEmpty(),
    )
}

/**
 * A durable final-status source that requires every list's frozen per-index layout, so teardown verification checks
 * each assigned, decoy and unused index exactly instead of falling back to aggregate counts.
 *
 * The prior PID snapshot head stays unsupplied: the shared trust test bootstrap pins a placeholder
 * `STATUS_PID_PAIR_SNAPSHOT` genesis digest, which no real sequence-0 status head can match.
 */
internal fun strictFinalStatusSource(
    lists: List<StatusList>,
    uris: Map<String, String>,
    reader: R2dbcFinalPublicationReader,
): FinalStatusPublicationSource {
    val layouts = lists.associate { uris.getValue(it.id) to it.frozenFinalLayout() }
    return object : FinalStatusPublicationSource {
        override val requirePerIndexLayout = true
        override fun expectedLists(): Map<String, String> = lists.associate { uris.getValue(it.id) to it.type.name }
        override fun fetchList(uri: String, digest: String): ByteArray? =
            reader.statusObjects()[uri]?.bytes()?.takeIf { digest(it) == digest }
        override fun fetchPidSnapshot(digest: String): ByteArray? =
            runCatching { reader.pidSnapshot().bytes() }.getOrNull()?.takeIf { digest(it) == digest }
        override fun expectedListLayout(uri: String): FrozenFinalListLayout? = layouts[uri]
    }
}

internal fun statusPairFixture(
    clock: Clock,
    seal: PrivateOperationSeal = PrivateOperationSeal.inMemoryForTest(),
    runId: String = RUN_ID,
    at: Instant = RUN_START,
    snapshotPersistence: SnapshotPersistence = InMemorySnapshotPersistence(),
): StatusPairFixture {
    val signer = StatusSigner("pid-status-signer")
    val authority = StatusAuthority()
    val publisher = StatusListPublisher(PROFILE_ID, runId, "https://status.bg-open-wallet.test", listOf(signer), authority, seal)
    val store = InMemoryPublishedObjectStore()
    val inputs = StatusRuntimeInputs(
        PROFILE_ID, runId, RUN_START, PLANNED_TEARDOWN, listOf(signer), authority, snapshotPersistence, store,
        PairSnapshotHeartbeatPublisher { _ -> }, UpstreamStatusReader { UpstreamState.VALID }, clock,
    )
    val configuration = StatusServiceConfiguration()
    val chain = configuration.snapshotChain(inputs)
    val handler = configuration.statusHttpHandler(chain, inputs)
    val snapshotPublisher = PairSnapshotPublisher(PROFILE_ID, runId, signer, authority, store, chain, seal)
    val mdoc = StatusList.create("pid-mdoc-a", StatusListType.PID_MDOC, java.security.SecureRandom())
    val sd = StatusList.create("pid-sd-a", StatusListType.PID_SD_JWT_VC, java.security.SecureRandom())
    val mdocPublished = publisher.publish(mdoc, "https://status.bg-open-wallet.test/pid-mdoc/v1/$runId/a", at, 0)
    val sdPublished = publisher.publish(sd, "https://status.bg-open-wallet.test/pid-sd-jwt/v1/$runId/a", at, 0)
    listOf(mdocPublished, sdPublished).forEach { published ->
        check(store.putIfAbsent(digest(published.compact.bytes()), published.compact))
    }
    val head = snapshotPublisher.publish(at, listOf(mdocPublished), listOf(sdPublished), null)
    val mdocRows = listOf(SnapshotListRow(mdocPublished.uri, digest(mdocPublished.compact.bytes())))
    val sdRows = listOf(SnapshotListRow(sdPublished.uri, digest(sdPublished.compact.bytes())))
    val consumer = PidSnapshotConsumer(PROFILE_ID, runId, signer, store, clock)
    check(consumer.stageAndCommit(head, mdocRows, sdRows))
    return StatusPairFixture(signer, publisher, chain, handler, store, mdoc, sd, mdocPublished, sdPublished, head, consumer, mdocRows, sdRows)
}

internal fun statusRequest(pathVariables: Map<String, String>): org.springframework.web.reactive.function.server.ServerRequest =
    Proxy.newProxyInstance(
        org.springframework.web.reactive.function.server.ServerRequest::class.java.classLoader,
        arrayOf(org.springframework.web.reactive.function.server.ServerRequest::class.java),
    ) { _, method, arguments ->
        when (method.name) {
            "pathVariable" -> pathVariables[arguments!![0] as String] ?: throw IllegalArgumentException("missing path variable")
            "pathVariables" -> pathVariables
            "toString" -> "TrustStatusServerRequest$pathVariables"
            else -> throw UnsupportedOperationException(method.name)
        }
    } as org.springframework.web.reactive.function.server.ServerRequest

internal data class TrustSeed(
    val environment: TestEnvironment,
    val client: ObservedTrustStatusClient,
    val ledger: ConnectionLedger,
    val trustHead: ProjectionHead,
    val timeHead: ProjectionHead,
    val consumer: TrustedTimeConsumer,
    val state: TrustedTimeState,
)

internal fun trustedSeed(
    environment: TestEnvironment = TestEnvironment.create(),
    challengeByte: Byte = 7,
    ledger: ConnectionLedger = ConnectionLedger(),
): TrustSeed {
    val client = ObservedTrustStatusClient(ledger, environment)
    val trustCurrent = client.trustCurrent()
    val trustGenesis = digest(trustCurrent.compact.bytes())
    val recovery = ChainRecovery(
        environment.profile, environment.profile.projection, environment.context,
        listOf(environment.currentTrustSigner, environment.successorTrustSigner), trustGenesis, environment.clock,
    )
    val trustPage = TrustJcs.encode(client.trustChainPage(0, trustCurrent.sequence))
    val trustHead = recovery.accept(listOf(trustPage), trustCurrent.sequence, trustGenesis)
    val timeHead = client.timeCurrent()
    val wall = HarnessClock(environment.clock.instant())
    val consumer = TrustedTimeConsumer(
        environment.profile, environment.context, environment.timeSigner.keyVersionId,
        mapOf(environment.timeSigner.keyVersionId to environment.timeSigner.pair.public),
        environment.bootstrap.genesisDigests.getValue(environment.profile.trustedTime.artifactId), wall,
    )
    val challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(environment.profile.challengeOctets) { challengeByte })
    val request = bg.openwallet.trustpublication.JSON.createObjectNode().put("profile_id", PROFILE_ID).put("run_id", RUN_ID)
        .put("client_challenge", challenge)
    val proof = client.refresh(TrustJcs.encode(request))
    val state = consumer.verifyAndSeed(proof, challenge, timeHead, 0, 1_000_000_000, 1_000_000_000, "boot-a")
    return TrustSeed(environment, client, ledger, trustHead, timeHead, consumer, state)
}

internal fun StatusPairFixture.candidate(seed: TrustSeed): TrustStatusCandidate = TrustStatusCandidate(
    PROFILE_ID,
    RUN_ID,
    seed.trustHead,
    seed.timeHead,
    seed.state,
    head,
    listOf(CandidateStatusList(StatusListType.PID_MDOC, mdocPublished.uri, mdocPublished.compact.bytes())),
    listOf(CandidateStatusList(StatusListType.PID_SD_JWT_VC, sdPublished.uri, sdPublished.compact.bytes())),
)

internal object IndependentWireOracle {
    private val json = ObjectMapper()

    fun payload(compact: ByteArray): JsonNode {
        val segments = compact.toString(StandardCharsets.US_ASCII).split('.')
        check(segments.size == 3)
        return json.readTree(Base64.getUrlDecoder().decode(segments[1]))
    }

    fun assertNamespace(compact: ByteArray, sequence: Long, profileId: String = PROFILE_ID, runId: String = RUN_ID) {
        val body = payload(compact)
        checkThat(body["profile_id"].asString() == profileId, "independent oracle profile")
        checkThat(body["run_id"].asString() == runId, "independent oracle run")
        checkThat(body["sequence"].asLong() == sequence, "independent oracle sequence")
    }

    fun assertStatusList(compact: ByteArray, uri: String, epoch: Long) {
        val body = payload(compact)
        checkThat(body["sub"].asString() == uri, "independent status URI")
        checkThat(body["pid_status_epoch"].asLong() == epoch, "independent status epoch")
        checkThat(body["status_list"]["bits"].asInt() == 2, "independent status bit width")
    }
}

internal data class WalletLifecycleFixture(
    val service: WalletLifecycleService,
    val clock: HarnessClock,
    val secret: ByteArray,
    val unit: String,
    val sources: List<StatusIndexRef>,
    val poa: List<StatusIndexRef>,
    val factor: KeyPair,
) {
    private var signCount = 0

    fun assertion(requestId: String): HolderAssertion {
        val source = "127.0.0.1-$requestId"
        val challenge = service.issueChallenge("opaque-account", unit, source)
        val client = bg.openwallet.walletprovider.Json.objectOf(
            "challenge" to bg.openwallet.walletprovider.Json.quote(challenge.challenge),
            "crossOrigin" to "false",
            "origin" to bg.openwallet.walletprovider.Json.quote("https://selfcare.bg-open-wallet.test"),
            "type" to bg.openwallet.walletprovider.Json.quote("webauthn.get"),
        ).toByteArray(StandardCharsets.UTF_8)
        signCount += 1
        val auth = WalletEncoding.sha256("selfcare.bg-open-wallet.test".toByteArray(StandardCharsets.UTF_8)) +
            byteArrayOf(0x05) + ByteBuffer.allocate(4).putInt(signCount).array()
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(factor.private)
            update(auth + WalletEncoding.sha256(client))
            sign()
        }
        return HolderAssertion(
            requestId, unit, "opaque-account", "factor-a", challenge.challengeId, source, client, auth, signature,
        )
    }
}

internal fun walletLifecycleFixture(
    clock: HarnessClock = HarnessClock(RUN_START),
    stager: TerminalOutboxStager = TerminalOutboxStager { it.toList() },
    store: LifecycleStore = InMemoryLifecycleStore(),
): WalletLifecycleFixture {
    val secret = ByteArray(32) { (it + 1).toByte() }
    val factor = ecKeyPair()
    val service = WalletLifecycleService(
        clock, store, LifecycleReceiptAuthenticator(secret), SecureValues(), emptySet(), TerminalCrashInjector {}, stager,
    )
    val unit = "opaque-unit"
    service.registerUnit(
        LifecycleUnit(
            "opaque-account", unit, "opaque-device", UnitState.OPERATIONAL,
            setOf(AccountApprovedPublicKey("old-key", "old-public-jwk")),
            setOf(AccountApprovedAttestation("old-attestation", "old-key")),
            WebAuthnCredential("factor-a", factor.public.toJwk(), 0),
        ),
    )
    val expiry = clock.instant().plusSeconds(172_800)
    val sources = listOf(
        StatusIndexRef(StatusIndexKind.WIA_CLIENT_STATUS, "https://status.bg-open-wallet.test/wia/v1/$RUN_ID/a", 17, expiry),
        StatusIndexRef(StatusIndexKind.KA_KEY_STORAGE_STATUS, "https://status.bg-open-wallet.test/ka/v1/$RUN_ID/a", 18, expiry),
        StatusIndexRef(StatusIndexKind.KA_KEY_STORAGE_STATUS, "https://status.bg-open-wallet.test/ka/v1/$RUN_ID/history", 19, expiry),
    )
    sources.forEach { service.registerStatusSource(unit, it) }
    val poa = (0 until 30).map {
        StatusIndexRef(StatusIndexKind.PROOF_OF_AGE_STATUS, "https://status.bg-open-wallet.test/poa/v1/$RUN_ID/a", 100 + it, expiry)
    }
    service.registerPoaAssociation(unit, PoaStatusAssociation("wp-association", sources[0], sources[1], poa))
    return WalletLifecycleFixture(service, clock, secret, unit, sources, poa, factor)
}

internal fun ECPublicKey.toJwk(): P256PublicJwk = P256PublicJwk(coordinate(w.affineX), coordinate(w.affineY))
internal fun java.security.PublicKey.toJwk(): P256PublicJwk = (this as ECPublicKey).toJwk()

private fun coordinate(value: BigInteger): String {
    val raw = value.toByteArray()
    val fixed = when {
        raw.size == 32 -> raw
        raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
        raw.size < 32 -> ByteArray(32 - raw.size) + raw
        else -> error("invalid P-256 coordinate")
    }
    return Base64.getUrlEncoder().withoutPadding().encodeToString(fixed)
}

internal fun ecKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

internal fun digest(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
    .joinToString("") { "%02x".format(it.toInt() and 0xff) }

internal fun expectTrust(code: TrustRefusalCode, block: () -> Unit) =
    expectFailure<TrustRefusal>(code.name, { it.code == code }, block)
