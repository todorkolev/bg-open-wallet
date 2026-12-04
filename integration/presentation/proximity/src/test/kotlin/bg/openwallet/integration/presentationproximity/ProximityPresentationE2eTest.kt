package bg.openwallet.integration.presentationproximity

import bg.openwallet.androidwallet.BooleanDisclosureValue
import bg.openwallet.androidwallet.DisclosureAuthorization
import bg.openwallet.androidwallet.LocalDisclosureCache
import bg.openwallet.androidwallet.PoolEntryState
import bg.openwallet.androidwallet.ProofOfAgeGenerationStore
import bg.openwallet.androidwallet.ProximityPresentationClient
import bg.openwallet.androidwallet.ProximityPresentationRequest
import bg.openwallet.androidwallet.ProximityResponseSnapshot
import bg.openwallet.androidwallet.ProximityTransport
import bg.openwallet.androidwallet.TextDisclosureValue
import bg.openwallet.integration.truststatus.AtomicTrustStatusCache
import bg.openwallet.integration.truststatus.CacheRejectionReason
import bg.openwallet.integration.truststatus.candidate
import bg.openwallet.statusservice.EmbeddedPostgres
import bg.openwallet.verifier.PresentationIntent
import bg.openwallet.verifier.RefusalCode
import bg.openwallet.verifier.StartResult
import bg.openwallet.verifier.VerifierRefusal
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger

private val TESTS: LinkedHashMap<String, (EmbeddedPostgres) -> Unit> = linkedMapOf(
    "qr-ble-four-keys-readerauth-ac1" to { qrBleFourKeysReaderAuthAc1() },
    "minimal-device-signature-poa-ac2" to { minimalDeviceSignaturePoaAc2() },
    "zero-network-termination-guards-ac3" to { zeroNetworkTerminationGuardsAc3() },
    "negative-and-no-route-ac4" to { negativeAndNoRouteAc4() },
    "obligation-map-completeness" to { obligationMapCompleteness() },
    "refusal-reason-completeness" to { refusalReasonCompleteness() },
)

private data class PreparedProximityFlow(
    val orchestrator: ProximityPresentationAuthorizationOrchestrator,
    val trust: FreshTrustStatus,
    val verifier: VerifierHarness,
    val start: StartResult.Proximity,
    val fixture: ProximityReaderFixture,
    val wallet: ProximityPresentationClient,
    val disclosureCache: LocalDisclosureCache,
    val pool: ProofOfAgeGenerationStore,
) {
    fun respond(
        request: ProximityPresentationRequest = fixture.request,
        deviceKey: bg.openwallet.androidwallet.DeviceAuthenticationKey = fixture.deviceKey,
        review: PreDisclosureReview = preDisclosureReview().also { it.acknowledge(0) },
        credentialReference: CachedCredentialReference = trust.validCredential,
        intendedUse: String = Canon.PURPOSE,
        policyVersion: String = Canon.POLICY_VERSION,
        trustedNow: Instant = verifier.clock.instant(),
        authorization: DisclosureAuthorization = disclosureAuthorization(verifier.clock.instant().epochSecond),
        selectedPool: ProofOfAgeGenerationStore = pool,
        selectedCache: LocalDisclosureCache = disclosureCache,
        callback: (() -> Unit)? = null,
    ): ProximityResponseSnapshot = orchestrator.authorizeAndroid(
        trust.cache, credentialReference, review, intendedUse, policyVersion, trustedNow, 0,
    ) {
        callback?.invoke()
        wallet.respond(request, selectedCache, authorization, selectedPool, 0, trustedNow.epochSecond, deviceKey)
    }
}

private fun presentationOrchestrator() = ProximityPresentationAuthorizationOrchestrator(
    RegisteredPresentationPolicy(Canon.PROFILE_ID, Canon.RUN_ID, Canon.PURPOSE, Canon.POLICY_VERSION, Canon.POLICY_DIGEST),
)

private fun preparedProximityFlow(
    orchestrator: ProximityPresentationAuthorizationOrchestrator = presentationOrchestrator(),
    trust: FreshTrustStatus = freshTrustStatus(orchestrator),
    cacheValues: Map<String, bg.openwallet.androidwallet.DisclosureValue> = mapOf(
        Canon.AGE_ATTRIBUTE to BooleanDisclosureValue(true),
    ),
): PreparedProximityFlow {
    val verifier = verifierHarness()
    val start = orchestrator.acquire(PresentationPeer.SVC_VERIFIER, "verifier/proximity/start") {
        verifier.facade.start(PresentationIntent(Canon.ROUTE, Canon.ATTRIBUTES)) as StartResult.Proximity
    }
    val fixture = proximityReaderFixture()
    orchestrator.acquire(PresentationPeer.RP_ACCESS_CA, "rp-access-ca/bound-compose+wallet-accepted-reader-chain") {
        checkThat(fixture.readerRoot.subjectX500Principal.name == "CN=rp-access-ca-v1", "accepted reader root is RP access domain")
    }
    val receipt = orchestrator.acquire(PresentationPeer.PID_ISSUER, "pid/atomic-pair-activation-receipt") {
        realPidActivationReceipt(verifier.clock.instant())
    }
    val cache = LocalDisclosureCache(receipt, Canon.POLICY_DIGEST, cacheValues)
    orchestrator.beginPresentation()
    return PreparedProximityFlow(
        orchestrator, trust, verifier, start, fixture, ProximityPresentationClient(), cache, poaPool(),
    )
}

fun main() {
    val filter = System.getenv("BGOW_PROXIMITY_PRESENTATION_TEST_FILTER").orEmpty()
    val selected = if (filter.isBlank()) TESTS else TESTS.filterKeys { it == filter }
    check(selected.isNotEmpty()) { "unknown BGOW_PROXIMITY_PRESENTATION_TEST_FILTER=$filter" }
    val scratch = Path.of(requireNotNull(System.getProperty("bgow.proximity-presentation.postgres-scratch")))
    EmbeddedPostgres.withStarted(scratch) { postgres ->
        postgres.migrate()
        selected.forEach { (name, test) ->
            currentTest = name
            test(postgres)
            checkThat(assertionCounts.getValue(name) > 0, "test has no assertions")
        }
    }
    println("PASS PROXIMITY_PRESENTATION_E2E tests=${selected.size}")
    println("PROOF suite real_beans=APP-AND+SVC-VERIFIER+SVC-PID+SVC-STATUS+SVC-TRUST+SVC-TIME+SVC-WP+OPS-KEYS+ADP-RP-ACCESS-CA ios_seam=payload-free-typed-adapter independent_cose_oracle=true")
}

private fun qrBleFourKeysReaderAuthAc1() {
    val repository = Path.of("").toAbsolutePath().normalize()
    val composition = ProximityPresentationComposition.load(
        repository.resolve("integration/presentation/proximity/proximity-presentation-composition-v1.jcs.json"),
    )
    composition.verifyRepositoryBindings(repository)
    checkThat(
        composition.components.map(ComponentBinding::componentId) == listOf(
            "SVC-WP", "SVC-PID", "SVC-STATUS", "SVC-TRUST", "SVC-VERIFIER", "APP-AND", "ADP-RP-ACCESS-CA",
        ),
        "digest-bound exact component set including RP access CA",
    )
    checkThat(composition.networkSockets == 0, "composition declares zero presentation sockets")

    val flow = preparedProximityFlow()
    checkThat(
        flow.start == StartResult.Proximity(Canon.DOCUMENT_TYPE, Canon.AGE_ATTRIBUTE, false),
        "real verifier thin proximity route returns exact static request",
    )
    IndependentProximityOracle.assertSessionAndReaderAuth(flow.fixture)
    val response = flow.respond()
    IndependentProximityOracle.assertResponse(flow.fixture, response)
    checkThat(poolEntryState(flow.pool, 0) == PoolEntryState.CONSUMED, "PoA ordinal is CONSUMED when respond returns")

    val iosFlow = preparedProximityFlow()
    val iosReview = preDisclosureReview().also { it.acknowledge(0) }
    val ios = iosFlow.orchestrator.authorizePayloadFreeIos(
        iosFlow.trust.cache, iosFlow.trust.validCredential, iosReview, Canon.PURPOSE, Canon.POLICY_VERSION,
        iosFlow.verifier.clock.instant(), 0,
    ) { IosProximityPresentationAdapter.accept(validIosResult()) }
    checkThat(ios.rpId == Canon.RP_ID && ios.attributes == Canon.ATTRIBUTES, "Android and payload-free iOS seam share RP and element bindings")
    checkThat(
        IosProximityPresentationResult::class.java.declaredFields.none {
            it.type == ByteArray::class.java || "payload" in it.name.lowercase() || "credential" in it.name.lowercase()
        },
        "iOS seam contains no credential or response payload field",
    )

    val corrupt = preparedProximityFlow()
    val corruptCose = corrupt.fixture.request.detachedReaderAuthCoseSign1.copyOf().also {
        it[it.lastIndex] = (it.last().toInt() xor 1).toByte()
    }
    expectFailure<IllegalArgumentException>("READER_AUTH_SIGNATURE_INVALID", { "signature is invalid" in (it.message ?: "") }) {
        corrupt.respond(request = corrupt.fixture.request.copy(detachedReaderAuthCoseSign1 = corruptCose))
    }
    println("PASS AC1_QR_BLE_SUITE1_FOUR_KEYS_RP_READERAUTH_BOTH_CLIENTS")
    println("PROOF AC#1 attack=corrupt-ReaderAuth red=READER_AUTH_SIGNATURE_INVALID transport=synthetic-QR_BLE_GATT-no-radio engagement=wallet-owned handover=CBOR-null cipher_suite=1 kdf=ECDH-P256+HKDF-SHA256 aead=AES-256-GCM sk_device_and_reader=true four_distinct_p256=true reader_root=rp-access-ca-v1 android=real-core ios=payload-free-typed")
}

private fun minimalDeviceSignaturePoaAc2() {
    val flow = preparedProximityFlow()
    checkThat(poolEntryState(flow.pool, 0) == PoolEntryState.AVAILABLE, "PoA starts AVAILABLE")
    var stateAtCallback = PoolEntryState.AVAILABLE
    val response = flow.respond(callback = { stateAtCallback = poolEntryState(flow.pool, 0) })
    checkThat(stateAtCallback == PoolEntryState.AVAILABLE, "respond callback enters before PoA reservation")
    checkThat(poolEntryState(flow.pool, 0) == PoolEntryState.CONSUMED, "PoA transitions through core to CONSUMED before snapshot")
    IndependentProximityOracle.assertResponse(flow.fixture, response)
    expectFailure<IllegalArgumentException>("POA_RERESERVE_REJECTED", { "not available" in (it.message ?: "") }) {
        flow.pool.reserve(0)
    }

    val extra = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("EXTRA_ELEMENT_REJECTED", { "not minimal" in (it.message ?: "") }) {
        extra.respond(request = extra.fixture.request.copy(requestedAttributes = setOf(Canon.AGE_ATTRIBUTE, "birth_date")))
    }
    val rawAge = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("RAW_AGE_REJECTED", { "not minimal" in (it.message ?: "") }) {
        rawAge.respond(request = rawAge.fixture.request.copy(requestedAttributes = setOf("age")))
    }
    val retained = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("INTENT_TO_RETAIN_REJECTED", { "retention intent" in (it.message ?: "") }) {
        retained.respond(request = retained.fixture.request.copy(intentToRetain = true))
    }
    val wrongKey = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("WRONG_DEVICE_KEY_REJECTED", { "signer is not" in (it.message ?: "") }) {
        wrongKey.respond(deviceKey = bg.openwallet.androidwallet.DeviceAuthenticationKey.generate())
    }
    val nonBoolean = preparedProximityFlow(cacheValues = mapOf(Canon.AGE_ATTRIBUTE to TextDisclosureValue("true")))
    expectFailure<IllegalArgumentException>("NON_BOOLEAN_AGE_REJECTED", { "must be Boolean" in (it.message ?: "") }) {
        nonBoolean.respond()
    }
    val falseAge = preparedProximityFlow(cacheValues = mapOf(Canon.AGE_ATTRIBUTE to BooleanDisclosureValue(false)))
    expectFailure<IllegalArgumentException>("FALSE_AGE_REJECTED", { "false cannot" in (it.message ?: "") }) {
        falseAge.respond()
    }
    val wrongStatus = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("WRONG_STATUS_REJECTED", { "termination status" in (it.message ?: "") }) {
        wrongStatus.respond(request = wrongStatus.fixture.request.copy(requestedFinalSessionStatus = 10))
    }
    checkThat(
        ProximityPresentationRequest::class.java.declaredFields.none { "mac" in it.name.lowercase() } &&
            ProximityPresentationClient::class.java.declaredMethods.none { "mac" in it.name.lowercase() },
        "DeviceMAC path is absent by construction",
    )
    attackedReasons += "DEVICE_MAC_NO_PATH"
    println("PASS AC2_MINIMAL_TRUE_DEVICE_SIGNATURE_STATUS_POA_CONSUMED")
    println("PROOF AC#2 attack=rerereserve,extra,raw-age,retain,wrong-device-key,non-boolean,false,status,DeviceMAC red=POA_RERESERVE_REJECTED+EXTRA_ELEMENT_REJECTED+RAW_AGE_REJECTED+INTENT_TO_RETAIN_REJECTED+WRONG_DEVICE_KEY_REJECTED+NON_BOOLEAN_AGE_REJECTED+FALSE_AGE_REJECTED+WRONG_STATUS_REJECTED+DEVICE_MAC_NO_PATH disclosed=age_over_18:true retain=false device_signature=ES256 outer=20 inner=0 poa=AVAILABLE_TO_CONSUMED_BEFORE_RETURN")
}

private fun zeroNetworkTerminationGuardsAc3() {
    val honest = preparedProximityFlow()
    val honestObserved = ProximityPresentationSocketObserver.observe { honest.respond() }
    checkThat(honestObserved.newSocketInodes.isEmpty(), "honest presentation opened zero real sockets")
    expectFailure<IllegalArgumentException>("SECOND_RESPONSE_REJECTED", { "only one round trip" in (it.message ?: "") }) {
        honest.respond(authorization = disclosureAuthorization(honest.verifier.clock.instant().epochSecond), selectedPool = poaPool())
    }

    val timeout = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("TIMEOUT_REJECTED", { "exceeded 30 seconds" in (it.message ?: "") }) {
        timeout.respond(request = timeout.fixture.request.copy(roundTripMillis = 30_001))
    }
    val earlyRelease = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("EARLY_RELEASE_REJECTED", { "outside 5000..5100" in (it.message ?: "") }) {
        earlyRelease.respond(request = earlyRelease.fixture.request.copy(releaseMillis = 4_999))
    }
    val lateRelease = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("LATE_RELEASE_REJECTED", { "outside 5000..5100" in (it.message ?: "") }) {
        lateRelease.respond(request = lateRelease.fixture.request.copy(releaseMillis = 5_101))
    }
    val malformed = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("MALFORMED_TRANSPORT_REJECTED", { "downgrade" in (it.message ?: "") }) {
        malformed.respond(request = malformed.fixture.request.copy(transport = ProximityTransport.NFC))
    }
    val reverse = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("REVERSE_RETRIEVAL_REJECTED", { "downgrade" in (it.message ?: "") }) {
        reverse.respond(request = reverse.fixture.request.copy(transport = ProximityTransport.REVERSE_RETRIEVAL))
    }
    val cancelledPool = poaPool()
    cancelledPool.reserve(0)
    checkThat(poolEntryState(cancelledPool, 0) == PoolEntryState.RESERVED, "cancellation fixture reaches RESERVED")
    cancelledPool.cancelBeforeConsuming(0)
    checkThat(poolEntryState(cancelledPool, 0) == PoolEntryState.AVAILABLE, "cancellation before consuming returns AVAILABLE")

    val cacheGuard = presentationOrchestrator()
    val realTrust = freshTrustStatus(cacheGuard)
    val retainedFlow = preparedProximityFlow(cacheGuard, realTrust)
    val badCandidate = realTrust.status.candidate(realTrust.seed).copy(pidMdocLists = emptyList())
    expectCache(CacheRejectionReason.PARTIAL) { cacheGuard.commitTrustStatus(realTrust.cache, badCandidate) }
    // Failed refresh must preserve authorization using the still-valid prior complete snapshot!
    val retainedCallback = AtomicInteger()
    retainedFlow.respond(callback = { retainedCallback.incrementAndGet() })
    checkThat(retainedCallback.get() == 1, "rejected refresh preserves still-valid prior proximity cache")

    // Unpopulated cache whose commit was rejected remains unauthorizable and blocks before respond callback.
    val unpopulatedGuard = presentationOrchestrator()
    val unpopulatedCache = AtomicTrustStatusCache(Canon.PROFILE_ID, Canon.RUN_ID, realTrust.clock)
    val blockedFlow = preparedProximityFlow(unpopulatedGuard, realTrust.copy(cache = unpopulatedCache))
    expectCache(CacheRejectionReason.PARTIAL) { unpopulatedGuard.commitTrustStatus(unpopulatedCache, badCandidate) }
    val cacheCallback = AtomicInteger()
    expectFailure<IllegalArgumentException>("TRUST_STATUS_CACHE_NOT_AUTHORIZABLE", { "NOT_AUTHORIZABLE" in (it.message ?: "") }) {
        blockedFlow.respond(callback = { cacheCallback.incrementAndGet() })
    }
    checkThat(cacheCallback.get() == 0, "cache guard blocks before real respond callback")

    val reviewGuard = preparedProximityFlow()
    val reviewCallback = AtomicInteger()
    expectFailure<IllegalArgumentException>("PRE_DISCLOSURE_REVIEW_NOT_ACKNOWLEDGED", { "NOT_ACKNOWLEDGED" in (it.message ?: "") }) {
        reviewGuard.respond(review = preDisclosureReview(), callback = { reviewCallback.incrementAndGet() })
    }
    checkThat(reviewCallback.get() == 0, "review guard blocks before real respond callback")

    val absent = AbsentPresentationRoutes(honest.orchestrator.connections)
    val absentResults = Canon.FORBIDDEN_PRESENTATION_ROUTES.map(absent::get)
    checkThat(absentResults.all { it.status == 404 && it.code == "ROUTE_ABSENT" }, "all presentation callback routes are absent")
    checkThat(honest.orchestrator.connections.presentationLegs().isEmpty(), "driver records no presentation acquisition leg")

    val injected = preparedProximityFlow()
    var socket: DatagramSocket? = null
    var localPort = -1
    var injectedInodes = emptySet<Long>()
    val detected = try {
        expectFailure<PresentationSocketDetected>("PRESENTATION_SOCKET_DETECTED", { "PRESENTATION_SOCKET_DETECTED" in (it.message ?: "") }) {
            ProximityPresentationSocketObserver.observe {
                val response = injected.respond()
                IndependentProximityOracle.assertResponse(injected.fixture, response)
                val before = RealSocketInodes.snapshot()
                socket = DatagramSocket()
                val probe = "BGOW-PROXIMITY-AC3-REAL-UDP-PROBE".toByteArray(StandardCharsets.US_ASCII)
                requireNotNull(socket).send(DatagramPacket(probe, probe.size, InetAddress.getLoopbackAddress(), 40_019))
                localPort = requireNotNull(socket).localPort
                injectedInodes = RealSocketInodes.snapshot() - before
                checkThat(injectedInodes.isNotEmpty(), "injected UDP send owns a real socket inode")
            }
        }
    } finally {
        socket?.close()
    }
    checkThat(localPort > 0 && detected.newSocketInodes.containsAll(injectedInodes), "real socket observer catches injected inode")
    println("PASS AC3_ZERO_NETWORK_DETERMINISTIC_TERMINATION_GUARDS")
    println("PROOF AC3_ATTACKED_REAL_SOCKET result=PRESENTATION_SOCKET_DETECTED protocol=UDP local_port=$localPort observed_new_socket_inodes=${detected.newSocketInodes.size}")
    println("PROOF AC#3 attack=second-response,timeout,release-bounds,malformed,reverse,cancel,cache-gate,review-gate,callback-routes,injected-real-UDP red=SECOND_RESPONSE_REJECTED+TIMEOUT_REJECTED+EARLY_RELEASE_REJECTED+LATE_RELEASE_REJECTED+MALFORMED_TRANSPORT_REJECTED+REVERSE_RETRIEVAL_REJECTED+PARTIAL+TRUST_STATUS_CACHE_NOT_AUTHORIZABLE+PRE_DISCLOSURE_REVIEW_NOT_ACKNOWLEDGED+5xROUTE_ABSENT+PRESENTATION_SOCKET_DETECTED honest_real_socket_inodes=${honestObserved.newSocketInodes.size}")
}

private fun negativeAndNoRouteAc4() {
    val missingReaderAuth = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("MISSING_READER_AUTH_REJECTED", { "absent" in (it.message ?: "") }) {
        missingReaderAuth.respond(request = missingReaderAuth.fixture.request.copy(detachedReaderAuthCoseSign1 = byteArrayOf()))
    }
    val wrongRp = preparedProximityFlow()
    val other = proximityReaderFixture()
    expectFailure<IllegalArgumentException>("WRONG_RP_READER_AUTH_REJECTED", { "does not chain" in (it.message ?: "") }) {
        wrongRp.respond(request = wrongRp.fixture.request.copy(acceptedRpAccessRoot = other.readerRoot))
    }
    val wrongTranscript = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("READER_AUTH_TRANSCRIPT_REJECTED", { "signature is invalid" in (it.message ?: "") }) {
        wrongTranscript.respond(request = wrongTranscript.fixture.request.copy(readerAuthenticationBytes = wrongTranscript.fixture.transcript + 1))
    }
    val replay = preparedProximityFlow()
    val authorization = disclosureAuthorization(replay.verifier.clock.instant().epochSecond)
    replay.respond(authorization = authorization)
    val replayCore = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("AUTHORIZATION_REPLAY", { "already used" in (it.message ?: "") }) {
        replayCore.respond(authorization = authorization)
    }

    val verifier = verifierHarness()
    Canon.NO_ROUTE_IDS.forEach { route ->
        expectFailure<VerifierRefusal>("UNSUPPORTED_ROUTE", { it.code == RefusalCode.UNSUPPORTED_ROUTE }) {
            verifier.facade.start(PresentationIntent(route, Canon.ATTRIBUTES))
        }
    }
    expectFailure<VerifierRefusal>("CLAIM_NOT_ALLOWED", { it.code == RefusalCode.CLAIM_NOT_ALLOWED }) {
        verifier.facade.start(PresentationIntent(Canon.ROUTE, Canon.ATTRIBUTES + "birth_date"))
    }
    expectFailure<VerifierRefusal>("POLICY_MISMATCH", { it.code == RefusalCode.POLICY_MISMATCH }) {
        verifier.facade.start(PresentationIntent(Canon.ROUTE, emptySet()))
    }

    val wrongPurpose = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("PURPOSE_MISMATCH", { "PURPOSE_MISMATCH" in (it.message ?: "") }) {
        wrongPurpose.respond(intendedUse = "SYNTHETIC_EGOV_ACCOUNT_LOGIN")
    }
    val wrongPolicy = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("POLICY_VERSION_MISMATCH", { "POLICY_VERSION_MISMATCH" in (it.message ?: "") }) {
        wrongPolicy.respond(policyVersion = "rp-syn-egov-login-policy-v1")
    }
    val revoked = preparedProximityFlow()
    expectFailure<IllegalArgumentException>("CACHED_CREDENTIAL_REVOKED", { "CACHED_CREDENTIAL_REVOKED" in (it.message ?: "") }) {
        revoked.respond(credentialReference = revoked.trust.revokedCredential)
    }
    val stale = preparedProximityFlow()
    stale.trust.clock.advanceSeconds(Canon.LOW_MAX_AGE_SECONDS)
    expectFailure<IllegalArgumentException>("TRUST_STATUS_CACHE_STALE", { "TRUST_STATUS_CACHE_STALE" in (it.message ?: "") }) {
        stale.respond(trustedNow = stale.trust.clock.instant())
    }

    val ios = validIosResult()
    listOf(
        ios.copy(isValidated = false) to "IOS_PRESENTATION_NOT_VALIDATED",
        ios.copy(readerAuthValidated = false) to "IOS_READER_AUTH_REJECTED",
        ios.copy(fourDistinctKeys = false) to "IOS_SESSION_KEY_BINDING_REJECTED",
        ios.copy(deviceSignatureValidated = false) to "IOS_DEVICE_SIGNATURE_REJECTED",
        ios.copy(minimalDerivedPredicateValidated = false) to "IOS_MINIMIZATION_REJECTED",
        ios.copy(poaConsumedBeforeResponse = false) to "IOS_POA_CONSUMPTION_REJECTED",
    ).forEach { (candidate, reason) ->
        expectFailure<IllegalArgumentException>(reason, { reason in (it.message ?: "") }) {
            IosProximityPresentationAdapter.accept(candidate)
        }
    }
    println("PASS AC4_NEGATIVES_AND_NO_ROUTE")
    println("PROOF AC#4 attack=missing/wrong-RP/transcript/replay,W2W/downgrade/reverse/server,extra/wrong-claim,purpose/policy/revoked/stale,iOS-typed red=MISSING_READER_AUTH_REJECTED+WRONG_RP_READER_AUTH_REJECTED+READER_AUTH_TRANSCRIPT_REJECTED+AUTHORIZATION_REPLAY+UNSUPPORTED_ROUTE+CLAIM_NOT_ALLOWED+POLICY_MISMATCH+PURPOSE_MISMATCH+POLICY_VERSION_MISMATCH+CACHED_CREDENTIAL_REVOKED+TRUST_STATUS_CACHE_STALE+IOS_*")
}

private fun obligationMapCompleteness() {
    val path = Path.of("integration/presentation/proximity/proximity-presentation-obligations.tsv")
    val lines = Files.readAllLines(path)
    checkThat(lines.first() == "obligation\ttest", "obligation header")
    val rows = lines.drop(1).filter(String::isNotBlank).associate { row ->
        val fields = row.split('\t')
        checkThat(fields.size == 2, "valid obligation row: $row")
        fields[0] to fields[1]
    }
    val expected = setOf(
        "AC1_WALLET_QR_NULL_HANDOVER_ECDH_HKDF_AES256_GCM_FOUR_KEYS_READERAUTH", "AC1_IOS_PAYLOAD_FREE_TYPED_PARITY",
        "AC2_MINIMAL_TRUE_DEVICE_SIGNATURE_STATUS", "AC2_POA_CONSUMED_BEFORE_RESPONSE",
        "AC3_REAL_SOCKET_ZERO_AND_INJECTION", "AC3_SUCCESS_CANCEL_TIMEOUT_MALFORMED",
        "AC3_CACHE_AND_REVIEW_GUARDS_LOAD_BEARING", "AC4_NEGATIVES_AND_VERIFIER_NO_ROUTE",
        "FAULT_COMPOSITION_DIGEST_BINDINGS", "FAULT_OBLIGATION_MAP_COMPLETENESS", "FAULT_REFUSAL_REASON_COMPLETENESS",
    )
    checkThat(rows.keys == expected, "exact obligation inventory")
    checkThat(rows.values.all { it in TESTS }, "every obligation maps to a real test")
    val completeness = setOf("obligation-map-completeness", "refusal-reason-completeness")
    checkThat(rows.values.filter { it !in completeness }.all { (assertionCounts[it] ?: 0) > 0 }, "mapped regressions ran before completeness")
    println("PROOF obligations=${rows.size} mapped=true discard_failure_guard=true")
}

private fun refusalReasonCompleteness() {
    val expected = setOf(
        "READER_AUTH_SIGNATURE_INVALID", "POA_RERESERVE_REJECTED", "EXTRA_ELEMENT_REJECTED", "RAW_AGE_REJECTED",
        "INTENT_TO_RETAIN_REJECTED", "WRONG_DEVICE_KEY_REJECTED", "NON_BOOLEAN_AGE_REJECTED", "FALSE_AGE_REJECTED",
        "WRONG_STATUS_REJECTED", "DEVICE_MAC_NO_PATH", "SECOND_RESPONSE_REJECTED", "TIMEOUT_REJECTED",
        "EARLY_RELEASE_REJECTED", "LATE_RELEASE_REJECTED", "MALFORMED_TRANSPORT_REJECTED", "REVERSE_RETRIEVAL_REJECTED",
        "PARTIAL", "TRUST_STATUS_CACHE_NOT_AUTHORIZABLE", "PRE_DISCLOSURE_REVIEW_NOT_ACKNOWLEDGED",
        "PRESENTATION_SOCKET_DETECTED", "MISSING_READER_AUTH_REJECTED", "WRONG_RP_READER_AUTH_REJECTED",
        "READER_AUTH_TRANSCRIPT_REJECTED", "AUTHORIZATION_REPLAY", "UNSUPPORTED_ROUTE", "CLAIM_NOT_ALLOWED",
        "POLICY_MISMATCH", "PURPOSE_MISMATCH", "POLICY_VERSION_MISMATCH", "CACHED_CREDENTIAL_REVOKED",
        "TRUST_STATUS_CACHE_STALE", "IOS_PRESENTATION_NOT_VALIDATED", "IOS_READER_AUTH_REJECTED",
        "IOS_SESSION_KEY_BINDING_REJECTED", "IOS_DEVICE_SIGNATURE_REJECTED", "IOS_MINIMIZATION_REJECTED",
        "IOS_POA_CONSUMPTION_REJECTED",
    )
    checkThat(attackedReasons == expected, "every negative attacked: missing=${expected - attackedReasons} extra=${attackedReasons - expected}")
    println("PROOF refusal_reasons=${expected.size} complete=true negative_paths_discard_failure=false")
}
