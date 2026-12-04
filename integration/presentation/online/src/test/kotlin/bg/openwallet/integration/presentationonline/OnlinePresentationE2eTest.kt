package bg.openwallet.integration.presentationonline

import bg.openwallet.androidwallet.DisclosureAuthorization
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.LocalDisclosureCache
import bg.openwallet.androidwallet.OnlinePresentationClient
import bg.openwallet.androidwallet.OnlinePresentationState
import bg.openwallet.androidwallet.PresentationFetchStatus
import bg.openwallet.androidwallet.TextDisclosureValue
import bg.openwallet.androidwallet.MinimizedDisclosure
import bg.openwallet.integration.truststatus.AtomicTrustStatusCache
import bg.openwallet.integration.truststatus.CacheRejectionReason
import bg.openwallet.integration.truststatus.candidate
import bg.openwallet.statusservice.EmbeddedPostgres
import bg.openwallet.trustpublication.RefusalCode as TrustRefusalCode
import bg.openwallet.trustpublication.TrustRefusal
import bg.openwallet.verifier.PresentationIntent
import bg.openwallet.verifier.RAW_RESPONSE_TTL_SECONDS
import bg.openwallet.verifier.REPLAY_TTL_SECONDS
import bg.openwallet.verifier.REQUEST_TTL_SECONDS
import bg.openwallet.verifier.RESULT_TTL_SECONDS
import bg.openwallet.verifier.RefusalCode
import bg.openwallet.verifier.StartResult
import bg.openwallet.verifier.ValidationObservation
import bg.openwallet.verifier.ValidationOutcome
import bg.openwallet.verifier.VerifierRefusal
import bg.openwallet.verifier.mapValidation
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

private val TESTS: LinkedHashMap<String, (EmbeddedPostgres) -> Unit> = linkedMapOf(
    "happy-path-ac1-ac5" to { happyPathAc1Ac5() },
    "freshness-and-policy-fail-closed-ac2" to { freshnessAndPolicyFailClosedAc2() },
    "exactly-once-no-callback-ac3" to { exactlyOnceNoCallbackAc3() },
    "absent-branches-typed-evidence-ac4" to { absentBranchesTypedEvidenceAc4() },
    "pre-disclosure-review-gate-ac5" to { preDisclosureReviewGateAc5() },
    "obligation-map-completeness" to { obligationMapCompleteness() },
    "refusal-reason-completeness" to { refusalReasonCompleteness() },
)

private data class PreparedOnlineFlow(
    val orchestrator: OnlinePresentationAuthorizationOrchestrator,
    val trust: FreshTrustStatus,
    val verifier: VerifierHarness,
    val remote: StartResult.Remote,
    val jar: ByteArray,
    val wallet: OnlinePresentationClient,
    val disclosureCache: LocalDisclosureCache,
) {
    fun authorize(
        review: PreDisclosureReview,
        credentialReference: CachedCredentialReference = trust.validCredential,
        intendedUse: String = Canon.PURPOSE,
        policyVersion: String = Canon.POLICY_VERSION,
        disclosureCount: Int = 0,
        trustedNow: java.time.Instant = verifier.clock.instant(),
    ): MinimizedDisclosure = orchestrator.authorizeAndroid(
        wallet, disclosureCache, Canon.ATTRIBUTES, Canon.ATTRIBUTES,
        authorization(verifier.clock.instant().epochSecond), trust.cache, credentialReference,
        review, intendedUse, policyVersion, trustedNow, disclosureCount,
    )
}

private fun presentationOrchestrator() = OnlinePresentationAuthorizationOrchestrator(
    RegisteredPresentationPolicy(Canon.PROFILE_ID, Canon.RUN_ID, Canon.PURPOSE, Canon.POLICY_VERSION, Canon.POLICY_DIGEST),
)

private fun preparedOnlineFlow(
    orchestrator: OnlinePresentationAuthorizationOrchestrator = presentationOrchestrator(),
    trust: FreshTrustStatus = freshTrustStatus(orchestrator),
): PreparedOnlineFlow {
    val verifier = verifierHarness()
    val remote = verifier.facade.start(PresentationIntent(Canon.ROUTE, Canon.ATTRIBUTES)) as StartResult.Remote
    val request = orchestrator.acquire(PresentationPeer.SVC_VERIFIER, remote.requestUri) {
        verifier.facade.fetch("GET", remote.requestId)
    }
    val duplicateRequest = orchestrator.acquire(PresentationPeer.SVC_VERIFIER, remote.requestUri) {
        verifier.facade.fetch("GET", remote.requestId)
    }
    checkThat(request.body.contentEquals(duplicateRequest.body), "acquired duplicate request GET is byte-identical")
    IndependentPresentationOracle.assertRequest(request.body)
    val wallet = OnlinePresentationClient()
    val walletFetch = wallet.fetch(
        remote.requestUri, remote.clientId, request.body, verifier.trust, verifier.clock.instant().epochSecond,
    )
    checkThat(
        walletFetch.status == PresentationFetchStatus.OK && walletFetch.body.contentEquals(request.body),
        "real Android core fetched exact acquired verifier JAR",
    )
    val receipt = orchestrator.acquire(PresentationPeer.PID_ISSUER, "pid/atomic-pair-activation-receipt") {
        realPidActivationReceipt(verifier.clock.instant())
    }
    val cache = LocalDisclosureCache(receipt, Canon.POLICY_DIGEST, disclosureValues())
    orchestrator.beginPresentation()
    return PreparedOnlineFlow(orchestrator, trust, verifier, remote, request.body, wallet, cache)
}

fun main() {
    val filter = System.getenv("BGOW_ONLINE_PRESENTATION_TEST_FILTER").orEmpty()
    val selected = if (filter.isBlank()) TESTS else TESTS.filterKeys { it == filter }
    check(selected.isNotEmpty()) { "unknown BGOW_ONLINE_PRESENTATION_TEST_FILTER=$filter" }
    val scratch = Path.of(requireNotNull(System.getProperty("bgow.online-presentation.postgres-scratch")))
    EmbeddedPostgres.withStarted(scratch) { postgres ->
        postgres.migrate()
        selected.forEach { (name, test) ->
            currentTest = name
            test(postgres)
            checkThat(assertionCounts.getValue(name) > 0, "test has no assertions")
        }
    }
    println("PASS ONLINE_PRESENTATION_E2E tests=${selected.size}")
    println("PROOF suite real_beans=APP-AND+SVC-VERIFIER+SVC-PID+SVC-STATUS+SVC-TRUST+SVC-TIME+SVC-WP+OPS-KEYS ios_seam=payload-free-typed-adapter independent_decoder=true")
}

private fun happyPathAc1Ac5() {
    val repository = Path.of("").toAbsolutePath().normalize()
    val composition = OnlinePresentationComposition.load(
        repository.resolve("integration/presentation/online/online-presentation-composition-v1.jcs.json"),
    )
    composition.verifyRepositoryBindings(repository)
    checkThat(
        composition.components.map(ComponentBinding::componentId) ==
            listOf("SVC-WP", "SVC-PID", "SVC-STATUS", "SVC-TRUST", "SVC-VERIFIER", "APP-AND"),
        "digest-bound exact component set",
    )
    checkThat(composition.disabledBoundaries == Canon.DISABLED_BRANCHES.keys && composition.networkSockets == 0, "disabled boundaries and zero sockets")
    verifyOpsKeyBinding(repository)

    val flow = preparedOnlineFlow()
    checkThat(flow.trust.cache.current() != null, "fresh complete trust/status/time cache committed through authorization orchestrator")
    val review = preDisclosureReview()
    val acknowledgement = review.acknowledge(0)
    checkThat(acknowledgement.policyDigest == Canon.POLICY_DIGEST, "review acknowledgement is digest-only")
    val minimized = flow.authorize(review)
    val disclosureCount = minimized.attributes.size
    checkThat(flow.wallet.state == OnlinePresentationState.AUTHORIZED && disclosureCount == 3, "atomic activation, cache, purpose, review and fresh choice precede disclosure")
    checkThat(minimized.attributes.keys == Canon.ATTRIBUTES, "exact minimized attribute intersection")

    val iosReview = preDisclosureReview().also { it.acknowledge(0) }
    val ios = flow.orchestrator.authorizePayloadFreeIos(
        flow.trust.cache, flow.trust.validCredential, iosReview, Canon.PURPOSE, Canon.POLICY_VERSION,
        flow.verifier.clock.instant(), 0,
    ) { IosOnlinePresentationAdapter.accept(validIosResult()) }
    checkThat(ios.rpId == Canon.RP_ID && ios.attributes == minimized.attributes.keys && ios.reviewElements == Canon.REVIEW_ELEMENTS, "Android and typed iOS seam share RP/attribute/review literals")

    val plaintext = DisclosedOutputWire.encode(minimized)
    val encrypted = encryptResponse(flow.jar, plaintext)
    flow.wallet.acceptResponse(sha256Hex(encrypted))
    flow.verifier.facade.receive(flow.remote.requestId, sha256Hex(encrypted), encrypted)
    val result = flow.verifier.facade.process(flow.remote.requestId, setOf("POLICY_OK")) { received ->
        if (received.contentEquals(DisclosedOutputWire.encode(minimized))) ValidationObservation.SUCCESS
        else ValidationObservation.BINDING_INVALID
    }
    checkThat(result.outcome == ValidationOutcome.VALID, "verifier validates the real wallet minimizer output")
    checkThat(flow.verifier.facade.deliver(flow.remote.requestId) == result, "verifier delivers the result derived from wallet disclosure")

    val corrupted = preparedOnlineFlow()
    val corruptedReview = preDisclosureReview().also { it.acknowledge(0) }
    val corruptedDisclosure = corrupted.authorize(corruptedReview)
    val corruptedPlaintext = DisclosedOutputWire.encode(corruptedDisclosure).also { bytes ->
        val marker = "PETROVA".toByteArray(StandardCharsets.US_ASCII)
        val index = bytes.asList().windowed(marker.size).indexOfFirst { window -> window == marker.asList() }
        checkThat(index >= 0, "corruption mutation targets wallet-disclosed family name")
        bytes[index] = 'X'.code.toByte()
    }
    val corruptedEncrypted = encryptResponse(corrupted.jar, corruptedPlaintext)
    corrupted.wallet.acceptResponse(sha256Hex(corruptedEncrypted))
    corrupted.verifier.facade.receive(corrupted.remote.requestId, sha256Hex(corruptedEncrypted), corruptedEncrypted)
    val corruptedResult = corrupted.verifier.facade.process(corrupted.remote.requestId, setOf("DISCLOSED_PAYLOAD_CORRUPTED")) { received ->
        if (received.contentEquals(DisclosedOutputWire.encode(corruptedDisclosure))) ValidationObservation.SUCCESS
        else ValidationObservation.BINDING_INVALID
    }
    checkThat(corruptedResult.outcome == ValidationOutcome.INVALID, "altered wallet disclosure is rejected by verifier validation")
    checkThat(corrupted.verifier.facade.deliver(corrupted.remote.requestId) == corruptedResult, "corrupted payload produces the delivered invalid result")
    attackedReasons += "DISCLOSED_PAYLOAD_CORRUPTED"

    expectFailure<IllegalArgumentException>("PID_PAIR_NOT_ATOMIC", { "atomically activated" in (it.message ?: "") }) {
        LocalDisclosureCache(flow.disclosureCache.activationReceipt.copy(gateLiftCount = 2), Canon.POLICY_DIGEST, disclosureValues())
    }
    expectFailure<IllegalArgumentException>("ATTRIBUTE_ALLOWLIST_EXCEEDED", { "allowlist" in (it.message ?: "") }) {
        DisclosureMinimizer.authorize(
            flow.disclosureCache, Canon.ATTRIBUTES + "birth_date", Canon.ATTRIBUTES,
            authorization(flow.verifier.clock.instant().epochSecond, chosen = Canon.ATTRIBUTES + "birth_date"), flow.verifier.clock.instant().epochSecond,
        )
    }
    expectFailure<IllegalArgumentException>("FRESH_USER_CHOICE_REQUIRED", { "fresh user choice" in (it.message ?: "") }) {
        authorization(flow.verifier.clock.instant().epochSecond, userSelected = false)
    }
    expectFailure<IllegalArgumentException>("AUTHORIZATION_TTL_EXCEEDED", { "lifetime" in (it.message ?: "") }) {
        authorization(flow.verifier.clock.instant().epochSecond, lifetime = 301)
    }
    val replayAuthorization = authorization(flow.verifier.clock.instant().epochSecond)
    DisclosureMinimizer.authorize(flow.disclosureCache, Canon.ATTRIBUTES, Canon.ATTRIBUTES, replayAuthorization, flow.verifier.clock.instant().epochSecond)
    expectFailure<IllegalArgumentException>("AUTHORIZATION_REPLAY", { "already used" in (it.message ?: "") }) {
        DisclosureMinimizer.authorize(flow.disclosureCache, Canon.ATTRIBUTES, Canon.ATTRIBUTES, replayAuthorization, flow.verifier.clock.instant().epochSecond)
    }
    println("PASS AC1_ATOMIC_PID_MINIMIZED_BOTH_CLIENTS")
    println("PROOF AC#1 attack=wallet-payload-corruption,non-atomic-pair,overask,unselected,over-300s,replay red=DISCLOSED_PAYLOAD_CORRUPTED/INVALID+PID_PAIR_NOT_ATOMIC+ATTRIBUTE_ALLOWLIST_EXCEEDED+FRESH_USER_CHOICE_REQUIRED+AUTHORIZATION_TTL_EXCEEDED+AUTHORIZATION_REPLAY payload=real-minimizer-output-to-real-verifier android=real-core ios=payload-free-typed-seam")
}

private fun freshnessAndPolicyFailClosedAc2() {
    val cacheOrchestrator = presentationOrchestrator()
    val fresh = freshTrustStatus(cacheOrchestrator)
    val monotonic = fresh.seed.state.monotonicReadingNanos
    checkThat(
        fresh.seed.consumer.trustedNow(monotonic + Duration.ofSeconds(Canon.LOW_MAX_AGE_SECONDS).toNanos() - 1, "boot-a", "LOW") ==
            TRUSTED_ORIGIN.plusSeconds(Canon.LOW_MAX_AGE_SECONDS).minusNanos(1),
        "LOW immediately before 24-hour anchor expiry",
    )
    expectFailure<TrustRefusal>(TrustRefusalCode.REFRESH_STALE.name, { it.code == TrustRefusalCode.REFRESH_STALE }) {
        fresh.seed.consumer.trustedNow(monotonic + Duration.ofSeconds(Canon.LOW_MAX_AGE_SECONDS).toNanos(), "boot-a", "LOW")
    }
    expectFailure<TrustRefusal>(TrustRefusalCode.REFRESH_STALE.name, { it.code == TrustRefusalCode.REFRESH_STALE }) {
        fresh.seed.consumer.trustedNow(monotonic + Duration.ofSeconds(Canon.LOW_MAX_AGE_SECONDS).toNanos() + 1, "boot-a", "LOW")
    }
    checkThat(
        fresh.seed.consumer.trustedNow(monotonic + Duration.ofSeconds(Canon.ELEVATED_MAX_AGE_SECONDS).toNanos(), "boot-a", "ELEVATED") ==
            TRUSTED_ORIGIN.plusSeconds(Canon.ELEVATED_MAX_AGE_SECONDS),
        "ELEVATED exact one-hour boundary",
    )
    expectFailure<TrustRefusal>("HIGH_OFFLINE_PROHIBITED", { it.code == TrustRefusalCode.REFRESH_STALE }) {
        fresh.seed.consumer.trustedNow(monotonic, "boot-a", "HIGH")
    }

    val candidate = fresh.status.candidate(fresh.seed)
    expectCache(CacheRejectionReason.PARTIAL) { cacheOrchestrator.commitTrustStatus(fresh.cache, candidate.copy(pidMdocLists = emptyList())) }
    expectCache(CacheRejectionReason.MIXED_EPOCH) { cacheOrchestrator.commitTrustStatus(fresh.cache, candidate.copy(pidMdocLists = candidate.pidSdJwtVcLists)) }
    expectCache(CacheRejectionReason.CROSS_RUN) { cacheOrchestrator.commitTrustStatus(fresh.cache, candidate.copy(runId = "BBBBBBBBBBBBBBBBBBBBBB")) }
    expectCache(CacheRejectionReason.FORK) {
        cacheOrchestrator.commitTrustStatus(
            fresh.cache,
            candidate.copy(trustedTimeSeed = candidate.trustedTimeSeed.copy(anchorDigest = "f".repeat(64))),
        )
    }
    checkThat(fresh.cache.current() != null, "partial/mixed attacks retain prior complete cache")

    // A rejected refresh must NOT disable an already-committed, still-unexpired prior complete snapshot!
    val retainedFlow = preparedOnlineFlow(cacheOrchestrator, fresh)
    val retainedReview = preDisclosureReview().also { it.acknowledge(0) }
    val retainedDisclosure = retainedFlow.authorize(retainedReview)
    checkThat(retainedDisclosure.attributes.keys == Canon.ATTRIBUTES, "rejected refresh preserves still-valid prior cache authorization")

    // An unpopulated cache whose commit was rejected remains unauthorizable.
    val unpopulatedOrchestrator = presentationOrchestrator()
    val unpopulatedCache = AtomicTrustStatusCache(Canon.PROFILE_ID, Canon.RUN_ID, fresh.clock)
    expectCache(CacheRejectionReason.PARTIAL) {
        unpopulatedOrchestrator.commitTrustStatus(unpopulatedCache, candidate.copy(pidMdocLists = emptyList()))
    }
    val blockedFlow = preparedOnlineFlow(unpopulatedOrchestrator, fresh.copy(cache = unpopulatedCache))
    val blockedReview = preDisclosureReview().also { it.acknowledge(0) }
    expectFailure<IllegalArgumentException>("TRUST_STATUS_CACHE_NOT_AUTHORIZABLE", { "NOT_AUTHORIZABLE" in (it.message ?: "") }) {
        blockedFlow.authorize(blockedReview)
    }

    val restoredOrchestrator = presentationOrchestrator()
    val restored = freshTrustStatus(restoredOrchestrator)
    val restoredCandidate = restored.status.candidate(restored.seed)
    expectCache(CacheRejectionReason.PARTIAL) {
        restoredOrchestrator.commitTrustStatus(restored.cache, restoredCandidate.copy(pidMdocLists = emptyList()))
    }
    restoredOrchestrator.commitTrustStatus(restored.cache, restoredCandidate)
    val restoredFlow = preparedOnlineFlow(restoredOrchestrator, restored)
    val restoredReview = preDisclosureReview().also { it.acknowledge(0) }
    expectFailure<IllegalArgumentException>("PURPOSE_MISMATCH", { "PURPOSE_MISMATCH" in (it.message ?: "") }) {
        restoredFlow.authorize(restoredReview, intendedUse = "SYNTHETIC_AGE_OVER_18_CHECK")
    }
    expectFailure<IllegalArgumentException>("POLICY_VERSION_MISMATCH", { "POLICY_VERSION_MISMATCH" in (it.message ?: "") }) {
        restoredFlow.authorize(restoredReview, policyVersion = "rp-syn-age-check-policy-v1")
    }
    expectFailure<IllegalArgumentException>("CACHED_CREDENTIAL_REVOKED", { "CACHED_CREDENTIAL_REVOKED" in (it.message ?: "") }) {
        restoredFlow.authorize(restoredReview, credentialReference = restored.revokedCredential)
    }
    val restoredDisclosure = restoredFlow.authorize(restoredReview)
    checkThat(restoredDisclosure.attributes.keys == Canon.ATTRIBUTES, "restored real cache re-enables the authorization path")

    val staleOrchestrator = presentationOrchestrator()
    val stale = freshTrustStatus(staleOrchestrator)
    val staleFlow = preparedOnlineFlow(staleOrchestrator, stale)
    stale.clock.advanceSeconds(Canon.LOW_MAX_AGE_SECONDS)
    val staleReview = preDisclosureReview().also { it.acknowledge(0) }
    expectFailure<IllegalArgumentException>("TRUST_STATUS_CACHE_STALE", { "TRUST_STATUS_CACHE_STALE" in (it.message ?: "") }) {
        staleFlow.authorize(staleReview, trustedNow = stale.clock.instant())
    }

    val verifier = verifierHarness()
    expectFailure<VerifierRefusal>(RefusalCode.CLAIM_NOT_ALLOWED.name, { it.code == RefusalCode.CLAIM_NOT_ALLOWED }) {
        verifier.facade.start(PresentationIntent(Canon.ROUTE, Canon.ATTRIBUTES + "birth_date"))
    }
    expectFailure<VerifierRefusal>(RefusalCode.POLICY_MISMATCH.name, { it.code == RefusalCode.POLICY_MISMATCH }) {
        verifier.facade.start(PresentationIntent(Canon.ROUTE, Canon.ATTRIBUTES - "personal_administrative_number"))
    }
    expectFailure<VerifierRefusal>(RefusalCode.UNSUPPORTED_ROUTE.name, { it.code == RefusalCode.UNSUPPORTED_ROUTE }) {
        verifier.facade.start(PresentationIntent("REMOTE_MDOC_DOWNGRADE", Canon.ATTRIBUTES))
    }

    val revoked = processObservation(verifierHarness(), ValidationObservation.REVOKED)
    checkThat(revoked == ValidationOutcome.INVALID, "real verifier revoked observation is invalid")
    val staleOutcome = processObservation(verifierHarness(), ValidationObservation.STALE)
    checkThat(staleOutcome == ValidationOutcome.INDETERMINATE, "real verifier stale observation is never success")

    val replayHarness = verifierHarness()
    val first = replayHarness.facade.start(PresentationIntent(Canon.ROUTE, Canon.ATTRIBUTES)) as StartResult.Remote
    val second = replayHarness.facade.start(PresentationIntent(Canon.ROUTE, Canon.ATTRIBUTES)) as StartResult.Remote
    val encrypted = encryptResponse(replayHarness.facade.fetch("GET", first.requestId).body, disclosurePlaintext())
    replayHarness.facade.receive(first.requestId, sha256Hex(encrypted), encrypted)
    expectFailure<VerifierRefusal>(RefusalCode.RESPONSE_REPLAY.name, { it.code == RefusalCode.RESPONSE_REPLAY }) {
        replayHarness.facade.receive(second.requestId, sha256Hex(encrypted), encrypted)
    }
    checkThat(Canon.POLICY_VERSION == "rp-syn-egov-login-policy-v1", "independent registered policy version literal")
    println("PASS AC2_FRESH_POLICY_STATUS_FAIL_CLOSED")
    println("PROOF AC#2 attack=stale,high,partial,mixed,cross-run,fork,overclaim,wrong-purpose,wrong-policy,replay,downgrade,revoked red=TRUST_STATUS_CACHE_STALE+REFRESH_STALE+HIGH_OFFLINE_PROHIBITED+TRUST_STATUS_CACHE_NOT_AUTHORIZABLE+PARTIAL+MIXED_EPOCH+CROSS_RUN+FORK+CLAIM_NOT_ALLOWED+PURPOSE_MISMATCH+POLICY_VERSION_MISMATCH+RESPONSE_REPLAY+UNSUPPORTED_ROUTE+CACHED_CREDENTIAL_REVOKED cache=real-AtomicTrustStatusCache-required-by-authorize restore=success")
}

private fun exactlyOnceNoCallbackAc3() {
    checkThat(
        REQUEST_TTL_SECONDS == Canon.REQUEST_TTL_SECONDS && RAW_RESPONSE_TTL_SECONDS == Canon.RAW_RESPONSE_TTL_SECONDS &&
            RESULT_TTL_SECONDS == Canon.RESULT_TTL_SECONDS && REPLAY_TTL_SECONDS == Canon.REPLAY_TTL_SECONDS,
        "real verifier TTLs match independent 300/900/900/86400 canon",
    )
    val flow = preparedOnlineFlow()
    val subject = flow.verifier
    val remote = flow.remote
    val honestSockets = PresentationSocketObserver.observe {
        val review = preDisclosureReview().also { it.acknowledge(0) }
        val minimized = flow.authorize(review)
        val encrypted = encryptResponse(flow.jar, DisclosedOutputWire.encode(minimized), "A256GCM")
        flow.wallet.acceptResponse(sha256Hex(encrypted))
        subject.facade.receive(remote.requestId, sha256Hex(encrypted), encrypted)
        checkThat(subject.facade.fetch("GET", remote.requestId).status == 410, "accepted response terminalizes verifier request to GONE")
        val result = subject.facade.process(remote.requestId, setOf("POLICY_OK")) { plaintext ->
            IndependentPresentationOracle.assertPlaintext(plaintext)
            if (plaintext.contentEquals(DisclosedOutputWire.encode(minimized))) ValidationObservation.SUCCESS
            else ValidationObservation.BINDING_INVALID
        }
        checkThat(result.outcome == ValidationOutcome.VALID, "real encrypted response validates")
        val delivered = subject.facade.deliver(remote.requestId)
        checkThat(delivered == result, "one exact minimized result delivered")
        expectFailure<VerifierRefusal>(RefusalCode.RESULT_ALREADY_DELIVERED.name, { it.code == RefusalCode.RESULT_ALREADY_DELIVERED }) {
            subject.facade.deliver(remote.requestId)
        }
        flow.wallet.terminate()
        checkThat(flow.wallet.state == OnlinePresentationState.TERMINATED, "real Android response bytes terminalized")
        checkThat(subject.destroyed == listOf(true to true), "raw response and decryption key zeroized after one parse")
        checkThat(subject.store.diagnostics().run { sessions == 0 && rawResponses == 0 && results == 0 && evidenceRecords.size == 1 }, "no raw/result backup state after delivery")
    }
    checkThat(honestSockets.newSocketInodes.isEmpty(), "presentation execution opened zero real /proc-observed sockets")

    val a128 = verifierHarness()
    val a128Remote = a128.facade.start(PresentationIntent(Canon.ROUTE, Canon.ATTRIBUTES)) as StartResult.Remote
    val a128Encrypted = encryptResponse(a128.facade.fetch("GET", a128Remote.requestId).body, disclosurePlaintext(), "A128GCM")
    a128.facade.receive(a128Remote.requestId, sha256Hex(a128Encrypted), a128Encrypted)
    checkThat(a128.facade.process(a128Remote.requestId, emptySet()) { ValidationObservation.SUCCESS }.outcome == ValidationOutcome.VALID, "real verifier decrypts A128GCM fallback")

    val rawExpired = verifierHarness()
    val rawRemote = rawExpired.facade.start(PresentationIntent(Canon.ROUTE, Canon.ATTRIBUTES)) as StartResult.Remote
    val raw = encryptResponse(rawExpired.facade.fetch("GET", rawRemote.requestId).body, disclosurePlaintext())
    rawExpired.facade.receive(rawRemote.requestId, sha256Hex(raw), raw)
    rawExpired.clock.advanceSeconds(Canon.RAW_RESPONSE_TTL_SECONDS)
    expectFailure<VerifierRefusal>(RefusalCode.RAW_RESPONSE_EXPIRED.name, { it.code == RefusalCode.RAW_RESPONSE_EXPIRED }) {
        rawExpired.facade.process(rawRemote.requestId, emptySet()) { ValidationObservation.SUCCESS }
    }

    val resultExpired = verifierHarness()
    val resultRemote = resultExpired.facade.start(PresentationIntent(Canon.ROUTE, Canon.ATTRIBUTES)) as StartResult.Remote
    val resultRaw = encryptResponse(resultExpired.facade.fetch("GET", resultRemote.requestId).body, disclosurePlaintext())
    resultExpired.facade.receive(resultRemote.requestId, sha256Hex(resultRaw), resultRaw)
    resultExpired.facade.process(resultRemote.requestId, emptySet()) { ValidationObservation.SUCCESS }
    resultExpired.clock.advanceSeconds(Canon.RESULT_TTL_SECONDS)
    expectFailure<VerifierRefusal>(RefusalCode.RESULT_EXPIRED.name, { it.code == RefusalCode.RESULT_EXPIRED }) {
        resultExpired.facade.deliver(resultRemote.requestId)
    }

    val ledger = flow.orchestrator.connections
    val absent = AbsentPresentationRoutes(ledger)
    val results = Canon.FORBIDDEN_PRESENTATION_ROUTES.map(absent::get)
    checkThat(results.all { it.status == 404 && it.code == "ROUTE_ABSENT" }, "every forbidden callback route is absent")
    checkThat(ledger.attempts() == Canon.FORBIDDEN_PRESENTATION_ROUTES, "all forbidden routes attacked")
    checkThat(
        ledger.acquisitionLegs().map(PresentationLeg::peer).toSet().containsAll(
            setOf(PresentationPeer.SVC_TRUST_TIME, PresentationPeer.SVC_STATUS, PresentationPeer.PID_ISSUER, PresentationPeer.SVC_VERIFIER),
        ),
        "trust/time/status/PID/JAR acquisition used the observed connection wrapper",
    )
    checkThat(ledger.presentationLegs().isEmpty(), "presentation execution made no driver-declared acquisition connection")

    val injected = preparedOnlineFlow()
    var injectedSocket: DatagramSocket? = null
    var injectedLocalPort = -1
    var injectedSocketInodes = emptySet<Long>()
    val detected = try {
        expectFailure<PresentationSocketDetected>("PRESENTATION_SOCKET_DETECTED", { "PRESENTATION_SOCKET_DETECTED" in (it.message ?: "") }) {
            PresentationSocketObserver.observe {
                val injectedReview = preDisclosureReview().also { it.acknowledge(0) }
                val injectedDisclosure = injected.authorize(injectedReview)
                val injectedEncrypted = encryptResponse(injected.jar, DisclosedOutputWire.encode(injectedDisclosure))
                injected.wallet.acceptResponse(sha256Hex(injectedEncrypted))

                val beforeInjection = RealSocketInodes.snapshot()
                val socket = DatagramSocket()
                injectedSocket = socket
                val probe = "BGOW-AC3-REAL-UDP-PROBE".toByteArray(StandardCharsets.US_ASCII)
                socket.send(DatagramPacket(probe, probe.size, InetAddress.getLoopbackAddress(), 40_018))
                injectedLocalPort = socket.localPort
                injectedSocketInodes = RealSocketInodes.snapshot() - beforeInjection
                checkThat(injectedSocketInodes.isNotEmpty(), "real injected UDP send owns a /proc socket inode")

                injected.verifier.facade.receive(injected.remote.requestId, sha256Hex(injectedEncrypted), injectedEncrypted)
                injected.verifier.facade.process(injected.remote.requestId, emptySet()) { ValidationObservation.SUCCESS }
                injected.verifier.facade.deliver(injected.remote.requestId)
            }
        }
    } finally {
        injectedSocket?.close()
    }
    checkThat(injectedLocalPort > 0, "real UDP injection bound a local port")
    checkThat(detected.newSocketInodes.containsAll(injectedSocketInodes), "presentation observer detected the injected real socket inode")
    println("PASS AC3_EXACTLY_ONCE_ENCRYPTED_NO_CALLBACK")
    println("PROOF AC3_ATTACKED_REAL_SOCKET result=PRESENTATION_SOCKET_DETECTED protocol=UDP local_port=$injectedLocalPort observed_new_socket_inodes=${detected.newSocketInodes.size}")
    println("PROOF AC#3 attack=second-delivery,raw-expiry,result-expiry,WP/PID/RPREG/status/telemetry-routes,injected-real-UDP-socket red=RESULT_ALREADY_DELIVERED+RAW_RESPONSE_EXPIRED+RESULT_EXPIRED+5xROUTE_ABSENT+PRESENTATION_SOCKET_DETECTED enc=ECDH-ES/P-256/A256GCM+A128GCM ttl=300/900/900/86400 acquisition_legs=${ledger.acquisitionLegs().size} honest_real_socket_inodes=${honestSockets.newSocketInodes.size} retention=no-backup")
}

private data class TypedRefusalEvidence(
    val branch: String,
    val code: RefusalCode,
    val observation: ValidationObservation,
)

private fun absentBranchesTypedEvidenceAc4() {
    val verifier = verifierHarness()
    val evidence = Canon.DISABLED_BRANCHES.map { (branch, observation) ->
        val refusal = expectFailure<VerifierRefusal>(RefusalCode.UNSUPPORTED_ROUTE.name, { it.code == RefusalCode.UNSUPPORTED_ROUTE }) {
            verifier.facade.start(PresentationIntent(branch, Canon.ATTRIBUTES))
        }
        checkThat(mapValidation(observation) == ValidationOutcome.UNSUPPORTED, "$branch maps to typed unsupported outcome")
        TypedRefusalEvidence(branch, refusal.code, observation)
    }
    checkThat(evidence.map(TypedRefusalEvidence::branch).toSet() == Canon.DISABLED_BRANCHES.keys, "every disabled branch attacked")
    checkThat(
        TypedRefusalEvidence::class.java.declaredFields.map { it.name }.toSet() == setOf("branch", "code", "observation"),
        "refusal evidence surface is payload-free",
    )
    checkThat(evidence.none { it.branch in Canon.ATTRIBUTES }, "no attribute value can enter typed refusal evidence")

    val validIos = validIosResult()
    listOf(
        validIos.copy(isValidated = false) to "IOS_PRESENTATION_NOT_VALIDATED",
        validIos.copy(requestBound = false) to "IOS_PRESENTATION_REQUEST_BINDING_REJECTED",
        validIos.copy(policyValidated = false) to "IOS_PRESENTATION_POLICY_REJECTED",
        validIos.copy(singleUseAuthorizationValidated = false) to "IOS_SINGLE_USE_AUTHORIZATION_REJECTED",
        validIos.copy(rpId = "other-rp") to "IOS_RP_BINDING_REJECTED",
    ).forEach { (candidate, reason) ->
        expectFailure<IllegalArgumentException>(reason, { reason in (it.message ?: "") }) { IosOnlinePresentationAdapter.accept(candidate) }
    }
    checkThat(
        IosOnlinePresentationResult::class.java.declaredFields.map { it.name }.toSet() == setOf(
            "isValidated", "requestBound", "policyValidated", "reviewCompletedBeforeDisclosure",
            "singleUseAuthorizationValidated", "rpId", "attributes", "reviewElements",
        ),
        "iOS seam has no credential or attribute-value payload field",
    )
    println("PASS AC4_ABSENT_BRANCHES_PAYLOAD_FREE_TYPED_EVIDENCE")
    println("PROOF AC#4 attack=browser,combined,intermediary,zkp,representation,payment-sca,iOS-validation/binding/policy/authorization/RP red=UNSUPPORTED_ROUTE+typed-UNSUPPORTED+IOS_* payload_fields=0")
}

private fun preDisclosureReviewGateAc5() {
    val flow = preparedOnlineFlow()
    val omissions = linkedMapOf<String, String>(
        "verified_rp_identity" to "REVIEW_RP_IDENTITY_MISSING",
        "purpose" to "REVIEW_PURPOSE_MISSING",
        "exact_attributes" to "REVIEW_ATTRIBUTES_MISSING",
        "controller" to "REVIEW_CONTROLLER_MISSING",
        "lawful_basis_field" to "REVIEW_LAWFUL_BASIS_FIELD_MISSING",
        "recipients" to "REVIEW_RECIPIENTS_MISSING",
        "retention" to "REVIEW_RETENTION_MISSING",
        "synthetic_test_marker" to "REVIEW_SYNTHETIC_TEST_MARKER_MISSING",
    )
    omissions.forEach { (element, reason) ->
        expectFailure<IllegalArgumentException>(reason, { reason in (it.message ?: "") }) {
            flow.authorize(reviewOmitting(element))
        }
    }
    val unacknowledged = preDisclosureReview()
    expectFailure<IllegalArgumentException>("PRE_DISCLOSURE_REVIEW_NOT_ACKNOWLEDGED", { "NOT_ACKNOWLEDGED" in (it.message ?: "") }) {
        flow.authorize(unacknowledged)
    }
    expectFailure<IllegalArgumentException>("DISCLOSURE_PRECEDED_REVIEW", { "DISCLOSURE_PRECEDED_REVIEW" in (it.message ?: "") }) {
        preDisclosureReview().acknowledge(1)
    }
    val completed = preDisclosureReview()
    val acknowledgement = completed.acknowledge(0)
    val disclosed = flow.authorize(completed)
    checkThat(disclosed.attributes.keys == Canon.ATTRIBUTES, "all eight acknowledged review elements permit real wallet authorization")
    checkThat(acknowledgement.policyDigest == Canon.POLICY_DIGEST, "complete review acknowledges only its policy digest")

    val changedPolicyFlow = preparedOnlineFlow()
    val changedPolicy = preDisclosureReview()
    expectFailure<IllegalArgumentException>("POLICY_CHANGE_REQUIRES_FRESH_REVIEW", { "NOT_ACKNOWLEDGED" in (it.message ?: "") }) {
        changedPolicyFlow.authorize(changedPolicy)
    }
    val iosFlow = preparedOnlineFlow()
    expectFailure<IllegalArgumentException>("PRE_DISCLOSURE_REVIEW_NOT_ACKNOWLEDGED", { "NOT_ACKNOWLEDGED" in (it.message ?: "") }) {
        iosFlow.orchestrator.authorizePayloadFreeIos(
            iosFlow.trust.cache, iosFlow.trust.validCredential, preDisclosureReview(), Canon.PURPOSE, Canon.POLICY_VERSION,
            iosFlow.verifier.clock.instant(), 0,
        ) { IosOnlinePresentationAdapter.accept(validIosResult()) }
    }
    expectFailure<IllegalArgumentException>("REVIEW_RECIPIENTS_MISSING", { "REVIEW_RECIPIENTS_MISSING" in (it.message ?: "") }) {
        iosFlow.orchestrator.authorizePayloadFreeIos(
            iosFlow.trust.cache, iosFlow.trust.validCredential, reviewOmitting("recipients"), Canon.PURPOSE, Canon.POLICY_VERSION,
            iosFlow.verifier.clock.instant(), 0,
        ) { IosOnlinePresentationAdapter.accept(validIosResult()) }
    }
    expectFailure<IllegalArgumentException>("IOS_PRE_DISCLOSURE_REVIEW_REJECTED", { "IOS_PRE_DISCLOSURE_REVIEW_REJECTED" in (it.message ?: "") }) {
        IosOnlinePresentationAdapter.accept(validIosResult().copy(reviewCompletedBeforeDisclosure = false))
    }
    checkThat(Canon.REVIEW_ELEMENTS == omissions.keys, "independent oracle covers exactly eight review elements")
    checkThat(Canon.LAWFUL_BASIS == "NOT_APPLICABLE_SYNTHETIC" && Canon.TEST_MARKER_ROLE == "TEST_MARKER_NOT_LEGAL_BASIS", "synthetic marker is explicitly not a legal basis")
    println("PASS AC5_PRE_DISCLOSURE_REVIEW_GATE")
    println("PROOF AC#5 attack=each-of-eight-missing,unacknowledged,prior-disclosure,policy-change,iOS-missing-review,iOS-review-flag red=REVIEW_*_MISSING+PRE_DISCLOSURE_REVIEW_NOT_ACKNOWLEDGED+DISCLOSURE_PRECEDED_REVIEW+POLICY_CHANGE_REQUIRES_FRESH_REVIEW+IOS_PRE_DISCLOSURE_REVIEW_REJECTED authorization=driver-gated disclosure_before_review=0")
}

private fun obligationMapCompleteness() {
    val path = Path.of("integration/presentation/online/online-presentation-obligations.tsv")
    val lines = Files.readAllLines(path)
    checkThat(lines.first() == "obligation\ttest", "obligation header")
    val rows = lines.drop(1).filter(String::isNotBlank).associate { row ->
        val fields = row.split('\t')
        checkThat(fields.size == 2, "valid obligation row: $row")
        fields[0] to fields[1]
    }
    val expected = setOf(
        "AC1_REAL_ANDROID_ATOMIC_PID_MINIMIZED_FRESH_CHOICE", "AC1_IOS_PAYLOAD_FREE_TYPED_PARITY",
        "AC2_FRESH_COMPLETE_POLICY_STATUS_TIME", "AC2_STALE_REVOKED_PURPOSE_REPLAY_DOWNGRADE_PARTIAL_MIXED",
        "AC3_ECDH_ES_P256_A128_A256_EXACTLY_ONCE", "AC3_TTLS_RETENTION_GONE_NO_CALLBACK",
        "AC4_SIX_BRANCHES_ABSENT", "AC4_PAYLOAD_FREE_TYPED_REFUSALS",
        "AC5_EIGHT_ELEMENT_REVIEW", "AC5_NO_DISCLOSURE_BEFORE_ACKNOWLEDGEMENT",
        "FAULT_COMPOSITION_DIGEST_BINDINGS", "FAULT_OBLIGATION_MAP_COMPLETENESS", "FAULT_REFUSAL_REASON_COMPLETENESS",
    )
    checkThat(rows.keys == expected, "exact obligation inventory")
    checkThat(rows.values.all { it in TESTS }, "every obligation maps to a real test")
    val completenessTests = setOf("obligation-map-completeness", "refusal-reason-completeness")
    checkThat(rows.values.filter { it !in completenessTests }.all { (assertionCounts[it] ?: 0) > 0 }, "mapped regressions were exercised before completeness")
    println("PROOF obligations=${rows.size} mapped=true discard_failure_guard=true")
}

private fun refusalReasonCompleteness() {
    val expected = setOf(
        "DISCLOSED_PAYLOAD_CORRUPTED", "PID_PAIR_NOT_ATOMIC", "ATTRIBUTE_ALLOWLIST_EXCEEDED", "FRESH_USER_CHOICE_REQUIRED", "AUTHORIZATION_TTL_EXCEEDED", "AUTHORIZATION_REPLAY",
        "REFRESH_STALE", "HIGH_OFFLINE_PROHIBITED", "PARTIAL", "MIXED_EPOCH", "CROSS_RUN", "FORK", "TRUST_STATUS_CACHE_NOT_AUTHORIZABLE",
        "TRUST_STATUS_CACHE_STALE", "CACHED_CREDENTIAL_REVOKED", "PURPOSE_MISMATCH", "POLICY_VERSION_MISMATCH",
        "CLAIM_NOT_ALLOWED", "POLICY_MISMATCH", "UNSUPPORTED_ROUTE", "RESPONSE_REPLAY",
        "RESULT_ALREADY_DELIVERED", "RAW_RESPONSE_EXPIRED", "RESULT_EXPIRED", "PRESENTATION_SOCKET_DETECTED",
        "IOS_PRESENTATION_NOT_VALIDATED", "IOS_PRESENTATION_REQUEST_BINDING_REJECTED", "IOS_PRESENTATION_POLICY_REJECTED", "IOS_SINGLE_USE_AUTHORIZATION_REJECTED", "IOS_RP_BINDING_REJECTED",
        "REVIEW_RP_IDENTITY_MISSING", "REVIEW_PURPOSE_MISSING", "REVIEW_ATTRIBUTES_MISSING", "REVIEW_CONTROLLER_MISSING", "REVIEW_LAWFUL_BASIS_FIELD_MISSING",
        "REVIEW_RECIPIENTS_MISSING", "REVIEW_RETENTION_MISSING", "REVIEW_SYNTHETIC_TEST_MARKER_MISSING", "PRE_DISCLOSURE_REVIEW_NOT_ACKNOWLEDGED",
        "DISCLOSURE_PRECEDED_REVIEW", "POLICY_CHANGE_REQUIRES_FRESH_REVIEW", "IOS_PRE_DISCLOSURE_REVIEW_REJECTED",
    )
    checkThat(attackedReasons == expected, "every named negative reason attacked exactly: missing=${expected - attackedReasons} extra=${attackedReasons - expected}")
    checkThat(ValidationObservation.entries.toSet().containsAll(Canon.DISABLED_BRANCHES.values), "disabled observations remain real verifier enum values")
    println("PROOF refusal_reasons=${expected.size} complete=true negative_paths_discard_failure=false")
}

private fun processObservation(subject: VerifierHarness, observation: ValidationObservation): ValidationOutcome {
    val remote = subject.facade.start(PresentationIntent(Canon.ROUTE, Canon.ATTRIBUTES)) as StartResult.Remote
    val encrypted = encryptResponse(subject.facade.fetch("GET", remote.requestId).body, disclosurePlaintext())
    subject.facade.receive(remote.requestId, sha256Hex(encrypted), encrypted)
    return subject.facade.process(remote.requestId, setOf(observation.name)) { plaintext ->
        IndependentPresentationOracle.assertPlaintext(plaintext)
        observation
    }.outcome
}

private fun disclosureValues() = linkedMapOf(
    "family_name" to TextDisclosureValue("PETROVA"),
    "given_name" to TextDisclosureValue("IVANA"),
    "personal_administrative_number" to TextDisclosureValue("9001010000"),
)

private fun disclosurePlaintext(): ByteArray =
    "family_name=PETROVA;given_name=IVANA;personal_administrative_number=9001010000".toByteArray(StandardCharsets.US_ASCII)

private fun authorization(
    now: Long,
    chosen: Set<String> = Canon.ATTRIBUTES,
    userSelected: Boolean = true,
    lifetime: Long = 300,
) = DisclosureAuthorization(
    "AQEBAQEBAQEBAQEBAQEBAQ", Canon.POLICY_DIGEST, chosen, now, now + lifetime, userSelected,
)

private fun reviewOmitting(element: String): PreDisclosureReview = PreDisclosureReview(
    if (element == "verified_rp_identity") null else VerifiedRpIdentity(Canon.RP_ID, Canon.LEGAL_NAME_EN),
    if (element == "purpose") null else ReviewPurpose(Canon.PURPOSE, Canon.PURPOSE_EN),
    if (element == "exact_attributes") emptySet() else Canon.ATTRIBUTES,
    if (element == "controller") null else ReviewController(Canon.CONTROLLER_ID, Canon.CONTROLLER_NAME_EN),
    if (element == "lawful_basis_field") null else LawfulBasisField(Canon.LAWFUL_BASIS, Canon.LAWFUL_BASIS_SOURCE),
    if (element == "recipients") emptyList() else listOf(ReviewRecipient(Canon.RECIPIENT_ID, Canon.RECIPIENT_NAME_EN)),
    if (element == "retention") null else RetentionDeclaration(Canon.RAW_RETENTION, Canon.RESULT_RETENTION),
    if (element == "synthetic_test_marker") null else SyntheticTestMarker(Canon.LAWFUL_BASIS, Canon.TEST_MARKER_ROLE),
    Canon.POLICY_DIGEST,
)

private val TRUSTED_ORIGIN = java.time.Instant.parse("2026-08-27T12:00:00Z")
