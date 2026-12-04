package bg.openwallet.trustpublication

import bg.openwallet.infra.keys.FinalStatusListDigest
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.net.InetAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLParameters

fun main(args: Array<String>) {
    val tests = linkedMapOf<String, () -> Unit>(
        "bootstrap-rotation-finalization-ac1" to ::bootstrapRotationFinalization,
        "challenge-bound-trusted-time-ac2" to ::challengeBoundTrustedTime,
        "trusted-time-refresh-replay-window" to ::trustedTimeRefreshReplayWindow,
        "trusted-time-consumer-accepted-challenges-bounded" to ::trustedTimeConsumerAcceptedChallengesBounded,
        "trusted-time-refresh-source-admission" to ::trustedTimeRefreshSourceAdmission,
        "trusted-time-refresh-http-source-admission" to ::trustedTimeRefreshHttpSourceAdmission,
        "trusted-time-refresh-ipv6-64-bucketing" to ::trustedTimeRefreshIpv6PrefixBucketing,
        "delayed-trusted-time-verification" to ::delayedTrustedTimeVerification,
        "refresh-head-chain-break-ac2" to ::refreshHeadChainBreak,
        "refresh-trusted-time-catch-up" to ::refreshTrustedTimeCatchUp,
        "refresh-trusted-time-signed-head-expiry" to ::refreshTrustedTimeSignedHeadExpiry,
        "bounded-atomic-chain-recovery-ac3" to ::boundedAtomicChainRecovery,
        "tls-and-disabled-boundaries-ac4" to ::tlsAndDisabledBoundaries,
        "full-publication-under-inherited-roots-ac14" to ::fullPublicationUnderInheritedRoots,
        "full-publication-refusals-ac14" to ::fullPublicationRefusals,
        "sealed-http-publication" to ::sealedHttpPublication,
        "jcs-edge-cases" to ::jcsEdgeCases,
        "chain-page-verifier-validity-and-skew" to ::chainPageVerifierValidityAndSkew,
        "trusted-time-rtt-and-teardown-bounds" to ::trustedTimeRttAndTeardownBounds,
        "locked-chain-file-update-guards" to ::lockedChainFileUpdateGuards,
        "obligation-map-completeness" to ::obligationMapCompleteness,
        "etsi-lote-trust-framework" to ::runEtsiLoteTrustFrameworkTests,
        "etsi-ts119612-xml-lotl" to ::runEtsiTs119612XmlLotlTests,
        "rotation-signer-phases-in-paged-recovery" to ::rotationSignerPhasesInPagedRecovery,
        "durable-shutdown-and-prestaged-genesis" to ::durableShutdownAndPrestagedGenesis,
        "trust-crash-recovery" to ::trustBrokerCommitCrashRecovery,
        "trust-large-archive" to ::trustLargeArchive,
        "trust-hardening-round1" to ::runTrustHardeningRound1Tests,
        "trusted-time-refresh-ipv6-56-48-budgets" to ::trustedTimeRefreshIpv6Slash56And48Budgets,
        "trust-round2" to ::runTrustRound2Tests,
        "trust-round3" to ::runTrustRound3Tests,
        "trust-round22" to ::runTrustRound22Tests,
        "trust-round23" to ::runTrustRound23Tests,
        "trust-round24" to ::runTrustRound24Tests,
        "trust-round25" to ::runTrustRound25Tests,
    )
    val selected = if (args.isEmpty()) tests else {
        check(args.size == 2 && args[0] == "--test") { "usage: --test NAME" }
        linkedMapOf(args[1] to requireNotNull(tests[args[1]]) { "unknown test ${args[1]}" })
    }
    val tls = TestTls // Set up the test hostname before any case uses InetAddress.
    try {
        selected.forEach { (name, test) -> test(); println("PASS $name") }
        println("PROOF trust-publication tests=${selected.size} roots=9 rotation=+24h teardown=744h heartbeat<=15m refresh=challenge32-rtt30-exp60-head-jws-chain chain=jcs-cas-bounded tls=1.3 oracle=compiled-policy")
    } finally {
        runCatching { tls.cleanup() }
    }
}

private fun trustedTimeRefreshReplayWindow() {
    val env = TestEnvironment.create()
    val refresh = TrustedTimeRefreshService(env.profile, env.context, env.anchors, env.timeSigner, env.clock,
        maxActiveChallenges = 3, maxActiveChallengesPerSource = 1)
    val sources = (1..4).map { InetAddress.ofLiteral("192.0.2.$it") }
    val firstRequest = numberedRefreshRequest(env, 0)
    repeat(48) { window ->
        val expiresAt = env.clock.now.plusSeconds(env.profile.refreshExpirySeconds)
        refresh.refresh(firstRequest, sources[0])
        refresh.refresh(numberedRefreshRequest(env, 3 * window + 1), sources[1])
        refresh.refresh(numberedRefreshRequest(env, 3 * window + 2), sources[2])
        env.clock.now = expiresAt.minusNanos(1)
        check(runCatching { refresh.refresh(firstRequest, sources[3]) }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_REPLAY))
        check(runCatching { refresh.refresh(numberedRefreshRequest(env, 3 * window + 3), sources[3]) }
            .exceptionOrNull().isRefusal(RefusalCode.REFRESH_CAPACITY))
        env.clock.now = expiresAt
    }
}

private fun trustedTimeConsumerAcceptedChallengesBounded() {
    val env = TestEnvironment.create()
    val consumer = TrustedTimeConsumer(
        env.profile, env.context, env.timeSigner.keyVersionId,
        mapOf(env.timeSigner.keyVersionId to env.timeSigner.pair.public),
        env.bootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId),
        env.clock,
        maxAcceptedChallenges = 2,
    )
    var mono = 1_000_000L
    val head = env.anchors.current()
    val c1 = consumer.freshChallenge()
    val p1 = env.refresh.refresh(refreshRequest(env, c1)).bytes()
    consumer.verifyAndSeed(p1, c1, head, mono, mono + 1000, mono + 2000, "boot-1")
    check(consumer.acceptedChallengeCount() == 1)

    env.clock.now = env.clock.now.plusSeconds(5)
    mono += Duration.ofSeconds(5).toNanos()
    val c2 = consumer.freshChallenge()
    val p2 = env.refresh.refresh(refreshRequest(env, c2)).bytes()
    consumer.verifyAndSeed(p2, c2, head, mono, mono + 1000, mono + 2000, "boot-1")
    check(consumer.acceptedChallengeCount() == 2)
    check(runCatching { consumer.verifyAndSeed(p2, c2, head, mono, mono + 1000, mono + 2000, "boot-1") }
        .exceptionOrNull().isRefusal(RefusalCode.REFRESH_REPLAY))

    env.clock.now = env.clock.now.plusSeconds(5)
    mono += Duration.ofSeconds(5).toNanos()
    val c3 = consumer.freshChallenge()
    val p3 = env.refresh.refresh(refreshRequest(env, c3)).bytes()
    consumer.verifyAndSeed(p3, c3, head, mono, mono + 1000, mono + 2000, "boot-1")
    check(consumer.acceptedChallengeCount() == 2)
    check(runCatching { consumer.verifyAndSeed(p3, c3, head, mono, mono + 1000, mono + 2000, "boot-1") }
        .exceptionOrNull().isRefusal(RefusalCode.REFRESH_REPLAY))
}

private fun trustedTimeRefreshSourceAdmission() {
    val env = TestEnvironment.create()
    val refresh = TrustedTimeRefreshService(env.profile, env.context, env.anchors, env.timeSigner, env.clock,
        maxActiveChallenges = 4, maxActiveChallengesPerSource = 2)
    val noisy = InetAddress.ofLiteral("192.0.2.1")
    val independent = InetAddress.ofLiteral("192.0.2.2")
    repeat(2) { refresh.refresh(numberedRefreshRequest(env, it), noisy) }
    val newRequest = numberedRefreshRequest(env, 2)
    check(runCatching { refresh.refresh(newRequest, noisy) }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_CAPACITY))
    refresh.refresh(newRequest, independent)
    refresh.refresh(numberedRefreshRequest(env, 3), independent)
}

private fun trustedTimeRefreshIpv6PrefixBucketing() {
    // Bucket identity: same /64 -> same bucket; different /64 -> different; v4-mapped == v4.
    val a = refreshSourceBucket(InetAddress.ofLiteral("2001:db8:1:2::1"))
    val b = refreshSourceBucket(InetAddress.ofLiteral("2001:db8:1:2:ffff:eeee:dddd:9"))
    val c = refreshSourceBucket(InetAddress.ofLiteral("2001:db8:1:3::1"))
    check(a == b && a != c)
    check(refreshSourceBucket(InetAddress.ofLiteral("::ffff:192.0.2.7")) == refreshSourceBucket(InetAddress.ofLiteral("192.0.2.7")))
    check(refreshSourceBucket(InetAddress.ofLiteral("192.0.2.7")) != refreshSourceBucket(InetAddress.ofLiteral("192.0.2.8")))
    check(refreshSourceBucket(null) == null)

    // A single /64 rotating addresses cannot exceed the per-source cap or exhaust the global cap.
    val env = TestEnvironment.create()
    val refresh = TrustedTimeRefreshService(env.profile, env.context, env.anchors, env.timeSigner, env.clock,
        maxActiveChallenges = 4, maxActiveChallengesPerSource = 2)
    refresh.refresh(numberedRefreshRequest(env, 0), InetAddress.ofLiteral("2001:db8:aa:bb::1"))
    refresh.refresh(numberedRefreshRequest(env, 1), InetAddress.ofLiteral("2001:db8:aa:bb::2"))
    for (suffix in 3..20) {
        check(runCatching { refresh.refresh(numberedRefreshRequest(env, 100 + suffix), InetAddress.ofLiteral("2001:db8:aa:bb::$suffix")) }
            .exceptionOrNull().isRefusal(RefusalCode.REFRESH_CAPACITY))
    }
    // Capacity is rejected before parsing: even a malformed body from the saturated /64 gets CAPACITY.
    check(runCatching { refresh.refresh("{".toByteArray(), InetAddress.ofLiteral("2001:db8:aa:bb::99")) }
        .exceptionOrNull().isRefusal(RefusalCode.REFRESH_CAPACITY))
    // Another /64 is admitted independently.
    refresh.refresh(numberedRefreshRequest(env, 2), InetAddress.ofLiteral("2001:db8:aa:bc::1"))
    refresh.refresh(numberedRefreshRequest(env, 3), InetAddress.ofLiteral("2001:db8:aa:bc::2"))
}

private fun trustedTimeRefreshIpv6Slash56And48Budgets() {
    // A-M3: every native IPv6 source is charged against its /64, /56 and /48.
    check(refreshSourceBuckets(InetAddress.ofLiteral("2001:db8:aa:1::1")) ==
        listOf("v6/64:20010db800aa0001", "v6/56:20010db800aa00", "v6/48:20010db800aa"))
    check(refreshSourceBuckets(InetAddress.ofLiteral("192.0.2.7")) == listOf("v4:192.0.2.7"))
    check(refreshSourceBuckets(InetAddress.ofLiteral("::ffff:192.0.2.7")) == listOf("v4:192.0.2.7"))
    check(refreshSourceBuckets(null) == listOf(null))

    val env = TestEnvironment.create()
    check(runCatching {
        TrustedTimeRefreshService(env.profile, env.context, env.anchors, env.timeSigner, env.clock,
            maxActiveChallenges = 64, maxActiveChallengesPerSource = 4, maxActiveChallengesPerIpv6Slash56 = 3)
    }.exceptionOrNull() is IllegalArgumentException)
    check(runCatching {
        TrustedTimeRefreshService(env.profile, env.context, env.anchors, env.timeSigner, env.clock,
            maxActiveChallenges = 64, maxActiveChallengesPerSource = 2, maxActiveChallengesPerIpv6Slash56 = 8, maxActiveChallengesPerIpv6Slash48 = 4)
    }.exceptionOrNull() is IllegalArgumentException)

    val refresh = TrustedTimeRefreshService(env.profile, env.context, env.anchors, env.timeSigner, env.clock,
        maxActiveChallenges = 64, maxActiveChallengesPerSource = 2, maxActiveChallengesPerIpv6Slash56 = 4, maxActiveChallengesPerIpv6Slash48 = 6)
    var number = 0
    fun admit(source: String) { refresh.refresh(numberedRefreshRequest(env, number++), InetAddress.ofLiteral(source)) }
    fun refused(source: String) = runCatching { refresh.refresh(numberedRefreshRequest(env, number++), InetAddress.ofLiteral(source)) }
        .exceptionOrNull().isRefusal(RefusalCode.REFRESH_CAPACITY)
    // Two /64s fill their /56 (budget 4); a third /64 of the same /56 is refused although its /64 is empty.
    admit("2001:db8:aa:1::1"); admit("2001:db8:aa:1::2")
    admit("2001:db8:aa:2::1"); admit("2001:db8:aa:2::2")
    check(refused("2001:db8:aa:3::1"))
    check(refused("2001:db8:aa:ff::1"))
    // Another /56 of the same /48 gets 2 more until the /48 budget (6) is exhausted.
    admit("2001:db8:aa:100::1"); admit("2001:db8:aa:101::1")
    check(refused("2001:db8:aa:200::1"))
    check(refused("2001:db8:aa:ff00::1"))
    // A different /48 and IPv4 sources are unaffected.
    admit("2001:db8:ab:1::1")
    admit("192.0.2.10")
}

private fun trustedTimeRefreshHttpSourceAdmission() {
    val env = TestEnvironment.create()
    for (trustedProxy in listOf(null, "127.0.0.1")) {
        HttpHarness(env, trustedRefreshProxyIp = trustedProxy).use { harness ->
            fun request(challenge: Int, forwarded: String) =
                harness.exchange("POST", "/trusted-time/$RUN_ID/refresh", numberedRefreshRequest(env, challenge), mapOf(
                    "Content-Type" to env.profile.refreshRequestMediaType, "X-Forwarded-For" to forwarded,
                ))
            repeat(64) { check(request(it, "192.0.2.1").statusCode() == 200) }
            val rejected = request(64, "192.0.2.1")
            check(rejected.statusCode() == 429 && JSON.readTree(rejected.body())["code"].asString() == "REFRESH_CAPACITY")
            val independent = request(65, "192.0.2.2")
            check(independent.statusCode() == if (trustedProxy == null) 429 else 200)
            if (trustedProxy != null) check(request(66, "192.0.2.2, 192.0.2.3").statusCode() == 403)
        }
    }
}

private fun numberedRefreshRequest(env: TestEnvironment, number: Int): ByteArray =
    refreshRequest(env, B64.encodeToString(ByteBuffer.allocate(env.profile.challengeOctets).putInt(number).array()))

private fun bootstrapRotationFinalization() {
    val env = TestEnvironment.create()
    val profile = env.profile
    check(profile.rootCardinality == 9 && profile.activeTrustDomainIds.size == 9)
    check(profile.rotationHours == 24L && profile.projection.signedValidityHours == 24L &&
        profile.projection.heartbeatMinutes == 15L && profile.finalTeardownValidityHours == 744L)
    val initial = env.projections.current()
    check(initial.sequence == 0L && initial.issuedAt == RUN_START && initial.expiresAt == RUN_START.plus(Duration.ofHours(24)))
    check(initial.signerKeyVersionId == env.currentTrustSigner.keyVersionId)
    val decision0 = decision(initial)
    check((decision0["trust_domains"] as ArrayNode).size() == 9)
    val initialHistory = decision0["key_history"] as ArrayNode
    val nextRows = (0 until initialHistory.size()).map { initialHistory[it] as ObjectNode }.filter { it.text("state") == "NEXT" }
    check(nextRows.single().text("key_version_id") == env.successorTrustSigner.keyVersionId)

    env.clock.now = RUN_START.plus(Duration.ofMinutes(15))
    val winners = AtomicInteger()
    val ready = CountDownLatch(2)
    val start = CountDownLatch(1)
    val threads = List(2) {
        Thread {
            ready.countDown(); start.await()
            if (env.projections.heartbeatIfDue()) winners.incrementAndGet()
        }.also(Thread::start)
    }
    ready.await(); start.countDown(); threads.forEach(Thread::join)
    check(winners.get() == 1 && env.projections.current().sequence == 1L)
    check(env.projections.current().decisionPayload == initial.decisionPayload) { "heartbeat changed decision content" }

    env.clock.now = RUN_START.plus(Duration.ofHours(24))
    val rotated = requireNotNull(env.projections.rotateIfDue())
    check(rotated.issuedAt == RUN_START.plus(Duration.ofHours(24)) && rotated.signerKeyVersionId == env.successorTrustSigner.keyVersionId)
    val rotatedHistory = decision(rotated)["key_history"] as ArrayNode
    val rotatedRows = (0 until rotatedHistory.size()).map { rotatedHistory[it] as ObjectNode }
    check(rotatedRows.single { it.text("key_version_id") == env.currentTrustSigner.keyVersionId }.text("signing_not_after") == rotated.issuedAt.toString())
    check(rotatedRows.single { it.text("key_version_id") == env.successorTrustSigner.keyVersionId }.text("signing_not_before") == rotated.issuedAt.toString())

    check(runCatching { TestEnvironment.create(successorNotAfter = RUN_START.plus(Duration.ofHours(24))) }.exceptionOrNull()
        .isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)) { "zero-length successor interval was accepted" }
    check(runCatching { TestEnvironment.create(successorNotAfter = TEARDOWN.plusSeconds(1)) }.exceptionOrNull()
        .isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)) { "post-teardown successor interval was accepted" }

    val missed = TestEnvironment.create()
    missed.clock.now = RUN_START.plus(Duration.ofHours(24)).plusSeconds(1)
    check(runCatching { missed.projections.rotateIfDue() }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    check(missed.projections.failedRotationRecorded())

    env.clock.now = TEARDOWN.minusSeconds(60)
    check(env.anchors.heartbeatIfDue())
    val priorTime = env.anchors.current()
    env.clock.now = TEARDOWN
    val finalAnchor = env.anchors.prepareFinalAtTeardown()
    val rows = env.finalStatus.rows
    val snapshotDigest = env.finalStatus.snapshotDigest
    val anchorDigest = sha256Hex(finalAnchor.compact.bytes())
    check(env.anchors.current() == priorTime)
    check(runCatching { env.anchors.chainPage(finalAnchor.sequence, finalAnchor.sequence) }
        .exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    for (malformed in listOf(rows.reversed(), listOf(rows[0], rows[0]), listOf(rows[0].copy(listUri = rows.last().listUri)))) {
        check(runCatching { env.projections.finalizeAtTeardown(malformed, snapshotDigest, anchorDigest) }
            .exceptionOrNull() is IllegalArgumentException)
    }
    fun finalRejected(candidate: List<FinalStatusListDigest> = rows, snapshot: String = snapshotDigest, anchor: String = anchorDigest) {
        check(runCatching { env.projections.finalizeAtTeardown(candidate, snapshot, anchor) }
            .exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
        check(env.anchors.current() == priorTime)
    }
    finalRejected(rows.dropLast(1))
    finalRejected(anchor = "1".repeat(64))
    env.finalStatus.snapshotAvailable = false
    finalRejected()
    env.finalStatus.snapshotAvailable = true
    env.finalStatus.unavailableUri = rows.first().listUri
    finalRejected()
    env.finalStatus.unavailableUri = null
    val final = env.projections.finalizeAtTeardown(rows, snapshotDigest, anchorDigest)
    check(final.issuedAt == TEARDOWN && final.expiresAt == TEARDOWN.plus(Duration.ofHours(744)))
    check(env.anchors.current() == finalAnchor)
    val finalBinding = decision(final)["final_teardown_publication"] as ObjectNode
    check(finalBinding.text("final_pid_status_snapshot_digest") == snapshotDigest &&
        finalBinding.text("final_trusted_time_anchor_digest") == anchorDigest &&
        finalBinding.text("teardown_at") == TEARDOWN.toString())
    check(finalBinding["final_status_list_digests"].toList().map { it["compact_jwt_sha256"].asString() } ==
        rows.map(FinalStatusListDigest::compactJwtSha256))
    check(runCatching { env.projections.heartbeatIfDue(); env.projections.publishDecisionChange(TEARDOWN.plusSeconds(1), decision(final)) }
        .exceptionOrNull().isRefusal(RefusalCode.FINALIZED))

    val tamperedPayload = JSON.readTree(env.bootstrap.payload.bytes()) as ObjectNode
    (tamperedPayload["trust_roots"] as ArrayNode).remove(8)
    fun bootstrapRejected(payload: ObjectNode) {
        val tampered = signCompact(profile, env.bootstrapSigner, profile.bootstrapTyp, payload)
        check(runCatching { BootstrapVerifier(profile).verify(tampered.bytes(), sha256Hex(env.bootstrapSigner.publicKeySpki()),
            env.bootstrapSigner.pair.public) }.exceptionOrNull().isRefusal(RefusalCode.BOOTSTRAP_INVALID))
    }
    bootstrapRejected(tamperedPayload)
    bootstrapRejected((JSON.readTree(env.bootstrap.payload.bytes()) as ObjectNode).also {
        it.put("generated_at", RUN_START.minus(Duration.ofMinutes(16)).toString())
    })
    bootstrapRejected((JSON.readTree(env.bootstrap.payload.bytes()) as ObjectNode).also {
        it.put("expires_at", RUN_START.plus(Duration.ofHours(24)).toString())
    })
    bootstrapRejected((JSON.readTree(env.bootstrap.payload.bytes()) as ObjectNode).also {
        val row = (it["key_history"] as ArrayNode)[0] as ObjectNode
        (row["public_jwk"] as ObjectNode).put("kid", "forbidden")
    })
    bootstrapRejected((JSON.readTree(env.bootstrap.payload.bytes()) as ObjectNode).also {
        ((it["key_history"] as ArrayNode)[0] as ObjectNode).put("state", "NEXT")
    })
    val zero32 = B64.encodeToString(ByteArray(32))
    val p256PrimeBytes = java.math.BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
        .toByteArray().let { raw -> if (raw.size == 33 && raw[0] == 0.toByte()) raw.copyOfRange(1, 33) else raw }
    val p256PrimeB64 = B64.encodeToString(p256PrimeBytes)
    for ((badX, badY) in listOf(zero32 to zero32, p256PrimeB64 to zero32)) {
        val badJwk = JSON.createObjectNode().put("kty", "EC").put("crv", "P-256").put("x", badX).put("y", badY)
        check(runCatching { BootstrapVerifier(profile).verifyJwk(badJwk) }.exceptionOrNull()
            .isRefusal(RefusalCode.BOOTSTRAP_INVALID))
        bootstrapRejected((JSON.readTree(env.bootstrap.payload.bytes()) as ObjectNode).also {
            val history = it["key_history"] as ArrayNode
            val ecRow = (0 until history.size()).map { index -> history[index] as ObjectNode }
                .first { row -> (row["public_jwk"] as ObjectNode).text("kty") == "EC" }
            ecRow.set("public_jwk", badJwk.deepCopy())
        })
    }
}

private fun challengeBoundTrustedTime() {
    val env = TestEnvironment.create()
    env.clock.now = RUN_START.plusSeconds(10)
    val challenge = "A".repeat(43).let { B64.encodeToString(ByteArray(32) { 7 }) }
    check(decodeB64(challenge).size == 32 && '=' !in challenge)
    val request = refreshRequest(env, challenge)
    val proof = env.refresh.refresh(request)
    val consumer = timeConsumer(env)
    val head = env.anchors.current()
    val seed = consumer.verifyAndSeed(proof.bytes(), challenge, head, 1_000L, 1_000_000_000L, 2_000_000_000L, "boot-a")
    check(seed.anchorSequence == head.sequence && seed.anchorDigest == sha256Hex(head.compact.bytes()))
    check(consumer.trustedNow(seed.monotonicReadingNanos + Duration.ofHours(1).toNanos(), "boot-a", "LOW") == seed.signedUtc.plus(Duration.ofHours(1)))
    check(runCatching { env.refresh.refresh(request) }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_REPLAY))
    check(runCatching { consumer.verifyAndSeed(proof.bytes(), challenge, head, 0, 1, 1, "boot-a") }
        .exceptionOrNull().isRefusal(RefusalCode.REFRESH_REPLAY))
    check(runCatching { consumer.trustedNow(seed.monotonicReadingNanos + 1, "boot-b", "LOW") }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_REBOOT))
    check(runCatching { consumer.trustedNow(seed.monotonicReadingNanos + Duration.ofHours(24).plusSeconds(1).toNanos(), "boot-a", "LOW") }
        .exceptionOrNull().isRefusal(RefusalCode.REFRESH_STALE))
    check(runCatching { consumer.trustedNow(seed.monotonicReadingNanos, "boot-a", "HIGH") }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_STALE))

    fun fresh(): Triple<TestEnvironment, String, ExactBytes> {
        val candidate = TestEnvironment.create()
        candidate.clock.now = RUN_START.plusSeconds(10)
        val c = B64.encodeToString(ByteArray(32) { 9 })
        return Triple(candidate, c, candidate.refresh.refresh(refreshRequest(candidate, c)))
    }
    fresh().also { (candidate, c, p) ->
        val client = timeConsumer(candidate)
        check(runCatching { client.verifyAndSeed(p.bytes(), B64.encodeToString(ByteArray(32) { 8 }), candidate.anchors.current(),
            0, 1, 1, "boot") }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_WRONG_CHALLENGE))
        check(client.diagnosticState() == null && c.isNotEmpty())
    }
    fresh().also { (candidate, c, p) ->
        val client = timeConsumer(candidate)
        check(runCatching { client.verifyAndSeed(p.bytes(), c, candidate.anchors.current(), 0,
            Duration.ofSeconds(31).toNanos(), Duration.ofSeconds(31).toNanos(), "boot") }
            .exceptionOrNull().isRefusal(RefusalCode.REFRESH_RTT))
    }
    fresh().also { (candidate, c, p) ->
        val captured = candidate.anchors.current()
        candidate.clock.now = candidate.clock.now.minus(Duration.ofMinutes(6))
        val client = timeConsumer(candidate)
        check(runCatching { client.verifyAndSeed(p.bytes(), c, captured, 0, 1, 1, "boot") }
            .exceptionOrNull().isRefusal(RefusalCode.REFRESH_SKEW))
    }
    fresh().also { (candidate, c, p) ->
        val client = timeConsumer(candidate)
        val head = candidate.anchors.current()
        val signedTime = candidate.clock.now
        check(runCatching { client.verifyAndSeed(p.bytes(), c, head, 0, 1,
            Duration.ofSeconds(candidate.profile.refreshExpirySeconds).toNanos(), "boot") }
            .exceptionOrNull().isRefusal(RefusalCode.REFRESH_EXPIRED))
        candidate.clock.now = signedTime.plusSeconds(candidate.profile.refreshExpirySeconds + 1)
        check(client.verifyAndSeed(p.bytes(), c, head, 0, 1, 1, "boot").signedUtc == signedTime)
    }
    fresh().also { (candidate, c, p) ->
        val real = candidate.anchors.current()
        val wrong = real.copy(compact = ExactBytes(ascii("wrong-head")))
        val client = timeConsumer(candidate)
        check(runCatching { client.verifyAndSeed(p.bytes(), c, wrong, 0, 1, 1, "boot") }
            .exceptionOrNull().isRefusal(RefusalCode.REFRESH_WRONG_HEAD))
    }
    run {
        val rollbackChallenge = B64.encodeToString(ByteArray(32) { 10 })
        val rollbackHead = signedTimeHead(env, -1L, "f".repeat(64), env.clock.now)
        val rollbackProof = refreshProof(env, env.timeSigner, rollbackChallenge, rollbackHead, env.clock.now)
        check(runCatching { consumer.verifyAndSeed(rollbackProof.bytes(), rollbackChallenge, rollbackHead, 0, 1, 1, "boot-a") }
            .exceptionOrNull().isRefusal(RefusalCode.REFRESH_ROLLBACK))
        check(consumer.diagnosticState() == seed)
    }
    run {
        val forkChallenge = B64.encodeToString(ByteArray(32) { 11 })
        val forkHead = signedTimeHead(env, 0L, "0".repeat(64), env.clock.now.plusSeconds(1))
        val forkProof = refreshProof(env, env.timeSigner, forkChallenge, forkHead, env.clock.now)
        check(runCatching { consumer.verifyAndSeed(forkProof.bytes(), forkChallenge, forkHead, 0, 1, 1, "boot-a") }
            .exceptionOrNull().isRefusal(RefusalCode.REFRESH_FORK))
        check(consumer.diagnosticState() == seed)
    }
    run {
        val wrongSigner = TestSigner(env.profile.trustedTime.logicalKeyId)
        val wrongChallenge = B64.encodeToString(ByteArray(32) { 12 })
        val wrongProof = refreshProof(env, wrongSigner, wrongChallenge, head, env.clock.now)
        val client = timeConsumer(env)
        check(runCatching { client.verifyAndSeed(wrongProof.bytes(), wrongChallenge, head, 0, 1, 1, "boot") }
            .exceptionOrNull().isRefusal(RefusalCode.REFRESH_WRONG_SIGNER))
    }
    run {
        val staleChallenge = B64.encodeToString(ByteArray(32) { 13 })
        env.clock.now = env.clock.now.plus(Duration.ofHours(24))
        val staleHead = signedTimeHead(env, 1L, seed.anchorDigest,
            env.clock.now.minus(Duration.ofHours(24)), env.clock.now)
        val staleProof = refreshProof(env, env.timeSigner, staleChallenge, staleHead, env.clock.now)
        check(runCatching { consumer.verifyAndSeed(staleProof.bytes(), staleChallenge, staleHead, 0, 1, 1, "boot-a") }
            .exceptionOrNull().isRefusal(RefusalCode.REFRESH_STALE))
        check(consumer.diagnosticState() == seed)
    }
}

private fun delayedTrustedTimeVerification() {
    val env = TestEnvironment.create()
    val head = env.anchors.current()
    val serverTime = head.expiresAt.minusSeconds(10)
    env.clock.now = serverTime
    val consumer = timeConsumer(env)
    val challenge = consumer.freshChallenge()
    val proof = env.refresh.refresh(refreshRequest(env, challenge)).bytes()
    val receivedAt = Duration.ofSeconds(1).toNanos()

    fun verifyAfter(seconds: Long) =
        consumer.verifyAndSeed(proof, challenge, head, 0, receivedAt, receivedAt + Duration.ofSeconds(seconds).toNanos(), "boot")

    check(runCatching { verifyAfter(20) }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_STALE))
    check(consumer.diagnosticState() == null)
    verifyAfter(5)
    check(consumer.trustedNow(receivedAt + Duration.ofSeconds(5).toNanos(), "boot", "LOW") == serverTime.plusSeconds(5))
    val expiry = receivedAt + Duration.ofSeconds(10).toNanos()
    check(consumer.trustedNow(expiry - 1, "boot", "LOW") == head.expiresAt.minusNanos(1))
    check(runCatching { consumer.trustedNow(expiry, "boot", "LOW") }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_STALE))
}

private fun refreshHeadChainBreak() {
    val env = TestEnvironment.create()
    env.clock.now = RUN_START.plusSeconds(10)
    val consumer = timeConsumer(env)
    val initialChallenge = B64.encodeToString(ByteArray(32) { 21 })
    val initialHead = env.anchors.current()
    val initialProof = refreshProof(env, env.timeSigner, initialChallenge, initialHead, env.clock.now)
    val seed = consumer.verifyAndSeed(initialProof.bytes(), initialChallenge, initialHead, 0L, 1L, 1L, "boot-chain")

    val forgedChallenge = B64.encodeToString(ByteArray(32) { 22 })
    val signedSuccessor = signedTimeHead(env, 1L, seed.anchorDigest, RUN_START.plusSeconds(10))
    val signedBytes = signedSuccessor.compact.bytes()
    val signatureStart = signedBytes.indexOfLast { it == '.'.code.toByte() } + 1
    check(signatureStart > 0)
    val forgedBytes = signedBytes.copyOf().also {
        it[signatureStart] = if (it[signatureStart] == 'A'.code.toByte()) 'B'.code.toByte() else 'A'.code.toByte()
    }
    val forgedHead = signedSuccessor.copy(compact = ExactBytes(forgedBytes))
    val forgedProof = refreshProof(env, env.timeSigner, forgedChallenge, forgedHead, env.clock.now)
    check(runCatching { consumer.verifyAndSeed(forgedProof.bytes(), forgedChallenge, forgedHead, 0L, 1L, 1L, "boot-chain") }
        .exceptionOrNull().isRefusal(RefusalCode.REFRESH_CHAIN_BREAK)) { "forged captured-head JWS was accepted" }
    check(consumer.diagnosticState() == seed) { "forged head changed trusted time/head state" }

    val brokenChallenge = B64.encodeToString(ByteArray(32) { 23 })
    val brokenHead = signedTimeHead(env, 1L, "f".repeat(64), RUN_START.plusSeconds(10))
    val brokenProof = refreshProof(env, env.timeSigner, brokenChallenge, brokenHead, env.clock.now)
    check(runCatching { consumer.verifyAndSeed(brokenProof.bytes(), brokenChallenge, brokenHead, 0L, 1L, 1L, "boot-chain") }
        .exceptionOrNull().isRefusal(RefusalCode.REFRESH_CHAIN_BREAK)) { "signed non-contiguous captured head was accepted" }
    check(consumer.diagnosticState() == seed) { "broken chain changed trusted time/head state" }
}

private fun refreshTrustedTimeCatchUp() {
    val env = TestEnvironment.create()
    val consumer = timeConsumer(env)
    fun advance(count: Int) = repeat(count) {
        env.clock.now = env.clock.now.plus(Duration.ofMinutes(env.profile.trustedTime.heartbeatMinutes))
        check(env.anchors.heartbeatIfDue())
    }
    fun pages(first: Long, target: Long): List<ByteArray> = buildList {
        var next = first
        while (next <= target) {
            val page = env.anchors.chainPage(next, target)
            add(Jcs.encode(page))
            next = page["last_sequence"].asLong() + 1
        }
    }
    fun challenge(value: Int) = B64.encodeToString(ByteArray(32) { value.toByte() })

    advance(env.profile.chainObjectCardinalityMaximum + 1)
    val firstTip = env.anchors.current()
    val firstPages = pages(0, firstTip.sequence)
    check(firstPages.size > 1)
    val firstChallenge = challenge(81)
    val firstProof = env.refresh.refresh(refreshRequest(env, firstChallenge)).bytes()
    fun seedFirst(pages: List<ByteArray>) =
        consumer.verifyAndSeed(firstProof, firstChallenge, firstTip, 0, 1, 1, "boot-first", chainPages = pages)
    check(runCatching { seedFirst(firstPages.dropLast(1)) }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_CHAIN_BREAK))
    check(runCatching { seedFirst(firstPages.drop(1)) }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_CHAIN_BREAK))
    check(consumer.diagnosticState() == null)
    val firstSeed = seedFirst(firstPages)
    check(firstSeed.anchorSequence == firstTip.sequence && firstSeed.anchorDigest == sha256Hex(firstTip.compact.bytes()))

    advance(2)
    val nextTip = env.anchors.current()
    check(nextTip.sequence == firstTip.sequence + 2)
    val successors = pages(firstTip.sequence + 1, nextTip.sequence)
    val nextChallenge = challenge(82)
    val nextProof = env.refresh.refresh(refreshRequest(env, nextChallenge)).bytes()
    val changedPage = JSON.readTree(successors.first()) as ObjectNode
    val intervening = changedPage["objects"] as ArrayNode
    val compact = intervening[0].asString()
    val signatureStart = compact.lastIndexOf('.') + 1
    intervening.set(0, JSON.nodeFactory.stringNode(
        compact.replaceRange(signatureStart, signatureStart + 1, if (compact[signatureStart] == 'A') "B" else "A"),
    ))
    fun seedNext(proof: ByteArray, pages: List<ByteArray>) =
        consumer.verifyAndSeed(proof, nextChallenge, nextTip, 1, 2, 2, "boot-after-offline", chainPages = pages)
    check(runCatching { seedNext(nextProof, listOf(Jcs.encode(changedPage)) + successors.drop(1)) }
        .exceptionOrNull().isRefusal(RefusalCode.REFRESH_CHAIN_BREAK))
    val wrongHeadProof = refreshProof(env, env.timeSigner, nextChallenge, firstTip, env.clock.now).bytes()
    check(runCatching { seedNext(wrongHeadProof, successors) }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_WRONG_HEAD))
    check(consumer.diagnosticState() == firstSeed && consumer.trustedNow(1, "boot-first", "LOW") == firstSeed.signedUtc)

    val nextSeed = seedNext(nextProof, successors)
    check(nextSeed.anchorSequence == nextTip.sequence && nextSeed.anchorDigest == sha256Hex(nextTip.compact.bytes()))
    check(consumer.trustedNow(2, "boot-after-offline", "LOW") == nextSeed.signedUtc)
    check(runCatching { consumer.trustedNow(2, "boot-first", "LOW") }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_REBOOT))
}

private fun refreshTrustedTimeSignedHeadExpiry() {
    val env = TestEnvironment.create()
    val direct = timeConsumer(env)
    val genesis = env.anchors.current()
    val firstChallenge = B64.encodeToString(ByteArray(32) { 83 })
    val firstProof = env.refresh.refresh(refreshRequest(env, firstChallenge))
    direct.verifyAndSeed(firstProof.bytes(), firstChallenge, genesis, 0, 1, 1, "boot")
    env.clock.now = RUN_START.plus(Duration.ofMinutes(15))
    check(env.anchors.heartbeatIfDue())
    val head = env.anchors.current()
    check(head.sequence == 1L)
    val malformed = signedTimeHead(env, 1, sha256Hex(genesis.compact.bytes()), head.issuedAt,
        head.issuedAt.plus(Duration.ofHours(23)))
    val malformedChallenge = B64.encodeToString(ByteArray(32) { 85 })
    val malformedProof = refreshProof(env, env.timeSigner, malformedChallenge, malformed, env.clock.now)
    check(runCatching { direct.verifyAndSeed(malformedProof.bytes(), malformedChallenge, malformed, 2, 3, 3, "boot") }
        .exceptionOrNull().isRefusal(RefusalCode.REFRESH_CHAIN_BREAK))
    val page = Jcs.encode(env.anchors.chainPage(0, head.sequence))
    val signedTime = head.expiresAt.minusSeconds(20)
    env.clock.now = signedTime
    val challenge = B64.encodeToString(ByteArray(32) { 84 })
    val proof = env.refresh.refresh(refreshRequest(env, challenge))
    env.clock.now = signedTime.plusSeconds(30)
    check(env.clock.now > head.expiresAt)
    for ((consumer, pages) in listOf(direct to emptyList(), timeConsumer(env) to listOf(page))) {
        val seed = consumer.verifyAndSeed(proof.bytes(), challenge, head, 2, 3, 3, "boot", chainPages = pages)
        check(seed.signedUtc == signedTime)
        val boundary = seed.monotonicReadingNanos + Duration.ofSeconds(20).toNanos()
        check(consumer.trustedNow(boundary - 1, "boot", "LOW") == head.expiresAt.minusNanos(1))
        for (at in listOf(boundary, boundary + 1)) {
            check(runCatching { consumer.trustedNow(at, "boot", "LOW") }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_STALE))
        }
        // Fresh proof over a >1h-old anchor cannot authorize ELEVATED use.
        check(runCatching { consumer.trustedNow(seed.monotonicReadingNanos, "boot", "ELEVATED") }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_STALE))
        check(runCatching { consumer.trustedNow(boundary - 1, "boot", "ELEVATED") }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_STALE))
    }
}

private fun boundedAtomicChainRecovery() {
    val env = TestEnvironment.create()
    repeat(121) { index ->
        env.clock.now = RUN_START.plus(Duration.ofMinutes(15L * (index + 1)))
        check(env.anchors.heartbeatIfDue())
    }
    val target = env.anchors.current()
    check(target.sequence == 121L)
    val firstPage = Jcs.encode(env.anchors.chainPage(0, target.sequence))
    val secondPage = Jcs.encode(env.anchors.chainPage(120, target.sequence))
    val firstNode = JSON.readTree(firstPage) as ObjectNode
    check((firstNode["objects"] as ArrayNode).size() == 120 && firstNode["has_more"].asBoolean())
    val genesis = env.bootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId)
    val recovery = ChainRecovery(env.profile, env.profile.trustedTime, env.context, listOf(env.timeSigner), genesis, env.clock)
    val accepted = recovery.accept(listOf(firstPage, secondPage), target.sequence, sha256Hex(target.compact.bytes()))
    check(accepted.sequence == target.sequence)

    fun rejected(pages: List<ByteArray>, sequence: Long = target.sequence, digest: String = sha256Hex(target.compact.bytes())) {
        val candidate = ChainRecovery(env.profile, env.profile.trustedTime, env.context, listOf(env.timeSigner), genesis, env.clock)
        check(runCatching { candidate.accept(pages, sequence, digest) }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
        check(candidate.acceptedHead() == null)
        check(recovery.acceptedHead()?.sequence == accepted.sequence && recovery.acceptedHead()?.compact == accepted.compact)
    }
    val wrongNamespace = (JSON.readTree(firstPage) as ObjectNode).also { it.put("run_id", "BBBBBBBBBBBBBBBBBBBBBB") }
    rejected(listOf(Jcs.encode(wrongNamespace), secondPage))
    val missing = (JSON.readTree(firstPage) as ObjectNode).also { (it["objects"] as ArrayNode).remove(10) }
    rejected(listOf(Jcs.encode(missing), secondPage))
    val gap = (JSON.readTree(firstPage) as ObjectNode).also { it.put("first_sequence", 1) }
    rejected(listOf(Jcs.encode(gap), secondPage))
    val wrongTarget = (JSON.readTree(firstPage) as ObjectNode).also { it.put("target_head_sequence", target.sequence - 1) }
    rejected(listOf(Jcs.encode(wrongTarget), secondPage))
    val fork = (JSON.readTree(firstPage) as ObjectNode).also { it.put("target_head_digest", "f".repeat(64)) }
    rejected(listOf(Jcs.encode(fork), secondPage))
    val oversize = (JSON.readTree(firstPage) as ObjectNode).also {
        (it["objects"] as ArrayNode).set(0, "A".repeat(env.profile.chainObjectMaximumBytes + 1))
    }
    rejected(listOf(Jcs.encode(oversize), secondPage))
    val invalidSignature = (JSON.readTree(firstPage) as ObjectNode).also {
        val objects = it["objects"] as ArrayNode
        val value = objects[0].asString()
        objects.set(0, value.dropLast(1) + if (value.last() == 'A') "B" else "A")
    }
    rejected(listOf(Jcs.encode(invalidSignature), secondPage))
    val chainBreak = (JSON.readTree(firstPage) as ObjectNode).also {
        val objects = it["objects"] as ArrayNode
        objects.set(0, chainObject(env, 0, "f".repeat(64), RUN_START))
    }
    rejected(listOf(Jcs.encode(chainBreak), secondPage))

    check(runCatching { recovery.accept(listOf(firstPage, secondPage), target.sequence, sha256Hex(target.compact.bytes())) }
        .exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    check(recovery.acceptedHead()?.sequence == accepted.sequence)

    val partial = ChainRecovery(env.profile, env.profile.trustedTime, env.context, listOf(env.timeSigner), genesis, env.clock)
    check(runCatching { partial.accept(listOf(firstPage), target.sequence, sha256Hex(target.compact.bytes())) }
        .exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    check(partial.acceptedHead() == null)
    val expired = ChainRecovery(env.profile, env.profile.trustedTime, env.context, listOf(env.timeSigner), genesis, env.clock)
    val genesisPage = Jcs.encode(env.anchors.chainPage(0, 0))
    check(runCatching { expired.accept(listOf(genesisPage), 0, genesis) }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    check(expired.acceptedHead() == null) { "expired historical anchor became current decision data" }
}

private fun tlsAndDisabledBoundaries() {
    val env = TestEnvironment.create()
    HttpHarness(env).use { harness ->
        val projection = harness.exchange("GET", "/projection/$RUN_ID/current.jws")
        check(projection.statusCode() == 200 && projection.sslSession().orElseThrow().protocol == "TLSv1.3")
        check(projection.headers().firstValue("cache-control").orElse("") == env.profile.currentResponseCacheControl)
        check(harness.exchange("GET", "/trusted-time/$RUN_ID/current.jws").statusCode() == 200)
        val challenge = B64.encodeToString(ByteArray(32) { 4 })
        val refresh = harness.exchange("POST", "/trusted-time/$RUN_ID/refresh", refreshRequest(env, challenge), mapOf(
            "Content-Type" to env.profile.refreshRequestMediaType, "Accept" to env.profile.refreshResponseMediaType,
        ))
        check(refresh.statusCode() == 200 && refresh.headers().firstValue("cache-control").orElse("") == "no-store")
        check(harness.exchange("GET", "/projection/$RUN_ID/current.jws", headers = mapOf("Authorization" to "Bearer x")).statusCode() == 403)
        check(harness.exchange("GET", "/projection/$RUN_ID/current.jws?business_id=x").statusCode() == 403)
        listOf("/v1/external-trust", "/v1/catalogue", "/v1/provider-registry", "/v1/presentation/trusted-time").forEach {
            check(harness.exchange("POST", it, ByteArray(0), mapOf("Content-Type" to "application/json")).statusCode() == 404)
        }
        val tls12 = HttpClient.newBuilder().sslContext(harness.sslContext())
            .sslParameters(SSLParameters().also { it.protocols = arrayOf("TLSv1.2") }).build()
        check(runCatching { tls12.send(HttpRequest.newBuilder(URI("https://$HOST:${harness.port()}/projection/$RUN_ID/current.jws"))
            .GET().build(), HttpResponse.BodyHandlers.discarding()) }.isFailure)
        tls12.close()
    }
    val compose = Files.readString(Path.of("services/trust-publication/compose.yaml"))
    check("network_mode: \"none\"" in compose && "credential" !in compose.lowercase() && "fetch-worker" !in compose.lowercase())
    check(runCatching { ProductionTrustRuntime.load(env.profile, mapOf("BGOW_EU_TRUST_CREDENTIAL" to "forbidden"), readOnly = false) }.isFailure)
    val source = Files.walk(Path.of("services/trust-publication/src/main")).use { paths -> paths.filter(Files::isRegularFile)
        .filter { it.toString().endsWith(".kt") }.map(Files::readString).toList().joinToString("\n") }
    listOf("qualified_timestamp_claim", "external_conformity_claim", "production_root_claim").forEach { check(it !in source.lowercase()) }
}

private fun sealedHttpPublication() {
    val env = TestEnvironment.create()
    val initial = env.projections.current()
    env.clock.now = RUN_START.plus(Duration.ofHours(24))
    check(env.projections.rotateIfDue() != null)
    env.clock.now = TEARDOWN
    val anchor = env.anchors.finalizeAtTeardown()
    val final = env.projections.finalizeAtTeardown(env.finalStatus.rows, env.finalStatus.snapshotDigest,
        sha256Hex(anchor.compact.bytes()))
    val directory = Files.createTempDirectory("bgow-trust-archive-")
    try {
        val bootstrapPath = directory.resolve("bootstrap.jws")
        val signerPath = directory.resolve("bootstrap-spki.der")
        val projectionPath = directory.resolve("projection.json")
        val timePath = directory.resolve("time.json")
        val bootstrapPayload = JSON.readTree(env.bootstrap.payload.bytes()) as ObjectNode
        Files.write(bootstrapPath, signCompact(env.profile, env.bootstrapSigner, env.profile.bootstrapTyp, bootstrapPayload).bytes())
        Files.write(signerPath, env.bootstrapSigner.publicKeySpki())
        listOf(Triple(projectionPath, env.profile.projection, env.projectionPersistence),
            Triple(timePath, env.profile.trustedTime, env.timePersistence)).forEach { (path, artifact, store) ->
            val namespace = ProjectionNamespace(artifact.artifactId, env.context.profileId, RUN_ID)
            val state = requireNotNull(store.load(namespace))
            val fileStore = FileChainPersistence(path)
            check(fileStore.compareAndSwap(namespace, null, null, state))
            if (artifact == env.profile.trustedTime) {
                check(fileStore.storePreparedFinal(namespace, sha256Hex(state.objects.last().bytes()), anchor.compact))
            }
        }
        val config = mapOf(
            "BGOW_TRUST_RUN_ID" to RUN_ID, "BGOW_TRUST_BOOTSTRAP_PATH" to bootstrapPath.toString(),
            "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_PATH" to signerPath.toString(),
            "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_SHA256" to sha256Hex(env.bootstrapSigner.publicKeySpki()),
            "BGOW_TRUST_PROJECTION_CHAIN_PATH" to projectionPath.toString(), "BGOW_TRUST_TIME_CHAIN_PATH" to timePath.toString(),
        )
        env.clock.now = TEARDOWN.plusSeconds(1)
        val inputs = ProductionTrustRuntime.load(env.profile, config, readOnly = true, env.clock)
        HttpHarness(inputs, readOnly = true).use { harness ->
            val health = harness.exchange("GET", "/health")
            check(health.statusCode() == 200 && health.headers().firstValue("cache-control").orElse("") == "no-store")
            val current = "/projection/$RUN_ID/current.jws"
            val response = harness.exchange("GET", current)
            check(response.statusCode() == 200 && response.body().contentEquals(final.compact.bytes()))
            check(response.headers().firstValue("cache-control").orElse("") == env.profile.currentResponseCacheControl)
            val head = harness.exchange("HEAD", current)
            check(head.statusCode() == 200 && head.body().isEmpty() &&
                head.headers().firstValue("etag") == response.headers().firstValue("etag") &&
                head.headers().firstValueAsLong("content-length").orElse(-1) == response.body().size.toLong())
            val page = "/projection/$RUN_ID/chain-page/0/through/${final.sequence}.json"
            val chain = harness.exchange("GET", page)
            check(chain.statusCode() == 200 && chain.headers().firstValue("cache-control").orElse("") == "no-store")
            val objects = JSON.readTree(chain.body())["objects"]
            check(objects[0].asString() == initial.compact.bytes().toString(Charsets.US_ASCII))
            check(objects[final.sequence.toInt()].asString() == final.compact.bytes().toString(Charsets.US_ASCII))
            check(harness.exchange("HEAD", page).let { it.statusCode() == 200 && it.body().isEmpty() })
            check(harness.exchange("POST", current).statusCode() == 405)
            check(harness.exchange("HEAD", "/projection/foreign/current.jws").statusCode() == 404)
            val refresh = harness.exchange("POST", "/trusted-time/$RUN_ID/refresh",
                refreshRequest(env, B64.encodeToString(ByteArray(32))), mapOf("Content-Type" to env.profile.refreshRequestMediaType))
            check(refresh.statusCode() == 403)
        }
        check(runCatching { ProductionTrustRuntime.load(env.profile, config + ("BGOW_TRUST_RUN_ID" to "foreign"),
            readOnly = true, env.clock) }.isFailure)
        val badArchive = JSON.readTree(Files.readAllBytes(projectionPath)) as ObjectNode
        (badArchive["objects"] as ArrayNode).set(final.sequence.toInt(), java.util.Base64.getEncoder().encodeToString("unsigned".toByteArray()))
        Files.write(projectionPath, Jcs.encode(badArchive))
        check(runCatching { ProductionTrustRuntime.load(env.profile, config, readOnly = true, env.clock) }
            .exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    } finally {
        Files.list(directory).use { paths -> paths.forEach(Files::delete) }
        Files.delete(directory)
    }
}

// Independent FULL publication expectation: actor, logical key and namespace.
// It is compared against the OPS-KEYS implementation lock, not derived from it.
private val FULL_ONLINE_PUBLICATIONS = listOf(
    Triple("RP-SYN-BROWSER-INTERMEDIARY", "browser-intermediary-request-signer", "browser-intermediary-request"),
    Triple("RP-SYN-DEMO-MEMBERSHIP-A", "membership-rp-a-request-signer", "membership-rp-a-request"),
    Triple("RP-SYN-DEMO-MEMBERSHIP-B", "membership-rp-b-request-signer", "membership-rp-b-request"),
    Triple("RP-SYN-TS12-PAYMENT", "payment-rp-request-signer", "payment-rp-request"),
)

private val FULL_ISSUER_PUBLICATIONS = listOf(
    Triple("ISS-SYN-DEMO-MEMBERSHIP", "membership-credential-signer", "VERIFY_DEMO_MEMBERSHIP_SD_JWT_VC"),
    Triple("ISS-SYN-DEMO-MEMBERSHIP-STATUS", "membership-status-signer", "VERIFY_DEMO_MEMBERSHIP_STATUS_LIST_JWT"),
    Triple("ISS-SYN-PROVIDER-STATUS", "provider-status-signer", "VERIFY_PROVIDER_LIFECYCLE_STATUS_LIST_JWT"),
)

private class FullPublicationFixture {
    val profile: CanonicalTrustProfile = CanonicalTrustProfile.load().copy(
        profileId = "synthetic-full-v1",
        executionOverlay = "SYNTHETIC_FULL_V1",
    )
    val issuerSigners = FULL_ISSUER_PUBLICATIONS.map { (_, keyId, _) -> TestSigner(keyId) }
    val env = TestEnvironment.create(
        profile = profile,
        extraBootstrapKeyRows = FULL_ISSUER_PUBLICATIONS.mapIndexed { index, (_, keyId, purpose) ->
            bootstrapIssuerKeyRow(profile, issuerSigners[index], purpose, requireNotNull(profile.expectedKeyArtifactIds(keyId)))
        },
    )
    val rpAccessRoot = FullTrustPublication(profile, env.bootstrap, emptyList()).roots.single { it.trustDomainId == "RP_ACCESS" }
    val accessPurpose: String = "VERIFY_REMOTE_JAR_ACCESS_CERTIFICATE"

    fun leafDigest(actorId: String): String = sha256Hex("leaf-der:$actorId".toByteArray())

    fun onlineRequests(): List<PublicationRequest> = FULL_ONLINE_PUBLICATIONS.map { (actorId, keyId, namespace) ->
        PublicationRequest(
            actorId, keyId, accessPurpose, namespace,
            PublishedChainKind.X509_UNDER_PUBLISHED_ROOT, "RP_ACCESS", leafDigest(actorId),
        )
    }

    fun issuerRequests(): List<PublicationRequest> = FULL_ISSUER_PUBLICATIONS.map { (actorId, keyId, purpose) ->
        PublicationRequest(
            actorId, keyId, purpose, keyId.removeSuffix("-signer"),
            PublishedChainKind.SIGNED_TRUST_PROJECTION_KEY_HISTORY, null, null,
        )
    }

    fun publication(requests: List<PublicationRequest> = onlineRequests() + issuerRequests()): FullTrustPublication =
        FullTrustPublication(profile, env.bootstrap, requests)
}

private fun refusedPublication(block: () -> Unit): PublicationRefusal {
    try {
        block()
    } catch (refused: PublicationRefused) {
        return refused.reason
    }
    error("expected publication refusal")
}

private fun fullPublicationUnderInheritedRoots() {
    val fixture = FullPublicationFixture()
    val rootBytesBefore = fixture.env.bootstrap.trustRoots.bytes()
    val publication = fixture.publication()

    check(publication.roots.size == 9) { "the publication must project exactly the nine inherited roots" }
    check(publication.roots.map { it.trustDomainId } == fixture.profile.activeTrustDomainIds)
    check(fixture.env.bootstrap.trustRoots.bytes().contentEquals(rootBytesBefore)) { "E2E root bytes changed" }

    // The four RP access leaf chains and the membership issuer chain are published.
    check(publication.entries.filter { it.chainKind == PublishedChainKind.X509_UNDER_PUBLISHED_ROOT }
        .map { Triple(it.actorId, it.logicalKeyId, it.namespace) } == FULL_ONLINE_PUBLICATIONS)
    check(publication.entries.filter { it.chainKind == PublishedChainKind.SIGNED_TRUST_PROJECTION_KEY_HISTORY }
        .map { it.actorId } == FULL_ISSUER_PUBLICATIONS.map { it.first })
    check(publication.entries.filter { it.chainKind == PublishedChainKind.X509_UNDER_PUBLISHED_ROOT }
        .all { it.rootLogicalKeyId == fixture.rpAccessRoot.rootLogicalKeyId })

    FULL_ONLINE_PUBLICATIONS.forEach { (actorId, keyId, _) ->
        publication.admitOnlineRequest(actorId, keyId, fixture.accessPurpose, fixture.leafDigest(actorId))
    }

    // The published set and the OPS-KEYS implementation lock are one source.
    val delta = JSON.readTree(Files.readAllBytes(Path.of("infra/key-management/catalogue-full-v1.json")))
    val lockedLeaves = delta["online_rp_actor_leaves"] as ArrayNode
    val lockedActors = (0 until lockedLeaves.size()).map { index ->
        val row = lockedLeaves[index] as ObjectNode
        row.text("actor_id") to row.text("key_id")
    }
    check(lockedActors == FULL_ONLINE_PUBLICATIONS.map { it.first to it.second }) { "actor lock drift: $lockedActors" }
    val lockedIssuerRows = delta["issuer_publications"] as ArrayNode
    val lockedIssuers = (0 until lockedIssuerRows.size()).map { index ->
        val row = lockedIssuerRows[index] as ObjectNode
        Triple(row.text("actor_id"), row.text("key_id"), row.text("publication_purpose"))
    }
    check(lockedIssuers == FULL_ISSUER_PUBLICATIONS) { "issuer lock drift: $lockedIssuers" }
    check((delta["published_trust_root_additions"] as ArrayNode).isEmpty) { "the FULL lock declares no additional root" }

    val output = publication.publishedBytes()
    check(output.contentEquals(Jcs.encodeRaw(output))) { "publication output must be canonical" }
    check(String(output, StandardCharsets.UTF_8).contains("\"trust_roots\""))
    println("PROOF FULL publication: 9 inherited roots, 4 RP access leaf chains, 3 issuer/status chains, 0 added roots")
}

private fun fullPublicationRefusals() {
    val fixture = FullPublicationFixture()
    val publication = fixture.publication()
    val actorA = FULL_ONLINE_PUBLICATIONS[1]
    val actorB = FULL_ONLINE_PUBLICATIONS[2]

    check(refusedPublication { publication.admitOnlineRequest("RP-SYN-UNKNOWN", actorA.second, fixture.accessPurpose, fixture.leafDigest(actorA.first)) } == PublicationRefusal.WRONG_ACTOR)
    check(refusedPublication { publication.admitOnlineRequest(actorA.first, actorB.second, fixture.accessPurpose, fixture.leafDigest(actorA.first)) } == PublicationRefusal.WRONG_ACTOR)
    check(refusedPublication { publication.admitOnlineRequest(actorA.first, actorA.second, "VERIFY_SOMETHING_ELSE", fixture.leafDigest(actorA.first)) } == PublicationRefusal.WRONG_PURPOSE)
    check(refusedPublication { publication.admitOnlineRequest(actorA.first, actorA.second, fixture.accessPurpose, fixture.leafDigest(actorB.first)) } == PublicationRefusal.UNPUBLISHED_LEAF)
    check(refusedPublication { publication.admitOnlineRequest(actorA.first, actorA.second, fixture.accessPurpose, "0".repeat(64)) } == PublicationRefusal.UNPUBLISHED_LEAF)
    val issuer = FULL_ISSUER_PUBLICATIONS.first()
    check(refusedPublication { publication.admitOnlineRequest(issuer.first, issuer.second, issuer.third, fixture.leafDigest(issuer.first)) } == PublicationRefusal.UNTRUSTED_CHAIN)

    // Publication-time refusals: an unknown trust domain, a purpose the verified
    // root does not publish, an unverified issuer key and a duplicate actor.
    check(
        refusedPublication {
            fixture.publication(fixture.onlineRequests().map { it.copy(trustDomainId = "MEMBERSHIP_ISSUER") })
        } == PublicationRefusal.WRONG_TRUST_DOMAIN,
    )
    check(
        refusedPublication {
            fixture.publication(fixture.onlineRequests().map { it.copy(purpose = "VERIFY_PID_MDOC_ISSUER_AUTH") })
        } == PublicationRefusal.WRONG_PURPOSE,
    )
    check(
        refusedPublication {
            fixture.publication(fixture.issuerRequests().map { it.copy(logicalKeyId = "not-in-the-verified-history") })
        } == PublicationRefusal.UNVERIFIED_ISSUER_KEY,
    )
    check(
        refusedPublication {
            fixture.publication(fixture.issuerRequests().map { it.copy(purpose = "VERIFY_SOMETHING_ELSE") })
        } == PublicationRefusal.WRONG_PURPOSE,
    )
    check(
        refusedPublication { fixture.publication(fixture.onlineRequests() + fixture.onlineRequests()) } ==
            PublicationRefusal.DUPLICATE_PUBLICATION,
    )
    check(
        refusedPublication {
            fixture.publication(fixture.issuerRequests().map { it.copy(trustDomainId = "RP_ACCESS") })
        } == PublicationRefusal.UNTRUSTED_CHAIN,
    )
    println("PROOF untrusted, wrong-purpose, wrong-actor and unpublished leaves are refused before an online request is accepted")
}

private fun obligationMapCompleteness() {
    val expected = listOf(
        "AC1_BOOTSTRAP_ROTATION_FINAL\tbootstrap-rotation-finalization-ac1",
        "AC2_CHALLENGE_TRUSTED_TIME\tchallenge-bound-trusted-time-ac2",
        "AC2_REFRESH_HEAD_CHAIN\trefresh-head-chain-break-ac2",
        "AC3_ATOMIC_CHAIN_RECOVERY\tbounded-atomic-chain-recovery-ac3",
        "AC4_DISABLED_BOUNDARIES\ttls-and-disabled-boundaries-ac4",
        "AC14_FULL_PUBLICATION_INHERITED_ROOTS\tfull-publication-under-inherited-roots-ac14",
        "AC14_FULL_PUBLICATION_REFUSALS\tfull-publication-refusals-ac14",
        "FAULT_OBLIGATION_MAP\tobligation-map-completeness",
    )
    val rows = Files.readAllLines(Path.of("services/trust-publication/verification-obligations.tsv"))
    check(rows.first() == "obligation\ttest" && rows.drop(1) == expected)
}

private fun chainPageVerifierValidityAndSkew() {
    val env = TestEnvironment.create()
    val genesis = env.anchors.current()
    val genesisDigest = sha256Hex(genesis.compact.bytes())

    fun makePage(objects: List<String>, firstSeq: Long, targetSeq: Long, targetDigest: String): ByteArray {
        val node = JSON.createObjectNode()
            .put("schema_version", 1)
            .put("artifact_id", env.profile.trustedTime.artifactId)
            .put("profile_id", env.context.profileId)
            .put("run_id", env.context.runId)
            .put("first_sequence", firstSeq)
            .put("last_sequence", targetSeq)
            .put("target_head_sequence", targetSeq)
            .put("target_head_digest", targetDigest)
            .put("has_more", false)
            .set("objects", JSON.createArrayNode().also { arr -> objects.forEach(arr::add) })
        return Jcs.encode(node)
    }

    fun signAnchor(sequence: Long, prevDigest: String, issuedAt: Instant, expiresAt: Instant): String =
        signedTimeHead(env, sequence, prevDigest, issuedAt, expiresAt).compact.bytes().toString(StandardCharsets.US_ASCII)

    val genesisStr = genesis.compact.bytes().toString(StandardCharsets.US_ASCII)

    // 1. Future-skewed object beyond +5m must reject.
    run {
        env.clock.now = RUN_START.plus(Duration.ofMinutes(15))
        val futureIssued = env.clock.now.plus(Duration.ofMinutes(env.profile.issuedAtSkewMinutes)).plusSeconds(1)
        val obj = signAnchor(1L, genesisDigest, futureIssued, futureIssued.plus(Duration.ofHours(24)))
        val digest = sha256Hex(obj.toByteArray(StandardCharsets.US_ASCII))
        val page = makePage(listOf(genesisStr, obj), 0L, 1L, digest)
        val recovery = ChainRecovery(env.profile, env.profile.trustedTime, env.context, listOf(env.timeSigner), genesisDigest, env.clock)
        check(runCatching { recovery.accept(listOf(page), 1L, digest) }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    }

    // 2. Non-finalized object with 744h validity instead of 24h must reject.
    run {
        env.clock.now = RUN_START.plus(Duration.ofMinutes(15))
        val obj = signAnchor(1L, genesisDigest, env.clock.now, env.clock.now.plus(Duration.ofHours(env.profile.finalTeardownValidityHours)))
        val digest = sha256Hex(obj.toByteArray(StandardCharsets.US_ASCII))
        val page = makePage(listOf(genesisStr, obj), 0L, 1L, digest)
        val recovery = ChainRecovery(env.profile, env.profile.trustedTime, env.context, listOf(env.timeSigner), genesisDigest, env.clock)
        check(runCatching { recovery.accept(listOf(page), 1L, digest) }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    }

    // 3. Object issued before context.runStart must reject.
    run {
        env.clock.now = RUN_START
        val earlyGenesis = signAnchor(0L, env.profile.emptyChainValue, RUN_START.minusSeconds(1), RUN_START.minusSeconds(1).plus(Duration.ofHours(24)))
        val earlyDigest = sha256Hex(earlyGenesis.toByteArray(StandardCharsets.US_ASCII))
        val page = makePage(listOf(earlyGenesis), 0L, 0L, earlyDigest)
        val recovery = ChainRecovery(env.profile, env.profile.trustedTime, env.context, listOf(env.timeSigner), earlyDigest, env.clock)
        check(runCatching { recovery.accept(listOf(page), 0L, earlyDigest) }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    }

    // 4. Object issued after context.teardown must reject.
    run {
        env.clock.now = TEARDOWN.plusSeconds(1)
        val postTeardown = signAnchor(1L, genesisDigest, TEARDOWN.plusSeconds(1), TEARDOWN.plusSeconds(1).plus(Duration.ofHours(24)))
        val digest = sha256Hex(postTeardown.toByteArray(StandardCharsets.US_ASCII))
        val page = makePage(listOf(genesisStr, postTeardown), 0L, 1L, digest)
        val recovery = ChainRecovery(env.profile, env.profile.trustedTime, env.context, listOf(env.timeSigner), genesisDigest, env.clock)
        check(runCatching { recovery.accept(listOf(page), 1L, digest) }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    }

    // 5. Finalized teardown object accepts 744h validity and rejects 24h validity.
    run {
        env.clock.now = TEARDOWN
        val wrongTeardown = signAnchor(1L, genesisDigest, TEARDOWN, TEARDOWN.plus(Duration.ofHours(24)))
        val wrongDigest = sha256Hex(wrongTeardown.toByteArray(StandardCharsets.US_ASCII))
        val wrongPage = makePage(listOf(genesisStr, wrongTeardown), 0L, 1L, wrongDigest)
        val wrongRecovery = ChainRecovery(env.profile, env.profile.trustedTime, env.context, listOf(env.timeSigner), genesisDigest, env.clock)
        check(runCatching { wrongRecovery.accept(listOf(wrongPage), 1L, wrongDigest) }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))

        val validTeardown = signAnchor(1L, genesisDigest, TEARDOWN, TEARDOWN.plus(Duration.ofHours(env.profile.finalTeardownValidityHours)))
        val validDigest = sha256Hex(validTeardown.toByteArray(StandardCharsets.US_ASCII))
        val validPage = makePage(listOf(genesisStr, validTeardown), 0L, 1L, validDigest)
        val validRecovery = ChainRecovery(env.profile, env.profile.trustedTime, env.context, listOf(env.timeSigner), genesisDigest, env.clock)
        check(validRecovery.accept(listOf(validPage), 1L, validDigest).sequence == 1L)
    }
}

private fun trustedTimeRttAndTeardownBounds() {
    // 1. Multi-second RTT (3s) on subsequent refresh must not trigger false-positive REFRESH_ROLLBACK,
    //    while genuine backward drift exceeding RTT + 1s still rejects with REFRESH_ROLLBACK.
    run {
        val env = TestEnvironment.create()
        val consumer = timeConsumer(env)
        val head = env.anchors.current()
        env.clock.now = RUN_START.plusSeconds(10)
        val c1 = consumer.freshChallenge()
        val p1 = env.refresh.refresh(refreshRequest(env, c1)).bytes()
        consumer.verifyAndSeed(p1, c1, head, 0L, Duration.ofMillis(10).toNanos(), Duration.ofMillis(10).toNanos(), "boot-rtt")

        // 5s later, client sends request at mono=5s, server stamps RUN_START+15s, response arrives after 3s RTT at mono=8s.
        env.clock.now = RUN_START.plusSeconds(15)
        val c2 = consumer.freshChallenge()
        val p2 = env.refresh.refresh(refreshRequest(env, c2)).bytes()
        val seed2 = consumer.verifyAndSeed(
            p2, c2, head,
            Duration.ofSeconds(5).toNanos(),
            Duration.ofSeconds(8).toNanos(),
            Duration.ofSeconds(8).toNanos(),
            "boot-rtt",
        )
        check(seed2.signedUtc == RUN_START.plusSeconds(15))

        // Genuine clock rollback: 10s later (mono=18s, priorAtCurrent=RUN_START+25s), RTT=3s (req=15s, resp=18s),
        // server stamps RUN_START+20s -> upperBound = RUN_START+20s+3s+1s = RUN_START+24s <= RUN_START+25s -> REFRESH_ROLLBACK.
        val c3 = consumer.freshChallenge()
        env.clock.now = RUN_START.plusSeconds(20)
        val p3 = env.refresh.refresh(refreshRequest(env, c3)).bytes()
        env.clock.now = RUN_START.plusSeconds(25)
        check(runCatching {
            consumer.verifyAndSeed(
                p3, c3, head,
                Duration.ofSeconds(15).toNanos(),
                Duration.ofSeconds(18).toNanos(),
                Duration.ofSeconds(18).toNanos(),
                "boot-rtt",
            )
        }.exceptionOrNull().isRefusal(RefusalCode.REFRESH_ROLLBACK))
    }

    // 2. trustedNow() must reject with REFRESH_STALE at and after context.teardown even when head.expiresAt > teardown.
    run {
        val env = TestEnvironment.create()
        val consumer = timeConsumer(env)
        env.clock.now = TEARDOWN.minus(Duration.ofHours(1))
        check(env.anchors.heartbeatIfDue())
        val nearTeardownHead = env.anchors.current()
        check(nearTeardownHead.expiresAt.isAfter(TEARDOWN))
        val page = Jcs.encode(env.anchors.chainPage(0, nearTeardownHead.sequence))
        val signedTime = TEARDOWN.minusSeconds(10)
        env.clock.now = signedTime
        val c = consumer.freshChallenge()
        val p = env.refresh.refresh(refreshRequest(env, c)).bytes()
        val baseMono = Duration.ofSeconds(1).toNanos()
        consumer.verifyAndSeed(p, c, nearTeardownHead, 0L, baseMono, baseMono, "boot-td", chainPages = listOf(page))

        val teardownMono = baseMono + Duration.ofSeconds(10).toNanos()
        check(consumer.trustedNow(teardownMono - 1L, "boot-td", "LOW") == TEARDOWN.minusNanos(1))
        check(runCatching { consumer.trustedNow(teardownMono, "boot-td", "LOW") }
            .exceptionOrNull().isRefusal(RefusalCode.REFRESH_STALE))
        check(runCatching { consumer.trustedNow(teardownMono + 1_000_000L, "boot-td", "LOW") }
            .exceptionOrNull().isRefusal(RefusalCode.REFRESH_STALE))
    }
}

private fun lockedChainFileUpdateGuards() {
    val env = TestEnvironment.create()
    val namespace = ProjectionNamespace(env.profile.trustedTime.artifactId, env.context.profileId, RUN_ID)
    val state = requireNotNull(env.timePersistence.load(namespace))
    val dir = Files.createTempDirectory("bgow-locked-chain-guard-")
    try {
        // 1. Symlink swapped at chain path after FileChainPersistence construction must reject on update().
        val symlinkPath = dir.resolve("chain-symlink.json")
        val targetPath = dir.resolve("real-target.json")
        Files.writeString(targetPath, "{}")
        val symlinkStore = FileChainPersistence(symlinkPath)
        Files.createSymbolicLink(symlinkPath, targetPath)
        check(runCatching { symlinkStore.compareAndSwap(namespace, null, null, state) }.isFailure) {
            "LockedChainFile.update() followed a symbolic link"
        }

        // 2. A malformed sparse archive must be rejected during incremental parsing.
        val oversizedPath = dir.resolve("chain-oversized.json")
        val oversizedStore = FileChainPersistence(oversizedPath)
        java.nio.channels.FileChannel.open(
            oversizedPath,
            java.nio.file.StandardOpenOption.CREATE,
            java.nio.file.StandardOpenOption.WRITE,
        ).use { channel ->
            channel.write(java.nio.ByteBuffer.wrap(byteArrayOf(0)), 67_108_864L)
        }
        check(Files.size(oversizedPath) > 67_108_864L)
        check(runCatching { oversizedStore.load(namespace) }.isFailure) {
            "archive reader accepted a malformed sparse file"
        }
        check(runCatching { oversizedStore.compareAndSwap(namespace, null, null, state) }.isFailure) {
            "archive writer accepted a malformed sparse file"
        }
    } finally {
        Files.list(dir).use { paths -> paths.forEach(Files::deleteIfExists) }
        Files.deleteIfExists(dir)
    }
}

private fun refreshRequest(env: TestEnvironment, challenge: String): ByteArray = Jcs.encode(JSON.createObjectNode()
    .put("profile_id", env.profile.profileId).put("run_id", env.context.runId).put("client_challenge", challenge))

private fun timeConsumer(env: TestEnvironment): TrustedTimeConsumer = TrustedTimeConsumer(
    env.profile, env.context, env.timeSigner.keyVersionId, mapOf(env.timeSigner.keyVersionId to env.timeSigner.pair.public),
    env.bootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId), env.clock,
)

private fun decision(head: ProjectionHead): ObjectNode = JSON.readTree(requireNotNull(head.decisionPayload).bytes()) as ObjectNode

private fun refreshProof(env: TestEnvironment, signer: TestSigner, challenge: String, head: ProjectionHead, serverTime: Instant): ExactBytes {
    val payload = JSON.createObjectNode().put("profile_id", env.context.profileId).put("run_id", env.context.runId)
        .put("client_challenge", challenge).put("anchor_sequence", head.sequence).put("anchor_digest", sha256Hex(head.compact.bytes()))
        .put("server_time", serverTime.toString()).put("expires_at", serverTime.plusSeconds(env.profile.refreshExpirySeconds).toString())
    return signCompact(env.profile, signer, env.profile.refreshTyp, payload)
}

private fun chainObject(env: TestEnvironment, sequence: Long, previousDigest: String, issuedAt: Instant): String {
    val payload = JSON.createObjectNode().put("profile_id", env.context.profileId).put("run_id", env.context.runId)
        .put("sequence", sequence).put("issued_at", issuedAt.toString())
        .put("expires_at", issuedAt.plus(Duration.ofHours(env.profile.trustedTime.signedValidityHours)).toString())
        .put("previous_digest", previousDigest)
    return ProjectionCodec(env.profile, env.profile.trustedTime, listOf(env.timeSigner)).sign(payload, env.timeSigner)
        .bytes().toString(StandardCharsets.US_ASCII)
}

private fun signedTimeHead(
    env: TestEnvironment,
    sequence: Long,
    previousDigest: String,
    issuedAt: Instant,
    expiresAt: Instant = issuedAt.plus(Duration.ofHours(24)),
): ProjectionHead {
    val payload = JSON.createObjectNode().put("profile_id", env.context.profileId).put("run_id", env.context.runId)
        .put("sequence", sequence).put("issued_at", issuedAt.toString()).put("expires_at", expiresAt.toString())
        .put("previous_digest", previousDigest)
    val compact = signCompact(env.profile, env.timeSigner, env.profile.trustedTime.typ, payload)
    return ProjectionHead(sequence, issuedAt, expiresAt, compact, null, env.timeSigner.keyVersionId)
}

private fun Throwable?.isRefusal(code: RefusalCode): Boolean = this is TrustRefusal && this.code == code

private fun rotationSignerPhasesInPagedRecovery() {
    val env = TestEnvironment.create()
    val genesis = env.projections.current()
    val genesisDigest = sha256Hex(genesis.compact.bytes())
    val cutover = RUN_START.plus(Duration.ofHours(env.profile.rotationHours))
    env.clock.now = cutover
    val rotated = requireNotNull(env.projections.rotateIfDue())
    fun recover(input: ExactBytes): Result<ProjectionHead> {
        val digest = sha256Hex(input.bytes())
        val page = env.projections.chainPage(0, 1)
        page.put("target_head_digest", digest)
        (page["objects"] as ArrayNode).set(1, input.bytes().toString(Charsets.US_ASCII))
        val recovery = ChainRecovery(env.profile, env.profile.projection, env.context,
            listOf(env.currentTrustSigner, env.successorTrustSigner), genesisDigest, env.clock)
        return runCatching { recovery.accept(listOf(Jcs.encode(page)), 1, digest) }
    }
    fun signed(signer: TestSigner, decision: ObjectNode, at: Instant): ExactBytes {
        val payload = JSON.createObjectNode().put("profile_id", env.profile.profileId).put("run_id", RUN_ID)
            .put("sequence", 1).put("issued_at", at.toString()).put("expires_at", at.plus(Duration.ofHours(24)).toString())
            .put("previous_digest", genesisDigest).put("payload_digest", sha256Hex(Jcs.encode(decision))).set("payload", decision)
        return signCompact(env.profile, signer, env.profile.projection.typ, payload)
    }
    check(recover(rotated.compact).getOrThrow() == rotated)
    check(recover(signed(env.currentTrustSigner, decision(rotated), cutover)).exceptionOrNull()
        .isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    check(recover(signed(env.successorTrustSigner, decision(genesis), cutover.minusSeconds(1))).exceptionOrNull()
        .isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
}

private fun durableShutdownAndPrestagedGenesis() {
    val env = TestEnvironment.create(clock = MutableClock(RUN_START.plusMillis(700)))
    val trustNs = ProjectionNamespace(env.profile.projection.artifactId, env.context.profileId, RUN_ID)
    val timeNs = ProjectionNamespace(env.profile.trustedTime.artifactId, env.context.profileId, RUN_ID)
    val dir = Files.createTempDirectory("bgow-shutdown-restart")
    try {
        val trustPath = dir.resolve("trust.json")
        val timePath = dir.resolve("time.json")
        val timeStore = FileChainPersistence(timePath)
        val trustStore = FileChainPersistence(trustPath)
        val genesisDigest = env.bootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId)
        fun anchors(store: ChainPersistence = FileChainPersistence(timePath)) =
            TrustedTimeAnchorService(env.profile, env.context, env.timeSigner, store, env.clock, genesisDigest)
        fun projections() = TrustProjectionService(env.profile, env.bootstrap, env.currentTrustSigner,
            env.successorTrustSigner, env.initialDecision, FileChainPersistence(trustPath), env.clock)
        check(runCatching { anchors() }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
        val timeGenesis = requireNotNull(env.timePersistence.load(timeNs))
        check(timeStore.compareAndSwap(timeNs, null, null, timeGenesis))
        check(trustStore.compareAndSwap(trustNs, null, null, requireNotNull(env.projectionPersistence.load(trustNs))))
        val changed = env.initialDecision.deepCopy()
        val trustDomains = changed["trust_domains"] as ArrayNode
        check(trustDomains.sumOf { it["leaf_records"].size() } == 11)
        (trustDomains[0]["leaf_records"] as ArrayNode).removeAll()
        check(runCatching { TrustProjectionService(env.profile, env.bootstrap, env.currentTrustSigner, env.successorTrustSigner,
            changed, InMemoryChainPersistence(), env.clock) }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
        val shutdown = RUN_START.plusSeconds(600)
        env.clock.now = shutdown
        projections().earlyOperationalShutdown(shutdown)
        anchors().earlyOperationalShutdown(shutdown)
        env.clock.now = RUN_START.plus(Duration.ofHours(24))
        val resumedTrust = projections()
        val resumedTime = anchors()
        check(resumedTrust.earlyShutdownAt() == shutdown && resumedTrust.failedRotationRecorded())
        check(resumedTime.earlyShutdownAt() == shutdown)
        check(!resumedTrust.heartbeatIfDue() && !resumedTime.heartbeatIfDue())
        check(runCatching { resumedTrust.rotateIfDue() }.exceptionOrNull().isRefusal(RefusalCode.FINALIZED))
        check(runCatching { resumedTime.requirePrivateSigningAllowed() }.exceptionOrNull().isRefusal(RefusalCode.FINALIZED))

        val staleValidity = signedTimeHead(env, 1, genesisDigest, RUN_START.plusSeconds(900),
            RUN_START.plusSeconds(900).plus(Duration.ofHours(23)))
        val malformed = InMemoryChainPersistence()
        check(malformed.compareAndSwap(timeNs, null, null, PersistedChain(timeGenesis.objects + staleValidity.compact)))
        check(runCatching { anchors(malformed) }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    } finally { dir.toFile().deleteRecursively() }
}

private fun trustBrokerCommitCrashRecovery() {
    val env = TestEnvironment.create()
    val dir = Files.createTempDirectory("bgow-trust-journal")
    try {
        val path = dir.resolve("projection.json")
        val store = FileChainPersistence(path)
        val ns = ProjectionNamespace(env.profile.projection.artifactId, env.context.profileId, env.context.runId)
        val initial = requireNotNull(env.projectionPersistence.load(ns))
        check(store.compareAndSwap(ns, null, null, initial))
        val at = RUN_START.plusSeconds(900)
        env.clock.now = at
        var signedInput: ByteArray? = null
        var signature: ByteArray? = null
        var actualSignatures = 0
        val broker = object : ProjectionSigner by env.currentTrustSigner {
            override fun signP1363(signingInput: ByteArray): ByteArray {
                check(store.pending(ns)?.signingInput?.bytes()?.contentEquals(signingInput) == true)
                val previous = signedInput
                if (previous != null) {
                    check(signingInput.contentEquals(previous)) { "publisher rebuilt the signed successor" }
                    return requireNotNull(signature).copyOf()
                }
                signedInput = signingInput.copyOf()
                actualSignatures++
                return env.currentTrustSigner.signP1363(signingInput).also { signature = it.copyOf() }
            }
        }
        var interrupted = false
        val crashing = object : ChainPersistence by store {
            override fun compareAndSwap(namespace: ProjectionNamespace, expectedPriorDigest: String?,
                expected: PersistedChain?, next: PersistedChain, beforeCommit: () -> Unit): Boolean {
                interrupted = true
                throw IllegalStateException("simulated crash after broker signing, before archive commit")
            }
        }
        fun publisher(persistence: ChainPersistence, signer: ProjectionSigner = broker,
            successor: ProjectionSigner = env.successorTrustSigner) =
            TrustProjectionService(env.profile, env.bootstrap, signer, successor, env.initialDecision, persistence, env.clock,
                env.finalStatus, TrustedTimeAnchorService(env.profile, env.context, env.timeSigner, env.timePersistence, env.clock))

        val beforeCrash = publisher(crashing)
        check(runCatching { beforeCrash.heartbeatIfDue() }.exceptionOrNull() is IllegalStateException)
        check(interrupted && actualSignatures == 1 && store.load(ns) == initial)
        val pending = requireNotNull(store.pending(ns))
        // Two publishers cannot journal different bytes for the same prior head.
        check(!FileChainPersistence(path).prepare(ns, pending.copy(signingInput = ExactBytes("other".toByteArray()))))
        env.clock.now = at.plusSeconds(75)
        val restarted = publisher(FileChainPersistence(path))
        val head = restarted.current()
        val expected = requireNotNull(signedInput) + ".${B64.encodeToString(requireNotNull(signature))}".toByteArray()
        check(head.sequence == 1L && head.issuedAt == at && actualSignatures == 1)
        check(head.compact.bytes().contentEquals(expected))
        check(!restarted.heartbeatIfDue() && store.pending(ns) == null)
        check(store.load(ns)?.objects?.last() == head.compact)

        // A crash after archive commit but before journal cleanup is also safe.
        val nextAt = at.plusSeconds(1_800)
        env.clock.now = nextAt
        var failCleanup = true
        val postCommitCrash = object : ChainPersistence by store {
            override fun clearPending(namespace: ProjectionNamespace, link: PendingChainLink) {
                if (failCleanup) throw IllegalStateException("simulated crash before journal cleanup")
                store.clearPending(namespace, link)
            }
        }
        val freshSigner = object : ProjectionSigner by env.currentTrustSigner {}
        val ongoing = publisher(postCommitCrash, freshSigner)
        val changed = env.initialDecision.deepCopy()
        val history = changed["key_history"] as ArrayNode
        (history.single { it["logical_key_id"].asString() == env.profile.bootstrapLogicalKeyId } as ObjectNode)
            .put("purpose", "UPDATED_BOOTSTRAP_HISTORY_PURPOSE")
        val changedHead = ongoing.publishDecisionChange(nextAt, changed)
        check(store.pending(ns) != null)
        failCleanup = false
        env.clock.now = nextAt.plusSeconds(900)
        check(ongoing.heartbeatIfDue())
        check(ongoing.current().decisionPayload == changedHead.decisionPayload)
        check(store.pending(ns) == null)
        val noSigning = object : ProjectionSigner by env.currentTrustSigner {
            override fun signP1363(signingInput: ByteArray): ByteArray = error("committed head was signed again")
        }
        check(publisher(FileChainPersistence(path), noSigning).current().issuedAt == nextAt.plusSeconds(900))
        check(store.pending(ns) == null)

        val rotating = publisher(store, freshSigner)
        env.clock.now = RUN_START.plus(Duration.ofHours(env.profile.rotationHours))
        check(rotating.rotateIfDue() != null)
        var finalInput: ByteArray? = null
        var finalSignature: ByteArray? = null
        val finalSigner = object : ProjectionSigner by env.successorTrustSigner {
            override fun signFinalP1363(signingInput: ByteArray): ByteArray {
                check(store.pending(ns)?.signingInput?.bytes()?.contentEquals(signingInput) == true)
                finalInput?.let {
                    check(it.contentEquals(signingInput))
                    return requireNotNull(finalSignature)
                }
                finalInput = signingInput.copyOf()
                return env.successorTrustSigner.signP1363(signingInput).also { finalSignature = it.copyOf() }
            }
        }
        val prior = requireNotNull(store.load(ns))
        env.clock.now = TEARDOWN
        val timeCrossing = object : ChainPersistence by store {
            override fun compareAndSwap(namespace: ProjectionNamespace, expectedPriorDigest: String?,
                expected: PersistedChain?, next: PersistedChain, beforeCommit: () -> Unit): Boolean {
                env.clock.now = TEARDOWN.plusSeconds(1)
                return store.compareAndSwap(namespace, expectedPriorDigest, expected, next, beforeCommit)
            }
        }
        val anchor = env.anchors.prepareFinalAtTeardown()
        val anchorDigest = sha256Hex(anchor.compact.bytes())
        val finalCandidate = publisher(timeCrossing, freshSigner, finalSigner)
        check(runCatching { finalCandidate.finalizeAtTeardown(env.finalStatus.rows, env.finalStatus.snapshotDigest, anchorDigest) }
            .exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
        check(finalInput != null && store.load(ns) == prior)
        check(runCatching { publisher(store, freshSigner, finalSigner) }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
        // In the authorized second a restart can recover the same reserved final bytes.
        env.clock.now = TEARDOWN.plusMillis(500)
        val final = publisher(FileChainPersistence(path), freshSigner, finalSigner).current()
        check(final.issuedAt == TEARDOWN && store.load(ns)?.finalized == true && store.pending(ns) == null)
    } finally { dir.toFile().deleteRecursively() }
}

private fun trustLargeArchive() {
    val dir = Files.createTempDirectory("bgow-trust-large-archive")
    try {
        val path = dir.resolve("projection.json")
        val ns = ProjectionNamespace("PROJECTION_TRUST", "onboarding-synthetic-v1", RUN_ID)
        val item = ExactBytes(ByteArray(18_000) { 'A'.code.toByte() })
        val state = PersistedChain(List(2_881) { item })
        check(FileChainPersistence(path).compareAndSwap(ns, null, null, state))
        check(Files.size(path) > 64L * 1024 * 1024)
        val restarted = FileChainPersistence(path)
        val final = ExactBytes(ByteArray(18_000) { 'B'.code.toByte() })
        val sealed = PersistedChain(state.objects + final, finalized = true)
        check(restarted.compareAndSwap(ns, sha256Hex(item.bytes()), state, sealed))
        val recovered = requireNotNull(FileChainPersistence(path).load(ns))
        check(recovered == sealed && recovered.objects.size == 2_882)
        Files.write(path, byteArrayOf(10), java.nio.file.StandardOpenOption.APPEND)
        check(runCatching { restarted.load(ns) }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    } finally { dir.toFile().deleteRecursively() }
}
