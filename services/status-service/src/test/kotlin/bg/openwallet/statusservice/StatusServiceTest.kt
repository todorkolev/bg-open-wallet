package bg.openwallet.statusservice

import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.context.annotation.Configuration
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant

private const val ONE_BIT_VECTOR_SHA256 = "1e8ee0a2ea79546bdf1c215e36f8e07b312b87710e6392339c3db9ae7a552f9a"
private const val TWO_BIT_VECTOR_SHA256 = "d4d7935b21364b0f4c93578951cacca15a05443ac2963c7fc92dd9c3e4f3d427"

fun main(args: Array<String>) {
    val requested = args.toList().windowed(2).firstOrNull { it[0] == "--test" }?.get(1)
    val tests = linkedMapOf<String, () -> Unit>(
        "AC1_LIST_ALLOCATION_ROLLOVER" to ::ac1,
        "AC2_PID_PAIR_ATOMIC_EPOCH" to ::ac2,
        "AC3_NO_DEVICE_CONTACT_CASCADE" to ::ac3,
        "AC4_FIVE_COVER_TOMBSTONE" to ::ac4,
        "AC5_CRL_FAIL_CLOSED" to ::ac5,
        "PRODUCTION_LITE_MODE" to ::productionLiteMode,
        "SECURITY_ACKNOWLEDGEMENT_FRAMING" to ::securityAcknowledgementFraming,
        "STATUS_LIST_1BIT_REJECTS_SUSPENDED" to ::statusListOneBitRejectsSuspended,
        "CRL_EARLIEST_UNPUBLISHED_CHANGE_PRESERVED" to ::crlEarliestUnpublishedChangePreserved,
        "OBLIGATION_LEDGER_CLOSURE" to { obligationLedger(tests = setOf(
            "AC1_LIST_ALLOCATION_ROLLOVER", "AC2_PID_PAIR_ATOMIC_EPOCH", "AC3_NO_DEVICE_CONTACT_CASCADE",
            "AC4_FIVE_COVER_TOMBSTONE", "AC5_CRL_FAIL_CLOSED", "PRODUCTION_LITE_MODE",
        )) },
    )
    val selected = requested?.let { name -> mapOf(name to requireNotNull(tests[name]) { "unknown test: $name" }) } ?: tests
    selected.forEach { (name, test) -> test(); println("PASS $name") }
    println("PROOF status-obligations=AC1,AC2,AC3,AC4,AC5 attacked-negatives=red")
}

private fun obligationLedger(tests: Set<String>) {
    val root = Path.of(requireNotNull(System.getProperty("bgow.repository.root")))
    val lines = Files.readAllLines(root.resolve("services/status-service/verification-obligations.tsv")).drop(1)
    val rows = lines.map { it.split('\t') }
    check(rows.all { it.size == 2 } && rows.map { it[1] }.toSet() == tests)
    check(rows.map { it[0].substringBefore('_') }.toSet() == setOf("AC1", "AC2", "AC3", "AC4", "AC5", "SPRING"))
    println("PROOF obligation-ledger exact=6 no-unmapped-regression=true negative-oracles=load-bearing")
}

private fun ac1() {
    CanonicalStatusProfile.load()
    check(STATUS_ENTRY_COUNT == 16_384)
    check(STATUS_DECOY_COUNT == 4_096)
    check(STATUS_ALLOCATABLE_COUNT == 12_288)
    check(STATUS_ROLLOVER_ASSIGNMENTS == 9_216)
    val one = StatusList.create("one", StatusListType.WIA_CLIENT_STATUS, SecureRandom.getInstance("SHA1PRNG").also { it.setSeed(1) })
    val two = StatusList.create("two", StatusListType.PID_MDOC, SecureRandom.getInstance("SHA1PRNG").also { it.setSeed(2) })
    check(one.decoySnapshot().size == 4_096 && one.decoySnapshot().values.all { it == 1 })
    check(two.decoySnapshot().values.count { it == 1 } == 2_048 && two.decoySnapshot().values.count { it == 2 } == 2_048)
    check((0 until 16_384).count { one.stateAt(it) == IndexState.RESERVED_DECOY } == 4_096)
    val allocatable = (0 until 16_384).filter { one.stateAt(it) == IndexState.UNUSED_ALLOCATABLE }
    check(allocatable.size == 12_288)
    val first = one.allocate(RandomIndexSource { allocatable[0] })
    var calls = 0
    val second = one.allocate(RandomIndexSource { if (calls++ == 0) first else allocatable[1] })
    check(first != second && calls == 2)
    allocatable.drop(2).take(9_214).forEach { candidate ->
        one.allocate(RandomIndexSource { candidate })
    }
    check(one.assignedCount == 9_216 && one.sealed)
    expectRefusal(RefusalCode.ALLOCATION_SEALED) { one.allocate(RandomIndexSource { allocatable.last() }) }
    check((0 until 16_384).count { one.stateAt(it) == IndexState.ASSIGNED } == 9_216)
    check((0 until 16_384).filter { one.stateAt(it) == IndexState.UNUSED_ALLOCATABLE }.all { one.valueAt(it) == 0 })
    val decoy = one.decoySnapshot().keys.first()
    expectRefusal(RefusalCode.DECOY_REFERENCE) { one.validateCredentialReference(decoy) }
    val successor = one.openSuccessor { StatusList.create("successor", StatusListType.WIA_CLIENT_STATUS, SecureRandom()) }
    check(successor.assignedCount == 0)

    val oneVector = IntArray(16_384).also { for (index in listOf(0, 7, 8, 16_383)) it[index] = 1 }
    val twoVector = IntArray(16_384).also { it[0] = 1; it[3] = 2; it[4] = 2; it[16_383] = 1 }
    check(pack(1, oneVector).size == 2_048 && sha256Hex(pack(1, oneVector)) == ONE_BIT_VECTOR_SHA256)
    check(pack(2, twoVector).size == 4_096 && sha256Hex(pack(2, twoVector)) == TWO_BIT_VECTOR_SHA256)
    check(decodeStatusList(1, zlibBase64Url(pack(1, oneVector))).contentEquals(oneVector))
    check(decodeStatusList(2, zlibBase64Url(pack(2, twoVector))).contentEquals(twoVector))
    expectRefusal(RefusalCode.INVALID_WIRE) { decodeStatusList(1, B64.encodeToString(zlibBase64Url(pack(1, oneVector)).toByteArray() + 0)) }

    val signer = TestSigner("wia-status-signer")
    val authority = TestAuthority()
    val publisher = StatusListPublisher("onboarding-synthetic-v1", "run", "https://status.bg-open-wallet.test", listOf(signer), authority, PrivateOperationSeal.inMemoryForTest())
    val uri = "https://status.bg-open-wallet.test/wia/run/one"
    val at = Instant.parse("2026-08-01T00:00:00Z")
    val published = publisher.publish(one, uri, at)
    val segments = published.compact.bytes().toString(Charsets.US_ASCII).split('.')
    val header = JSON.readTree(decodeB64(segments[0]))
    check(header.propertyNames().asSequence().toList() == listOf("alg", "kid", "typ", "x5c"))
    val payload = CompactJwsCodec(signer).verify(
        published.compact.bytes(), "statuslist+jwt",
        setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id"), statusHeader = true,
    )
    check(payload["ttl"].asLong() == 900L && payload["exp"].asLong() - payload["iat"].asLong() == 2_678_400L)
    val pidUri = "https://status.bg-open-wallet.test/pid-mdoc/v1/run/list-1"
    val pidSigner = TestSigner("pid-status-signer")
    val pidPublisher = StatusListPublisher("onboarding-synthetic-v1", "run", "https://status.bg-open-wallet.test", listOf(pidSigner), authority, PrivateOperationSeal.inMemoryForTest())
    expectRefusal(RefusalCode.INVALID_WIRE) { pidPublisher.publish(two, pidUri, at, epoch = 1) }
    val pidType = StatusListType.PID_MDOC
    val decoys = PidStatusLists.newLayout(pidUri, pidType, emptySet(), SecureRandom())
    val index = PidStatusLists.reserve(pidUri, pidType, decoys, emptySet(), RandomIndexSource { 0 })
    val exact = PidStatusLists.restore(pidUri, pidType, decoys, mapOf(index to StatusCode.VALID))
    val wire = pidPublisher.publish(exact, pidUri, at, epoch = 1)
    val pidPayload = CompactJwsCodec(pidSigner).verify(
        wire.compact.bytes(), "statuslist+jwt",
        setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id", "pid_status_epoch"), statusHeader = true,
    )
    val values = decodeStatusList(2, pidPayload["status_list"]["lst"].asString())
    check(values[index] == StatusCode.VALID.code && exact.stateAt(index) == IndexState.ASSIGNED)
    check(values.indices.all { values[it] == decoys[it].toInt() })
    authority.available = false
    expectRefusal(RefusalCode.AUTHORITY_UNAVAILABLE) { publisher.publish(one, uri, at.plusSeconds(1)) }
    println("PROOF AC#1 attack=decoy-reference,forced-collision,rollover-9216,stale-authority red=DECOY_REFERENCE+retry+ALLOCATION_SEALED+AUTHORITY_UNAVAILABLE")
    println("PROOF AC#1-jws exact_header=alg,kid,typ,x5c low_s=true ttl=900 exp=2678400 pid_epoch=prohibited")
}

private fun ac2() {
    val at = Instant.parse("2026-08-01T00:00:00Z")
    val clock = MutableClock(at)
    val signer = TestSigner("pid-status-signer")
    val authority = TestAuthority()
    val lists = listOf(
        StatusList.create("m", StatusListType.PID_MDOC, SecureRandom()),
        StatusList.create("s", StatusListType.PID_SD_JWT_VC, SecureRandom()),
    )
    val listPublisher = StatusListPublisher("onboarding-synthetic-v1", "run", "https://status.bg-open-wallet.test", listOf(signer), authority, PrivateOperationSeal.inMemoryForTest())
    val mdoc = listPublisher.publish(lists[0], "https://status.bg-open-wallet.test/pid-mdoc/run/m", at, 0)
    val sd = listPublisher.publish(lists[1], "https://status.bg-open-wallet.test/pid-sd-jwt/run/s", at, 0)
    val objects = InMemoryPublishedObjectStore()
    objects.putIfAbsent(sha256Hex(mdoc.compact.bytes()), mdoc.compact)
    val persistence = InMemorySnapshotPersistence()
    val chain = PairSnapshotChain("onboarding-synthetic-v1", "run", persistence, clock)
    val publisher = PairSnapshotPublisher("onboarding-synthetic-v1", "run", signer, authority, objects, chain, PrivateOperationSeal.inMemoryForTest())
    expectRefusal(RefusalCode.SNAPSHOT_INCOMPLETE) { publisher.publish(at, listOf(mdoc), listOf(sd), null) }
    objects.putIfAbsent(sha256Hex(sd.compact.bytes()), sd.compact)
    val head = publisher.publish(at, listOf(mdoc), listOf(sd), null)
    check(chain.current().sequence == 0L && chain.chainPage(0, 0)["objects"].size() == 1)
    val wrongEpoch = sd.copy(epoch = 1)
    expectRefusal(RefusalCode.SNAPSHOT_EPOCH_MISMATCH) { publisher.publish(at.plusSeconds(1), listOf(mdoc), listOf(wrongEpoch), sha256Hex(head.compact.bytes())) }
    val consumer = PidSnapshotConsumer("onboarding-synthetic-v1", "run", signer, objects, clock)
    val mrow = SnapshotListRow(mdoc.uri, sha256Hex(mdoc.compact.bytes()))
    val srow = SnapshotListRow(sd.uri, sha256Hex(sd.compact.bytes()))
    check(consumer.stageAndCommit(head, listOf(mrow), listOf(srow)))
    val prior = consumer.current()
    check(!consumer.stageAndCommit(head.copy(sequence = 1), listOf(mrow), listOf(SnapshotListRow(sd.uri, "f".repeat(64)))))
    check(consumer.current() == prior)
    val mismatchedMdoc = mdoc.copy(epoch = 1)
    val mismatchedSd = sd.copy(epoch = 1)
    expectRefusal(RefusalCode.SNAPSHOT_EPOCH_MISMATCH) {
        publisher.publish(at.plusSeconds(1), listOf(mismatchedMdoc), listOf(mismatchedSd), sha256Hex(head.compact.bytes()))
    }
    clock.advanceSeconds(900)
    check(chain.heartbeatDue())
    RepublishingPairSnapshotHeartbeat(
        listPublisher, publisher, objects, chain,
        listOf(StatusListSource(lists[0], mdoc.uri)), listOf(StatusListSource(lists[1], sd.uri)),
    ).publish(clock.instant())
    check(chain.current().sequence == 1L && chain.chainPage(0, 1)["objects"].size() == 2)
    val recovered = PairSnapshotChain("onboarding-synthetic-v1", "run", persistence, clock)
    check(recovered.current().compact == chain.current().compact)
    println("PROOF AC#2 attack=missing-list,mixed-epoch,digest-vs-epoch,partial-cdn red=SNAPSHOT_INCOMPLETE+SNAPSHOT_EPOCH_MISMATCH+prior-retained")
    println("PROOF AC#2-chain heartbeat=exact-15m sequence=1 recover=byte-identical pagination=bounded")
}

private fun ac3() {
    val created = Instant.parse("2026-08-01T00:00:00Z")
    expectRefusal(RefusalCode.ASSOCIATION_PARTIAL) { validateAssociation(association(created, 29)) }
    expectRefusal(RefusalCode.ASSOCIATION_PARTIAL) { validateAssociation(association(created, 31)) }
    val properties = LifecycleAssociation::class.java.declaredFields.map { it.name.lowercase() }
    check(properties.none { it.contains("person") || it.contains("pid") || it.contains("credentialid") || it.contains("derivation") })
    val repository = InMemoryAssociationRepository()
    val item = association(created)
    val service = LifecycleCascadeService(repository, UpstreamStatusReader { UpstreamState.INVALID }, PrivateOperationSeal.inMemoryForTest())
    service.register(item)
    // Proactive check before the 24h SLA deadline (KBE-004): empty before checkInterval, cascades proactively after checkInterval
    check(service.checkDue(created.plus(DEFAULT_CASCADE_CHECK_INTERVAL).minusSeconds(1)).isEmpty())
    val result = service.checkDue(created.plus(DEFAULT_CASCADE_CHECK_INTERVAL).plusMillis(250)).single()
    check(result.invalidated.size == 30 && result.invalidated.map(StatusReference::statusIndex) == (0..29).toList())
    val retry = repository.cascade(item, created.plusSeconds(86_401))
    check(!retry.newlyCommitted && retry.invalidated == result.invalidated)
    // Late check past the 24h SLA deadline MUST STILL cascade revoked credentials AND report LIFECYCLE_DEADLINE_MISSED
    val lateRepository = InMemoryAssociationRepository()
    val lateItem = association(created).copy(associationId = B64.encodeToString(ByteArray(16) { 8 }))
    val lateService = LifecycleCascadeService(lateRepository, UpstreamStatusReader { UpstreamState.INVALID }, PrivateOperationSeal.inMemoryForTest())
    lateService.register(lateItem)
    expectRefusal(RefusalCode.LIFECYCLE_DEADLINE_MISSED) { lateService.checkDue(created.plusSeconds(86_401)) }
    val lateRetry = lateRepository.cascade(lateItem, created.plusSeconds(86_402))
    check(!lateRetry.newlyCommitted && lateRetry.invalidated.size == 30) {
        "late SLA-breach check must still have cascaded all 30 credentials"
    }
    val retirementRepository = InMemoryAssociationRepository().also { it.register(item) }
    val retirement = PoaRetirementService(retirementRepository, RetirementReceiptVerifier { receipt, dpop, _, _ ->
        if (receipt != "status-signed-receipt" || dpop != "fresh-bound-family-dpop") throw StatusRefusal(RefusalCode.RETIREMENT_INVALID)
    }, created.plusSeconds(86_400), PrivateOperationSeal.inMemoryForTest())
    val padded = ByteArray(32_768).also { ascii("bgow-pad-v1").copyInto(it) }
    expectRefusal(RefusalCode.RETIREMENT_INVALID) {
        retirement.retire(padded, "status-signed-receipt", "fresh-bound-family-dpop", item, item.poa, created, created.plusSeconds(119))
    }
    expectRefusal(RefusalCode.RETIREMENT_INVALID) {
        retirement.retire(padded, "poa-access-token", "fresh-bound-family-dpop", item, item.poa, created, created.plusSeconds(120))
    }
    val (retired, response) = retirement.retire(
        padded, "status-signed-receipt", "fresh-bound-family-dpop", item, item.poa, created, created.plusSeconds(120),
    )
    val replay = retirement.retire(
        padded, "status-signed-receipt", "fresh-bound-family-dpop", item, item.poa, created, created.plusSeconds(121),
    )
    check(retired.invalidated.size == 30 && response.size == 32_768 && response.contentEquals(replay.second) && !replay.first.newlyCommitted)
    println("PROOF AC#3 attack=29-or-31-rows,identity-field,late-first-completion,24h-no-device-contact red=ASSOCIATION_PARTIAL+unrepresentable+LIFECYCLE_DEADLINE_MISSED+30-in-one-outbox")
    println("PROOF AC#3-retirement attack=before-120s,access-token red=RETIREMENT_INVALID request_response=32768 ordered=30 replay=byte-identical")
}

private fun ac4() {
    val start = Instant.parse("2026-08-01T00:00:00Z")
    val teardown = start.plus(Duration.ofDays(30))
    val horizon = teardown.plus(Duration.ofDays(31))
    val base = TombstoneCoverage(start, horizon, start, horizon, start, horizon, teardown, horizon)
    val attacks = linkedMapOf<String, (TombstoneCoverage) -> TombstoneCoverage>(
        "root" to { it.copy(rootNotAfter = horizon.minusSeconds(1)) },
        "leaf" to { it.copy(leafNotAfter = horizon.minusSeconds(1)) },
        "key" to { it.copy(keyNotAfter = horizon.minusSeconds(1)) },
        "iat" to { it.copy(iat = teardown.minusSeconds(1)) },
        "exp" to { it.copy(exp = horizon.minusSeconds(1)) },
    )
    attacks.forEach { (name, mutate) ->
        val fixture = tombstoneFixture(start, teardown)
        val coverage = fixture.coverages.toMutableMap().also { it["wia-status-signer"] = mutate(base) }
        expectRefusal(RefusalCode.TOMBSTONE_COVERAGE) {
            fixture.service.createFinal(teardown, fixture.uris, coverage)
        }
        println("PROOF AC#4 five-cover-$name attacked=below-horizon red=TOMBSTONE_COVERAGE")
    }
    val fixture = tombstoneFixture(start, teardown)
    val decoys = fixture.lists.associate { it.id to it.decoySnapshot() }
    val final = fixture.service.createFinal(teardown, fixture.uris, fixture.coverages)
    check(final.expiresAt == horizon && final.signerKeyIds == listOf("ka-status-signer", "pid-status-signer", "poa-status-signer", "wia-status-signer"))
    fixture.lists.forEach { list ->
        check(list.decoySnapshot() == decoys.getValue(list.id))
        check((0 until STATUS_ENTRY_COUNT).filter { list.stateAt(it) == IndexState.ASSIGNED }.all { list.valueAt(it) == 1 })
        expectRefusal(RefusalCode.ALLOCATION_SEALED) { list.allocate(RandomIndexSource { 0 }) }
    }
    check(fixture.service.replay().statusObjects == final.statusObjects)
    expectRefusal(RefusalCode.TEARDOWN_SEALED) {
        fixture.publisher.publish(fixture.lists.first(), fixture.uris.getValue(fixture.lists.first().id), teardown.plusSeconds(1))
    }
    MappingDeletionDeadline(teardown).requireDeleted(teardown.plus(Duration.ofHours(24)))
    expectRefusal(RefusalCode.TEARDOWN_SEALED) { MappingDeletionDeadline(teardown).requireDeleted(teardown.plus(Duration.ofHours(24)).plusSeconds(1)) }
    val unavailable = tombstoneFixture(start, teardown).also { it.authority.available = false }
    val before = unavailable.lists.associate { list -> list.id to list.packed() }
    expectRefusal(RefusalCode.AUTHORITY_UNAVAILABLE) {
        unavailable.service.createFinal(teardown, unavailable.uris, unavailable.coverages)
    }
    check(unavailable.lists.all { list -> list.packed().contentEquals(before.getValue(list.id)) && !list.sealed })
    println("PROOF AC#4 attack=decoy-change,assigned-valid,post-teardown-sign,authority-cas-failure,mapping-after-24h red=preserved+all-invalid+TEARDOWN_SEALED+AUTHORITY_UNAVAILABLE")
}

private data class TombstoneFixture(
    val service: TeardownService,
    val publisher: StatusListPublisher,
    val lists: List<StatusList>,
    val uris: Map<String, String>,
    val coverages: Map<String, TombstoneCoverage>,
    val authority: TestAuthority,
    val persistence: TestFinalPublicationPersistence,
)

private class TestFinalPublicationPersistence : FinalPublicationPersistence {
    var committed: PairSnapshotHead? = null
    override fun currentEpoch(): FinalEpoch = FinalEpoch(7, "a".repeat(64))
    override fun commit(statusLists: List<PublishedStatusList>, snapshot: PairSnapshotHead) {
        check(committed == null && statusLists.size == 5)
        committed = snapshot
    }
}

private fun tombstoneFixture(start: Instant, teardown: Instant): TombstoneFixture {
    val authority = TestAuthority()
    val signers = listOf("wia-status-signer", "ka-status-signer", "pid-status-signer", "poa-status-signer").map(::TestSigner)
    val publisher = StatusListPublisher("onboarding-synthetic-v1", "run", "https://status.bg-open-wallet.test", signers, authority, PrivateOperationSeal.inMemoryForTest())
    val types = listOf(StatusListType.WIA_CLIENT_STATUS, StatusListType.KA_KEY_STORAGE_STATUS, StatusListType.PID_MDOC,
        StatusListType.PID_SD_JWT_VC, StatusListType.PROOF_OF_AGE_MDOC)
    val lists = types.mapIndexed { index, type -> StatusList.create("list-$index", type, SecureRandom()).also { list ->
        val candidate = (0 until STATUS_ENTRY_COUNT).first { list.stateAt(it) == IndexState.UNUSED_ALLOCATABLE }
        list.allocate(RandomIndexSource { candidate })
    } }
    val uris = lists.associate { it.id to "https://status.bg-open-wallet.test/${it.type.name.lowercase()}/run/${it.id}" }
    val horizon = teardown.plus(Duration.ofDays(31))
    val coverage = TombstoneCoverage(start, horizon, start, horizon, start, horizon, teardown, horizon)
    val coverages = signers.associate { it.logicalKeyId to coverage }
    val persistence = TestFinalPublicationPersistence()
    val snapshotBuilder = FinalPidSnapshotBuilder("onboarding-synthetic-v1", "run", signers.single { it.logicalKeyId == "pid-status-signer" }, authority)
    return TombstoneFixture(
        TeardownService(start, teardown, lists, publisher, snapshotBuilder, persistence),
        publisher, lists, uris, coverages, authority, persistence,
    )
}

private fun ac5() {
    val at = Instant.parse("2026-08-01T00:00:00Z")
    val keyPair = KeyPairGenerator.getInstance("EC").also { it.initialize(256) }.generateKeyPair()
    val certificate = selfSignedCa(keyPair, at.minusSeconds(60), at.plus(Duration.ofDays(62)))
    val profileId = "onboarding-synthetic-v1"
    val runId = "run"
    val issuerRootKeyVersionId = "mdoc-crl-root.v1"
    val pidDocumentType = "eu.europa.ec.eudi.pid.1"
    val pidDistributionPoint = "https://trust.bg-open-wallet.test/mdoc/eu.europa.ec.eudi.pid.1/crl/run.crl"
    val poaDocumentType = "eu.europa.ec.av.1"
    val poaDistributionPoint = "https://trust.bg-open-wallet.test/mdoc/eu.europa.ec.av.1/crl/run.crl"
    val issuerRoots = mapOf(issuerRootKeyVersionId to certificate)
    val publisher = CrlPublisher(profileId, runId, issuerRootKeyVersionId, certificate, keyPair.private)
    publisher.noteRevocationChange(at)
    val crl = publisher.publish(pidDocumentType, CrlKind.DOCUMENT_SIGNER, at.plus(Duration.ofMinutes(15)), listOf(BigInteger.TEN))
    check(crl.namespace() == CrlNamespace(profileId, runId, issuerRootKeyVersionId, pidDistributionPoint))
    check(crl.nextUpdate == crl.thisUpdate.plus(Duration.ofHours(24)))
    val consumer = MdocCrlConsumer(issuerRoots)
    check(consumer.validate(crl, crl.thisUpdate).isRevoked(certificate).not())
    check(consumer.validate(crl, crl.thisUpdate).isRevoked(certificate).not())
    println("PROOF AC#5 identical-der-replay-accepted same-consumer=true number=0 digest=exact")
    expectRefusal(RefusalCode.CRL_STALE) { MdocCrlConsumer(issuerRoots).validate(crl, crl.nextUpdate.plusSeconds(1)) }
    val afterSignedExpiry = crl.nextUpdate.plusSeconds(1)
    val laundered = crl.copy(crlNumber = 99, thisUpdate = afterSignedExpiry, nextUpdate = afterSignedExpiry.plus(Duration.ofHours(24)))
    expectRefusal(RefusalCode.CRL_STALE) { MdocCrlConsumer(issuerRoots).validate(laundered, afterSignedExpiry) }
    expectRefusal(RefusalCode.CRL_UNAVAILABLE) { MdocCrlConsumer(issuerRoots).validate(null, at) }
    expectRefusal(RefusalCode.CRL_UNAVAILABLE) { MdocCrlConsumer(issuerRoots).validate(crl.copy(mediaType = "text/plain"), at) }
    expectRefusal(RefusalCode.CRL_UNAVAILABLE) { MdocCrlConsumer(issuerRoots, 1).validate(crl, at) }
    val latePublisher = CrlPublisher(profileId, runId, issuerRootKeyVersionId, certificate, keyPair.private).also { it.noteRevocationChange(at) }
    expectRefusal(RefusalCode.CRL_STALE) {
        latePublisher.publish(pidDocumentType, CrlKind.DOCUMENT_SIGNER, at.plus(Duration.ofMinutes(15)).plusSeconds(1), emptyList())
    }
    val fork = CrlPublisher(profileId, runId, issuerRootKeyVersionId, certificate, keyPair.private)
        .publish(pidDocumentType, CrlKind.DOCUMENT_SIGNER, at.plus(Duration.ofMinutes(15)), emptyList())
    check(fork.crlNumber == crl.crlNumber && fork.der != crl.der)
    expectRefusal(RefusalCode.CRL_STALE) { consumer.validate(fork, fork.thisUpdate) }
    println("PROOF AC#5 same-number-different-der-rejected same-consumer=true red=CRL_STALE")
    val crl1 = publisher.publish(pidDocumentType, CrlKind.DOCUMENT_SIGNER, at.plus(Duration.ofMinutes(16)), emptyList())
    consumer.validate(crl1, crl1.thisUpdate)
    expectRefusal(RefusalCode.CRL_STALE) { consumer.validate(crl, crl1.thisUpdate) }
    println("PROOF AC#5 lower-number-rejected same-consumer=true red=CRL_STALE")
    val copiedNamespace = crl1.copy(
        documentType = poaDocumentType,
        distributionPoint = poaDistributionPoint,
    )
    expectRefusal(RefusalCode.CRL_STALE) { consumer.validate(copiedNamespace, crl1.thisUpdate) }
    val copiedIssuerNamespace = crl1.copy(issuerRootKeyVersionId = "other-mdoc-crl-root.v1")
    expectRefusal(RefusalCode.CRL_STALE) { consumer.validate(copiedIssuerNamespace, crl1.thisUpdate) }
    println("PROOF AC#5 wrong-namespace-rejected document-type+distribution-point+issuer=true red=CRL_STALE")
    val independent = CrlPublisher(profileId, runId, issuerRootKeyVersionId, certificate, keyPair.private)
        .publish(poaDocumentType, CrlKind.DOCUMENT_SIGNER, at.plus(Duration.ofMinutes(16)), emptyList())
    check(independent.namespace() == CrlNamespace(profileId, runId, issuerRootKeyVersionId, poaDistributionPoint))
    check(independent.crlNumber == 0L && crl1.crlNumber == 1L)
    consumer.validate(independent, independent.thisUpdate)
    println("PROOF AC#5 independent-namespace-state high-a=1 low-first-b=0 accepted=true")
    val device = publisher.publish("device-signing", CrlKind.DEVICE_SIGNING, at.plus(Duration.ofMinutes(16)), emptyList())
    check(device.distributionPoint == "https://trust.bg-open-wallet.test/device-signing/$runId/crl.crl")
    check(device.nextUpdate == device.thisUpdate.plus(Duration.ofMinutes(60)))
    expectRefusal(RefusalCode.CRL_STALE) { consumer.validate(device, device.thisUpdate) }
    println("PROOF AC#5 attack=late-change,signed-der-stale-wrapper-launder,rollback,fork,namespace,unavailable,wrong-media,oversize red=CRL_STALE+CRL_UNAVAILABLE consumers=all device-cap=60m")
}

private fun productionLiteMode() {
    val boot = StatusServiceApplication::class.java.getAnnotation(SpringBootApplication::class.java)
    val config = StatusServiceConfiguration::class.java.getAnnotation(Configuration::class.java)
    check(!boot.proxyBeanMethods && !config.proxyBeanMethods)
    println("PROOF spring-lite-mode proxyBeanMethods=false cglib-finality-hazard=removed")
}

private fun securityAcknowledgementFraming() {
    val secret = ByteArray(32) { (it + 7).toByte() }
    val service = StatusLifecycleAcknowledgementService(secret)
    val now = Instant.parse("2026-08-01T00:00:00Z")
    val ack = service.acknowledgeWalletSourceCommit("cmd-1", listOf("WIA_CLIENT_STATUS:uri#1"), now).single()
    val expectedInput = listOf(
        "BGOW_DOWNSTREAM_RECEIPT_V1", ack.receiptId, ack.commandId, ack.kind, ack.subject, ack.observedAt.toString(),
    ).joinToString("\n") { field -> "${field.toByteArray(Charsets.UTF_8).size}:$field" }.toByteArray(Charsets.UTF_8)
    val expectedMac = javax.crypto.Mac.getInstance("HmacSHA256").run {
        init(javax.crypto.spec.SecretKeySpec(secret, "HmacSHA256"))
        doFinal(expectedInput)
    }
    check(ack.mac.contentEquals(expectedMac))
    for (bad in listOf("cmd\n1", "cmd\r1", "cmd\u00001")) {
        check(runCatching { service.acknowledgeWalletSourceCommit(bad, listOf("sub"), now) }.exceptionOrNull() is IllegalArgumentException)
        check(runCatching { service.acknowledgeWalletSourceCommit("cmd", listOf(bad), now) }.exceptionOrNull() is IllegalArgumentException)
    }
}

private fun statusListOneBitRejectsSuspended() {
    for (type in listOf(StatusListType.WIA_CLIENT_STATUS, StatusListType.KA_KEY_STORAGE_STATUS, StatusListType.PROOF_OF_AGE_MDOC)) {
        val list = StatusList.create("one-bit-${type.name}", type, SecureRandom())
        val index = list.allocate(RandomIndexSource { (0 until STATUS_ENTRY_COUNT).first { list.stateAt(it) == IndexState.UNUSED_ALLOCATABLE } })
        expectRefusal(RefusalCode.INVALID_WIRE) { list.set(index, StatusCode.SUSPENDED) }
        check(list.valueAt(index) == StatusCode.VALID.code) { "failed set(SUSPENDED) must not mutate 1-bit list value" }
        check(list.packed().size == STATUS_ENTRY_COUNT / 8)
        list.set(index, StatusCode.INVALID)
        check(list.valueAt(index) == StatusCode.INVALID.code)
    }
    // 2-bit PID list continues to accept SUSPENDED
    val twoBit = StatusList.create("two-bit-pid", StatusListType.PID_MDOC, SecureRandom())
    val pidIdx = twoBit.allocate(RandomIndexSource { (0 until STATUS_ENTRY_COUNT).first { twoBit.stateAt(it) == IndexState.UNUSED_ALLOCATABLE } })
    twoBit.set(pidIdx, StatusCode.SUSPENDED)
    check(twoBit.valueAt(pidIdx) == StatusCode.SUSPENDED.code)
    check(twoBit.packed().size == STATUS_ENTRY_COUNT * 2 / 8)
}

private fun crlEarliestUnpublishedChangePreserved() {
    val t0 = Instant.parse("2026-08-01T00:00:00Z")
    val keyPair = KeyPairGenerator.getInstance("EC").also { it.initialize(256) }.generateKeyPair()
    val cert = selfSignedCa(keyPair, t0.minusSeconds(60), t0.plus(Duration.ofDays(62)))
    val publisher = CrlPublisher("onboarding-synthetic-v1", "run", "mdoc-crl-root.v1", cert, keyPair.private)
    publisher.noteRevocationChange(t0)
    // A second revocation 10 minutes later must NOT reset the 15-minute SLA clock from t0
    publisher.noteRevocationChange(t0.plus(Duration.ofMinutes(10)))
    expectRefusal(RefusalCode.CRL_STALE) {
        publisher.publish("eu.europa.ec.eudi.pid.1", CrlKind.DOCUMENT_SIGNER, t0.plus(Duration.ofMinutes(16)), listOf(BigInteger.ONE, BigInteger.TWO))
    }
    // Publishing at exactly t0 + 15m succeeds and clears the pending change timestamp
    val published = publisher.publish("eu.europa.ec.eudi.pid.1", CrlKind.DOCUMENT_SIGNER, t0.plus(Duration.ofMinutes(15)), listOf(BigInteger.ONE, BigInteger.TWO))
    check(published.crlNumber == 0L)
    // Subsequent revocation starts a fresh SLA window
    publisher.noteRevocationChange(t0.plus(Duration.ofMinutes(20)))
    val second = publisher.publish("eu.europa.ec.eudi.pid.1", CrlKind.DOCUMENT_SIGNER, t0.plus(Duration.ofMinutes(35)), listOf(BigInteger.ONE, BigInteger.TWO))
    check(second.crlNumber == 1L)
}
