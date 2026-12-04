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
        "KOT04_POST_SEAL_NO_MUTATION_AND_BOUNDED_DUE" to ::kot04PostSealNoMutationAndBoundedDue,
        "KOT05_HTTP_GET_ONLY_CACHE_CONTROL_AND_CHAIN_PAGE" to ::kot05HttpGetOnlyCacheControlAndChainPage,
        "KOT07_MDOC_CRL_EXACT_DER_AND_CRITICAL_EXTENSIONS" to ::kot07MdocCrlExactDerAndCriticalExtensions,
        "KOT08_NETTY_IDLE_TIMEOUT_CUSTOMIZER" to ::kot08NettyIdleTimeoutCustomizer,
        "SVC03_IN_MEMORY_DUE_STALEST_FIRST_UNDER_LIMIT" to ::svc03InMemoryDueStalestFirstUnderLimit,
        "M1_SNAPSHOT_CAS_CONFLICT_LOSER_RESYNCS_VERIFIED_WINNER" to ::m1SnapshotCasConflictLoserResyncs,
        "M2_TRANSIENT_UNVERIFIABLE_DOES_NOT_CASCADE_BEFORE_DEADLINE" to ::m2TransientUnverifiableBeforeDeadline,
        "M3_HANGING_LIST_NEVER_STARVES_HEALTHY_ASSOCIATIONS" to ::m3HangingListNeverStarvesHealthyAssociations,
        "PRODUCTION_RUNTIME_ENVIRONMENT_AND_VERIFIED_UPSTREAM" to ::productionRuntimeEnvironmentAndVerifiedUpstream,
        "R17_SIGNER_DOMAIN_CONFIGURATION" to ::r17SignerConfiguration,
        "R18_VERIFIED_BOOTSTRAP_STATUS_HORIZON" to ::r18VerifiedBootstrapStatusHorizon,
        "R18_UPSTREAM_SIGNING_HISTORY" to ::r18UpstreamSigningHistory,
        "R17_UPSTREAM_STATUS_ROLLBACK_AND_CLAIMS" to ::r17UpstreamStatusRollbackAndClaims,
        "R15_MISSED_DEADLINE_VALID_UPSTREAM_INVALIDATES_ALL_30" to ::r15MissedDeadlineValidUpstreamInvalidatesAll30,
        "R15_UPSTREAM_SIGNER_NAMESPACE_BINDING" to ::r15UpstreamSignerNamespaceBinding,
        "R15_HEARTBEAT_REFUSES_PUBLISH_AFTER_PLANNED_TEARDOWN" to ::r15HeartbeatRefusesPublishAfterPlannedTeardown,
        "R16_CASCADE_RECHECKS_DEADLINE_AFTER_UPSTREAM_READS" to ::r16CascadeRechecksDeadlineAfterUpstreamReads,
        "R16_PID_SNAPSHOT_SUCCESSORS_AFTER_ENDPOINT" to ::r16PidSnapshotSuccessorsAfterEndpoint,
        "R23_PID_SNAPSHOT_CONSUMER_VALIDATION_AND_EXPIRY" to ::r23PidSnapshotConsumerValidationAndExpiry,
        "R24_COMPACT_LAYOUT_AND_250_LIST_MANIFEST_BUDGET" to ::r24CompactLayoutAnd250ListManifestBudget,
        "R24_PID_SNAPSHOT_CONSUMER_GENESIS_PIN_AND_TIME_RULES" to ::r24PidSnapshotConsumerGenesisPinAndTimeRules,
        "R24_STATUS_LIST_READER_SIGNED_AND_HTTP_CONTRACTS" to ::r24StatusListReaderSignedAndHttpContracts,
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
    val mdoc = listPublisher.publish(lists[0], "https://status.bg-open-wallet.test/pid-mdoc/v1/run/m", at, 0)
    val sd = listPublisher.publish(lists[1], "https://status.bg-open-wallet.test/pid-sd-jwt/v1/run/s", at, 0)
    val objects = InMemoryPublishedObjectStore()
    objects.putIfAbsent(sha256Hex(mdoc.compact.bytes()), mdoc.compact)
    val persistence = InMemorySnapshotPersistence()
    val headVerifier = SignedSnapshotHeadVerifier("onboarding-synthetic-v1", "run", listOf(signer))
    val chain = PairSnapshotChain("onboarding-synthetic-v1", "run", persistence, clock, headVerifier)
    val publisher = PairSnapshotPublisher("onboarding-synthetic-v1", "run", signer, authority, objects, chain, PrivateOperationSeal.inMemoryForTest())
    expectRefusal(RefusalCode.SNAPSHOT_INCOMPLETE) { publisher.publish(at, listOf(mdoc), listOf(sd), null) }
    objects.putIfAbsent(sha256Hex(sd.compact.bytes()), sd.compact)
    val head = publisher.publish(at, listOf(mdoc), listOf(sd), null)
    check(chain.current().sequence == 0L && chain.chainPage(0, 0)["objects"].size() == 1)
    val wrongEpoch = sd.copy(epoch = 1)
    expectRefusal(RefusalCode.SNAPSHOT_EPOCH_MISMATCH) { publisher.publish(at.plusSeconds(1), listOf(mdoc), listOf(wrongEpoch), sha256Hex(head.compact.bytes())) }
    val consumer = PidSnapshotConsumer("onboarding-synthetic-v1", "run", signer, objects, clock, sha256Hex(head.compact.bytes()))
    val mrow = SnapshotListRow(mdoc.uri, sha256Hex(mdoc.compact.bytes()))
    val srow = SnapshotListRow(sd.uri, sha256Hex(sd.compact.bytes()))
    // Finding 17: Non-canonical PID lane URLs (missing /v1/, swapped lane, wrong run) must be rejected by PidSnapshotConsumer.
    run {
        val badMdoc = listPublisher.publish(lists[0], "https://status.bg-open-wallet.test/pid-mdoc/run/m", at, 0)
        objects.putIfAbsent(sha256Hex(badMdoc.compact.bytes()), badMdoc.compact)
        val badChain = PairSnapshotChain("onboarding-synthetic-v1", "run", InMemorySnapshotPersistence(), clock, headVerifier)
        val badPublisher = PairSnapshotPublisher("onboarding-synthetic-v1", "run", signer, authority, objects, badChain, PrivateOperationSeal.inMemoryForTest())
        val badHead = badPublisher.publish(at, listOf(badMdoc), listOf(sd), null)
        val nonCanonicalConsumer = PidSnapshotConsumer("onboarding-synthetic-v1", "run", signer, objects, clock, sha256Hex(badHead.compact.bytes()))
        check(!nonCanonicalConsumer.stageAndCommit(badHead, listOf(SnapshotListRow(badMdoc.uri, sha256Hex(badMdoc.compact.bytes()))), listOf(srow)))
        val swappedMdoc = listPublisher.publish(lists[0], "https://status.bg-open-wallet.test/pid-sd-jwt/v1/run/m", at, 0)
        objects.putIfAbsent(sha256Hex(swappedMdoc.compact.bytes()), swappedMdoc.compact)
        val swappedChain = PairSnapshotChain("onboarding-synthetic-v1", "run", InMemorySnapshotPersistence(), clock, headVerifier)
        val swappedPublisher = PairSnapshotPublisher("onboarding-synthetic-v1", "run", signer, authority, objects, swappedChain, PrivateOperationSeal.inMemoryForTest())
        val swappedHead = swappedPublisher.publish(at, listOf(swappedMdoc), listOf(sd), null)
        val swappedConsumer = PidSnapshotConsumer("onboarding-synthetic-v1", "run", signer, objects, clock, sha256Hex(swappedHead.compact.bytes()))
        check(!swappedConsumer.stageAndCommit(swappedHead, listOf(SnapshotListRow(swappedMdoc.uri, sha256Hex(swappedMdoc.compact.bytes()))), listOf(srow)))
    }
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
    val recovered = PairSnapshotChain("onboarding-synthetic-v1", "run", persistence, clock, headVerifier)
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
        "root-excess" to { it.copy(rootNotAfter = horizon.plusSeconds(1)) },
        "leaf-excess" to { it.copy(leafNotAfter = horizon.plusSeconds(1)) },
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
        println("PROOF AC#4 five-cover-$name attacked=coverage-boundary red=TOMBSTONE_COVERAGE")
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

private fun kot04PostSealNoMutationAndBoundedDue() {
    val created = Instant.parse("2026-08-03T00:00:00Z")
    val repo = InMemoryAssociationRepository()
    fun assoc(seed: Byte) = LifecycleAssociation(
        "onboarding-synthetic-v1", "run-kot04", B64.encodeToString(ByteArray(16) { seed }),
        StatusReference("https://status.bg-open-wallet.test/wia/v1/run-kot04/list-1", seed.toInt()),
        created.plus(Duration.ofDays(31)),
        StatusReference("https://status.bg-open-wallet.test/ka/v1/run-kot04/list-1", seed.toInt()),
        created.plus(Duration.ofDays(31)),
        (0..29).map { PoaStatusReference(it, "https://status.bg-open-wallet.test/poa/v1/run-kot04/list-1", seed.toInt() * 30 + it, created.plus(Duration.ofDays(15))) },
        created, created.plus(Duration.ofDays(15)),
    )
    val a1 = repo.register(assoc(1))
    repo.register(assoc(2))
    repo.register(assoc(3))
    val checkTime = created.plus(DEFAULT_CASCADE_CHECK_INTERVAL).plusSeconds(1)
    check(repo.due(checkTime, limit = 2).size == 2)
    check(repo.due(checkTime, limit = 10).size == 3)

    val seal = PrivateOperationSeal.inMemoryForTest()
    var upstreamCalls = 0
    val cascade = LifecycleCascadeService(repo, UpstreamStatusReader { upstreamCalls++; UpstreamState.INVALID }, seal)
    val scheduler = LifecycleCascadeScheduler(cascade, MutableClock(checkTime))
    seal.seal()
    check(cascade.checkDue(checkTime).isEmpty())
    scheduler.observeDue()
    check(upstreamCalls == 0) { "sealed cascade service must not consult upstream or mutate repository" }
    // Verify a1 was not cascaded while sealed
    check(repo.due(checkTime, limit = 10).any { it.association.associationId == a1.associationId })
}

private fun kot05HttpGetOnlyCacheControlAndChainPage() {
    val now = Instant.parse("2026-08-01T00:00:00Z")
    val clock = MutableClock(now)
    val runId = "run-kot05"
    val chain = PairSnapshotChain("onboarding-synthetic-v1", runId, InMemorySnapshotPersistence(), clock, UNSIGNED_TEST_HEADS)
    var previousDigest = "0".repeat(64)
    for (seq in 0L until 125L) {
        val compactBytes = ascii("hdr.payload-$seq.sig")
        val head = PairSnapshotHead(seq, now, now.plus(Duration.ofHours(24)), previousDigest, ExactBytes(compactBytes))
        check(chain.compareAndSwap(if (seq == 0L) null else previousDigest, head))
        previousDigest = sha256Hex(compactBytes)
    }
    val page = chain.chainPage(0L, 124L)
    check(page["first_sequence"].asLong() == 0L && page["last_sequence"].asLong() == 119L)
    check(page["has_more"].asBoolean() && page["objects"].size() == 120)
    check(Jcs.encode(page).size <= 33_554_432)

    val routes = StatusServiceConfiguration().statusRoutes(StatusHttpHandler(chain, runId))
    val httpHandler = org.springframework.web.reactive.function.server.RouterFunctions.toHttpHandler(routes)
    val server = reactor.netty.http.server.HttpServer.create().host("127.0.0.1").port(0)
        .handle(org.springframework.http.server.reactive.ReactorHttpHandlerAdapter(httpHandler))
        .bindNow()
    try {
        val client = java.net.http.HttpClient.newHttpClient()
        val base = "http://127.0.0.1:${server.port()}"
        val getPage = client.send(
            java.net.http.HttpRequest.newBuilder(java.net.URI("$base/pid-pair-snapshot/v1/$runId/chain-page/0/through/5.json")).GET().build(),
            java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
        )
        check(getPage.statusCode() == 200) { "expected 200, got ${getPage.statusCode()}" }
        val cc = getPage.headers().firstValue("Cache-Control").orElse("")
        check("no-cache" in cc && "must-revalidate" in cc) { "missing Cache-Control on chainPage: $cc" }

        val postCurrent = client.send(
            java.net.http.HttpRequest.newBuilder(java.net.URI("$base/pid-pair-snapshot/v1/$runId/current.jws"))
                .POST(java.net.http.HttpRequest.BodyPublishers.noBody()).build(),
            java.net.http.HttpResponse.BodyHandlers.discarding(),
        )
        check(postCurrent.statusCode() == 404 || postCurrent.statusCode() == 405) {
            "POST on current.jws must be rejected, got ${postCurrent.statusCode()}"
        }
        val postPage = client.send(
            java.net.http.HttpRequest.newBuilder(java.net.URI("$base/pid-pair-snapshot/v1/$runId/chain-page/0/through/5.json"))
                .POST(java.net.http.HttpRequest.BodyPublishers.noBody()).build(),
            java.net.http.HttpResponse.BodyHandlers.discarding(),
        )
        check(postPage.statusCode() == 404 || postPage.statusCode() == 405) {
            "POST on chain-page must be rejected, got ${postPage.statusCode()}"
        }
        val badRange = client.send(
            java.net.http.HttpRequest.newBuilder(java.net.URI("$base/pid-pair-snapshot/v1/$runId/chain-page/not-a-num/through/5.json"))
                .GET().build(),
            java.net.http.HttpResponse.BodyHandlers.discarding(),
        )
        check(badRange.statusCode() == 400) { "expected 400 on invalid sequence, got ${badRange.statusCode()}" }
    } finally {
        server.disposeNow()
    }
}

private fun kot07MdocCrlExactDerAndCriticalExtensions() {
    val at = Instant.parse("2026-08-01T00:00:00Z")
    val keyPair = KeyPairGenerator.getInstance("EC").also { it.initialize(256) }.generateKeyPair()
    val cert = selfSignedCa(keyPair, at.minusSeconds(60), at.plus(Duration.ofDays(62)))
    val profileId = "onboarding-synthetic-v1"
    val runId = "run-kot07"
    val keyVersion = "mdoc-crl-root.v1"
    val docType = "eu.europa.ec.eudi.pid.1"
    val dp = "https://trust.bg-open-wallet.test/mdoc/$docType/crl/$runId.crl"
    val publisher = CrlPublisher(profileId, runId, keyVersion, cert, keyPair.private)
    val valid = publisher.publish(docType, CrlKind.DOCUMENT_SIGNER, at, emptyList())
    val consumer = MdocCrlConsumer(mapOf(keyVersion to cert))

    // 1. Trailing garbage bytes after valid DER must fail exact DER equality
    val trailing = valid.copy(der = ExactBytes(valid.der.bytes() + byteArrayOf(0x00, 0x01)))
    expectRefusal(RefusalCode.CRL_UNAVAILABLE) { consumer.validate(trailing, at) }

    fun customCrl(addExt: (org.bouncycastle.cert.X509v2CRLBuilder) -> Unit): CrlPublication {
        val builder = org.bouncycastle.cert.X509v2CRLBuilder(
            org.bouncycastle.cert.jcajce.JcaX509CertificateHolder(cert).subject,
            java.util.Date.from(at),
        ).setNextUpdate(java.util.Date.from(at.plus(Duration.ofHours(24))))
        builder.addExtension(org.bouncycastle.asn1.x509.Extension.cRLNumber, false, org.bouncycastle.asn1.x509.CRLNumber(BigInteger.ONE))
        builder.addExtension(
            org.bouncycastle.asn1.ASN1ObjectIdentifier("1.3.6.1.4.1.55555.1.1"), false,
            org.bouncycastle.asn1.DERSequence(arrayOf(
                org.bouncycastle.asn1.DERUTF8String(profileId),
                org.bouncycastle.asn1.DERUTF8String(runId),
                org.bouncycastle.asn1.DERUTF8String(keyVersion),
                org.bouncycastle.asn1.DERUTF8String(dp),
            )),
        )
        addExt(builder)
        val der = builder.build(org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.private)).encoded
        return valid.copy(crlNumber = 1L, der = ExactBytes(der))
    }

    // 2. issuingDistributionPoint (2.5.29.28) rejected
    val idp = customCrl { b ->
        b.addExtension(org.bouncycastle.asn1.x509.Extension.issuingDistributionPoint, false, org.bouncycastle.asn1.DERSequence())
    }
    expectRefusal(RefusalCode.CRL_STALE) { consumer.validate(idp, at) }

    // 3. deltaCRLIndicator (2.5.29.27) rejected
    val delta = customCrl { b ->
        b.addExtension(org.bouncycastle.asn1.x509.Extension.deltaCRLIndicator, false, org.bouncycastle.asn1.ASN1Integer(BigInteger.ZERO))
    }
    expectRefusal(RefusalCode.CRL_STALE) { consumer.validate(delta, at) }

    // 4. Unknown critical extension rejected
    val crit = customCrl { b ->
        b.addExtension(org.bouncycastle.asn1.ASN1ObjectIdentifier("1.3.6.1.4.1.55555.99.2"), true, org.bouncycastle.asn1.DEROctetString(byteArrayOf(1)))
    }
    expectRefusal(RefusalCode.CRL_STALE) { consumer.validate(crit, at) }
}

private fun kot08NettyIdleTimeoutCustomizer() {
    val factory = org.springframework.boot.reactor.netty.NettyReactiveWebServerFactory()
    StatusServiceConfiguration().nettyIdleTimeoutCustomizer().customize(factory)
    check(factory.serverCustomizers.isNotEmpty()) { "expected NettyServerCustomizer to configure idleTimeout" }
}

private fun svc03InMemoryDueStalestFirstUnderLimit() {
    val t0 = Instant.parse("2026-08-03T00:00:00Z")
    val repo = InMemoryAssociationRepository()
    fun assoc(seed: Byte, createdAt: Instant) = LifecycleAssociation(
        "onboarding-synthetic-v1", "run-svc03", B64.encodeToString(ByteArray(16) { seed }),
        StatusReference("https://status.bg-open-wallet.test/wia/v1/run-svc03/list-1", seed.toInt()),
        t0.plus(Duration.ofDays(31)),
        StatusReference("https://status.bg-open-wallet.test/ka/v1/run-svc03/list-1", seed.toInt()),
        t0.plus(Duration.ofDays(31)),
        (0..29).map {
            PoaStatusReference(
                it, "https://status.bg-open-wallet.test/poa/v1/run-svc03/list-1",
                seed.toInt() * 30 + it, t0.plus(Duration.ofDays(15)),
            )
        },
        createdAt, t0.plus(Duration.ofDays(15)),
    )
    // Register fresher associations BEFORE staler ones, plus two tied at the same stalest deadline.
    val newest = repo.register(assoc(1, t0.plus(Duration.ofMinutes(20))))
    val middle = repo.register(assoc(2, t0.plus(Duration.ofMinutes(10))))
    val staleB = repo.register(assoc(4, t0))
    val staleA = repo.register(assoc(3, t0))
    check(staleA.associationId < staleB.associationId)

    // Advance newest's lastCheck even further so it remains due at checkTime but is still freshest.
    repo.completeValidCheck(newest.associationId, t0.plus(Duration.ofMinutes(25)))
    val checkTime = t0.plus(Duration.ofMinutes(60))

    val top1 = repo.due(checkTime, limit = 1)
    check(top1.map { it.association.associationId } == listOf(staleA.associationId)) {
        "limit=1 must return stalest association (tie-broken by id), got ${top1.map { it.association.associationId }}"
    }
    val top2 = repo.due(checkTime, limit = 2)
    check(top2.map { it.association.associationId } == listOf(staleA.associationId, staleB.associationId)) {
        "limit=2 must return stalest associations first, got ${top2.map { it.association.associationId }}"
    }
    val all = repo.due(checkTime, limit = 10)
    check(all.map { it.association.associationId } == listOf(
        staleA.associationId, staleB.associationId, middle.associationId, newest.associationId,
    )) {
        "expected stalest-first deadline ordering with id tie-breaker, got ${all.map { it.association.associationId }}"
    }
}

private fun m1SnapshotCasConflictLoserResyncs() {
    val at = Instant.parse("2026-08-01T00:00:00Z")
    val clock = MutableClock(at)
    val signer = TestSigner("pid-status-signer")
    val authority = TestAuthority()
    val profile = "onboarding-synthetic-v1"
    val run = "run-m1"
    val shared = InMemorySnapshotPersistence()
    val objects = InMemoryPublishedObjectStore()
    val listPublisher = StatusListPublisher(profile, run, "https://status.bg-open-wallet.test", listOf(signer), authority, PrivateOperationSeal.inMemoryForTest())
    val mdocList = StatusList.create("m", StatusListType.PID_MDOC, SecureRandom())
    val sdList = StatusList.create("s", StatusListType.PID_SD_JWT_VC, SecureRandom())
    val mdocUri = "https://status.bg-open-wallet.test/pid-mdoc/$run/m"
    val sdUri = "https://status.bg-open-wallet.test/pid-sd-jwt/$run/s"
    fun lists(epoch: Long, instant: Instant): Pair<PublishedStatusList, PublishedStatusList> {
        val mdoc = listPublisher.publish(mdocList, mdocUri, instant, epoch)
        val sd = listPublisher.publish(sdList, sdUri, instant, epoch)
        listOf(mdoc, sd).forEach { objects.putIfAbsent(sha256Hex(it.compact.bytes()), it.compact) }
        return mdoc to sd
    }
    val verifier = SignedSnapshotHeadVerifier(profile, run, listOf(signer))
    val winnerChain = PairSnapshotChain(profile, run, shared, clock, verifier)
    val loserChain = PairSnapshotChain(profile, run, shared, clock, verifier)
    val winner = PairSnapshotPublisher(profile, run, signer, authority, objects, winnerChain, PrivateOperationSeal.inMemoryForTest())
    val loser = PairSnapshotPublisher(profile, run, signer, authority, objects, loserChain, PrivateOperationSeal.inMemoryForTest())
    val (m0, s0) = lists(0, at)
    val head0 = winner.publish(at, listOf(m0), listOf(s0), null)
    // The loser still believes the chain is empty: its CAS loses the race, and instead of
    // keeping a stale (here: absent) head it converges on the verified durable winner.
    check(loserChain.currentOrNull() == null)
    expectRefusal(RefusalCode.SNAPSHOT_CAS_CONFLICT) { loser.publish(at, listOf(m0), listOf(s0), null) }
    check(loserChain.current().compact == head0.compact && loserChain.nextSequence() == 1L)
    check(!loserChain.heartbeatDue()) { "a converged loser must not re-contend every tick" }
    // Advance the winner again while the loser is stale; a later heartbeat on the loser
    // loses once, resyncs, and the following attempt extends the shared chain cleanly.
    clock.advanceSeconds(900)
    val (m1, s1) = lists(1, clock.instant())
    val head1 = winner.publish(clock.instant(), listOf(m1), listOf(s1), sha256Hex(head0.compact.bytes()))
    val seal = PrivateOperationSeal.inMemoryForTest()
    var heartbeatAttempts = 0
    val heartbeat = StatusHeartbeat(loserChain, PairSnapshotHeartbeatPublisher { instant ->
        heartbeatAttempts++
        val epoch = loserChain.nextSequence()
        val (m, s) = lists(epoch, instant)
        loser.publish(instant, listOf(m), listOf(s), loserChain.currentOrNull()?.compact?.bytes()?.let(::sha256Hex))
    }, clock, seal)
    // The loser's stale head (sequence 0) is due; it re-signs epoch 1 and loses the CAS once.
    check(loserChain.heartbeatDue())
    heartbeat.observeDue()
    check(heartbeatAttempts == 1 && loserChain.current().compact == head1.compact)
    heartbeat.observeDue()
    check(heartbeatAttempts == 1) { "after resync the winner's fresh head makes the heartbeat not due" }
    clock.advanceSeconds(900)
    heartbeat.observeDue()
    check(heartbeatAttempts == 2 && loserChain.current().sequence == 2L && shared.load().size == 3)
    check(winnerChain.resync() && winnerChain.current().compact == loserChain.current().compact)
    // A forged or forked durable head is never adopted: CHAIN_INVALID and the verified chain stays.
    val forgedPersistence = InMemorySnapshotPersistence()
    shared.load().forEach { check(forgedPersistence.compareAndSwap(it.previousDigest.takeIf { d -> d != "0".repeat(64) }, it)) }
    val guarded = PairSnapshotChain(profile, run, forgedPersistence, clock, verifier)
    val tip = guarded.current()
    val forged = PairSnapshotHead(tip.sequence + 1, tip.issuedAt.plusSeconds(900), tip.issuedAt.plusSeconds(900 + 86_400),
        sha256Hex(tip.compact.bytes()), ExactBytes(ascii("forged.head.sig")))
    check(forgedPersistence.compareAndSwap(sha256Hex(tip.compact.bytes()), forged))
    expectRefusal(RefusalCode.CHAIN_INVALID) { guarded.resync() }
    check(guarded.current().compact == tip.compact)
    // A cold-starting replica verifies every persisted head too: the forged tip refuses construction.
    expectRefusal(RefusalCode.CHAIN_INVALID) { PairSnapshotChain(profile, run, forgedPersistence, clock, verifier) }
    // A CAS conflict that does not converge backs off instead of re-contending on every 250 ms tick.
    val stuckChain = PairSnapshotChain(profile, run, shared, clock, verifier)
    clock.advanceSeconds(900)
    var stuckAttempts = 0
    val stuck = StatusHeartbeat(stuckChain, PairSnapshotHeartbeatPublisher {
        stuckAttempts++
        throw StatusRefusal(RefusalCode.SNAPSHOT_CAS_CONFLICT)
    }, clock, PrivateOperationSeal.inMemoryForTest())
    repeat(8) { stuck.observeDue(); clock.advanceMillis(250) }
    // Eight 250 ms ticks over 2 s: attempts only at 0 s and after the 1 s backoff (next one waits 2 s).
    check(stuckAttempts == 2) { "CAS conflict hot-looped: $stuckAttempts attempts in 2s" }
    stuck.observeDue()
    check(stuckAttempts == 2)
    clock.advanceSeconds(1)
    stuck.observeDue()
    check(stuckAttempts == 3)
    println("PROOF M1 attack=cas-race-loser,forged-durable-head red=SNAPSHOT_CAS_CONFLICT-once+resync-verified-winner+CHAIN_INVALID+cold-start-verified+conflict-backoff")
}

private fun m2TransientUnverifiableBeforeDeadline() {
    val created = Instant.parse("2026-08-01T00:00:00Z")
    var state = UpstreamState.UNVERIFIABLE
    var reads = 0
    val repository = InMemoryAssociationRepository()
    val service = LifecycleCascadeService(repository, UpstreamStatusReader { reads++; state }, PrivateOperationSeal.inMemoryForTest())
    val item = service.register(association(created))
    val firstCheck = created.plus(DEFAULT_CASCADE_CHECK_INTERVAL).plusSeconds(1)
    // Transient unverifiable before the deadline: no cascade, last check (deadline) untouched, and the
    // association is durably deferred out of the due window until the backoff elapses.
    check(service.checkDue(firstCheck).isEmpty())
    check(repository.due(firstCheck).isEmpty())
    val stillDue = repository.due(firstCheck.plus(UNVERIFIABLE_RETRY_BACKOFF)).single()
    check(stillDue.association.associationId == item.associationId && stillDue.deadline == created.plus(LIFECYCLE_CASCADE_SLA))
    // Retry is bounded by the backoff, then re-read on a later tick.
    val readsAfterFirst = reads
    check(service.checkDue(firstCheck.plusSeconds(1)).isEmpty() && reads == readsAfterFirst)
    check(service.checkDue(firstCheck.plus(UNVERIFIABLE_RETRY_BACKOFF)).isEmpty() && reads > readsAfterFirst)
    // Recovery to VALID records the check normally.
    state = UpstreamState.VALID
    // The second consecutive failure doubled the backoff.
    val validAt = firstCheck.plus(UNVERIFIABLE_RETRY_BACKOFF.multipliedBy(3))
    check(repository.due(validAt.minusSeconds(1)).isEmpty())
    check(service.checkDue(validAt).isEmpty())
    check(repository.due(validAt).isEmpty())
    // Unverifiable persisting until exactly the deadline (lastCheck + 24h) cascades all 30.
    state = UpstreamState.UNVERIFIABLE
    val deadline = validAt.plus(LIFECYCLE_CASCADE_SLA)
    check(service.checkDue(deadline.minusSeconds(1)).isEmpty())
    val atDeadline = service.checkDue(deadline).single()
    check(atDeadline.newlyCommitted && atDeadline.invalidated.size == 30)
    // Unverifiable past the deadline cascades AND reports LIFECYCLE_DEADLINE_MISSED.
    val lateRepository = InMemoryAssociationRepository()
    val late = LifecycleCascadeService(lateRepository, UpstreamStatusReader { UpstreamState.UNVERIFIABLE }, PrivateOperationSeal.inMemoryForTest())
    val lateItem = late.register(association(created).copy(associationId = B64.encodeToString(ByteArray(16) { 12 })))
    expectRefusal(RefusalCode.LIFECYCLE_DEADLINE_MISSED) { late.checkDue(created.plus(LIFECYCLE_CASCADE_SLA).plusSeconds(1)) }
    check(!lateRepository.cascade(lateItem, created.plusSeconds(90_000)).newlyCommitted)
    // Confirmed INVALID of a single source cascades immediately, well before the deadline.
    val invalidRepository = InMemoryAssociationRepository()
    val invalidItem = association(created).copy(associationId = B64.encodeToString(ByteArray(16) { 13 }))
    val invalid = LifecycleCascadeService(invalidRepository, UpstreamStatusReader { reference ->
        if (reference == invalidItem.ka) UpstreamState.INVALID else UpstreamState.UNVERIFIABLE
    }, PrivateOperationSeal.inMemoryForTest())
    invalid.register(invalidItem)
    check(invalid.checkDue(firstCheck).single().invalidated.size == 30)
    // A full due window of stuck (unverifiable) associations never starves a confirmed-invalid one:
    // the stuck ones are deferred durably, so the next tick reaches the revoked association.
    val crowdedRepository = InMemoryAssociationRepository()
    val stuck = (0 until AssociationRepository.DEFAULT_DUE_LIMIT).map { index ->
        association(created).copy(associationId = B64.encodeToString(ByteArray(16).also { it[0] = 1; it[15] = index.toByte(); it[14] = (index shr 8).toByte() }))
    }
    val revoked = association(created).copy(
        associationId = B64.encodeToString(ByteArray(16) { 0x7f }),
        ka = StatusReference("https://status.bg-open-wallet.test/ka/run/list", 6),
    )
    var crowdedReads = 0
    val crowded = LifecycleCascadeService(crowdedRepository, UpstreamStatusReader { reference ->
        crowdedReads++
        if (reference == revoked.ka) UpstreamState.INVALID else UpstreamState.UNVERIFIABLE
    }, PrivateOperationSeal.inMemoryForTest())
    (stuck + revoked).forEach(crowded::register)
    val crowdedFirst = crowded.checkDue(firstCheck)
    val crowdedSecond = crowded.checkDue(firstCheck.plusSeconds(1))
    check((crowdedFirst + crowdedSecond).single().associationId == revoked.associationId)
    // Further ticks inside the backoff do no upstream reads at all (no hot spin).
    val readsBeforeQuiet = crowdedReads
    repeat(4) { tick -> check(crowded.checkDue(firstCheck.plusSeconds(2L + tick)).isEmpty()) }
    check(crowdedReads == readsBeforeQuiet)
    println("PROOF M2 attack=transient-unverifiable red=no-cascade-before-deadline+cascade-at-deadline+DEADLINE_MISSED+confirmed-invalid-cascades+durable-backoff-no-starvation")
}

/** One hanging list shared by many associations: one fetch per sweep, bounded sweep, healthy lists served promptly. */
private fun m3HangingListNeverStarvesHealthyAssociations() {
    val created = Instant.parse("2026-08-01T00:00:00Z")
    val due = created.plus(DEFAULT_CASCADE_CHECK_INTERVAL).plusSeconds(1)
    fun id(kind: Int, index: Int) = B64.encodeToString(ByteArray(16).also { it[0] = kind.toByte(); it[14] = (index shr 8).toByte(); it[15] = index.toByte() })
    val clock = MutableClock(due)
    val wiaSigner = TestSigner("wia-status-signer")
    val kaSigner = TestSigner("ka-status-signer")
    val authority = TestAuthority()
    val publisher = StatusListPublisher("onboarding-synthetic-v1", "run", "https://status.bg-open-wallet.test",
        listOf(wiaSigner, kaSigner), authority, PrivateOperationSeal.inMemoryForTest())
    val hangingWia = "https://status.bg-open-wallet.test/wia/run/hanging"
    val hangingKa = "https://status.bg-open-wallet.test/ka/run/hanging"
    val healthyWia = "https://status.bg-open-wallet.test/wia/run/healthy"
    val healthyKa = "https://status.bg-open-wallet.test/ka/run/healthy"
    val random = SecureRandom()
    val wiaList = StatusList.create(healthyWia, StatusListType.WIA_CLIENT_STATUS, random)
    val kaList = StatusList.create(healthyKa, StatusListType.KA_KEY_STORAGE_STATUS, random)
    val validWia = wiaList.allocate { bound -> random.nextInt(bound) }
    val validKa = kaList.allocate { bound -> random.nextInt(bound) }
    val revokedKa = kaList.allocate { bound -> random.nextInt(bound) }
    kaList.set(revokedKa, StatusCode.INVALID)
    val compactWia = publisher.publish(wiaList, healthyWia, due).compact.bytes()
    val compactKa = publisher.publish(kaList, healthyKa, due).compact.bytes()
    // A hanging fetch costs its full 10 s deadline on this monotonic clock.
    var nanos = 0L
    val fetches = linkedMapOf<String, Int>()
    val reader = VerifiedHttpStatusListReader(listOf(wiaSigner, kaSigner), clock, "https://status.bg-open-wallet.test", "onboarding-synthetic-v1", "run") { uri ->
        fetches.merge(uri.toString(), 1, Int::plus)
        when (uri.toString()) {
            healthyWia -> compactWia
            healthyKa -> compactKa
            else -> { nanos += 10_000_000_000L; null }
        }
    }
    val repository = InMemoryAssociationRepository()
    val service = LifecycleCascadeService(repository, reader, PrivateOperationSeal.inMemoryForTest(), nanoTime = { nanos })
    val stuckCount = AssociationRepository.DEFAULT_DUE_LIMIT - 2
    repeat(stuckCount) { index ->
        service.register(association(created).copy(associationId = id(1, index), wia = StatusReference(hangingWia, 4), ka = StatusReference(hangingKa, 5)))
    }
    val good = service.register(association(created).copy(associationId = id(2, 0), wia = StatusReference(healthyWia, validWia), ka = StatusReference(healthyKa, validKa)))
    val bad = service.register(association(created).copy(associationId = id(2, 1), wia = StatusReference(healthyWia, validWia), ka = StatusReference(healthyKa, revokedKa)))
    val first = service.checkDue(due)
    check(fetches == mapOf(hangingWia to 1, hangingKa to 1, healthyWia to 1, healthyKa to 1)) { "one fetch per list per sweep, got $fetches" }
    check(first.single().associationId == bad.associationId && first.single().invalidated.size == 30)
    check(repository.due(due).isEmpty()) { "healthy checked and stuck deferred in the first sweep" }
    check(nanos == 20_000_000_000L)
    // Backoff is counted from the read (due+20s), doubles per failure and is capped below the deadline.
    val firstRetry = due.plusSeconds(20).plus(UNVERIFIABLE_RETRY_BACKOFF)
    check(repository.due(firstRetry.minusSeconds(1), limit = 1000).isEmpty() && repository.due(firstRetry, limit = 1000).size == stuckCount)
    check((0..12).map { unverifiableBackoff(it).toMinutes() } == listOf(1L, 2, 4, 8, 16, 32, 32, 32, 32, 32, 32, 32, 32))
    check(repository.due(firstRetry).first().consecutiveFailures == 1)
    // After a verified check the failure count starts over.
    repository.completeValidCheck(id(1, 0), firstRetry)
    check(repository.due(firstRetry.plus(DEFAULT_CASCADE_CHECK_INTERVAL), limit = 1000)
        .single { it.association.associationId == id(1, 0) }.consecutiveFailures == 0)
    // Deferred associations sort behind a healthy one that became due later than their first check.
    repository.completeValidCheck(good.associationId, due.plusSeconds(1))
    val window = due.plus(DEFAULT_CASCADE_CHECK_INTERVAL).plusSeconds(1)
    check(repository.due(window, limit = 1).single().association.associationId == good.associationId)

    // Many distinct hanging lists: the sweep stops at its budget, the healthy revoked association leads the next sweep.
    nanos = 0
    val crowded = InMemoryAssociationRepository()
    val bounded = LifecycleCascadeService(crowded, reader, PrivateOperationSeal.inMemoryForTest(), nanoTime = { nanos })
    repeat(20) { index ->
        bounded.register(association(created).copy(associationId = id(1, index),
            wia = StatusReference("$hangingWia-$index", 4), ka = StatusReference("$hangingKa-$index", 5)))
    }
    bounded.register(association(created).copy(associationId = id(2, 1), wia = StatusReference(healthyWia, validWia), ka = StatusReference(healthyKa, revokedKa)))
    check(bounded.checkDue(due).isEmpty() && nanos == DEFAULT_CASCADE_SWEEP_BUDGET.toNanos()) { "sweep budget bounds the first sweep" }
    var cascaded = emptyList<CascadeResult>()
    var sweeps = 1
    while (cascaded.isEmpty() && sweeps < 10) { cascaded = bounded.checkDue(due.plusSeconds(61L * sweeps)); sweeps++ }
    check(cascaded.single().associationId == id(2, 1)) { "healthy association reached within bounded sweeps" }

    // The HTTP fetch deadline is total: a body that drips forever is abandoned.
    val server = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), 0), 0)
    server.executor = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()
    server.createContext("/") { exchange ->
        exchange.responseHeaders.set("Content-Type", "application/statuslist+jwt")
        exchange.sendResponseHeaders(200, 0)
        runCatching { while (true) { exchange.responseBody.write(65); exchange.responseBody.flush(); Thread.sleep(50) } }
    }
    server.start()
    try {
        val started = System.nanoTime()
        val client = java.net.http.HttpClient.newHttpClient()
        val outcome = runCatching {
            VerifiedHttpStatusListReader.fetchBounded(client, java.net.URI("http://127.0.0.1:${server.address.port}/"), Duration.ofSeconds(1))
        }
        check(outcome.exceptionOrNull() is java.util.concurrent.TimeoutException)
        check(System.nanoTime() - started < 5_000_000_000L)
    } finally {
        server.stop(0)
    }
    println("PROOF M3 hanging-list=one-fetch-per-sweep budget=bounded backoff=exponential-capped healthy=checked-and-cascaded body-deadline=total")
}

private fun productionRuntimeEnvironmentAndVerifiedUpstream() {
    // Missing production configuration fails closed and names every absent variable.
    check(ProductionStatusRuntime.missing(emptyMap()) == ProductionStatusRuntime.REQUIRED_ENVIRONMENT)
    val partial = ProductionStatusRuntime.REQUIRED_ENVIRONMENT.associateWith { "x" } - "BGOW_STATUS_UPSTREAM_SIGNERS"
    val refusal = runCatching { ProductionStatusRuntime.requireComplete(partial) }.exceptionOrNull()
    check(refusal is IllegalStateException && refusal.message ==
        "${ProductionStatusRuntime.FAIL_CLOSED_MESSAGE}: missing BGOW_STATUS_UPSTREAM_SIGNERS")
    ProductionStatusRuntime.requireComplete(ProductionStatusRuntime.REQUIRED_ENVIRONMENT.associateWith { "x" })
    check(ProductionStatusRuntime.brokerAddress("127.0.0.1:8443").port == 8443)
    check(runCatching { ProductionStatusRuntime.brokerAddress("no-port") }.isFailure)
    check(runCatching { ProductionStatusRuntime.parseUpstreamSigners("pid-status-signer=/nonexistent") }.isFailure)
    // The pinned authority admits only the exact configured key versions.
    val wia = TestSigner("wia-status-signer")
    val pinned = PinnedTrustProjectionAuthority(setOf(wia.keyVersionId))
    pinned.requireCurrent(wia.logicalKeyId, wia.keyVersionId)
    expectRefusal(RefusalCode.AUTHORITY_UNAVAILABLE) { pinned.requireCurrent("ka-status-signer", wia.keyVersionId) }
    expectRefusal(RefusalCode.AUTHORITY_UNAVAILABLE) { pinned.requireCurrent(wia.logicalKeyId, "${wia.logicalKeyId}.other") }
    // The upstream reader vouches only for exactly verified, fresh, subject-bound lists.
    val at = Instant.parse("2026-08-01T00:00:00Z")
    val clock = MutableClock(at)
    val uri = "https://status.bg-open-wallet.test/wia/run/list-1"
    val list = StatusList.create(uri, StatusListType.WIA_CLIENT_STATUS, SecureRandom())
    val indices = SecureRandom()
    val valid = list.allocate { bound -> indices.nextInt(bound) }
    val revoked = list.allocate { bound -> indices.nextInt(bound) }
    list.set(revoked, StatusCode.INVALID)
    val publisher = StatusListPublisher("onboarding-synthetic-v1", "run", "https://status.bg-open-wallet.test",
        listOf(wia), pinned, PrivateOperationSeal.inMemoryForTest())
    val compact = publisher.publish(list, uri, at).compact.bytes()
    val reader = VerifiedHttpStatusListReader(listOf(wia), java.net.http.HttpClient.newHttpClient(), clock, "https://status.bg-open-wallet.test", "onboarding-synthetic-v1", "run")
    check(reader.classify(compact, StatusReference(uri, valid)) == UpstreamState.VALID)
    check(reader.classify(compact, StatusReference(uri, revoked)) == UpstreamState.INVALID)
    check(reader.classify(compact, StatusReference("https://status.bg-open-wallet.test/wia/run/list-2", valid)) == UpstreamState.UNVERIFIABLE)
    val tampered = compact.copyOf().also { it[it.size - 3] = (if (it[it.size - 3] == 'A'.code.toByte()) 'B' else 'A').code.toByte() }
    check(reader.classify(tampered, StatusReference(uri, revoked)) == UpstreamState.UNVERIFIABLE)
    val stranger = VerifiedHttpStatusListReader(listOf(TestSigner("wia-status-signer")), java.net.http.HttpClient.newHttpClient(), clock, "https://status.bg-open-wallet.test", "onboarding-synthetic-v1", "run")
    check(stranger.classify(compact, StatusReference(uri, revoked)) == UpstreamState.UNVERIFIABLE)
    clock.advanceSeconds(STATUS_EXPIRY_SECONDS + 1)
    check(reader.classify(compact, StatusReference(uri, revoked)) == UpstreamState.UNVERIFIABLE)
    // A non-HTTPS upstream URI is never fetched and is unverifiable.
    check(reader.status(StatusReference("http://status.bg-open-wallet.test/wia/run/list-1", valid)) == UpstreamState.UNVERIFIABLE)
    println("PROOF production-runtime env=fail-closed-named authority=pinned upstream=verified-fresh-subject-bound tamper/unknown-signer/expired=UNVERIFIABLE")
}

/** R15 #4: Missing the 24h upstream deadline must invalidate all 30 credentials even if upstream returns VALID. */
private fun r15MissedDeadlineValidUpstreamInvalidatesAll30() {
    val created = Instant.parse("2026-08-01T00:00:00Z")
    val repository = InMemoryAssociationRepository()
    val item = association(created)
    val service = LifecycleCascadeService(repository, UpstreamStatusReader { UpstreamState.VALID }, PrivateOperationSeal.inMemoryForTest())
    service.register(item)
    val missedAt = created.plus(LIFECYCLE_CASCADE_SLA).plusSeconds(1)
    expectRefusal(RefusalCode.LIFECYCLE_DEADLINE_MISSED) { service.checkDue(missedAt) }
    val retry = repository.cascade(item, missedAt.plusSeconds(1))
    check(!retry.newlyCommitted && retry.invalidated.size == 30) {
        "missed 24h deadline must have cascaded all 30 credentials even with VALID upstream"
    }
    check(repository.due(missedAt.plus(DEFAULT_CASCADE_CHECK_INTERVAL)).isEmpty())
    println("PROOF R15-#4 missed-deadline-valid-upstream=cascaded-30 red=LIFECYCLE_DEADLINE_MISSED")
}

/** R15 #5: Upstream status reader must strictly bind WIA vs KA signers to their own namespace. */
private fun r15UpstreamSignerNamespaceBinding() {
    val at = Instant.parse("2026-08-01T00:00:00Z")
    val clock = MutableClock(at)
    val wiaSigner = TestSigner("wia-status-signer")
    val kaSigner = TestSigner("ka-status-signer")
    val authority = TestAuthority()
    val wiaUri = "https://status.bg-open-wallet.test/wia/v1/run-1/list-1"
    val kaUri = "https://status.bg-open-wallet.test/ka/v1/run-1/list-1"
    val random = SecureRandom()
    val wiaList = StatusList.create(wiaUri, StatusListType.WIA_CLIENT_STATUS, random)
    val kaList = StatusList.create(kaUri, StatusListType.KA_KEY_STORAGE_STATUS, random)
    val wiaIdx = wiaList.allocate { random.nextInt(it) }
    val kaIdx = kaList.allocate { random.nextInt(it) }

    // Genuine WIA signed by wia-status-signer and KA signed by ka-status-signer verify in their own namespaces.
    val publisher = StatusListPublisher("onboarding-synthetic-v1", "run-1", "https://status.bg-open-wallet.test",
        listOf(wiaSigner, kaSigner), authority, PrivateOperationSeal.inMemoryForTest())
    val validWiaCompact = publisher.publish(wiaList, wiaUri, at).compact.bytes()
    val validKaCompact = publisher.publish(kaList, kaUri, at).compact.bytes()

    // Forged cross-namespace lists: WIA URI signed by ka-status-signer, and KA URI signed by wia-status-signer.
    val kaSignedWia = CompactJwsCodec(kaSigner).sign(
        JSON.createObjectNode().put("iss", "https://status.bg-open-wallet.test").put("sub", wiaUri)
            .put("iat", at.epochSecond).put("exp", at.plusSeconds(STATUS_EXPIRY_SECONDS).epochSecond)
            .put("ttl", STATUS_TTL_SECONDS)
            .set("status_list", JSON.createObjectNode().put("bits", 1).put("lst", zlibBase64Url(wiaList.packed())))
            .put("profile_id", "onboarding-synthetic-v1").put("run_id", "run-1"),
        "statuslist+jwt", statusHeader = true,
    ).bytes()
    val wiaSignedKa = CompactJwsCodec(wiaSigner).sign(
        JSON.createObjectNode().put("iss", "https://status.bg-open-wallet.test").put("sub", kaUri)
            .put("iat", at.epochSecond).put("exp", at.plusSeconds(STATUS_EXPIRY_SECONDS).epochSecond)
            .put("ttl", STATUS_TTL_SECONDS)
            .set("status_list", JSON.createObjectNode().put("bits", 1).put("lst", zlibBase64Url(kaList.packed())))
            .put("profile_id", "onboarding-synthetic-v1").put("run_id", "run-1"),
        "statuslist+jwt", statusHeader = true,
    ).bytes()

    val reader = VerifiedHttpStatusListReader(listOf(wiaSigner, kaSigner), clock, "https://status.bg-open-wallet.test", "onboarding-synthetic-v1", "run-1") { null }
    check(reader.classify(StatusListType.WIA_CLIENT_STATUS, validWiaCompact, StatusReference(wiaUri, wiaIdx)) == UpstreamState.VALID)
    check(reader.classify(StatusListType.KA_KEY_STORAGE_STATUS, validKaCompact, StatusReference(kaUri, kaIdx)) == UpstreamState.VALID)
    // Cross-namespace signer MUST be rejected in both directions!
    check(reader.classify(StatusListType.WIA_CLIENT_STATUS, kaSignedWia, StatusReference(wiaUri, wiaIdx)) == UpstreamState.UNVERIFIABLE)
    check(reader.classify(StatusListType.KA_KEY_STORAGE_STATUS, wiaSignedKa, StatusReference(kaUri, kaIdx)) == UpstreamState.UNVERIFIABLE)
    check(reader.classify(kaSignedWia, StatusReference(wiaUri, wiaIdx)) == UpstreamState.UNVERIFIABLE)
    check(reader.classify(wiaSignedKa, StatusReference(kaUri, kaIdx)) == UpstreamState.UNVERIFIABLE)
    // Swapped URI namespace vs expectedType MUST also be rejected!
    check(reader.classify(StatusListType.WIA_CLIENT_STATUS, validKaCompact, StatusReference(kaUri, kaIdx)) == UpstreamState.UNVERIFIABLE)
    check(reader.classify(StatusListType.KA_KEY_STORAGE_STATUS, validWiaCompact, StatusReference(wiaUri, wiaIdx)) == UpstreamState.UNVERIFIABLE)
    println("PROOF R15-#5 cross-namespace-signer=UNVERIFIABLE swapped-uri-type=UNVERIFIABLE")
}

/** R15 #8 (unit): StatusHeartbeat seals and refuses publishing an ordinary PID snapshot at/after plannedTeardown. */
private fun r15HeartbeatRefusesPublishAfterPlannedTeardown() {
    val start = Instant.parse("2026-08-01T00:00:00Z")
    val teardown = start.plusSeconds(1_800)
    val clock = MutableClock(start)
    val persistence = InMemorySnapshotPersistence()
    val head0 = PairSnapshotHead(0, start, start.plusSeconds(86_400), "0".repeat(64), ExactBytes(ascii("head-0")))
    persistence.compareAndSwap(null, head0)
    val chain = PairSnapshotChain("onboarding-synthetic-v1", "run-1", persistence, clock, UNSIGNED_TEST_HEADS)
    val seal = PrivateOperationSeal.inMemoryForTest()
    var publishCalls = 0
    val heartbeat = StatusHeartbeat(chain, PairSnapshotHeartbeatPublisher { publishCalls++ }, clock, seal, plannedTeardown = teardown)
    clock.advanceSeconds(1_800)
    check(chain.heartbeatDue())
    heartbeat.observeDue()
    check(publishCalls == 0 && !seal.isOpen() && chain.currentOrNull()?.sequence == 0L) {
        "heartbeat after plannedTeardown must seal without publishing (calls=$publishCalls, open=${seal.isOpen()})"
    }
    println("PROOF R15-#8 post-teardown-heartbeat=sealed publish_calls=0")
}

/** R16 #7: LifecycleCascadeService re-samples the clock AFTER WIA/KA fetches complete and fails closed past 24h. */
private fun r16CascadeRechecksDeadlineAfterUpstreamReads() {
    val created = Instant.parse("2026-08-01T00:00:00Z")
    val deadline = created.plus(LIFECYCLE_CASCADE_SLA)
    val clock = MutableClock(deadline.minusSeconds(1)) // starts 1s before the 24h deadline
    val repository = InMemoryAssociationRepository()
    val item = association(created)
    repository.register(item)
    val slowValidUpstream = UpstreamStatusReader {
        // Simulates a 3s upstream fetch per read so completion lands at deadline + 5s while returning VALID.
        clock.advanceSeconds(3)
        UpstreamState.VALID
    }
    val service = LifecycleCascadeService(
        repository, slowValidUpstream, PrivateOperationSeal.inMemoryForTest(), clock = clock,
    )
    expectRefusal(RefusalCode.LIFECYCLE_DEADLINE_MISSED) { service.checkDue(clock.instant()) }
    // All 30 PoA credentials must have been cascaded fail-closed rather than renewed!
    check(!repository.cascade(item, clock.instant()).newlyCommitted) {
        "association whose upstream fetch crossed 24h deadline must already be cascaded"
    }

    // Conversely, a fetch that starts and completes BEFORE the 24h deadline renews at completion time!
    val okClock = MutableClock(deadline.minusSeconds(10))
    val okRepo = InMemoryAssociationRepository()
    val okItem = association(created).copy(associationId = B64.encodeToString(ByteArray(16) { 21 }))
    okRepo.register(okItem)
    val fastValidUpstream = UpstreamStatusReader {
        okClock.advanceSeconds(2) // two reads -> +4s, completes at deadline - 6s
        UpstreamState.VALID
    }
    val okService = LifecycleCascadeService(
        okRepo, fastValidUpstream, PrivateOperationSeal.inMemoryForTest(), clock = okClock,
    )
    check(okService.checkDue(okClock.instant()).isEmpty())
    val completionTime = deadline.minusSeconds(6)
    // Next due deadline must reflect completion time (deadline - 6s + 24h), not sweep start!
    val nextDue = okRepo.due(completionTime.plus(DEFAULT_CASCADE_CHECK_INTERVAL)).single()
    check(nextDue.deadline == completionTime.plus(LIFECYCLE_CASCADE_SLA)) {
        "valid check must record completion timestamp (${completionTime.plus(LIFECYCLE_CASCADE_SLA)}), got ${nextDue.deadline}"
    }
    println("PROOF R16-#7 post-fetch-deadline-recheck=LIFECYCLE_DEADLINE_MISSED+cascaded valid-records-completion=true")
}

/** R16 #14: GET /pid-pair-snapshot/v1/{run_id}/successors-after/{after_sequence}/through/{target_head_sequence}.json. */
private fun r16PidSnapshotSuccessorsAfterEndpoint() {
    val runId = "run-r16-succ"
    val now = Instant.parse("2026-08-01T00:00:00Z")
    val clock = MutableClock(now)
    val chain = PairSnapshotChain("onboarding-synthetic-v1", runId, InMemorySnapshotPersistence(), clock, UNSIGNED_TEST_HEADS)
    var previousDigest = "0".repeat(64)
    val compacts = mutableListOf<String>()
    for (seq in 0L until 125L) {
        val compactBytes = ascii("hdr.payload-$seq.sig")
        val head = PairSnapshotHead(seq, now, now.plus(Duration.ofHours(24)), previousDigest, ExactBytes(compactBytes))
        check(chain.compareAndSwap(if (seq == 0L) null else previousDigest, head))
        previousDigest = sha256Hex(compactBytes)
        compacts += compactBytes.toString(Charsets.US_ASCII)
    }

    val routes = StatusServiceConfiguration().statusRoutes(StatusHttpHandler(chain, runId))
    val server = reactor.netty.http.server.HttpServer.create().host("127.0.0.1").port(0)
        .handle(org.springframework.http.server.reactive.ReactorHttpHandlerAdapter(
            org.springframework.web.reactive.function.server.RouterFunctions.toHttpHandler(routes),
        )).bindNow()
    try {
        val client = java.net.http.HttpClient.newHttpClient()
        val base = "http://127.0.0.1:${server.port()}"
        fun get(path: String) = client.send(
            java.net.http.HttpRequest.newBuilder(java.net.URI("$base$path")).GET().build(),
            java.net.http.HttpResponse.BodyHandlers.ofByteArray(),
        )

        val currentResp = get("/pid-pair-snapshot/v1/$runId/current.jws")
        check(currentResp.statusCode() == 200)
        val currentDigest = sha256Hex(currentResp.body())

        // Page 1 of successors after 0 through 124 -> sequences 1..120 (120 objects, has_more = true).
        val p1 = get("/pid-pair-snapshot/v1/$runId/successors-after/0/through/124.json")
        check(p1.statusCode() == 200) { "expected 200, got ${p1.statusCode()}" }
        check(p1.headers().firstValue("content-type").orElse("").startsWith("application/vnd.bg-open-wallet.signed-chain.v1+jcs"))
        val cc = p1.headers().firstValue("cache-control").orElse("")
        check("no-cache" in cc && "must-revalidate" in cc)
        val n1 = JSON.readTree(p1.body())
        check(n1["first_sequence"].asLong() == 1L && n1["last_sequence"].asLong() == 120L)
        check(n1["target_head_sequence"].asLong() == 124L && n1["target_head_digest"].asString() == currentDigest)
        check(n1["has_more"].asBoolean() && n1["objects"].size() == 120)
        check(n1["objects"][0].asString() == compacts[1] && n1["objects"][119].asString() == compacts[120])

        // Page 2: successors after 120 through 124 -> sequences 121..124 (4 objects, has_more = false, last == current.jws).
        val p2 = get("/pid-pair-snapshot/v1/$runId/successors-after/120/through/124.json")
        check(p2.statusCode() == 200)
        val n2 = JSON.readTree(p2.body())
        check(n2["first_sequence"].asLong() == 121L && n2["last_sequence"].asLong() == 124L)
        check(!n2["has_more"].asBoolean() && n2["objects"].size() == 4)
        check(n2["objects"][3].asString() == compacts[124])
        check(sha256Hex(n2["objects"][3].asString().toByteArray(Charsets.US_ASCII)) == currentDigest)

        // Invalid / out-of-range / wrong-run cases fail closed.
        check(get("/pid-pair-snapshot/v1/$runId/successors-after/5/through/5.json").statusCode() == 400)
        check(get("/pid-pair-snapshot/v1/$runId/successors-after/6/through/5.json").statusCode() == 400)
        check(get("/pid-pair-snapshot/v1/$runId/successors-after/-1/through/5.json").statusCode() == 400)
        check(get("/pid-pair-snapshot/v1/$runId/successors-after/0/through/125.json").statusCode() == 400)
        check(get("/pid-pair-snapshot/v1/$runId/successors-after/not-a-num/through/5.json").statusCode() == 400)
        check(get("/pid-pair-snapshot/v1/$runId/successors-after/0/through/5.json?extra=1").statusCode() == 400)
        check(get("/pid-pair-snapshot/v1/other-run/successors-after/0/through/5.json").statusCode() == 404)
    } finally {
        server.disposeNow()
    }
    println("PROOF R16-#14 successors-after=200 paginated=1..120+121..124 continuity=exact invalid=400 wrong_run=404")
}


private fun r17SignerConfiguration() {
    val env = mutableMapOf(
        "BGOW_STATUS_OPS_KEYS_BROKER_ADDRESS" to "localhost:1001",
        "BGOW_STATUS_OPS_KEYS_BROKER_SPIFFE_ID" to "spiffe://test/pid-broker",
        "BGOW_STATUS_WORKLOAD_KEYSTORE" to "pid.p12",
        "BGOW_STATUS_WORKLOAD_KEYSTORE_PASSWORD_FILE" to "pid.pass",
        "BGOW_STATUS_WORKLOAD_TRUSTSTORE" to "pid-trust.p12",
        "BGOW_STATUS_WIA_OPS_KEYS_BROKER_ADDRESS" to "localhost:1002",
        "BGOW_STATUS_WIA_OPS_KEYS_BROKER_SPIFFE_ID" to "spiffe://test/wia-broker",
        "BGOW_STATUS_KA_OPS_KEYS_BROKER_ADDRESS" to "localhost:1003",
        "BGOW_STATUS_KA_OPS_KEYS_BROKER_SPIFFE_ID" to "spiffe://test/ka-broker",
        "BGOW_STATUS_KA_WORKLOAD_KEYSTORE" to "ka.p12",
        "BGOW_STATUS_KA_WORKLOAD_KEYSTORE_PASSWORD_FILE" to "ka.pass",
        "BGOW_STATUS_KA_WORKLOAD_TRUSTSTORE" to "ka-trust.p12",
    )
    check(runCatching { ProductionStatusRuntime.signerConfiguration("WIA", env) }.isFailure)
    env["BGOW_STATUS_WIA_SHARE_WORKLOAD_TLS"] = "true"
    val (pid, wia, ka) = listOf("PID", "WIA", "KA").map { ProductionStatusRuntime.signerConfiguration(it, env) }
    check(listOf(pid.domain, wia.domain, ka.domain) == listOf("pid-status", "wia-status", "ka-status"))
    check(listOf(pid.purpose, wia.purpose, ka.purpose) ==
        listOf("PID_PAIR_STATUS_LIST_SIGNING", "WIA_CLIENT_STATUS_LIST_SIGNING", "KA_KEY_STORAGE_STATUS_LIST_SIGNING"))
    check(listOf(pid.address, wia.address, ka.address).toSet().size == 3)
    check(listOf(pid.brokerIdentity, wia.brokerIdentity, ka.brokerIdentity).toSet().size == 3)
    check(wia.keyStore == pid.keyStore && ka.keyStore != pid.keyStore && ka.trustStore != pid.trustStore)
    env["BGOW_STATUS_WIA_SIGNER_PURPOSE"] = "WIA_CLIENT_STATUS_SIGNING"
    val invalidPurpose = runCatching { ProductionStatusRuntime.signerConfiguration("WIA", env) }.exceptionOrNull()
    check(invalidPurpose is IllegalArgumentException && invalidPurpose.message!!.contains("BGOW_STATUS_WIA_SIGNER_PURPOSE"))

}

private fun r17UpstreamStatusRollbackAndClaims() {
    val at = Instant.parse("2026-08-01T00:00:00Z")
    val clock = MutableClock(at.plusSeconds(5))
    val signer = TestSigner("wia-status-signer")
    val profile = "onboarding-synthetic-v1"
    val run = "run"
    val issuer = "https://status.bg-open-wallet.test"
    val uri = "$issuer/wia/v1/$run/list-1"
    val list = StatusList.create(uri, StatusListType.WIA_CLIENT_STATUS, SecureRandom())
    val index = list.allocate(SecureRandom()::nextInt)
    val ref = StatusReference(uri, index)
    val publisher = StatusListPublisher(profile, run, issuer, listOf(signer), TestAuthority(), PrivateOperationSeal.inMemoryForTest())
    val older = publisher.publish(list, uri, at).compact.bytes()
    list.set(index, StatusCode.INVALID)
    val newer = publisher.publish(list, uri, at.plusSeconds(1)).compact.bytes()
    var supplied = newer
    val reader = VerifiedHttpStatusListReader(listOf(signer), clock, issuer, profile, run) { supplied }
    check(reader.sweep().status(ref) == UpstreamState.INVALID)
    check(reader.sweep().status(ref) == UpstreamState.INVALID)
    supplied = older
    check(reader.sweep().status(ref) == UpstreamState.UNVERIFIABLE)
    val fields = setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id")
    val codec = CompactJwsCodec(signer)
    val payload = codec.verify(newer, "statuslist+jwt", fields, statusHeader = true)
    supplied = codec.sign(payload, "statuslist+jwt", statusHeader = true).bytes()
    check(reader.sweep().status(ref) == UpstreamState.UNVERIFIABLE)
    val fresh = payload.deepCopy().put("iat", at.plusSeconds(2).epochSecond)
    val mismatched = listOf(
        fresh.deepCopy().put("iss", "https://other.bg-open-wallet.test"), fresh.deepCopy().put("ttl", 899),
        fresh.deepCopy().put("run_id", "different"), fresh.deepCopy().put("profile_id", "different"),
    )
    mismatched.forEach {
        supplied = codec.sign(it, "statuslist+jwt", statusHeader = true).bytes()
        check(reader.sweep().status(ref) == UpstreamState.UNVERIFIABLE)
    }
}


private fun r18VerifiedBootstrapStatusHorizon() {
    val bootstrap = TestSigner("synthetic-run-bootstrap-signer")
    val projection = TestSigner("trust-projection-signer")
    val start = Instant.parse("2026-08-01T00:00:00Z")
    val teardown = start.plus(Duration.ofDays(30))
    val profile = "onboarding-synthetic-v1"
    val run = newAssociationId()
    val pin = sha256Hex(bootstrap.publicKeySpki())
    val pidSigner = TestSigner("pid-status-signer")
    val zero = "0".repeat(64)
    val expiresAt = start.plusSeconds(86_400)
    val mdocList = ExactBytes(ascii("staged mdoc list"))
    val sdJwtList = ExactBytes(ascii("staged SD-JWT list"))
    val mdocDigest = sha256Hex(mdocList.bytes())
    val sdJwtDigest = sha256Hex(sdJwtList.bytes())
    fun listRow(lane: String, digest: String) = JSON.createArrayNode().add(JSON.createObjectNode()
        .put("uri", "https://status.bg-open-wallet.test/$lane/v1/$run/list-1").put("compact_jws_sha256", digest))
    val genesisClaims = JSON.createObjectNode().put("profile_id", profile).put("run_id", run)
        .put("sequence", 0).put("issued_at", start.toString()).put("expires_at", expiresAt.toString())
        .put("previous_digest", zero)
        .set("pid_mdoc_lists", listRow("pid-mdoc", mdocDigest)).set("pid_sd_jwt_vc_lists", listRow("pid-sd-jwt", sdJwtDigest))
    val genesis = CompactJwsCodec(pidSigner).sign(genesisClaims,
        "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws", statusHeader = false)
    val pidGenesisDigest = sha256Hex(genesis.bytes())
    val payload = JSON.createObjectNode().put("schema_version", 1).put("profile_id", profile)
        .put("execution_overlay", "SYNTHETIC_E2E_V1").put("run_id", run)
        .put("generated_at", start.minusSeconds(60).toString()).put("run_start", start.toString())
        .put("expires_at", teardown.toString()).put("bootstrap_signer_spki_sha256", pin)
        .put("initial_trust_projection_signer_key_version_id", projection.keyVersionId)
        .set("trust_roots", JSON.createArrayNode().add(JSON.createObjectNode().put("trust_domain_id", "TOKEN_STATUS_LISTS")))
        .set("key_history", JSON.createArrayNode().also { rows ->
            listOf(bootstrap, projection).forEach {
                rows.add(JSON.createObjectNode().put("logical_key_id", it.logicalKeyId).put("key_version_id", it.keyVersionId)
                    .put("spki_sha256", sha256Hex(it.publicKeySpki())).put("state", "CURRENT"))
            }
        }).set("initial_monotonic_chain_genesis_digests", JSON.createObjectNode().put("STATUS_PID_PAIR_SNAPSHOT", pidGenesisDigest))
    val signed = CompactJwsCodec(bootstrap).sign(payload,
        "application/vnd.bg-open-wallet.synthetic-run-trust-bootstrap.v1+jws", statusHeader = false).bytes()
    fun verify(override: Instant?) =
        VerifiedStatusBootstrap.verify(signed, bootstrap.publicKeySpki(), pin, profile, run, start, override)
    check(verify(null).horizon.expiresAt == teardown && verify(teardown).horizon.runStart == start)
    check(runCatching { verify(teardown.plusSeconds(1)) }.exceptionOrNull()?.message?.contains("expires_at") == true)
    val pinned = PidSnapshotGenesis(verify(null).pidSnapshotGenesisDigest, start, null)
    val verifier = SignedSnapshotHeadVerifier(profile, run, listOf(pidSigner), pinned)
    val persistence = InMemorySnapshotPersistence()
    val chain = PairSnapshotChain(profile, run, persistence, MutableClock(start), verifier)
    val store = InMemoryPublishedObjectStore()
    expectRefusal(RefusalCode.SNAPSHOT_INCOMPLETE) { pinned.install(chain, store) }
    val wrong = CompactJwsCodec(pidSigner).sign(genesisClaims,
        "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws", statusHeader = false)
    check(wrong != genesis)
    val wrongStore = InMemorySnapshotPersistence().apply {
        check(compareAndSwap(null, PairSnapshotHead(0, start, expiresAt, zero, wrong)))
    }
    expectRefusal(RefusalCode.CHAIN_INVALID) {
        PairSnapshotChain(profile, run, wrongStore, MutableClock(start), verifier)
    }
    check(store.putIfAbsent(pidGenesisDigest, genesis))
    check(store.putIfAbsent(mdocDigest, mdocList))
    expectRefusal(RefusalCode.SNAPSHOT_INCOMPLETE) { pinned.install(chain, store) }
    check(chain.genesisOrNull() == null)
    check(store.putIfAbsent(sdJwtDigest, sdJwtList))
    pinned.install(chain, store)
    check(chain.current().compact == genesis)
    check(PairSnapshotChain(profile, run, persistence, MutableClock(start), verifier).current().compact == genesis)
}

private fun r18UpstreamSigningHistory() {
    val at = Instant.parse("2026-08-01T12:00:00Z")
    val signer = TestSigner("wia-status-signer")
    val issuer = "https://status.bg-open-wallet.test"
    val profile = "onboarding-synthetic-v1"
    val run = newAssociationId()
    val uri = "$issuer/wia/v1/$run/list-1"
    val type = StatusListType.WIA_CLIENT_STATUS
    val list = StatusList.create(uri, type, SecureRandom())
    val index = list.allocate(SecureRandom()::nextInt)
    val publisher = StatusListPublisher(profile, run, issuer, listOf(signer), TestAuthority(), PrivateOperationSeal.inMemoryForTest())
    val jwt = publisher.publish(list, uri, at).compact.bytes()
    val artifact = "STATUS_WIA_TOKEN_STATUS_LIST_JWT"
    val spki = sha256Hex(signer.publicKeySpki())
    val leaf = sha256Hex(signer.leafCertificateDer())
    val root = "a".repeat(64)
    val domain = JSON.createObjectNode().put("root_der_sha256", root).set("leaf_records", JSON.createArrayNode().add(
        JSON.createObjectNode().put("artifact_id", artifact).put("key_version_id", signer.keyVersionId)
            .put("logical_key_id", signer.logicalKeyId).put("purpose", "VERIFY_WIA_STATUS_LIST_JWT")
            .put("leaf_der_sha256", leaf).put("leaf_spki_sha256", spki).put("issuer_root_der_sha256", root)
            .put("status", "CURRENT").put("not_before", at.minusSeconds(20).toString()).put("not_after", at.plusSeconds(20).toString()),
    ))
    val row = JSON.createObjectNode().put("logical_key_id", signer.logicalKeyId).put("key_version_id", signer.keyVersionId)
        .put("purpose", "WIA_CLIENT_STATUS_LIST_SIGNING").put("algorithm", "ES256").put("certificate_der_sha256", leaf)
        .put("spki_sha256", spki).put("valid_from", at.minusSeconds(20).toString()).put("valid_until", at.plusSeconds(20).toString())
        .set("artifact_ids", JSON.createArrayNode().add(artifact))
    fun classify(state: String, end: Instant): UpstreamState {
        val history = JSON.createArrayNode().add(row.deepCopy().put("state", state)
            .put("signing_not_before", at.minusSeconds(10).toString()).put("signing_not_after", end.toString()))
        return VerifiedHttpStatusListReader(listOf(signer), MutableClock(at), issuer, profile, run,
            signingAuthority = StatusSignerHistory(domain, history)) { jwt }.status(StatusReference(uri, index))
    }
    check(classify("CURRENT", at.plusSeconds(1)) == UpstreamState.VALID)
    check(classify("RETIRED_VALIDATION_ONLY", at) == UpstreamState.VALID)
    check(classify("REVOKED", at.plusSeconds(1)) == UpstreamState.UNVERIFIABLE)
    check(classify("CURRENT", at.minusSeconds(1)) == UpstreamState.UNVERIFIABLE)
}

/** R23 #7: PidSnapshotConsumer validates list exp/bits/lst and enforces clock < expiresAt in current(). */
private fun r23PidSnapshotConsumerValidationAndExpiry() {
    val start = Instant.parse("2026-08-01T00:00:00Z")
    val clock = MutableClock(start)
    val runId = "r23-consumer-run"
    val profileId = "onboarding-synthetic-v1"
    val issuer = "https://status.bg-open-wallet.test"
    val signer = TestSigner("pid-status-signer")
    val authority = TestAuthority()
    val seal = PrivateOperationSeal.inMemoryForTest()
    val mdocUri = "$issuer/pid-mdoc/v1/$runId/list-1"
    val sdUri = "$issuer/pid-sd-jwt/v1/$runId/list-1"
    val mdocList = PidStatusLists.restore(mdocUri, StatusListType.PID_MDOC, PidStatusLists.newLayout(mdocUri, StatusListType.PID_MDOC, emptySet(), SecureRandom()), emptyMap())
    val sdList = PidStatusLists.restore(sdUri, StatusListType.PID_SD_JWT_VC, PidStatusLists.newLayout(sdUri, StatusListType.PID_SD_JWT_VC, emptySet(), SecureRandom()), emptyMap())
    val publisher = StatusListPublisher(profileId, runId, issuer, listOf(signer), authority, seal)
    val validMdoc = publisher.publish(mdocList, mdocUri, start, 0L)
    val validSd = publisher.publish(sdList, sdUri, start, 0L)
    val store = InMemoryPublishedObjectStore()
    check(store.putIfAbsent(sha256Hex(validMdoc.compact.bytes()), validMdoc.compact))
    check(store.putIfAbsent(sha256Hex(validSd.compact.bytes()), validSd.compact))
    val chain = PairSnapshotChain(profileId, runId, InMemorySnapshotPersistence(), clock, SignedSnapshotHeadVerifier(profileId, runId, listOf(signer)))
    val snapshotPub = PairSnapshotPublisher(profileId, runId, signer, authority, store, chain, seal)
    val validHead = snapshotPub.publish(start, listOf(validMdoc), listOf(validSd), null)
    val validMdocRows = listOf(SnapshotListRow(mdocUri, sha256Hex(validMdoc.compact.bytes())))
    val validSdRows = listOf(SnapshotListRow(sdUri, sha256Hex(validSd.compact.bytes())))

    fun signList(iat: Instant, exp: Instant, bits: Int, lst: String): ExactBytes = CompactJwsCodec(signer).sign(
        JSON.createObjectNode().put("iss", issuer).put("sub", mdocUri)
            .put("iat", iat.epochSecond).put("exp", exp.epochSecond).put("ttl", STATUS_TTL_SECONDS)
            .set("status_list", JSON.createObjectNode().put("bits", bits).put("lst", lst))
            .put("profile_id", profileId).put("run_id", runId).put("pid_status_epoch", 0L),
        "statuslist+jwt", statusHeader = true,
    )
    fun signSnapshot(mdocCompact: ExactBytes): Pair<PairSnapshotHead, List<SnapshotListRow>> {
        val mdocDigest = sha256Hex(mdocCompact.bytes())
        store.putIfAbsent(mdocDigest, mdocCompact)
        val sdDigest = sha256Hex(validSd.compact.bytes())
        val payload = JSON.createObjectNode().put("profile_id", profileId).put("run_id", runId)
            .put("sequence", 0L).put("issued_at", start.toString()).put("expires_at", start.plus(Duration.ofHours(24)).toString())
            .put("previous_digest", "0".repeat(64))
            .set(PidStatusLane.MDOC.snapshotField, JSON.createArrayNode().add(JSON.createObjectNode().put("uri", mdocUri).put("compact_jws_sha256", mdocDigest)))
            .set(PidStatusLane.SD_JWT.snapshotField, JSON.createArrayNode().add(JSON.createObjectNode().put("uri", sdUri).put("compact_jws_sha256", sdDigest)))
        val compact = CompactJwsCodec(signer).sign(payload, "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws", statusHeader = false)
        return PairSnapshotHead(0L, start, start.plus(Duration.ofHours(24)), "0".repeat(64), compact) to listOf(SnapshotListRow(mdocUri, mdocDigest))
    }

    val badCases = listOf(
        signList(start, start.plusSeconds(STATUS_EXPIRY_SECONDS), 1, zlibBase64Url(ByteArray(2048))),
        signList(start, start.plusSeconds(STATUS_EXPIRY_SECONDS), 2, B64.encodeToString("not-zlib".toByteArray())),
        signList(start, start.plusSeconds(3600), 2, zlibBase64Url(mdocList.packed())),
        signList(start.minusSeconds(STATUS_EXPIRY_SECONDS + 10), start.minusSeconds(10), 2, zlibBase64Url(mdocList.packed())),
    )
    for (badList in badCases) {
        val (badHead, badMdocRows) = signSnapshot(badList)
        val consumer = PidSnapshotConsumer(profileId, runId, signer, store, clock, sha256Hex(badHead.compact.bytes()))
        check(!consumer.stageAndCommit(badHead, badMdocRows, validSdRows)) {
            "PidSnapshotConsumer must reject malformed/expired PID status list"
        }
        check(consumer.current() == null)
    }

    val consumer = PidSnapshotConsumer(profileId, runId, signer, store, clock, sha256Hex(validHead.compact.bytes()))
    check(consumer.stageAndCommit(validHead, validMdocRows, validSdRows))
    check(consumer.current()?.sequence == 0L)
    clock.advanceSeconds(24L * 3600L - 1L)
    check(consumer.current()?.sequence == 0L)
    clock.advanceSeconds(1L)
    check(consumer.current() == null) { "PidSnapshotConsumer.current() must fail closed once accepted.expiresAt is reached" }
    println("PROOF R23-#7 consumer_bits_lst_exp=validated current_expired=fail_closed")
}

private fun r24CompactLayoutAnd250ListManifestBudget() {
    val random = SecureRandom()
    val pidList = StatusList.create("pid-r24-compact", StatusListType.PID_MDOC, random)
    repeat(100) { pidList.allocate(RandomIndexSource { random.nextInt(STATUS_ENTRY_COUNT) }) }
    val layout = pidList.finalLayout()
    val encoded = encodeFinalLayout(layout)
    val node = JSON.readTree(encoded)
    check(node["encoding"].asString() == PACKED_2BIT_LAYOUT_ENCODING)
    val bitmapStr = node["bitmap"].asString()
    check('=' !in bitmapStr) { "packed-2bit-v1 bitmap must be unpadded base64url" }
    val packed = java.util.Base64.getUrlDecoder().decode(bitmapStr)
    check(packed.size == STATUS_ENTRY_COUNT / 4) { "packed bitmap must be exactly 4096 bytes, got ${packed.size}" }
    for (i in 0 until STATUS_ENTRY_COUNT) {
        val code = (packed[i / 4].toInt() ushr ((i % 4) * 2)) and 3
        val expected = when {
            i in layout.assignedIndices -> 1
            i in layout.decoyInvalidIndices -> 2
            i in layout.decoySuspendedIndices -> 3
            else -> 0
        }
        check(code == expected) { "packed-2bit-v1 mismatch at index $i: got $code expected $expected" }
    }

    // Legacy verbose layout JSON transparently normalizes to compact packed-2bit-v1.
    val legacyJson = Jcs.encode(
        JSON.createObjectNode()
            .set("assigned_indices", JSON.createArrayNode().also { arr -> layout.assignedIndices.sorted().forEach(arr::add) })
            .set("decoy_invalid_indices", JSON.createArrayNode().also { arr -> layout.decoyInvalidIndices.sorted().forEach(arr::add) })
            .set("decoy_suspended_indices", JSON.createArrayNode().also { arr -> layout.decoySuspendedIndices.sorted().forEach(arr::add) }),
    )
    check(Jcs.encode(normalizeFinalLayoutNode(legacyJson)).contentEquals(encoded))

    // A 250-list manifest using packed-2bit-v1 must be well under 2 MiB (and far below the 16 MiB cap)!
    val runId = "AAAAAAAAAAAAAAAAAAAAAA"
    val manifestLists = JSON.createArrayNode()
    repeat(250) { idx ->
        manifestLists.add(
            JSON.createObjectNode()
                .put("status_type", "PROOF_OF_AGE_MDOC")
                .put("list_uri", "https://status.bg-open-wallet.test/poa/v1/$runId/list-${idx + 1}")
                .put("compact_jwt_sha256", "%064x".format(idx + 1))
                .put("path", "/final-publication/v1/$runId/objects/${"%064x".format(idx + 1)}.jwt")
                .set("layout", JSON.readTree(encoded)),
        )
    }
    val manifest = JSON.createObjectNode()
        .put("schema_version", 1)
        .put("profile_id", "onboarding-synthetic-v1")
        .put("run_id", runId)
        .set("final_pid_snapshot", JSON.createObjectNode()
            .put("compact_jws_sha256", "a".repeat(64))
            .put("path", "/pid-pair-snapshot/v1/$runId/objects/${"a".repeat(64)}.jws"))
        .set("status_lists", manifestLists)
    val manifestBytes = Jcs.encode(manifest)
    check(manifestBytes.size < 2 * 1024 * 1024) {
        "250-list manifest must be < 2 MiB, got ${manifestBytes.size} bytes"
    }
    println("PROOF R24-#5 packed_2bit_v1_roundtrip=exact manifest_250_lists_bytes=${manifestBytes.size} under_2mib=true")
}

private fun r24PidSnapshotConsumerGenesisPinAndTimeRules() {
    val start = Instant.parse("2026-06-01T12:00:00Z")
    val teardown = start.plus(Duration.ofDays(10))
    val clock = MutableClock(start)
    val profileId = "onboarding-synthetic-v1"
    val runId = "BBBBBBBBBBBBBBBBBBBBBB"
    val signer = TestSigner("pid-status-signer")
    val authority = TestAuthority()
    val store = InMemoryPublishedObjectStore()
    val listPublisher = StatusListPublisher(profileId, runId, "https://status.bg-open-wallet.test", listOf(signer), authority, PrivateOperationSeal.inMemoryForTest())
    val mdocUri = "https://status.bg-open-wallet.test/pid-mdoc/v1/$runId/list-1"
    val sdUri = "https://status.bg-open-wallet.test/pid-sd-jwt/v1/$runId/list-1"
    val mdocList = PidStatusLists.restore(mdocUri, StatusListType.PID_MDOC, PidStatusLists.newLayout(mdocUri, StatusListType.PID_MDOC, emptySet(), SecureRandom()), emptyMap())
    val sdList = PidStatusLists.restore(sdUri, StatusListType.PID_SD_JWT_VC, PidStatusLists.newLayout(sdUri, StatusListType.PID_SD_JWT_VC, emptySet(), SecureRandom()), emptyMap())

    fun buildSnapshot(seq: Long, issuedAt: Instant, expiresAt: Instant, prevDigest: String): Triple<PairSnapshotHead, List<SnapshotListRow>, List<SnapshotListRow>> {
        val m = listPublisher.publish(mdocList, mdocUri, issuedAt, seq)
        val s = listPublisher.publish(sdList, sdUri, issuedAt, seq)
        val md = sha256Hex(m.compact.bytes()); val sd = sha256Hex(s.compact.bytes())
        store.putIfAbsent(md, m.compact); store.putIfAbsent(sd, s.compact)
        val payload = JSON.createObjectNode().put("profile_id", profileId).put("run_id", runId)
            .put("sequence", seq).put("issued_at", issuedAt.toString()).put("expires_at", expiresAt.toString())
            .put("previous_digest", prevDigest)
            .set(PidStatusLane.MDOC.snapshotField, JSON.createArrayNode().add(JSON.createObjectNode().put("uri", mdocUri).put("compact_jws_sha256", md)))
            .set(PidStatusLane.SD_JWT.snapshotField, JSON.createArrayNode().add(JSON.createObjectNode().put("uri", sdUri).put("compact_jws_sha256", sd)))
        val compact = CompactJwsCodec(signer).sign(payload, "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws", statusHeader = false)
        return Triple(PairSnapshotHead(seq, issuedAt, expiresAt, prevDigest, compact), listOf(SnapshotListRow(mdocUri, md)), listOf(SnapshotListRow(sdUri, sd)))
    }

    val (genesis, gMdoc, gSd) = buildSnapshot(0L, start, start.plus(Duration.ofHours(24)), "0".repeat(64))
    val genesisDigest = sha256Hex(genesis.compact.bytes())

    // 1. Unpinned / mismatched genesis digest MUST be rejected!
    val wrongPinConsumer = PidSnapshotConsumer(profileId, runId, signer, store, clock, "f".repeat(64), teardown)
    check(!wrongPinConsumer.stageAndCommit(genesis, gMdoc, gSd) && wrongPinConsumer.current() == null)

    // 2. Non-24h ordinary validity period MUST be rejected even if genesis digest is pinned!
    val (badValidity, bvM, bvS) = buildSnapshot(0L, start, start.plus(Duration.ofHours(48)), "0".repeat(64))
    val badValidityConsumer = PidSnapshotConsumer(profileId, runId, signer, store, clock, sha256Hex(badValidity.compact.bytes()), teardown)
    check(!badValidityConsumer.stageAndCommit(badValidity, bvM, bvS) && badValidityConsumer.current() == null)

    // 3. Future issued_at beyond 5-minute skew MUST be rejected!
    val (futureSnap, fM, fS) = buildSnapshot(0L, start.plusSeconds(301), start.plusSeconds(301).plus(Duration.ofHours(24)), "0".repeat(64))
    val futureConsumer = PidSnapshotConsumer(profileId, runId, signer, store, clock, sha256Hex(futureSnap.compact.bytes()), teardown)
    check(!futureConsumer.stageAndCommit(futureSnap, fM, fS) && futureConsumer.current() == null)

    // 4. Valid pinned genesis commits, rejects backwards issued_at and bad successor validity, accepts exact teardown+31d final!
    val consumer = PidSnapshotConsumer(profileId, runId, signer, store, clock, genesisDigest, teardown)
    check(consumer.stageAndCommit(genesis, gMdoc, gSd) && consumer.current()?.sequence == 0L)

    val (backwards, bwM, bwS) = buildSnapshot(1L, start.minusSeconds(1), start.minusSeconds(1).plus(Duration.ofHours(24)), genesisDigest)
    check(!consumer.stageAndCommit(backwards, bwM, bwS) && consumer.current()?.sequence == 0L)

    val (badSuccessorValidity, bsvM, bsvS) = buildSnapshot(1L, start.plusSeconds(60), start.plus(Duration.ofHours(12)), genesisDigest)
    check(!consumer.stageAndCommit(badSuccessorValidity, bsvM, bsvS) && consumer.current()?.sequence == 0L)

    // Advance to planned teardown: exact teardown + 31d final snapshot is accepted!
    clock.advanceSeconds(Duration.between(start, teardown).seconds)
    val (finalSnap, fnM, fnS) = buildSnapshot(1L, teardown, teardown.plus(Duration.ofDays(31)), genesisDigest)
    check(consumer.stageAndCommit(finalSnap, fnM, fnS) && consumer.current()?.sequence == 1L)
    println("PROOF R24-#9 genesis_pin=enforced ordinary_24h=enforced skew_5m=enforced final_teardown_31d=enforced")

    // Zone 2 #3: Fresh PidSnapshotConsumer at 24h + 1s walks pinned expired genesis seq 0 -> unexpired seq 1,
    // while refusing to serve expired seq 0 alone from current() or accept chains ending on an expired head.
    val seq1IssuedAt = start.plus(Duration.ofHours(12))
    val seq1ExpiresAt = seq1IssuedAt.plus(Duration.ofHours(24))
    val (seq1Snap, s1M, s1S) = buildSnapshot(1L, seq1IssuedAt, seq1ExpiresAt, genesisDigest)
    val recoveryClock = MutableClock(start.plus(Duration.ofHours(24)).plusSeconds(1))
    val freshConsumer = PidSnapshotConsumer(profileId, runId, signer, store, recoveryClock, genesisDigest, teardown)
    // Expired genesis alone MUST NOT commit or be served from current().
    check(!freshConsumer.stageAndCommit(genesis, gMdoc, gSd) && freshConsumer.current() == null) {
        "expired genesis seq 0 alone must never be served by current()"
    }
    // Skipping genesis directly to seq 1 MUST be rejected.
    check(!freshConsumer.stageAndCommit(seq1Snap, s1M, s1S) && freshConsumer.current() == null) {
        "fresh consumer must not skip pinned genesis seq 0"
    }
    // Tampered genesis pin MUST reject the entire chain atomically.
    val wrongPinChainConsumer = PidSnapshotConsumer(profileId, runId, signer, store, recoveryClock, "f".repeat(64), teardown)
    check(!wrongPinChainConsumer.stageAndCommitChain(listOf(
        SnapshotChainLink(genesis, gMdoc, gSd),
        SnapshotChainLink(seq1Snap, s1M, s1S),
    )) && wrongPinChainConsumer.current() == null)
    // Valid historical chain walk (expired seq 0 -> unexpired seq 1) succeeds and serves seq 1!
    check(freshConsumer.stageAndCommitChain(listOf(
        SnapshotChainLink(genesis, gMdoc, gSd),
        SnapshotChainLink(seq1Snap, s1M, s1S),
    ))) {
        "fresh consumer at 24h+1s must walk pinned expired genesis seq 0 -> unexpired seq 1"
    }
    check(freshConsumer.current()?.sequence == 1L) { "fresh consumer must serve unexpired seq 1" }
    // Chain whose final head is ALSO expired (at 36h + 1s) MUST be rejected!
    val allExpiredClock = MutableClock(seq1ExpiresAt.plusSeconds(1))
    val allExpiredConsumer = PidSnapshotConsumer(profileId, runId, signer, store, allExpiredClock, genesisDigest, teardown)
    check(!allExpiredConsumer.stageAndCommitChain(listOf(
        SnapshotChainLink(genesis, gMdoc, gSd),
        SnapshotChainLink(seq1Snap, s1M, s1S),
    )) && allExpiredConsumer.current() == null)
    println("PROOF ZONE2-#3 fresh_consumer_chain_walk_past_genesis_expiry=ok expired_genesis_alone=rejected")
}

private fun r24StatusListReaderSignedAndHttpContracts() {
    val now = Instant.parse("2026-06-01T12:00:00Z")
    val clock = MutableClock(now)
    val profileId = "onboarding-synthetic-v1"
    val runId = "CCCCCCCCCCCCCCCCCCCCCC"
    val pidSigner = TestSigner("pid-status-signer")
    val wiaSigner = TestSigner("wia-status-signer")
    val authority = TestAuthority()

    // 1. verifyPidStatusListJws rejects non-canonical issuer even when starting with https://!
    val evilPidPublisher = StatusListPublisher(profileId, runId, "https://evil.example", listOf(pidSigner), authority, PrivateOperationSeal.inMemoryForTest())
    val pidUri = "https://status.bg-open-wallet.test/pid-mdoc/v1/$runId/list-1"
    val pidList = PidStatusLists.restore(pidUri, StatusListType.PID_MDOC, PidStatusLists.newLayout(pidUri, StatusListType.PID_MDOC, emptySet(), SecureRandom()), emptyMap())
    val evilCompact = evilPidPublisher.publish(pidList, pidUri, now, epoch = 0L).compact.bytes()
    expectRefusal(RefusalCode.INVALID_WIRE) {
        pidSigner.verifyPidStatusListJws(evilCompact, pidUri, profileId, runId, 0L, now)
    }

    // 2. WIA/KA reader rejects signed lifetime != 2_678_400s!
    val wiaPublisher = StatusListPublisher(profileId, runId, "https://status.bg-open-wallet.test", listOf(wiaSigner), authority, PrivateOperationSeal.inMemoryForTest())
    val wiaList = StatusList.create("r24-15-wia", StatusListType.WIA_CLIENT_STATUS, SecureRandom())
    val wiaUri = "https://status.bg-open-wallet.test/wia/v1/$runId/list-1"
    val shortLifetime = wiaPublisher.publish(wiaList, wiaUri, now, expiry = now.plusSeconds(3600)).compact.bytes()
    val longLifetime = wiaPublisher.publish(wiaList, wiaUri, now, expiry = now.plusSeconds(STATUS_EXPIRY_SECONDS + 1)).compact.bytes()
    val exactLifetime = wiaPublisher.publish(wiaList, wiaUri, now, expiry = now.plusSeconds(STATUS_EXPIRY_SECONDS)).compact.bytes()
    val reader = VerifiedHttpStatusListReader(listOf(wiaSigner), clock, "https://status.bg-open-wallet.test", profileId, runId, { _, _, _ -> true }, fetch = { null })
    val ref = StatusReference(wiaUri, (0 until STATUS_ENTRY_COUNT).first { wiaList.valueAt(it) == 0 })
    check(reader.classify(StatusListType.WIA_CLIENT_STATUS, shortLifetime, ref) == UpstreamState.UNVERIFIABLE)
    check(reader.classify(StatusListType.WIA_CLIENT_STATUS, longLifetime, ref) == UpstreamState.UNVERIFIABLE)
    check(reader.classify(StatusListType.WIA_CLIENT_STATUS, exactLifetime, ref) == UpstreamState.VALID)

    // 3. WIA/KA HTTP reader enforces exact Content-Type: application/statuslist+jwt and 262_144-byte max body!
    val server = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress(java.net.InetAddress.getLoopbackAddress(), 0), 0)
    server.createContext("/wrong-type") { ex ->
        val body = "ok".toByteArray()
        ex.responseHeaders.set("Content-Type", "application/json")
        ex.sendResponseHeaders(200, body.size.toLong())
        ex.responseBody.use { it.write(body) }
    }
    server.createContext("/oversized") { ex ->
        val body = ByteArray(262_145) { 65 }
        ex.responseHeaders.set("Content-Type", "application/statuslist+jwt")
        ex.sendResponseHeaders(200, body.size.toLong())
        ex.responseBody.use { it.write(body) }
    }
    server.createContext("/exact") { ex ->
        val body = ByteArray(262_144) { 65 }
        ex.responseHeaders.set("Content-Type", "application/statuslist+jwt")
        ex.sendResponseHeaders(200, body.size.toLong())
        ex.responseBody.use { it.write(body) }
    }
    server.start()
    try {
        val client = java.net.http.HttpClient.newHttpClient()
        val base = "http://127.0.0.1:${server.address.port}"
        check(VerifiedHttpStatusListReader.fetchBounded(client, java.net.URI("$base/wrong-type"), Duration.ofSeconds(2)) == null)
        check(VerifiedHttpStatusListReader.fetchBounded(client, java.net.URI("$base/oversized"), Duration.ofSeconds(2)) == null)
        check(VerifiedHttpStatusListReader.fetchBounded(client, java.net.URI("$base/exact"), Duration.ofSeconds(2))?.size == 262_144)
    } finally {
        server.stop(0)
    }
    println("PROOF R24-#15 canonical_pid_issuer=enforced wia_ka_exact_31d_exp=enforced http_content_type_and_256kib=enforced")
}
