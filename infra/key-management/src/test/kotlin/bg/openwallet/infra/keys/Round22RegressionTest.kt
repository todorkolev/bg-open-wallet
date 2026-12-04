package bg.openwallet.infra.keys

import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.HexFormat
import java.util.zip.DeflaterOutputStream

private val r22Encoder = Base64.getUrlEncoder().withoutPadding()
private fun r22Digest(bytes: ByteArray): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
private fun r22Json(vararg fields: Pair<String, JsonValue>) = JsonObject(linkedMapOf(*fields))
private fun r22Text(value: String) = JsonString(value)
private fun r22JwsInput(header: JsonObject, payload: JsonObject): ByteArray =
    "${r22Encoder.encodeToString(CanonicalJson.bytes(header))}.${r22Encoder.encodeToString(CanonicalJson.bytes(payload))}"
        .toByteArray(Charsets.US_ASCII)

private fun FinalStatusBrokerFixture.r22Kid(id: String): String {
    val key = when (id) {
        "trust-projection-signer" -> fixture.currentTrustKey
        "trusted-time-signer" -> fixture.timeKey
        else -> pidKey
    }
    return "$id.${r22Encoder.encodeToString(MessageDigest.getInstance("SHA-256").digest(key.public.encoded))}"
}

private fun r22WithScratch(body: (Path) -> Unit) {
    val root = Files.createTempDirectory("bgow-round22-ops-keys-")
    try { body(root) } finally {
        Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

private fun r22Compact(input: ByteArray, derSignature: ByteArray): String =
    "${input.toString(Charsets.US_ASCII)}.${r22Encoder.encodeToString(RunBootstrapJws.derToJose(derSignature))}"

private fun r22EditInput(input: ByteArray, edit: (JsonObject) -> Unit): ByteArray {
    val parts = input.toString(Charsets.US_ASCII).split('.')
    val payload = canonicalJwsSegment(parts[1]).also(edit)
    return "${parts[0]}.${r22Encoder.encodeToString(CanonicalJson.bytes(payload))}".toByteArray(Charsets.US_ASCII)
}

private fun r22CompressStatus(packed: ByteArray): String {
    val out = ByteArrayOutputStream()
    DeflaterOutputStream(out).use { it.write(packed) }
    return r22Encoder.encodeToString(out.toByteArray())
}

private fun r22PackEntries(bits: Int, entries: IntArray): ByteArray {
    val entriesPerByte = 8 / bits
    val packed = ByteArray(16_384 * bits / 8)
    for (index in 0 until 16_384) {
        val value = entries[index]
        packed[index / entriesPerByte] =
            (packed[index / entriesPerByte].toInt() or (value shl ((index % entriesPerByte) * bits))).toByte()
    }
    return packed
}

internal fun testRound22PidCrashRecovery(catalogue: KeyCatalogue) = r22WithScratch { scratch ->
    val pid = FinalStatusBrokerFixture(catalogue, scratch.resolve("pid-crash"), domain = "pid-status")
    val id = "pid-status-signer"
    val purpose = catalogue.static(id)!!.purpose
    val horizon = pid.horizon
    val genesis = pid.fixture.binding.sequenceZeroDigests.getValue("STATUS_PID_PAIR_SNAPSHOT")
    val genesisCompact = r22JwsInput(
        r22Json("alg" to r22Text("ES256"), "kid" to r22Text("pid-status-signer.gen"), "typ" to r22Text(PID_SNAPSHOT_TYP)),
        r22Json("sequence" to JsonInteger(0)),
    )
    val customGenesis = "${genesisCompact.toString(Charsets.US_ASCII)}.${r22Encoder.encodeToString(ByteArray(64))}"
    pid.customPidGenesisDigest = r22Digest(customGenesis.toByteArray(Charsets.US_ASCII))
    check(pid.pidGenesisDigest != genesis)

    fun snapshotInput(seq: Long, prev: String, issued: Instant): ByteArray = r22JwsInput(
        r22Json("alg" to r22Text("ES256"), "kid" to r22Text(pid.r22Kid(id)), "typ" to r22Text(PID_SNAPSHOT_TYP)),
        r22Json(
            "profile_id" to r22Text(horizon.profileId),
            "run_id" to r22Text(horizon.runId),
            "sequence" to JsonInteger(seq),
            "issued_at" to r22Text(issued.toString()),
            "expires_at" to r22Text(exactExpiry(issued).toString()),
            "previous_digest" to r22Text(prev),
            "pid_mdoc_lists" to JsonArray(mutableListOf(
                r22Json("uri" to r22Text("https://status.bg-open-wallet.test/pid-mdoc/v1/${horizon.runId}/list-1"),
                    "compact_jws_sha256" to r22Text("1".repeat(64))),
            )),
            "pid_sd_jwt_vc_lists" to JsonArray(mutableListOf(
                r22Json("uri" to r22Text("https://status.bg-open-wallet.test/pid-sd-jwt/v1/${horizon.runId}/list-1"),
                    "compact_jws_sha256" to r22Text("2".repeat(64))),
            )),
        ),
    )

    val t1 = horizon.runStart.plusSeconds(10)
    val t2 = horizon.runStart.plusSeconds(20)
    val t3 = horizon.runStart.plusSeconds(30)
    var compactT2 = ""
    pid.open().use { broker ->
        pid.prepare(broker)
        pid.world.now.set(t1)
        val input1 = snapshotInput(1, pid.pidGenesisDigest, t1)
        val sig1 = broker.sign(pid.svid, id, purpose, "pid-status", input1).signature
        // Exact same input replays without calling token again.
        val sig1Replay = broker.sign(pid.svid, id, purpose, "pid-status", input1).signature
        check(sig1.contentEquals(sig1Replay) && pid.calls.get() == 1)
        // Crash before DB CAS: without confirming N or N+1, a fresh N+1 linked to confirmed N (genesis) is allowed.
        pid.world.now.set(t2)
        val input2 = snapshotInput(1, pid.pidGenesisDigest, t2)
        val sig2 = broker.sign(pid.svid, id, purpose, "pid-status", input2).signature
        check(pid.calls.get() == 2)
        // Replaying input2 returns cached signature without touching token.
        check(broker.sign(pid.svid, id, purpose, "pid-status", input2).signature.contentEquals(sig2) && pid.calls.get() == 2)
        compactT2 = r22Compact(input2, sig2)
    }
    // Restart after signing input2 (pending): confirming still-public predecessor (genesis) succeeds and clears pending!
    pid.open().use { broker ->
        broker.resumeRun()
        check(broker.recordPublishedPidSnapshot(pid.svid, customGenesis))
        // After clearing pending, confirm genesis again is idempotent.
        check(broker.recordPublishedPidSnapshot(pid.svid, customGenesis))
        // Now re-sign input2 (pending again), then confirm input2 to promote it to confirmed.
        pid.world.now.set(t2)
        val anchor = timeAnchor(pid.fixture, 1, t2, exactExpiry(t2), pid.fixture.anchor0)
        check(broker.acceptTimeAnchor(pid.manager.svid, anchor))
        val input2 = snapshotInput(1, pid.pidGenesisDigest, t2)
        val sig2 = broker.sign(pid.svid, id, purpose, "pid-status", input2).signature
        compactT2 = r22Compact(input2, sig2)
        check(broker.recordPublishedPidSnapshot(pid.svid, compactT2))
        // Re-confirming confirmed N=1 is idempotent; confirming stale genesis is rejected.
        check(broker.recordPublishedPidSnapshot(pid.svid, compactT2))
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.recordPublishedPidSnapshot(pid.svid, customGenesis) }
        // Sign N+1 (seq=2) linked to confirmed N=1, crash before DB CAS -> confirming N=1 clears pending!
        pid.world.now.set(t3)
        val input3 = snapshotInput(2, r22Digest(compactT2.toByteArray(Charsets.US_ASCII)), t3)
        broker.sign(pid.svid, id, purpose, "pid-status", input3)
        check(broker.recordPublishedPidSnapshot(pid.svid, compactT2))
        // Finalization at teardown linked to confirmed N=1 (seq=2) succeeds cleanly!
        val before = horizon.expiresAt.minusSeconds(10)
        pid.world.now.set(before)
        check(broker.acceptTimeAnchor(pid.manager.svid, timeAnchor(pid.fixture, 2, before, exactExpiry(before), anchor)))
        pid.world.now.set(horizon.expiresAt)
        val finalLists = listOf("pid-mdoc", "pid-sd-jwt").map { lane ->
            finalStatusInput(horizon, pid.r22Kid(id), "https://status.bg-open-wallet.test/$lane/v1/${horizon.runId}/list-1",
                pid.leafCertificate(), epoch = 2)
        }
        val placeholder = "~".repeat(64)
        val templatePayload = r22Json(
            "profile_id" to r22Text(horizon.profileId),
            "run_id" to r22Text(horizon.runId),
            "sequence" to JsonInteger(2),
            "issued_at" to r22Text(horizon.expiresAt.toString()),
            "expires_at" to r22Text(finalHeadExpiry(horizon.expiresAt).toString()),
            "previous_digest" to r22Text(r22Digest(compactT2.toByteArray(Charsets.US_ASCII))),
            "pid_mdoc_lists" to JsonArray(mutableListOf(
                r22Json("uri" to r22Text("https://status.bg-open-wallet.test/pid-mdoc/v1/${horizon.runId}/list-1"),
                    "compact_jws_sha256" to r22Text(placeholder)),
            )),
            "pid_sd_jwt_vc_lists" to JsonArray(mutableListOf(
                r22Json("uri" to r22Text("https://status.bg-open-wallet.test/pid-sd-jwt/v1/${horizon.runId}/list-1"),
                    "compact_jws_sha256" to r22Text(placeholder)),
            )),
        )
        val header = CanonicalJson.bytes(r22Json("alg" to r22Text("ES256"), "kid" to r22Text(pid.r22Kid(id)),
            "typ" to r22Text(PID_SNAPSHOT_TYP)))
        val fragments = CanonicalJson.bytes(templatePayload).toString(Charsets.UTF_8).split(placeholder).map(String::toByteArray)
        val signedFinal = broker.finalSignPidSet(pid.svid, id, pid.r22Kid(id), purpose, "pid-status",
            finalLists, FinalJwsDigestTemplate(header, fragments))
        check(signedFinal.size == 3)
    }
}

internal fun testRound22FinalStatusPerIndexLayout() {
    // 1-bit list: 4096 invalid decoys [0..4095], 0 valid decoys, 3 assigned [8000..8002].
    val assigned1 = setOf(8_000, 8_001, 8_002)
    val decoyInvalid1 = (0 until 4_096).toSet()
    val layout1 = FrozenFinalListLayout(assignedIndices = assigned1, decoyInvalidIndices = decoyInvalid1)
    val entries1 = IntArray(16_384)
    decoyInvalid1.forEach { entries1[it] = 1 }
    assigned1.forEach { entries1[it] = 1 }
    requireFinalStatusPacking(r22CompressStatus(r22PackEntries(1, entries1)), 1, layout1)

    // Non-empty decoyValidIndices must be rejected (canonical profile has 0 valid decoys).
    val invalidValidDecoys1 = FrozenFinalListLayout(assigned1, (4_096 until 7_168).toSet(), decoyInvalid1)
    check(runCatching { requireFinalStatusPacking(r22CompressStatus(r22PackEntries(1, entries1)), 1, invalidValidDecoys1) }.isFailure)

    // Same aggregate count, but leave assigned index 8000 VALID (0) and set unused index 9000 INVALID (1) -> rejected!
    val swappedAssigned = entries1.copyOf().also { it[8_000] = 0; it[9_000] = 1 }
    check(runCatching { requireFinalStatusPacking(r22CompressStatus(r22PackEntries(1, swappedAssigned)), 1, layout1) }.isFailure)
    // Same aggregate count, but move one invalid decoy to an unused slot -> rejected!
    val movedDecoy = entries1.copyOf().also { it[0] = 0; it[9_001] = 1 }
    check(runCatching { requireFinalStatusPacking(r22CompressStatus(r22PackEntries(1, movedDecoy)), 1, layout1) }.isFailure)

    // 2-bit list: 2048 suspended decoys [0..2047], 2048 invalid decoys [2048..4095], 0 valid decoys, 2 assigned [8100, 8101].
    val assigned2 = setOf(8_100, 8_101)
    val decoySusp2 = (0 until 2_048).toSet()
    val decoyInv2 = (2_048 until 4_096).toSet()
    val layout2 = FrozenFinalListLayout(assignedIndices = assigned2, decoyInvalidIndices = decoyInv2, decoySuspendedIndices = decoySusp2)
    val entries2 = IntArray(16_384)
    decoySusp2.forEach { entries2[it] = 2 }
    decoyInv2.forEach { entries2[it] = 1 }
    assigned2.forEach { entries2[it] = 1 }
    requireFinalStatusPacking(r22CompressStatus(r22PackEntries(2, entries2)), 2, layout2)

    // Swap a suspended decoy with an invalid decoy (aggregate counts unchanged!) -> rejected!
    val swappedDecoys2 = entries2.copyOf().also { it[0] = 1; it[2_048] = 2 }
    check(runCatching { requireFinalStatusPacking(r22CompressStatus(r22PackEntries(2, swappedDecoys2)), 2, layout2) }.isFailure)
    // Leave assigned index 8100 VALID and mark unused 9100 INVALID -> rejected!
    val swappedAssigned2 = entries2.copyOf().also { it[8_100] = 0; it[9_100] = 1 }
    check(runCatching { requireFinalStatusPacking(r22CompressStatus(r22PackEntries(2, swappedAssigned2)), 2, layout2) }.isFailure)
}

internal fun testRound22TrustedTimeRestartAndForks(catalogue: KeyCatalogue) = r22WithScratch { scratch ->
    val fixture = FinalStatusBrokerFixture(catalogue, scratch.resolve("time-restart"), domain = "trusted-time")
    val horizon = fixture.horizon
    val id = "trusted-time-signer"
    val purpose = catalogue.static(id)!!.purpose
    var anchor1 = ""
    fixture.open().use { broker ->
        fixture.prepare(broker)
        val t1 = horizon.runStart.plusSeconds(900)
        fixture.world.now.set(t1)
        val input1 = timeAnchor(fixture.fixture, 1, t1, exactExpiry(t1), fixture.fixture.anchor0)
            .substringBeforeLast('.').toByteArray(Charsets.US_ASCII)
        // Fork / bad sequence / bad previous_digest / backward issued_at / future >5m all refused!
        val badSeq0 = r22EditInput(input1) { it.members["sequence"] = JsonInteger(0) }
        val badSeq2 = r22EditInput(input1) { it.members["sequence"] = JsonInteger(2) }
        val badPrev = r22EditInput(input1) { it.members["previous_digest"] = r22Text("a".repeat(64)) }
        val badFuture = timeAnchor(fixture.fixture, 1, t1.plusSeconds(301), exactExpiry(t1.plusSeconds(301)), fixture.fixture.anchor0)
            .substringBeforeLast('.').toByteArray(Charsets.US_ASCII)
        for (bad in listOf(badSeq0, badSeq2, badPrev, badFuture)) {
            refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.sign(fixture.svid, id, purpose, "trusted-time", bad) }
        }
        val sig1 = broker.sign(fixture.svid, id, purpose, "trusted-time", input1).signature
        anchor1 = r22Compact(input1, sig1)
        check(broker.acceptTimeAnchor(fixture.svid, anchor1))
        // Backward issued_at < headIssuedAt refused!
        val backwardAt = t1.minusSeconds(1)
        val badBack = timeAnchor(fixture.fixture, 2, backwardAt, exactExpiry(backwardAt), anchor1)
            .substringBeforeLast('.').toByteArray(Charsets.US_ASCII)
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.sign(fixture.svid, id, purpose, "trusted-time", badBack) }
        // Re-sending anchor1 while already seeded (anchor != null) is refused!
        refuses(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { broker.acceptTimeAnchor(fixture.svid, anchor1) }
    }
    var anchor2 = ""
    // Restart trusted-time broker 10 minutes after anchor1 (still fresh, beyond 5-minute skew):
    // re-seeding from already-accepted anchor1 succeeds and allows producing anchor2!
    fixture.open().use { restarted ->
        restarted.resumeRun()
        val t2 = horizon.runStart.plusSeconds(1_500)
        fixture.world.now.set(t2)
        // Before re-seeding, ordinary signing still refuses UNAUTHENTICATED_TIME.
        val input2 = timeAnchor(fixture.fixture, 2, t2, exactExpiry(t2), anchor1)
            .substringBeforeLast('.').toByteArray(Charsets.US_ASCII)
        refuses(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) {
            restarted.sign(fixture.svid, id, purpose, "trusted-time", input2)
        }
        check(restarted.acceptTimeAnchor(fixture.svid, anchor1))
        val sig2 = restarted.sign(fixture.svid, id, purpose, "trusted-time", input2).signature
        anchor2 = r22Compact(input2, sig2)
        check(restarted.acceptTimeAnchor(fixture.svid, anchor2))
    }
    // Restart when anchor2 is EXPIRED (>24h later, past horizon) refuses MISSED_EXACT_TIME!
    fixture.open().use { expired ->
        expired.resumeRun()
        fixture.world.now.set(horizon.expiresAt.plusSeconds(60))
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
            expired.acceptTimeAnchor(fixture.svid, anchor2)
        }
    }
    // Restart on a 5-day run when anchor0 is EXPIRED (25h later, strictly BEFORE teardown):
    // reseed succeeds for bounded recovery while ordinary private use remains refused until a fresh successor is delivered!
    val longFixture = temporalFixture(Duration.ofDays(5))
    val longHorizon = longFixture.binding.horizon
    val epoch = Instant.parse("2029-12-31T00:00:00Z")
    val longClock = arrayOf(longHorizon.generatedAt.minusSeconds(1))
    val longBootstrap = RunBootstrapJws.sign(longFixture.payload, longFixture.binding) { msg ->
        Signature.getInstance("SHA256withECDSA").run { initSign(longFixture.key.private); update(msg); sign() }
    }
    val longDir = scratch.resolve("time-expired-before-teardown")
    TemporalRunState(longDir, longHorizon.runId, "trusted-time",
        { longClock[0] }, { ChronoUnit.NANOS.between(epoch, longClock[0]) }).apply {
        prepareProspective(longHorizon, longFixture.binding.lockSha256)
        bindBootstrapInputs(longFixture.binding)
        acceptSignedBootstrap(longBootstrap)
        longClock[0] = longHorizon.runStart
        acceptTimeAnchor(longFixture.anchor0)
    }
    longClock[0] = longHorizon.runStart.plus(Duration.ofHours(25))
    val expiredBeforeTeardown = TemporalRunState(longDir, longHorizon.runId, "trusted-time",
        { longClock[0] }, { ChronoUnit.NANOS.between(epoch, longClock[0]) })
    expiredBeforeTeardown.acceptTimeAnchor(longFixture.anchor0)
    refuses(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) {
        expiredBeforeTeardown.requireOrdinaryPrivateUse("trusted-time-signer")
    }
    val recoveryAt = longClock[0]
    val recoveryAnchor = timeAnchor(longFixture, 1, recoveryAt, exactExpiry(recoveryAt), longFixture.anchor0)
    val longTimeKid = "trusted-time-signer." + r22Encoder.encodeToString(
        MessageDigest.getInstance("SHA-256").digest(longFixture.timeKey.public.encoded))
    expiredBeforeTeardown.validateOrdinaryTimeInput(
        recoveryAnchor.substringBeforeLast('.').toByteArray(Charsets.US_ASCII), longTimeKid)
    expiredBeforeTeardown.acceptTimeAnchor(recoveryAnchor)
    expiredBeforeTeardown.requireOrdinaryPrivateUse("trusted-time-signer")
}

internal fun testRound22DelayedAnchorCutoverAndEarlyShutdown(catalogue: KeyCatalogue) = r22WithScratch { scratch ->
    // Finding 9: delayed ordinary anchor (issued cutover - 2m, delivered at cutover + 1s) must NOT allow predecessor signing!
    val delayed = FinalStatusBrokerFixture(catalogue, scratch.resolve("delayed-cutover"), domain = "trust")
    val trustId = "trust-projection-signer"
    val trustPurpose = "TRUST_PROJECTION_SIGNING"
    val cutover = delayed.horizon.runStart.plusSeconds(86_400)
    delayed.open().use { broker ->
        val bootstrap = delayed.prepare(broker, seedTime = false)
        broker.stageTrustNext(delayed.manager.svid)
        delayed.acceptInitialAnchor(broker)
        val initial = initialProjection(delayed.fixture, bootstrap)
        check(broker.recordInitialProjection(delayed.manager.svid, initial))
        val delayedAnchorAt = cutover.minusSeconds(120)
        val delayedAnchor = timeAnchor(delayed.fixture, 1, delayedAnchorAt, exactExpiry(delayedAnchorAt), delayed.fixture.anchor0)
        // Deliver delayed anchor 1 second AFTER cutover (within 5m skew):
        delayed.world.now.set(cutover.plusSeconds(1))
        check(broker.acceptTimeAnchor(delayed.manager.svid, delayedAnchor))
        val latePredecessor = trustProjectionSuccessor(initial, delayed.r22Kid(trustId), delayedAnchorAt, final = false)
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
            broker.sign(delayed.svid, trustId, trustPurpose, "trust", latePredecessor)
        }
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
            broker.sign(delayed.svid, trustId, trustPurpose, "trust", "BGOW_TRUST_PUBLICATION_KEY_V1".toByteArray())
        }
    }

    // Finding 10: early operational shutdown >24h before planned teardown still authorizes final anchor + final trust at teardown!
    val longFixture = temporalFixture(Duration.ofDays(5))
    val longHorizon = longFixture.binding.horizon
    val earlyTime = FinalStatusBrokerFixture(catalogue, scratch.resolve("early-time"), domain = "trusted-time")
    // Verify via TemporalRunState directly on a 5-day horizon where the last anchor was at Day 1 (+25h) -> >95h before teardown!
    val stateDir = scratch.resolve("early-state")
    val epoch = Instant.parse("2029-12-31T00:00:00Z")
    val clock = arrayOf(longHorizon.generatedAt.minusSeconds(1))
    val timeState = TemporalRunState(stateDir, longHorizon.runId, "trusted-time",
        { clock[0] }, { ChronoUnit.NANOS.between(epoch, clock[0]) })
    val bootstrap = RunBootstrapJws.sign(longFixture.payload, longFixture.binding) { msg ->
        Signature.getInstance("SHA256withECDSA").run { initSign(longFixture.key.private); update(msg); sign() }
    }
    timeState.prepareProspective(longHorizon, longFixture.binding.lockSha256)
    timeState.bindBootstrapInputs(longFixture.binding)
    timeState.acceptSignedBootstrap(bootstrap)
    clock[0] = longHorizon.runStart
    timeState.acceptTimeAnchor(longFixture.anchor0)
    // Advance to Day 1 + 1h (early shutdown point), accept anchor1 (expires at Day 2 + 1h, >3 days before teardown!).
    val shutdownAt = longHorizon.runStart.plus(Duration.ofHours(25))
    clock[0] = shutdownAt
    val anchor1 = timeAnchor(longFixture, 1, shutdownAt, exactExpiry(shutdownAt), longFixture.anchor0)
    timeState.acceptTimeAnchor(anchor1)
    // Fast-forward to exact teardown (Day 5) with NO anchors in between (>24h past anchor1 expiry):
    clock[0] = longHorizon.expiresAt
    refuses(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { timeState.requireOrdinaryPrivateUse("trusted-time-signer") }
    val finalTimeInput = timeAnchor(longFixture, 2, longHorizon.expiresAt, finalHeadExpiry(longHorizon.expiresAt), anchor1)
        .substringBeforeLast('.').toByteArray(Charsets.US_ASCII)
    val timeKid = "trusted-time-signer." + r22Encoder.encodeToString(
        MessageDigest.getInstance("SHA-256").digest(longFixture.timeKey.public.encoded))
    // Final operation at exact teardown succeeds even though anchor1 expired >3 days ago!
    timeState.validateAndReserveFinalOperation("trusted-time-signer", timeKid, r22Digest(finalTimeInput), finalTimeInput)
    timeState.sealFinalSet("f".repeat(64))
    check(timeState.phase() == TemporalPhase.SEALED)

    // Also verify restarted trusted-time broker at exact teardown after >24h early shutdown!
    val restartDir = scratch.resolve("early-time-restart")
    clock[0] = longHorizon.generatedAt.minusSeconds(1)
    TemporalRunState(restartDir, longHorizon.runId, "trusted-time",
        { clock[0] }, { ChronoUnit.NANOS.between(epoch, clock[0]) }).apply {
        prepareProspective(longHorizon, longFixture.binding.lockSha256)
        bindBootstrapInputs(longFixture.binding)
        acceptSignedBootstrap(bootstrap)
        clock[0] = longHorizon.runStart
        acceptTimeAnchor(longFixture.anchor0)
        clock[0] = shutdownAt
        acceptTimeAnchor(anchor1)
    }
    clock[0] = longHorizon.expiresAt
    val restartedTimeState = TemporalRunState(restartDir, longHorizon.runId, "trusted-time",
        { clock[0] }, { ChronoUnit.NANOS.between(epoch, clock[0]) })
    restartedTimeState.acceptTimeAnchor(anchor1)
    refuses(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { restartedTimeState.requireOrdinaryPrivateUse("trusted-time-signer") }
    restartedTimeState.validateAndReserveFinalOperation("trusted-time-signer", timeKid, r22Digest(finalTimeInput), finalTimeInput)
    restartedTimeState.sealFinalSet("e".repeat(64))
    check(restartedTimeState.phase() == TemporalPhase.SEALED)
    check(earlyTime.horizon.runId.isNotEmpty())
}

internal fun testRound22TrustGenesisCutoverPinningSchemaAndExpiry(catalogue: KeyCatalogue) = r22WithScratch { scratch ->
    val trust = FinalStatusBrokerFixture(catalogue, scratch.resolve("trust-genesis"), domain = "trust")
    val id = "trust-projection-signer"
    val purpose = "TRUST_PROJECTION_SIGNING"
    val horizon = trust.horizon
    val cutover = horizon.runStart.plusSeconds(86_400)
    trust.open().use { broker ->
        val bootstrap = trust.prepare(broker, seedTime = false)
        val next = broker.stageTrustNext(trust.manager.svid)
        trust.acceptInitialAnchor(broker)

        // Finding 17: non-schema inputs on trust-projection-signer are refused (never fall through to generic P-256).
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.sign(trust.svid, id, purpose, "trust", "arbitrary-bytes".toByteArray()) }
        val wrongTyp = r22JwsInput(
            r22Json("alg" to r22Text("ES256"), "kid" to r22Text(trust.r22Kid(id)), "typ" to r22Text("application/other+jws")),
            r22Json("hello" to r22Text("world")),
        )
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.sign(trust.svid, id, purpose, "trust", wrongTyp) }
        check(trust.calls.get() == 0)

        // Finding 13 & 16: invalid sequence-0 (wrong NEXT SPKI OR early-expiring successor signing_not_after) refused BEFORE signing!
        val badNextGenesis = initialProjection(trust.fixture, bootstrap, KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair().public.encoded)
            .substringBeforeLast('.').toByteArray(Charsets.US_ASCII)
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.sign(trust.svid, id, purpose, "trust", badNextGenesis) }
        val earlyExpiryGenesis = r22EditInput(
            initialProjection(trust.fixture, bootstrap).substringBeforeLast('.').toByteArray(Charsets.US_ASCII),
        ) { env ->
            val content = env.members.getValue("payload").objectValue()
            content.members.getValue("key_history").arrayValue().values.map(JsonValue::objectValue)
                .single { it.members["key_version_id"] == r22Text(next.keyVersionId) }
                .members["signing_not_after"] = r22Text(horizon.expiresAt.minusSeconds(1).toString())
            env.members["payload_digest"] = r22Text(r22Digest(CanonicalJson.bytes(content)))
        }
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.sign(trust.svid, id, purpose, "trust", earlyExpiryGenesis) }
        check(trust.calls.get() == 0)

        // Finding 13: valid sequence-0 is signed once, recorded durably, replayed identically, and a different seq-0 is refused!
        val validGenesisInput = initialProjection(trust.fixture, bootstrap).substringBeforeLast('.').toByteArray(Charsets.US_ASCII)
        val genSig = broker.sign(trust.svid, id, purpose, "trust", validGenesisInput).signature
        check(trust.calls.get() == 1)
        val genReplay = broker.sign(trust.svid, id, purpose, "trust", validGenesisInput).signature
        check(genSig.contentEquals(genReplay) && trust.calls.get() == 1)
        val differentGenesisInput = r22EditInput(validGenesisInput) { env ->
            val content = env.members.getValue("payload").objectValue()
            content.members.getValue("key_history").arrayValue().values.map(JsonValue::objectValue)
                .single { it.members["logical_key_id"] == r22Text("synthetic-run-bootstrap-signer") }
                .members["signing_not_after"] = r22Text(horizon.generatedAt.plusSeconds(2).toString())
            env.members["payload_digest"] = r22Text(r22Digest(CanonicalJson.bytes(content)))
        }
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.sign(trust.svid, id, purpose, "trust", differentGenesisInput) }
        check(trust.calls.get() == 1)
        val genesisCompact = r22Compact(validGenesisInput, genSig)
        check(broker.recordInitialProjection(trust.manager.svid, genesisCompact))

        // Finding 15: replacing a non-rotating online signer in a successor projection (plus matching leaf_record) is refused!
        val hbAt = horizon.runStart.plusSeconds(60)
        trust.world.now.set(hbAt)
        val rogueKey = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val rogueSpki = rogueKey.public.encoded
        val rogueVersion = "pid-status-signer." + r22Encoder.encodeToString(MessageDigest.getInstance("SHA-256").digest(rogueSpki))
        val swappedOnlineSigner = trustProjectionSuccessor(genesisCompact, trust.r22Kid(id), hbAt, final = false) { env ->
            val content = env.members.getValue("payload").objectValue()
            val row = content.members.getValue("key_history").arrayValue().values.map(JsonValue::objectValue)
                .single { it.members["logical_key_id"] == r22Text("pid-status-signer") }
            replacePublic(row, rogueSpki)
            val statusDomain = content.members.getValue("trust_domains").arrayValue().values.map(JsonValue::objectValue)
                .single { it.members["trust_domain_id"] == r22Text("TOKEN_STATUS_LISTS") }
            val leaf = statusDomain.members.getValue("leaf_records").arrayValue().values.map(JsonValue::objectValue)
                .single { it.members["logical_key_id"] == r22Text("pid-status-signer") }
            leaf.members["key_version_id"] = r22Text(rogueVersion)
            leaf.members["leaf_spki_sha256"] = r22Text(r22Digest(rogueSpki))
            env.members["payload_digest"] = r22Text(r22Digest(CanonicalJson.bytes(content)))
        }
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.sign(trust.svid, id, purpose, "trust", swappedOnlineSigner) }
        check(trust.calls.get() == 1)

        // Finding 14: cutover at exact boundary, then signing first post-cutover link at boundary + 1s is REFUSED!
        trust.world.now.set(cutover)
        val cutoverAnchor = timeAnchor(trust.fixture, 1, cutover, exactExpiry(cutover), trust.fixture.anchor0)
        check(broker.acceptTimeAnchor(trust.manager.svid, cutoverAnchor))
        check(broker.cutoverTrust(trust.manager.svid, next.keyVersionId))
        val firstPostCutover = trustProjectionSuccessor(genesisCompact, next.keyVersionId, cutover, final = false)
        trust.world.now.set(cutover.plusSeconds(1))
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
            broker.sign(trust.svid, id, purpose, "trust", firstPostCutover)
        }
        check(trust.calls.get() == 1)
    }

    // Finding 19: trust successor stuck in FINAL_PENDING is reaped automatically and erasable after teardown + 31d!
    val stuck = FinalStatusBrokerFixture(catalogue, scratch.resolve("trust-final-pending"), failSigningAt = 2, domain = "trust")
    val approver = TestOperatorApprover().also { stuck.approver = it }
    stuck.open().use { broker ->
        val bootstrap = stuck.prepare(broker, seedTime = false)
        val next = broker.stageTrustNext(stuck.manager.svid)
        stuck.acceptInitialAnchor(broker)
        val initial = initialProjection(stuck.fixture, bootstrap)
        check(broker.recordInitialProjection(stuck.manager.svid, initial))
        stuck.world.now.set(cutover)
        val a1 = timeAnchor(stuck.fixture, 1, cutover, exactExpiry(cutover), stuck.fixture.anchor0)
        check(broker.acceptTimeAnchor(stuck.manager.svid, a1))
        check(broker.cutoverTrust(stuck.manager.svid, next.keyVersionId))
        val rotInput = trustProjectionSuccessor(initial, next.keyVersionId, cutover, final = false)
        val rotSig = broker.sign(stuck.svid, id, purpose, "trust", rotInput).signature
        val rotCompact = r22Compact(rotInput, rotSig)
        val teardown = stuck.horizon.expiresAt
        stuck.world.now.set(teardown)
        val a2 = timeAnchor(stuck.fixture, 2, teardown, finalHeadExpiry(teardown), a1)
        check(broker.acceptTimeAnchor(stuck.manager.svid, a2))
        val finalInput = trustProjectionSuccessor(rotCompact, next.keyVersionId, teardown, final = true)
        // Call #2 fails inside token.signP256 AFTER reserving FINAL_PENDING!
        refuses(KeyBrokerRefusalReason.AUTHENTICATION_FAILED) {
            broker.finalSign(stuck.svid, id, next.keyVersionId, purpose, "trust", finalInput)
        }
        // Before teardown + 31d, manual destroy is refused.
        val expiry = finalHeadExpiry(teardown)
        stuck.world.now.set(expiry.minusSeconds(1))
        refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
            broker.destroy(stuck.svid, id, "trust", setOf(
                approver.sign("custodian", "KEY_CUSTODIAN", "DESTROY", "trust", id, stuck.horizon.runId, next.keyVersionId),
                approver.sign("checker", "CHECKER", "DESTROY", "trust", id, stuck.horizon.runId, next.keyVersionId),
            ))
        }
        check("trust-projection-signer#next" !in stuck.destroyed)
        // At teardown + 31d, the automatic expiry reaper destroys private custody!
        stuck.world.now.set(expiry)
        val deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos()
        while ("trust-projection-signer#next" !in stuck.destroyed && System.nanoTime() < deadline) {
            Thread.sleep(25)
        }
        check("trust-projection-signer#next" in stuck.destroyed && broker.status(id) == KeyStatus.DESTROYED)
    }
    // Restarting after FINAL_PENDING destruction reloads cleanly as DESTROYED.
    stuck.open().use { restarted ->
        restarted.resumeRun()
        check(restarted.status(id) == KeyStatus.DESTROYED)
    }

    // Finding 20: stageTrustNext crossing into runStart during key generation is rejected and rolls back token key!
    val lateStage = FinalStatusBrokerFixture(catalogue, scratch.resolve("late-stage-next"), domain = "trust")
    var destroyedStaged = false
    val baseToken = lateStage.token()
    val lateToken = object : SoftHsmToken() {
        override fun requireAbsent(keyId: String) = baseToken.requireAbsent(keyId)
        override fun provisionP256(keyId: String): ByteArray {
            val spki = baseToken.provisionP256(keyId)
            if (keyId == "trust-projection-signer#next") {
                // Cross into runStart while generating NEXT key!
                lateStage.world.now.set(lateStage.horizon.runStart)
            }
            return spki
        }
        override fun loadExistingP256(keyId: String) = baseToken.loadExistingP256(keyId)
        override fun requirePublicRetainedWithoutPrivate(keyId: String) = baseToken.requirePublicRetainedWithoutPrivate(keyId)
        override fun destroyPrivateRetainingPublic(keyId: String) {
            if (keyId == "trust-projection-signer#next") destroyedStaged = true
            baseToken.destroyPrivateRetainingPublic(keyId)
        }
        override fun destroyIfPresent(keyId: String): Boolean {
            if (keyId == "trust-projection-signer#next") destroyedStaged = true
            return true
        }
        override fun signP256(keyId: String, payload: ByteArray) = baseToken.signP256(keyId, payload)
        override fun close() {}
    }
    val issuer = TypedKeyBroker("r22-late-stage", catalogue).provisionStaticCatalogue()
    val rootCert = java.security.cert.CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as java.security.cert.X509Certificate
    val managerId = issuer.issueTlsIdentity(WorkloadSvidLeafProfile(
        listOf("spiffe://bg-open-wallet.test/ops-platform"), Instant.now().minusSeconds(60), Instant.now().plusSeconds(3600)))
    Pkcs11KeyBroker(catalogue, "trust", lateToken, rootCert, clock = Instant::now,
        lifecycleClock = { lateStage.world.now.get() }, runId = lateStage.horizon.runId,
        monotonicNanos = { lateStage.world.mono() }, tokenStateRoot = scratch.resolve("late-stage-token")).use { broker ->
        val binding = lateStage.fixture.binding
        check(broker.prepareProspective(managerId.svid, lateStage.horizon, binding.lockSha256))
        check(broker.bindBootstrapInputs(managerId.svid, BootstrapInputs(binding.signerVersionId, binding.signerSpki,
            binding.trustRootRowsSha256, binding.lockSha256, binding.sequenceZeroDigests)))
        val bootstrap = RunBootstrapJws.sign(lateStage.fixture.payload, binding) { input ->
            Signature.getInstance("SHA256withECDSA").run { initSign(lateStage.fixture.key.private); update(input); sign() }
        }
        check(broker.acceptBootstrap(managerId.svid, bootstrap))
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { broker.stageTrustNext(managerId.svid) }
        check(destroyedStaged) { "staged NEXT key must be destroyed when finishNextStaging crosses runStart" }
    }
}

internal fun testRound22GenesisAndCertRevokeUnderMonitor(catalogue: KeyCatalogue) = r22WithScratch { scratch ->
    val approver = TestOperatorApprover()
    val timeFixture = FinalStatusBrokerFixture(catalogue, scratch.resolve("revoke-genesis"), domain = "trusted-time")
        .also { it.approver = approver }
    timeFixture.open().use { broker ->
        check(broker.prepareProspective(timeFixture.manager.svid, timeFixture.horizon, timeFixture.fixture.binding.lockSha256))
        val kid = timeFixture.r22Kid("trusted-time-signer")
        check(broker.revoke(timeFixture.svid, "trusted-time-signer", "trusted-time", setOf(
            approver.sign("maker", "MAKER", "REVOKE", "trusted-time", "trusted-time-signer", timeFixture.horizon.runId, kid),
            approver.sign("checker", "CHECKER", "REVOKE", "trusted-time", "trusted-time-signer", timeFixture.horizon.runId, kid),
        )))
        val payload = CanonicalJson.bytes(r22Json(
            "profile_id" to r22Text(timeFixture.horizon.profileId),
            "run_id" to r22Text(timeFixture.horizon.runId),
            "sequence" to JsonInteger(0),
            "issued_at" to r22Text(timeFixture.horizon.runStart.toString()),
            "expires_at" to r22Text(exactExpiry(timeFixture.horizon.runStart).toString()),
            "previous_digest" to r22Text("0".repeat(64)),
        ))
        refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
            broker.signGenesis(timeFixture.manager.svid, "TRUSTED_TIME_SIGNED_ANCHOR", payload)
        }
        check(timeFixture.calls.get() == 0)
    }

    // Revoking CA key blocks signRunCertificate immediately with zero token calls.
    val caFixture = FinalStatusBrokerFixture(catalogue, scratch.resolve("revoke-cert"), domain = "pid-issuer")
        .also { it.approver = approver }
    val issuer = TypedKeyBroker("r22-ca-issuer", catalogue).provisionStaticCatalogue()
    val rootCert = java.security.cert.CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as java.security.cert.X509Certificate
    val managerId = issuer.issueTlsIdentity(WorkloadSvidLeafProfile(
        listOf("spiffe://bg-open-wallet.test/ops-platform"), Instant.now().minusSeconds(60), Instant.now().plusSeconds(3600)))
    val pidIssuerId = issuer.issueTlsIdentity(WorkloadSvidLeafProfile(
        listOf("spiffe://bg-open-wallet.test/svc-pid"), Instant.now().minusSeconds(60), Instant.now().plusSeconds(3600)))
    val caKeys = mutableMapOf<String, java.security.KeyPair>()
    var caSignCalls = 0
    val caToken = object : SoftHsmToken() {
        private fun kp(keyId: String) = caKeys.computeIfAbsent(keyId) {
            KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        }
        override fun requireAbsent(keyId: String) {}
        override fun provisionP256(keyId: String): ByteArray = kp(keyId).public.encoded
        override fun loadExistingP256(keyId: String): ByteArray = kp(keyId).public.encoded
        override fun signP256(keyId: String, payload: ByteArray): ByteArray {
            caSignCalls++
            return Signature.getInstance("SHA256withECDSA").run { initSign(kp(keyId).private); update(payload); sign() }
        }
        override fun close() {}
    }
    Pkcs11KeyBroker(catalogue, "pid-issuer", caToken, rootCert, clock = Instant::now,
        lifecycleClock = { caFixture.world.now.get() }, runId = caFixture.horizon.runId,
        monotonicNanos = { caFixture.world.mono() }, tokenStateRoot = scratch.resolve("revoke-cert-token"),
        operatorApprovalKeys = approver.publicKeys, operatorApprovalRoles = approver.roles).use { broker ->
        check(broker.prepareProspective(managerId.svid, caFixture.horizon, caFixture.fixture.binding.lockSha256))
        val iaca = broker.preparedPublic(managerId.svid, "pid-mdoc-iaca")
        val row = requireNotNull(RunCertificatePlan.row("pid-mdoc-iaca"))
        val tbs = RunCertificatePlan.tbs(row, caFixture.horizon, iaca.spki, iaca.spki, runSerial(), emptyList())
        check(broker.revoke(pidIssuerId.svid, "pid-mdoc-iaca", "pid-issuer", setOf(
            approver.sign("maker", "MAKER", "REVOKE", "pid-issuer", "pid-mdoc-iaca", caFixture.horizon.runId, iaca.keyVersionId),
            approver.sign("checker", "CHECKER", "REVOKE", "pid-issuer", "pid-mdoc-iaca", caFixture.horizon.runId, iaca.keyVersionId),
        )))
        refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
            broker.signRunCertificate(managerId.svid, "pid-mdoc-iaca", iaca.spki, tbs)
        }
        check(caSignCalls == 0)
    }
}
