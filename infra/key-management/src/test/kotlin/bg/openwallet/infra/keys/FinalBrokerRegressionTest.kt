package bg.openwallet.infra.keys

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64
import java.util.HexFormat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

private val encoder = Base64.getUrlEncoder().withoutPadding()
private fun digest(bytes: ByteArray) = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
private fun json(vararg fields: Pair<String, JsonValue>) = JsonObject(linkedMapOf(*fields))
private fun text(value: String) = JsonString(value)
private fun jwsInput(header: JsonObject, payload: JsonObject) =
    "${encoder.encodeToString(CanonicalJson.bytes(header))}.${encoder.encodeToString(CanonicalJson.bytes(payload))}"
        .toByteArray(Charsets.US_ASCII)

internal fun trustProjectionSuccessor(
    prior: String, kid: String, issued: Instant, final: Boolean,
    edit: (JsonObject) -> Unit = {},
): ByteArray {
    val envelope = canonicalJwsSegment(prior.split('.')[1])
    val content = envelope.members.getValue("payload").objectValue()
    val publication = if (final) json(
        "teardown_at" to text(issued.toString()),
        "status_digests" to JsonArray(mutableListOf(text("1".repeat(64)), text("2".repeat(64)))),
        "pid_snapshot_digest" to text("3".repeat(64)),
        "trusted_time_anchor_digest" to text("4".repeat(64)),
    ) else text("NONE")
    content.members["final_teardown_publication"] = publication
    envelope.members["sequence"] = JsonInteger(envelope.members.getValue("sequence").integerValue() + 1)
    envelope.members["previous_digest"] = text(digest(prior.toByteArray(Charsets.US_ASCII)))
    envelope.members["issued_at"] = text(issued.toString())
    envelope.members["expires_at"] = text((if (final) finalHeadExpiry(issued) else exactExpiry(issued)).toString())
    envelope.members["payload_digest"] = text(digest(CanonicalJson.bytes(content)))
    edit(envelope)
    return jwsInput(json("alg" to text("ES256"), "kid" to text(kid),
        "typ" to text("application/vnd.bg-open-wallet.trust-projection.v1+jws")), envelope)
}

private fun verifySignature(input: ByteArray, result: OpaqueSignature) {
    val publicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(result.publicKeySpki))
    check(Signature.getInstance("SHA256withECDSA").run {
        initVerify(publicKey)
        update(input)
        verify(result.signature)
    })
}

private fun wiaSign(broker: Pkcs11KeyBroker, fixture: FinalStatusBrokerFixture, inputs: List<ByteArray>) =
    broker.finalSignSet(fixture.svid, "wia-status-signer", fixture.kid("wia-status-signer"),
        "WIA_CLIENT_STATUS_LIST_SIGNING", "wia-status", inputs)

private fun FinalStatusBrokerFixture.kid(id: String) =
    "$id.${encoder.encodeToString(MessageDigest.getInstance("SHA-256").digest(pidKey.public.encoded))}"

private fun <T> async(block: () -> T): Pair<Thread, FutureTask<T>> {
    val future = FutureTask(block)
    val thread = Thread(future).apply { isDaemon = true; start() }
    return thread to future
}

private fun await(latch: CountDownLatch) = check(latch.await(5, TimeUnit.SECONDS))

internal fun testFinalVolumeOwnership(catalogue: KeyCatalogue) = withScratch { scratch ->
    for (phase in listOf(TemporalPhase.FINAL_PENDING, TemporalPhase.SEALED)) {
        val root = scratch.resolve(phase.name)
        val fixture = FinalStatusBrokerFixture(catalogue, root, domain = "wia-status",
            failSigningAt = if (phase == TemporalPhase.FINAL_PENDING) 1 else null)
        val stateFile = root.resolve(".bgow-temporal/run-state.json")
        val contenderTried = CountDownLatch(1)
        val ownerReleased = CountDownLatch(1)
        val inputs = listOf("one".toByteArray())
        val replacement = fixture.open().use { incumbent ->
            fixture.prepare(incumbent)
            val last = fixture.approachTeardown(incumbent)
            val verifiedBytes = Files.readAllBytes(stateFile)
            // While the incumbent owns the volume, a replacement must refuse on the lock before reading this file.
            Files.writeString(stateFile, "state must only be read by the owner")
            val (_, result) = async {
                val collision = runCatching { fixture.open().close() }.exceptionOrNull()
                contenderTried.countDown()
                check(collision is IllegalStateException && collision.message == "one token volume is already owned by another broker")
                await(ownerReleased)
                fixture.open().use { broker ->
                    broker.resumeRun()
                    val at = fixture.horizon.expiresAt
                    val next = timeAnchor(fixture.fixture, 2, at, finalHeadExpiry(at), last)
                    if (phase == TemporalPhase.SEALED) {
                        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.acceptTimeAnchor(fixture.manager.svid, next) }
                    } else {
                        check(broker.acceptTimeAnchor(fixture.manager.svid, next))
                    }
                    refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { wiaSign(broker, fixture, inputs) }
                    check(fixture.calls.get() == 1)
                    check(StrictJson.parse(Files.readAllBytes(stateFile)).objectValue().members["phase"] == text(phase.name))
                }
            }
            await(contenderTried)
            Files.write(stateFile, verifiedBytes)
            if (phase == TemporalPhase.SEALED) wiaSign(incumbent, fixture, inputs)
            else refuses(KeyBrokerRefusalReason.AUTHENTICATION_FAILED) { wiaSign(incumbent, fixture, inputs) }
            result
        }
        ownerReleased.countDown()
        replacement.get(5, TimeUnit.SECONDS)
    }
}

private data class PidPublication(val inputs: List<ByteArray>, val header: ByteArray, val fragments: List<ByteArray>) {
    fun template() = FinalJwsDigestTemplate(header, fragments)
}

private fun pidPublication(fixture: FinalStatusBrokerFixture, count: Int): PidPublication {
    val h = fixture.horizon
    val kid = fixture.kid("pid-status-signer")
    val inputs = mutableListOf<ByteArray>()
    val placeholder = "~".repeat(64)
    fun rows(lane: String, size: Int) = JsonArray(MutableList(size) { index ->
        val uri = "https://status.bg-open-wallet.test/$lane/v1/${h.runId}/list-${index.toString().padStart(4, '0')}"
        inputs += jwsInput(json("alg" to text("ES256"), "kid" to text(kid), "typ" to text("statuslist+jwt")),
            json("sub" to text(uri)))
        json("uri" to text(uri), "compact_jws_sha256" to text(placeholder))
    })
    val payload = json("profile_id" to text(h.profileId), "run_id" to text(h.runId),
        "sequence" to JsonInteger(1), "issued_at" to text(h.expiresAt.toString()),
        "expires_at" to text(finalHeadExpiry(h.expiresAt).toString()), "previous_digest" to text("f".repeat(64)),
        "pid_mdoc_lists" to rows("pid-mdoc", count / 2), "pid_sd_jwt_vc_lists" to rows("pid-sd-jwt-vc", count - count / 2))
    val header = CanonicalJson.bytes(json("alg" to text("ES256"), "kid" to text(kid),
        "typ" to text("application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws")))
    val fragments = CanonicalJson.bytes(payload).toString(Charsets.UTF_8).split(placeholder).map { it.toByteArray() }
    return PidPublication(inputs, header, fragments)
}

private fun pidSign(broker: TemporalRunOperations, fixture: FinalStatusBrokerFixture, inputs: List<ByteArray>,
    template: FinalJwsDigestTemplate) = broker.finalSignPidSet(fixture.svid, "pid-status-signer",
    fixture.kid("pid-status-signer"), "PID_PAIR_STATUS_LIST_SIGNING", "pid-status", inputs, template)

internal fun testFinalSigningTime(catalogue: KeyCatalogue) = withScratch { scratch ->
    // Cross the boundary before the second list, before the dependent snapshot, or inside the last token call.
    for (lateAfter in 1..3) {
        val fixture = FinalStatusBrokerFixture(catalogue, scratch.resolve("late-$lateAfter"))
        fixture.open().use { broker ->
            fixture.prepare(broker)
            fixture.approachTeardown(broker)
            val publication = pidPublication(fixture, 2)
            fixture.onSign = { call -> if (call == lateAfter) fixture.world.now.updateAndGet { it.plusSeconds(1) } }
            refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
                pidSign(broker, fixture, publication.inputs, publication.template())
            }
            check(fixture.calls.get() == lateAfter)
            refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
                pidSign(broker, fixture, publication.inputs, publication.template())
            }
        }
        val stateFile = scratch.resolve("late-$lateAfter/.bgow-temporal/run-state.json")
        check(StrictJson.parse(Files.readAllBytes(stateFile)).objectValue().members["phase"] == text("FINAL_PENDING"))
    }
}

internal fun testFinalArtifactValidation(catalogue: KeyCatalogue) = withScratch { scratch ->
    val pid = FinalStatusBrokerFixture(catalogue, scratch.resolve("pid"))
    pid.open().use { broker ->
        pid.prepare(broker)
        pid.approachTeardown(broker)
        val publication = pidPublication(pid, 2)
        val inputs = publication.inputs
        val signer = "pid-status-signer"
        val purpose = "PID_PAIR_STATUS_LIST_SIGNING"
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) {
            broker.finalSignSet(pid.svid, signer, pid.kid(signer), purpose, "pid-status", inputs)
        }
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) {
            broker.finalSign(pid.svid, signer, pid.kid(signer), purpose, "pid-status", inputs.first())
        }
        val badTemplate = FinalJwsDigestTemplate(publication.header, publication.fragments.reversed())
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { pidSign(broker, pid, inputs, badTemplate) }
        check(pid.calls.get() == 0)
        check(pidSign(broker, pid, inputs, publication.template()).size == 3)
    }
    val trust = FinalStatusBrokerFixture(catalogue, scratch.resolve("trust"), domain = "trust")
    val id = "trust-projection-signer"
    val purpose = "TRUST_PROJECTION_SIGNING"
    val boundary = trust.horizon.runStart.plusSeconds(86_400)
    val teardown = trust.horizon.expiresAt
    val (kid, prior, lastAnchor) = trust.open().use { broker ->
        val bootstrap = trust.prepare(broker, seedTime = false)
        val next = broker.stageTrustNext(trust.manager.svid)
        trust.acceptInitialAnchor(broker)
        val initial = initialProjection(trust.fixture, bootstrap)
        check(broker.recordInitialProjection(trust.manager.svid, initial))
        trust.world.now.set(boundary)
        val anchor = timeAnchor(trust.fixture, 1, boundary, exactExpiry(boundary), trust.fixture.anchor0)
        check(broker.acceptTimeAnchor(trust.manager.svid, anchor))
        check(broker.cutoverTrust(trust.manager.svid, next.keyVersionId))
        val input = trustProjectionSuccessor(initial, next.keyVersionId, boundary, final = false)
        val signed = broker.sign(trust.svid, id, purpose, "trust", input)
        val repeated = broker.sign(trust.svid, id, purpose, "trust", input)
        check(signed.signature.contentEquals(repeated.signature) && trust.calls.get() == 1)
        val compact = "${input.toString(Charsets.US_ASCII)}.${encoder.encodeToString(RunBootstrapJws.derToJose(signed.signature))}"
        Triple(next.keyVersionId, compact, anchor)
    }
    trust.open().use { broker ->
        broker.resumeRun()
        val before = teardown.minusSeconds(1)
        trust.world.now.set(before)
        check(broker.acceptTimeAnchor(trust.manager.svid, timeAnchor(trust.fixture, 2, before, exactExpiry(before), lastAnchor)))
        trust.world.now.set(teardown)
        fun final(input: ByteArray) = broker.finalSignSet(trust.svid, id, kid, purpose, "trust", listOf(input))
        val mutations = listOf(
            "run_id" to text("foreign-run"),
            "issued_at" to text(teardown.minusSeconds(1).toString()),
            "expires_at" to text(exactExpiry(teardown).toString()),
            "previous_digest" to text("f".repeat(64)),
            "sequence" to JsonInteger(1),
        )
        for ((field, value) in mutations) {
            val wrong = trustProjectionSuccessor(prior, kid, teardown, final = true) { it.members[field] = value }
            refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { final(wrong) }
        }
        val changedDecision = trustProjectionSuccessor(prior, kid, teardown, final = true) { envelope ->
            val content = envelope.members.getValue("payload").objectValue()
            content.members.getValue("key_history").arrayValue().values.removeLast()
            envelope.members["payload_digest"] = text(digest(CanonicalJson.bytes(content)))
        }
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { final(changedDecision) }
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { final("payload without a projection".toByteArray()) }
        check(trust.calls.get() == 1)
        val valid = trustProjectionSuccessor(prior, kid, teardown, final = true)
        verifySignature(valid, final(valid).single())
    }
}

internal fun testFinalTimeAnchorInterleaving() = withScratch { scratch ->
    val f = temporalFixture()
    val h = f.binding.horizon
    val world = World(f, h.generatedAt)
    val validated = CountDownLatch(1)
    val release = CountDownLatch(1)
    var sealReads: Int? = null
    val state = TemporalRunState(scratch, h.runId, "trusted-time", world.now::get) {
        if (Thread.currentThread().name == "reserve-final-anchor") {
            validated.countDown()
            await(release)
        }
        val offset = sealReads?.let {
            sealReads = it + 1
            TimeUnit.SECONDS.toNanos(it.toLong())
        } ?: 0L
        world.mono() + offset
    }
    state.prepareProspective(h, f.binding.lockSha256)
    state.bindBootstrapInputs(f.binding)
    state.acceptSignedBootstrap(RunBootstrapJws.sign(f.payload, f.binding) { input ->
        Signature.getInstance("SHA256withECDSA").run { initSign(f.key.private); update(input); sign() }
    })
    world.now.set(h.runStart)
    state.acceptTimeAnchor(f.anchor0)
    val at = h.expiresAt.minusSeconds(60)
    world.now.set(at)
    val before = timeAnchor(f, 1, at, exactExpiry(at), f.anchor0)
    state.acceptTimeAnchor(before)
    val racingLink = timeAnchor(f, 2, at.plusSeconds(1), exactExpiry(at.plusSeconds(1)), before)
    val final = timeAnchor(f, 2, h.expiresAt, finalHeadExpiry(h.expiresAt), before)
    val kid = canonicalJwsSegment(final.substringBefore('.')).members.getValue("kid").stringValue()
    world.now.set(h.expiresAt)
    val reservation = FutureTask {
        val input = final.substringBeforeLast('.').toByteArray(Charsets.US_ASCII)
        state.validateAndReserveFinalOperation("trusted-time-signer", kid, digest(input), input)
    }
    Thread(reservation, "reserve-final-anchor").apply { isDaemon = true; start() }
    val started = CountDownLatch(1)
    try {
        await(validated)
        val (acceptor, acceptance) = async {
            started.countDown()
            refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { state.acceptTimeChain(listOf(racingLink)) }
        }
        await(started)
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
        while (acceptor.state != Thread.State.BLOCKED && !acceptance.isDone && System.nanoTime() < deadline) Thread.yield()
        check(acceptor.state == Thread.State.BLOCKED) { "anchor acceptance did not wait for final reservation" }
        release.countDown()
        reservation.get(5, TimeUnit.SECONDS)
        acceptance.get(5, TimeUnit.SECONDS)
        check(state.phase() == TemporalPhase.FINAL_PENDING)
        val durable = StrictJson.parse(Files.readAllBytes(scratch.resolve("run-state.json"))).objectValue()
        check(durable.members["time_digest"] == text(digest(before.toByteArray(Charsets.US_ASCII))))
        // The seal can become durable in the intended second yet finish after it. No result may be released.
        sealReads = 0
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { state.sealFinalSet("a".repeat(64)) }
        check(state.phase() == TemporalPhase.SEALED)
    } finally { release.countDown() }
}

internal fun testFinalRpcCapacityAndDefensiveCopies(catalogue: KeyCatalogue) = withScratch { scratch ->
    val direct = FinalStatusBrokerFixture(catalogue, scratch.resolve("direct"), domain = "wia-status")
    direct.open().use { broker ->
        direct.prepare(broker)
        direct.approachTeardown(broker)
        val original = listOf("one".toByteArray(), "two".toByteArray())
        val backing = original.map(ByteArray::copyOf).toMutableList()
        val caller = object : AbstractList<ByteArray>() {
            override val size get() = backing.size
            override fun get(index: Int) = backing[index]
            override fun iterator(): Iterator<ByteArray> = object : Iterator<ByteArray> {
                private var index = 0
                override fun next() = backing[index++]
                override fun hasNext(): Boolean {
                    if (index < backing.size) return true
                    // This is the first point after a full traversal, before any second pass can start.
                    backing.forEach { it.fill(0) }
                    backing.clear()
                    return false
                }
            }
        }
        val signed = wiaSign(broker, direct, caller)
        check(signed.size == original.size)
        original.zip(signed).forEach { (input, sig) -> verifySignature(input, sig) }
    }
    val rpc = FinalStatusBrokerFixture(catalogue, scratch.resolve("rpc"))
    rpc.open().use { broker ->
        rpc.prepare(broker)
        rpc.approachTeardown(broker)
        val publication = pidPublication(rpc, 520)
        val caller = publication.inputs.map(ByteArray::copyOf).toMutableList()
        val template = publication.template()
        var handshakeVerified = false
        rpc.serve(broker, onVerifyPeer = {
            handshakeVerified = true
            caller.forEach { it.fill(0) }
            caller.clear()
            publication.header.fill(0)
            publication.fragments.forEach { it.fill(0) }
        }) { client ->
            val signed = pidSign(client, rpc, caller, template)
            check(handshakeVerified && signed.size == 521 && rpc.calls.get() == 521)
            val digests = publication.inputs.zip(signed).map { (input, sig) ->
                verifySignature(input, sig)
                compactJwsDigest(input, sig.signature)
            }
            verifySignature(template.signingInput(digests), signed.last())
        }
    }
}

private fun withScratch(test: (Path) -> Unit) {
    val scratch = Files.createTempDirectory("bgow-final-broker-")
    try { test(scratch) } finally { scratch.toFile().deleteRecursively() }
}
