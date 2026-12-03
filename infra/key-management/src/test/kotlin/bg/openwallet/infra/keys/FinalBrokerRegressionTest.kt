package bg.openwallet.infra.keys

import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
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
import java.util.zip.DeflaterOutputStream
import javax.net.ssl.SSLSocket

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
    val previousSigner = canonicalJwsSegment(prior.split('.')[0]).members.getValue("kid").stringValue()
    if (previousSigner != kid) content.members.getValue("key_history").arrayValue().values.forEach { entry ->
        val row = entry.objectValue()
        when (row.members.getValue("key_version_id")) {
            text(kid) -> row.members["state"] = text("CURRENT")
            text(previousSigner) -> row.members["state"] = text("RETIRED_VALIDATION_ONLY")
            else -> Unit
        }
    }
    val runId = content.members.getValue("run_id").stringValue()
    val publication = if (final) json(
        "teardown_at" to text(issued.toString()),
        "final_status_list_digests" to JsonArray(mutableListOf(
            "KA_KEY_STORAGE_STATUS" to "ka", "PID_MDOC" to "pid-mdoc", "PID_SD_JWT_VC" to "pid-sd-jwt",
            "PROOF_OF_AGE_MDOC" to "poa", "WIA_CLIENT_STATUS" to "wia",
        ).mapIndexed { index, (type, lane) ->
            json("status_type" to text(type),
                "list_uri" to text("https://status.bg-open-wallet.test/$lane/v1/$runId/list-1"),
                "compact_jwt_sha256" to text((index + 1).toString().repeat(64)))
        }.toMutableList()),
        "final_pid_status_snapshot_digest" to text("3".repeat(64)),
        "final_trusted_time_anchor_digest" to text("4".repeat(64)),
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

private val packedStatus = (1..2).associateWith { bits ->
    val compressed = java.io.ByteArrayOutputStream()
    val packed = ByteArray(2_048 * bits) { index ->
        when {
            bits == 1 && index < 512 -> 0xff.toByte()
            bits == 2 && index < 512 -> 0xaa.toByte()
            bits == 2 && index < 1024 -> 0x55
            else -> 0
        }
    }
    DeflaterOutputStream(compressed).use { it.write(packed) }
    encoder.encodeToString(compressed.toByteArray())
}

internal fun finalStatusInput(
    horizon: RunHorizon, kid: String, uri: String, leaf: ByteArray, epoch: Long? = null,
    edit: (JsonObject) -> Unit = {},
): ByteArray {
    val payload = json("iss" to text("https://status.bg-open-wallet.test"), "sub" to text(uri),
        "iat" to JsonInteger(horizon.expiresAt.epochSecond), "exp" to JsonInteger(finalHeadExpiry(horizon.expiresAt).epochSecond),
        "ttl" to JsonInteger(900), "profile_id" to text(horizon.profileId), "run_id" to text(horizon.runId),
        "status_list" to json("bits" to JsonInteger(if (epoch == null) 1 else 2),
            "lst" to text(packedStatus.getValue(if (epoch == null) 1 else 2))))
    epoch?.let { payload.members["pid_status_epoch"] = JsonInteger(it) }
    edit(payload)
    return jwsInput(json("alg" to text("ES256"), "kid" to text(kid), "typ" to text("statuslist+jwt"),
        "x5c" to JsonArray(mutableListOf(text(Base64.getEncoder().encodeToString(leaf))))), payload)
}

private fun FinalStatusBrokerFixture.statusInput(keyId: String, lane: String, listId: String = "list-1", epoch: Long? = null,
    edit: (JsonObject) -> Unit = {}) = finalStatusInput(horizon, kid(keyId),
    "https://status.bg-open-wallet.test/$lane/v1/${horizon.runId}/$listId", leafCertificate(), epoch, edit)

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

private fun FinalStatusBrokerFixture.kid(id: String): String {
    val key = when (id) {
        "trust-projection-signer" -> fixture.currentTrustKey
        "trusted-time-signer" -> fixture.timeKey
        else -> pidKey
    }
    return RunCertificatePlan.keyVersionId(id, key.public.encoded)
}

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
        val inputs = listOf(fixture.statusInput("wia-status-signer", "wia"))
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
        inputs += finalStatusInput(h, kid, uri, fixture.leafCertificate(), epoch = 1)
        json("uri" to text(uri), "compact_jws_sha256" to text(placeholder))
    })
    val payload = json("profile_id" to text(h.profileId), "run_id" to text(h.runId),
        "sequence" to JsonInteger(1), "issued_at" to text(h.expiresAt.toString()),
        "expires_at" to text(finalHeadExpiry(h.expiresAt).toString()), "previous_digest" to text(fixture.fixture.binding.sequenceZeroDigests.getValue("STATUS_PID_PAIR_SNAPSHOT")),
        "pid_mdoc_lists" to rows("pid-mdoc", count / 2), "pid_sd_jwt_vc_lists" to rows("pid-sd-jwt", count - count / 2))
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
    val lateAnchor = FinalStatusBrokerFixture(catalogue, scratch.resolve("late-final-anchor"), domain = "wia-status")
    lateAnchor.open().use { broker ->
        lateAnchor.prepare(broker)
        val prior = lateAnchor.approachTeardown(broker)
        val teardown = lateAnchor.horizon.expiresAt
        lateAnchor.world.now.set(teardown.plusSeconds(90))
        check(broker.acceptTimeAnchor(lateAnchor.manager.svid,
            timeAnchor(lateAnchor.fixture, 2, teardown, finalHeadExpiry(teardown), prior)))
        val candidate = lateAnchor.statusInput("wia-status-signer", "wia")
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { wiaSign(broker, lateAnchor, listOf(candidate)) }
        check(lateAnchor.calls.get() == 0)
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
        val wrongPredecessor = publication.fragments.map { fragment ->
            fragment.toString(Charsets.UTF_8).replace(pid.fixture.binding.sequenceZeroDigests.getValue("STATUS_PID_PAIR_SNAPSHOT"),
                "b".repeat(64)).toByteArray()
        }
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) {
            pidSign(broker, pid, inputs, FinalJwsDigestTemplate(publication.header, wrongPredecessor))
        }
        val wrongSequence = publication.fragments.map { fragment ->
            fragment.toString(Charsets.UTF_8).replace("\"sequence\":1", "\"sequence\":2").toByteArray()
        }
        val alteredEpoch = inputs.map { candidate -> editInput(candidate) { it.members["pid_status_epoch"] = JsonInteger(2) } }
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) {
            pidSign(broker, pid, alteredEpoch, FinalJwsDigestTemplate(publication.header, wrongSequence))
        }
        val noSuspendedDecoys = inputs.map { candidate -> editInput(candidate) {
            val out = java.io.ByteArrayOutputStream()
            DeflaterOutputStream(out).use { stream -> stream.write(ByteArray(4096) { index -> if (index < 512) 0x55 else 0 }) }
            it.members.getValue("status_list").objectValue().members["lst"] = text(encoder.encodeToString(out.toByteArray()))
        } }
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { pidSign(broker, pid, noSuspendedDecoys, publication.template()) }
        val badTemplate = FinalJwsDigestTemplate(publication.header, publication.fragments.reversed())
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { pidSign(broker, pid, inputs, badTemplate) }
        val incompatibleEpoch = inputs.toMutableList()
        incompatibleEpoch[0] = editInput(inputs[0]) { it.members["pid_status_epoch"] = JsonInteger(2) }
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { pidSign(broker, pid, incompatibleEpoch, publication.template()) }
        // The second row hardcodes the old stand-in. Its actual insertion point is the predecessor.
        val oldSecondStandIn = "1".padStart(64, '0')
        val aliased = CanonicalJson.bytes(canonicalJwsSegment(
            publication.template().signingInput(listOf("a".repeat(64), oldSecondStandIn)).toString(Charsets.US_ASCII)
                .substringAfter('.')).also { it.members["previous_digest"] = text("~".repeat(64)) })
            .toString(Charsets.UTF_8).replace("a".repeat(64), "~".repeat(64))
            .split("~".repeat(64)).map(String::toByteArray)
        val aliasedTemplate = FinalJwsDigestTemplate(publication.header, aliased)
        val oldTrial = canonicalJwsSegment(aliasedTemplate.signingInput(listOf("0".repeat(64), oldSecondStandIn))
            .toString(Charsets.US_ASCII).substringAfter('.'))
        check(oldTrial.members["previous_digest"] == text(oldSecondStandIn))
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { pidSign(broker, pid, inputs, aliasedTemplate) }
        val large = pidPublication(pid, 2_048)
        check(large.template().signingInput(List(2_048) { "a".repeat(64) }).size + 87 > 262_144)
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { pidSign(broker, pid, large.inputs, large.template()) }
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
        val heartbeatAt = trust.horizon.runStart.plusSeconds(60)
        trust.world.now.set(heartbeatAt.plusMillis(250))
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
            val late = FinalStatusBrokerFixture(catalogue, scratch.resolve("late-initial"), domain = "trust")
            late.open().use { fresh ->
                val lateBootstrap = late.prepare(fresh, seedTime = false)
                late.world.now.set(late.horizon.generatedAt.plusSeconds(1))
                fresh.stageTrustNext(late.manager.svid)
                late.world.now.set(late.horizon.runStart.plusSeconds(10))
                fresh.acceptTimeAnchor(late.manager.svid, late.fixture.anchor0)
                val lateInitial = initialProjection(late.fixture, lateBootstrap)
                fresh.sign(late.svid, id, purpose, "trust", lateInitial.substringBeforeLast('.').toByteArray(Charsets.US_ASCII))
            }
        }
        fun beforeCutover(input: ByteArray) = broker.sign(trust.svid, id, purpose, "trust", input)
        val current = trust.kid(id)
        val heartbeat = trustProjectionSuccessor(initial, current, heartbeatAt, final = false) { envelope ->
            val decision = envelope.members.getValue("payload").objectValue()
            decision.members.getValue("key_history").arrayValue().values.removeIf {
                it.objectValue().members["key_version_id"] == text(next.keyVersionId)
            }
            envelope.members["payload_digest"] = text(digest(CanonicalJson.bytes(decision)))
        }
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { beforeCutover(heartbeat) }
        trust.world.now.set(boundary)
        val anchor = timeAnchor(trust.fixture, 1, boundary, exactExpiry(boundary), trust.fixture.anchor0)
        check(broker.acceptTimeAnchor(trust.manager.svid, anchor))
        check(broker.cutoverTrust(trust.manager.svid, next.keyVersionId))
        val unrotated = trustProjectionSuccessor(initial, next.keyVersionId, boundary, final = false) { envelope ->
            val content = envelope.members.getValue("payload").objectValue()
            content.members.getValue("key_history").arrayValue().values.map(JsonValue::objectValue)
                .single { it.members["key_version_id"] == text(next.keyVersionId) }.members["state"] = text("NEXT")
            envelope.members["payload_digest"] = text(digest(CanonicalJson.bytes(content)))
        }
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.sign(trust.svid, id, purpose, "trust", unrotated) }
        val input = trustProjectionSuccessor(initial, next.keyVersionId, boundary, final = false)
        val signed = broker.sign(trust.svid, id, purpose, "trust", input)
        val repeated = broker.sign(trust.svid, id, purpose, "trust", input)
        check(signed.signature.contentEquals(repeated.signature) && trust.calls.get() == 1)
        val compact = "${input.toString(Charsets.US_ASCII)}.${encoder.encodeToString(RunBootstrapJws.derToJose(signed.signature))}"
        Triple(next.keyVersionId, compact, anchor)
    }
    val (finalInput, finalSignature, finalTime) = trust.open().use { broker ->
        broker.resumeRun()
        val replay = prior.substringBeforeLast('.').toByteArray(Charsets.US_ASCII)
        val signature = broker.sign(trust.svid, id, purpose, "trust", replay)
        check(compactJwsDigest(replay, signature.signature) == digest(prior.toByteArray(Charsets.US_ASCII)))
        check(trust.calls.get() == 1)
        val before = teardown.minusSeconds(1)
        trust.world.now.set(before)
        val anchor = timeAnchor(trust.fixture, 2, before, exactExpiry(before), lastAnchor)
        check(broker.acceptTimeAnchor(trust.manager.svid, anchor))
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
        val bindingMutations: List<(JsonObject) -> Unit> = listOf(
            { it.members["status_digests"] = it.members.remove("final_status_list_digests")!! },
            { it.members["pid_snapshot_digest"] = it.members.remove("final_pid_status_snapshot_digest")!! },
            { it.members["trusted_time_anchor_digest"] = it.members.remove("final_trusted_time_anchor_digest")!! },
            { it.members.getValue("final_status_list_digests").arrayValue().values.reverse() },
            { rows -> rows.members.getValue("final_status_list_digests").arrayValue().values.let { it[1] = it[0] } },
            { rows -> rows.members.getValue("final_status_list_digests").arrayValue().values[0].objectValue()
                .members["list_uri"] = text("https://wrong.example.invalid/ka/v1/trust/list-1") },
        )
        for (mutate in bindingMutations) {
            val invalidBinding = trustProjectionSuccessor(prior, kid, teardown, final = true) { envelope ->
                val content = envelope.members.getValue("payload").objectValue()
                mutate(content.members.getValue("final_teardown_publication").objectValue())
                envelope.members["payload_digest"] = text(digest(CanonicalJson.bytes(content)))
            }
            refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { final(invalidBinding) }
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
        val signed = final(valid).single()
        verifySignature(valid, signed)
        val finalTime = timeAnchor(trust.fixture, 3, teardown, finalHeadExpiry(teardown), anchor)
        check(broker.acceptTimeAnchor(trust.manager.svid, finalTime))
        Triple(valid, signed, finalTime)
    }
    trust.open().use { broker ->
        broker.resumeRun()
        check(broker.acceptTimeAnchor(trust.manager.svid, finalTime))
        fun replay(input: ByteArray) = broker.finalSign(trust.svid, id, kid, purpose, "trust", input)
        check(replay(finalInput).signature.contentEquals(finalSignature.signature) && trust.calls.get() == 2)
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { replay("different bytes".toByteArray()) }
        trust.world.now.set(teardown.plusSeconds(1))
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { replay(finalInput) }
    }
    trust.open().use { late ->
        late.resumeRun()
        trust.world.now.set(teardown.plusSeconds(90))
        check(late.acceptTimeAnchor(trust.manager.svid, finalTime))
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
            late.finalSign(trust.svid, id, kid, purpose, "trust", finalInput)
        }
    }
}

internal fun testPidPublishedHeadAndStaticErasure(catalogue: KeyCatalogue) = withScratch { scratch ->
    val pid = FinalStatusBrokerFixture(catalogue, scratch.resolve("pid"), domain = "pid-status")
    val id = "pid-status-signer"
    val horizon = pid.horizon
    val genesis = pid.fixture.binding.sequenceZeroDigests.getValue("STATUS_PID_PAIR_SNAPSHOT")
    val first = pidPublication(pid, 2)
    val (digest, prior) = pid.open().use { broker ->
        pid.prepare(broker)
        val issued = horizon.runStart.plusSeconds(5)
        pid.world.now.set(issued.plusMillis(250))
        val ordinary = editInput(first.template().signingInput(listOf("1".repeat(64), "2".repeat(64)))) {
            it.members["issued_at"] = text(issued.toString())
            it.members["expires_at"] = text(exactExpiry(issued).toString())
        }
        val purpose = catalogue.static(id)!!.purpose
        val signature = broker.sign(pid.svid, id, purpose, "pid-status", ordinary).signature
        val compact = "${ordinary.toString(Charsets.US_ASCII)}.${encoder.encodeToString(RunBootstrapJws.derToJose(signature))}"
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.recordPublishedPidSnapshot(pid.svid, "wrong") }
        val anchor = pid.approachTeardown(broker)
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { pidSign(broker, pid, first.inputs, first.template()) }
        pid.serve(broker) { client -> check(client.recordPublishedPidSnapshot(pid.svid, compact)) }
        digest(compact.toByteArray(Charsets.US_ASCII)) to anchor
    }
    pid.open().use { broker ->
        broker.resumeRun()
        val before = horizon.expiresAt.minusSeconds(30)
        check(genesis != digest)
        val stock = first.fragments.map { fragment ->
            fragment.toString(Charsets.UTF_8).replace(genesis, digest)
                .replace("\"sequence\":1", "\"sequence\":2").toByteArray()
        }
        val inputs = first.inputs.map { input -> editInput(input) { it.members["pid_status_epoch"] = JsonInteger(2) } }
        // A restart needs a new signed time link before it can perform the final operation.
        pid.world.now.set(before)
        check(broker.acceptTimeAnchor(pid.manager.svid, timeAnchor(pid.fixture, 2, before, exactExpiry(before), prior)))
        pid.world.now.set(horizon.expiresAt)
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { pidSign(broker, pid, first.inputs, first.template()) }
        check(pidSign(broker, pid, inputs, FinalJwsDigestTemplate(first.header, stock)).size == 3)
    }

    for (domain in listOf("wia-status", "ka-status", "pid-status", "poa-status", "trusted-time")) {
        val fixture = FinalStatusBrokerFixture(catalogue, scratch.resolve("erase-$domain"), domain = domain)
        val key = requireNotNull(finalSignerForDomain(domain))
        val approver = TestOperatorApprover().also { fixture.approver = it }
        fixture.open().use { broker ->
            fixture.prepare(broker)
            val kid = fixture.kid(key)
            val teardown = fixture.horizon.expiresAt
            val prior = fixture.approachTeardown(broker)
            val purpose = catalogue.static(key)!!.purpose
            when (domain) {
                "pid-status" -> {
                    val candidate = pidPublication(fixture, 2)
                    pidSign(broker, fixture, candidate.inputs, candidate.template())
                }
                "trusted-time" -> {
                    val final = timeAnchor(fixture.fixture, 2, teardown, finalHeadExpiry(teardown), prior)
                    broker.finalSign(fixture.svid, key, kid, purpose, domain, final.substringBeforeLast('.').toByteArray())
                }
                else -> broker.finalSignSet(fixture.svid, key, kid, purpose, domain,
                    listOf(fixture.statusInput(key, domain.substringBefore("-status"))))
            }
            val expiry = finalHeadExpiry(teardown)
            fixture.world.now.set(expiry.minusSeconds(1))
            refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
                broker.destroy(fixture.svid, key, domain, setOf(
                    approver.sign("custodian", "KEY_CUSTODIAN", "DESTROY", domain, key, fixture.horizon.runId, kid),
                    approver.sign("checker", "CHECKER", "DESTROY", domain, key, fixture.horizon.runId, kid),
                ))
            }
            check(key !in fixture.destroyed)
            fixture.world.now.set(expiry)
            waitForDestroyed(broker, key)
            check(key in fixture.destroyed)
        }
        fixture.open().use { broker ->
            broker.resumeRun()
            check(broker.status(key) == KeyStatus.DESTROYED)
        }
    }
}

internal fun testFinalTimeAnchorInterleaving() = withScratch { scratch ->
    val f = temporalFixture()
    val h = f.binding.horizon
    val world = World(f, h.generatedAt)
    val validated = CountDownLatch(1)
    val release = CountDownLatch(1)
    var sealReads: Int? = null
    val state = TemporalRunState(scratch, h.runId, "trusted-time", world.now::get, monotonicNanos = {
        if (Thread.currentThread().name == "reserve-final-anchor") {
            validated.countDown()
            await(release)
        }
        val offset = sealReads?.let {
            sealReads = it + 1
            TimeUnit.SECONDS.toNanos(it.toLong())
        } ?: 0L
        world.mono() + offset
    })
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
        val original = listOf("list-1", "list-2").map { direct.statusInput("wia-status-signer", "wia", it) }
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

private fun editInput(input: ByteArray, edit: (JsonObject) -> Unit): ByteArray {
    val parts = input.toString(Charsets.US_ASCII).split('.')
    return jwsInput(canonicalJwsSegment(parts[0]), canonicalJwsSegment(parts[1]).also(edit))
}

internal fun testFinalStatusAndOrdinaryTimeInputs(catalogue: KeyCatalogue) = withScratch { scratch ->
    for ((lane, purpose) in listOf("wia" to "WIA_CLIENT_STATUS_LIST_SIGNING", "ka" to "KA_KEY_STORAGE_STATUS_LIST_SIGNING",
        "poa" to "PROOF_OF_AGE_STATUS_LIST_SIGNING", "pid" to "PID_PAIR_STATUS_LIST_SIGNING")) {
        val domain = "$lane-status"
        val id = "$domain-signer"
        val fixture = FinalStatusBrokerFixture(catalogue, scratch.resolve(lane), domain = domain)
        fixture.open().use { broker ->
            fixture.prepare(broker)
            val valid = fixture.statusInput(id, if (lane == "pid") "pid-mdoc" else lane, epoch = if (lane == "pid") 1 else null)
            fixture.world.now.set(fixture.horizon.runStart.plusSeconds(5))
            refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.sign(fixture.svid, id, purpose, domain, valid) }
            val ordinary = editInput(valid) {
                val issued = fixture.horizon.runStart.epochSecond + 5
                it.members["iat"] = JsonInteger(issued)
                it.members["exp"] = JsonInteger(issued + 2_678_400)
            }
            verifySignature(ordinary, broker.sign(fixture.svid, id, purpose, domain, ordinary))
            if (lane == "pid") return@use
            fixture.calls.set(0)
            fixture.approachTeardown(broker)
            fun sign(input: ByteArray) = broker.finalSignSet(fixture.svid, id, fixture.kid(id), purpose, domain, listOf(input))
            val bad = listOf("one".toByteArray(), "two".toByteArray()) + listOf(
                "iat" to JsonInteger(fixture.horizon.expiresAt.epochSecond - 1),
                "exp" to JsonInteger(fixture.horizon.expiresAt.epochSecond),
                "run_id" to text("other-run"),
                "sub" to text("https://status.bg-open-wallet.test/pid-mdoc/v1/${fixture.horizon.runId}/list-1"),
                "pid_status_epoch" to JsonInteger(1),
                "status_list" to json("bits" to JsonInteger(1), "lst" to text("AAAAAAAA")),
            ).map { (field, value) -> editInput(valid) { it.members[field] = value } }
            bad.forEach { refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { sign(it) } }
            val parts = valid.toString(Charsets.US_ASCII).split('.')
            val header = canonicalJwsSegment(parts[0])
            header.members.remove("x5c")
            refuses(KeyBrokerRefusalReason.WRONG_OPERATION) {
                sign(jwsInput(header, canonicalJwsSegment(parts[1])))
            }
            refuses(KeyBrokerRefusalReason.WRONG_OPERATION) {
                sign(finalStatusInput(fixture.horizon, fixture.kid(id),
                    "https://status.bg-open-wallet.test/$lane/v1/${fixture.horizon.runId}/list-1", byteArrayOf(1, 2, 3)))
            }
            check(fixture.calls.get() == 0)
            verifySignature(valid, sign(valid).single())
        }
    }
    val fixture = FinalStatusBrokerFixture(catalogue, scratch.resolve("time"), domain = "trusted-time")
    val horizon = fixture.horizon
    val id = "trusted-time-signer"
    val purpose = catalogue.static(id)!!.purpose
    fixture.open().use { broker ->
        fixture.prepare(broker)
        val before = horizon.expiresAt.minusSeconds(60)
        val prior = timeAnchor(fixture.fixture, 1, before, exactExpiry(before), fixture.fixture.anchor0)
        fixture.world.now.set(before)
        check(broker.acceptTimeAnchor(fixture.manager.svid, prior))
        fun input(at: Instant, expiry: Instant) = timeAnchor(fixture.fixture, 2, at, expiry, prior)
            .substringBeforeLast('.').toByteArray(Charsets.US_ASCII)
        val ordinary = input(before, exactExpiry(before))
        val final = input(horizon.expiresAt, finalHeadExpiry(horizon.expiresAt))
        for (bad in listOf(final, editInput(ordinary) { it.members["is_final"] = JsonBoolean(true) },
            editInput(ordinary) { it.members["anchor_kind"] = text("FINAL") })) {
            refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.sign(fixture.svid, id, purpose, "trusted-time", bad) }
        }
        check(fixture.calls.get() == 0)
        verifySignature(ordinary, broker.sign(fixture.svid, id, purpose, "trusted-time", ordinary))
        val refresh = jwsInput(json("alg" to text("ES256"), "kid" to text(fixture.kid(id)),
            "typ" to text("application/vnd.bg-open-wallet.trusted-time-refresh-proof.v1+jws")),
            json("profile_id" to text(horizon.profileId), "run_id" to text(horizon.runId),
                "client_challenge" to text(encoder.encodeToString(ByteArray(32))),
                "anchor_sequence" to JsonInteger(1), "anchor_digest" to text(digest(prior.toByteArray())),
                "server_time" to text(before.toString()), "expires_at" to text(horizon.expiresAt.toString())))
        verifySignature(refresh, broker.sign(fixture.svid, id, purpose, "trusted-time", refresh))
        for ((field, value) in listOf("anchor_digest" to text("1".repeat(64)), "anchor_sequence" to JsonInteger(2),
            "client_challenge" to text("invalid"), "expires_at" to text(before.plusSeconds(61).toString()),
            "server_time" to text(horizon.expiresAt.toString()))) {
            val invalid = editInput(refresh) { it.members[field] = value }
            refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.sign(fixture.svid, id, purpose, "trusted-time", invalid) }
        }
    }
}

internal fun testTemporalCloseFencesWriters(catalogue: KeyCatalogue) = withScratch { scratch ->
    val fixture = FinalStatusBrokerFixture(catalogue, scratch, domain = "wia-status")
    val approver = TestOperatorApprover().also { fixture.approver = it }
    val broker = fixture.open()
    val entered = CountDownLatch(1)
    val resume = CountDownLatch(1)
    try {
        fixture.prepare(broker)
        val at = fixture.horizon.runStart.plusSeconds(60)
        fixture.world.now.set(at)
        val next = timeAnchor(fixture.fixture, 1, at, exactExpiry(at), fixture.fixture.anchor0)
        fixture.onClockRead = {
            if (Thread.currentThread().name == "accept-before-close") {
                entered.countDown()
                await(resume)
            }
        }
        val writer = FutureTask { broker.acceptTimeAnchor(fixture.manager.svid, next) }
        Thread(writer, "accept-before-close").apply { isDaemon = true; start() }
        await(entered)
        val (closer, closing) = async { broker.close() }
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
        while (closer.state != Thread.State.BLOCKED && !closing.isDone && System.nanoTime() < deadline) Thread.yield()
        check(closer.state == Thread.State.BLOCKED)
        check(runCatching { fixture.open().close() }.isFailure)
        resume.countDown()
        check(writer.get(5, TimeUnit.SECONDS))
        closing.get(5, TimeUnit.SECONDS)
        fixture.open().use { replacement ->
            replacement.resumeRun()
            fixture.world.now.set(at.plusSeconds(60))
            val newer = timeAnchor(fixture.fixture, 2, at.plusSeconds(60), exactExpiry(at.plusSeconds(60)), next)
            check(replacement.acceptTimeAnchor(fixture.manager.svid, newer))
            val file = scratch.resolve(".bgow-temporal/run-state.json")
            val durable = Files.readAllBytes(file)
            refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { broker.acceptTimeAnchor(fixture.manager.svid, newer) }
            check(durable.contentEquals(Files.readAllBytes(file)))
            val key = "wia-status-signer"
            val domain = "wia-status"
            val kid = fixture.kid(key)
            fun approvals() = setOf(
                approver.sign("maker", "MAKER", "REVOKE", domain, key, fixture.horizon.runId, kid),
                approver.sign("checker", "CHECKER", "REVOKE", domain, key, fixture.horizon.runId, kid),
            )
            refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { broker.revoke(fixture.svid, key, domain, approvals()) }
            check(replacement.status(key) == KeyStatus.CURRENT)
            check(replacement.revoke(fixture.svid, key, domain, approvals()))
            check(replacement.status(key) == KeyStatus.REVOKED)
        }
    } finally {
        resume.countDown()
        broker.close()
    }
}

internal fun testFinalPreReadAndLimits(catalogue: KeyCatalogue) = withScratch { scratch ->
    val fixture = FinalStatusBrokerFixture(catalogue, scratch, domain = "wia-status")
    val id = "wia-status-signer"
    val purpose = "WIA_CLIENT_STATUS_LIST_SIGNING"
    val kid = fixture.kid(id)
    val domain = "wia-status"
    fixture.open().use { broker ->
        fixture.prepare(broker)
        fixture.approachTeardown(broker)
        refuses(KeyBrokerRefusalReason.WRONG_IDENTITY) {
            broker.retainSignedReference(fixture.outsiderSvid, "malformed")
        }
        fixture.serveListener(broker) { port ->
            for (opcode in listOf(14, 15, 16, 17, 20, 23, 25, 26, 27, 29, 32)) {
                val tls = if (opcode == 23) fixture.outsiderTls() else fixture.clientTls(false)
                (tls.socketFactory.createSocket() as SSLSocket).use { socket ->
                    socket.soTimeout = 3_000
                    socket.connect(InetSocketAddress("127.0.0.1", port), 3_000)
                    socket.startHandshake()
                    DataOutputStream(socket.outputStream).apply {
                        writeInt(0x42474b31)
                        writeByte(opcode)
                        flush()
                    }
                    val input = DataInputStream(socket.inputStream)
                    check(input.readUnsignedByte() == 1 && input.readUTF() == KeyBrokerRefusalReason.WRONG_IDENTITY.name)
                }
            }
            fun refusesHeader(op: Int, reason: KeyBrokerRefusalReason, managerIdentity: Boolean = false,
                key: String = id, version: String = kid, requestedPurpose: String = purpose, requestedDomain: String = domain) {
                (fixture.clientTls(managerIdentity).socketFactory.createSocket() as SSLSocket).use { socket ->
                    socket.soTimeout = 3_000
                    socket.connect(InetSocketAddress("127.0.0.1", port), 3_000)
                    socket.startHandshake()
                    DataOutputStream(socket.outputStream).apply {
                        writeInt(0x42474b31)
                        writeByte(op)
                        writeUTF(key)
                        writeUTF(version)
                        writeUTF(requestedPurpose)
                        writeUTF(requestedDomain)
                        flush()
                    }
                    val input = DataInputStream(socket.inputStream)
                    check(input.readUnsignedByte() == 1 && input.readUTF() == reason.name)
                }
            }
            refusesHeader(30, KeyBrokerRefusalReason.WRONG_IDENTITY, managerIdentity = true)
            refusesHeader(22, KeyBrokerRefusalReason.WRONG_IDENTITY, managerIdentity = true)
            refusesHeader(30, KeyBrokerRefusalReason.UNKNOWN_KEY, key = "other-signer")
            refusesHeader(30, KeyBrokerRefusalReason.WRONG_OPERATION, version = "bad-version")
            refusesHeader(30, KeyBrokerRefusalReason.WRONG_OPERATION, requestedPurpose = "BAD_PURPOSE")
            refusesHeader(30, KeyBrokerRefusalReason.WRONG_OPERATION, requestedDomain = "ka-status")
            refusesHeader(31, KeyBrokerRefusalReason.WRONG_OPERATION)
        }
        fixture.serve(broker, onVerifyPeer = { error("oversized request reached the RPC peer") }) { client ->
            val tooMany = object : AbstractList<ByteArray>() {
                override val size = MAX_FINAL_STATUS_LISTS + 1
                override fun get(index: Int): ByteArray = error("oversized list was traversed")
            }
            val largeFrame = ByteArray(MAX_FINAL_PAYLOAD_BYTES)
            val firstExcess = MAX_FINAL_SET_BYTES / largeFrame.size
            val tooLarge = object : AbstractList<ByteArray>() {
                override val size = firstExcess + 2
                override fun get(index: Int): ByteArray {
                    check(index <= firstExcess) { "iteration continued past the byte bound" }
                    return largeFrame
                }
            }
            for (inputs in listOf(tooMany, tooLarge)) {
                refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { wiaSign(broker, fixture, inputs) }
                check(runCatching { client.finalSignSet(fixture.svid, id, kid, purpose, domain, inputs) }
                    .exceptionOrNull() is IllegalArgumentException)
            }
        }
        check(fixture.calls.get() == 0)
        val valid = fixture.statusInput(id, "wia")
        verifySignature(valid, wiaSign(broker, fixture, listOf(valid)).single())
    }
}

internal fun testTrustSuccessorErasure(catalogue: KeyCatalogue) = withScratch { scratch ->
    for (mode in listOf("explicit", "reaper", "reboot-reaper", "reboot-explicit")) {
        val fixture = FinalStatusBrokerFixture(catalogue, scratch.resolve("erase-$mode"), domain = "trust")
        val approver = TestOperatorApprover().also { fixture.approver = it }
        val id = "trust-projection-signer"
        val purpose = "TRUST_PROJECTION_SIGNING"
        val domain = "trust"
        val objectId = "$id#next"
        val teardown = fixture.horizon.expiresAt
        val expiry = finalHeadExpiry(teardown)
        fixture.open().use { broker ->
            val bootstrap = fixture.prepare(broker, seedTime = false)
            val kid = broker.stageTrustNext(fixture.manager.svid).keyVersionId
            fixture.acceptInitialAnchor(broker)
            val initial = initialProjection(fixture.fixture, bootstrap)
            check(broker.recordInitialProjection(fixture.manager.svid, initial))
            val boundary = fixture.horizon.runStart.plusSeconds(86_400)
            fixture.world.now.set(boundary)
            val priorTime = timeAnchor(fixture.fixture, 1, boundary, exactExpiry(boundary), fixture.fixture.anchor0)
            check(broker.acceptTimeAnchor(fixture.manager.svid, priorTime))
            check(broker.cutoverTrust(fixture.manager.svid, kid))
            val rotation = trustProjectionSuccessor(initial, kid, boundary, final = false)
            val signed = broker.sign(fixture.svid, id, purpose, domain, rotation)
            val prior = "${rotation.toString(Charsets.US_ASCII)}.${encoder.encodeToString(RunBootstrapJws.derToJose(signed.signature))}"
            fixture.world.now.set(teardown)
            broker.finalSign(fixture.svid, id, kid, purpose, domain, trustProjectionSuccessor(prior, kid, teardown, final = true))
            check(broker.acceptTimeAnchor(fixture.manager.svid,
                timeAnchor(fixture.fixture, 2, teardown, expiry, priorTime)))
            if (mode == "explicit") {
                // Keep authenticated reaper time before the boundary to exercise the approved route deterministically.
                val beforeExpiry = fixture.world.mono() + java.time.Duration.ofDays(31).minusSeconds(1).toNanos()
                fixture.onMonotonicRead = {
                    if (Thread.currentThread().name == "bgow-key-lifecycle") beforeExpiry else fixture.world.mono()
                }
            }
            fun destroy() = broker.destroy(fixture.svid, id, domain, setOf(
                approver.sign("custodian", "KEY_CUSTODIAN", "DESTROY", domain, id, fixture.horizon.runId, kid),
                approver.sign("checker", "CHECKER", "DESTROY", domain, id, fixture.horizon.runId, kid),
            ))
            fixture.world.now.set(expiry.minusSeconds(1))
            refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { destroy() }
            check(objectId !in fixture.destroyed)
            if (!mode.startsWith("reboot")) {
                fixture.world.now.set(expiry)
                if (mode == "reaper") waitForDestroyed(broker, id) else check(destroy())
                check(broker.status(id) == KeyStatus.DESTROYED && objectId in fixture.destroyed)
            }
        }
        if (mode.startsWith("reboot")) {
            fixture.bootId = "00000000-0000-0000-0000-000000000002"
            fixture.world.now.set(expiry.plusSeconds(1))
            fixture.onClockRead = {
                if (mode == "reboot-explicit" && Thread.currentThread().name == "bgow-key-lifecycle") error("pause reaper")
            }
            fixture.open().use { rebooted ->
                rebooted.resumeRun()
                if (mode == "reboot-reaper") waitForDestroyed(rebooted, id) else {
                    val kid = RunCertificatePlan.keyVersionId(id, fixture.fixture.nextKey.public.encoded)
                    check(rebooted.destroy(fixture.svid, id, domain, setOf(
                        approver.sign("custodian", "KEY_CUSTODIAN", "DESTROY", domain, id, fixture.horizon.runId, kid),
                        approver.sign("checker", "CHECKER", "DESTROY", domain, id, fixture.horizon.runId, kid),
                    )))
                }
                check(objectId in fixture.destroyed)
            }
            fixture.onClockRead = {}
        }
        fixture.open().use { replacement ->
            replacement.resumeRun()
            check(replacement.status(id) == KeyStatus.DESTROYED)
        }
    }
}

private fun waitForDestroyed(broker: Pkcs11KeyBroker, keyId: String) {
    val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
    while (broker.status(keyId) != KeyStatus.DESTROYED && System.nanoTime() < deadline) Thread.sleep(10)
    check(broker.status(keyId) == KeyStatus.DESTROYED)
}

private fun withScratch(test: (Path) -> Unit) {
    val scratch = Files.createTempDirectory("bgow-final-broker-")
    try { test(scratch) } finally { scratch.toFile().deleteRecursively() }
}
