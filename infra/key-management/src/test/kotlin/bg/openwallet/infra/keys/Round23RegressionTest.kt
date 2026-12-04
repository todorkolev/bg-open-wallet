package bg.openwallet.infra.keys

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.HexFormat
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.DeflaterOutputStream
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private val r23Encoder = Base64.getUrlEncoder().withoutPadding()
private fun r23Digest(bytes: ByteArray): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
private fun r23Json(vararg fields: Pair<String, JsonValue>) = JsonObject(linkedMapOf(*fields))
private fun r23Text(value: String) = JsonString(value)
private fun r23JwsInput(header: JsonObject, payload: JsonObject): ByteArray =
    "${r23Encoder.encodeToString(CanonicalJson.bytes(header))}.${r23Encoder.encodeToString(CanonicalJson.bytes(payload))}"
        .toByteArray(Charsets.US_ASCII)

private fun r23Compact(input: ByteArray, derSignature: ByteArray): String =
    "${input.toString(Charsets.US_ASCII)}.${r23Encoder.encodeToString(RunBootstrapJws.derToJose(derSignature))}"

private fun r23WithScratch(body: (Path) -> Unit) {
    val root = Files.createTempDirectory("bgow-round23-ops-keys-")
    try { body(root) } finally {
        Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

private fun r23Refuses(expected: KeyBrokerRefusalReason, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    val refusal = failure as? KeyBrokerRefusalException
        ?: throw AssertionError("expected refusal $expected but got ${failure ?: "success"}")
    check(refusal.reason == expected) { "expected refusal $expected but got ${refusal.reason}" }
}

private fun r23PackEntries(bits: Int, entries: IntArray): String {
    val entriesPerByte = 8 / bits
    val packed = ByteArray(16_384 * bits / 8)
    for (index in 0 until 16_384) {
        val value = entries[index]
        packed[index / entriesPerByte] =
            (packed[index / entriesPerByte].toInt() or (value shl ((index % entriesPerByte) * bits))).toByte()
    }
    val out = ByteArrayOutputStream()
    DeflaterOutputStream(out).use { it.write(packed) }
    return r23Encoder.encodeToString(out.toByteArray())
}

private fun r23WaitForDestroyed(broker: Pkcs11KeyBroker, keyId: String) {
    val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
    while (broker.status(keyId) != KeyStatus.DESTROYED && System.nanoTime() < deadline) Thread.sleep(10)
    check(broker.status(keyId) == KeyStatus.DESTROYED) { "expected $keyId DESTROYED but was ${broker.status(keyId)}" }
}

/** Finding 1: canonical final-status decoy layout has 0 valid decoys, 4,096 non-valid decoys, 12,288 allocatable. */
internal fun testRound23FinalListDecoyLayout() {
    // 1-bit canonical layout: 4,096 INVALID decoys (1), 0 valid decoys, 100 assigned (1), remaining 12,188 unused (0).
    val entries1 = IntArray(16_384)
    val decoyInvalid1 = (0 until 4_096).toSet()
    val assigned1 = (4_096 until 4_196).toSet()
    decoyInvalid1.forEach { entries1[it] = 1 }
    assigned1.forEach { entries1[it] = 1 }
    val encoded1 = r23PackEntries(1, entries1)
    val layout1 = FrozenFinalListLayout(
        assignedIndices = assigned1,
        decoyInvalidIndices = decoyInvalid1,
        decoySuspendedIndices = emptySet(),
    )
    check(layout1.decoyValidIndices.isEmpty())
    requireFinalStatusPacking(encoded1, 1, layout1)

    // Non-empty decoyValidIndices MUST be rejected (even with 1 or 3,072 entries).
    check(runCatching {
        requireFinalStatusPacking(encoded1, 1, layout1.copy(decoyValidIndices = setOf(5_000)))
    }.isFailure)
    check(runCatching {
        requireFinalStatusPacking(encoded1, 1, layout1.copy(decoyValidIndices = (4_196 until 4_196 + 3_072).toSet()))
    }.isFailure)

    // Unused allocatable index set to non-zero MUST be rejected.
    val pollutedUnused = entries1.copyOf().also { it[10_000] = 1 }
    check(runCatching {
        requireFinalStatusPacking(r23PackEntries(1, pollutedUnused), 1, layout1)
    }.isFailure)

    // 2-bit PID canonical layout: 2,048 INVALID (1), 2,048 SUSPENDED (2), 0 valid decoys, 9,216 assigned (1), 3,072 unused (0).
    val entries2 = IntArray(16_384)
    val decoySuspended2 = (0 until 2_048).toSet()
    val decoyInvalid2 = (2_048 until 4_096).toSet()
    val assignedMax = (4_096 until 4_096 + 9_216).toSet()
    decoySuspended2.forEach { entries2[it] = 2 }
    decoyInvalid2.forEach { entries2[it] = 1 }
    assignedMax.forEach { entries2[it] = 1 }
    val encoded2 = r23PackEntries(2, entries2)
    val layout2 = FrozenFinalListLayout(
        assignedIndices = assignedMax,
        decoyInvalidIndices = decoyInvalid2,
        decoySuspendedIndices = decoySuspended2,
    )
    requireFinalStatusPacking(encoded2, 2, layout2)

    // >9,216 assigned indices MUST be rejected.
    val entriesOver = entries2.copyOf().also { it[4_096 + 9_216] = 1 }
    check(runCatching {
        requireFinalStatusPacking(
            r23PackEntries(2, entriesOver), 2,
            layout2.copy(assignedIndices = assignedMax + (4_096 + 9_216)),
        )
    }.isFailure)
}

/** Findings 3 & 4: trusted-time producer recovers after >24h outage before teardown, and delayed delivery reconciles. */
internal fun testRound23TrustedTimeExpiredHeadRecovery(catalogue: KeyCatalogue) = r23WithScratch { scratch ->
    val timeFixture = FinalStatusBrokerFixture(catalogue, scratch.resolve("time-recovery"), domain = "trusted-time")
    val horizon = timeFixture.horizon
    val id = "trusted-time-signer"
    val purpose = catalogue.static(id)!!.purpose
    val kid = RunCertificatePlan.keyVersionId(id, timeFixture.fixture.timeKey.public.encoded)

    fun refreshInput(issued: Instant, seq: Long, headCompact: String): ByteArray = r23JwsInput(
        r23Json("alg" to r23Text("ES256"), "kid" to r23Text(kid),
            "typ" to r23Text("application/vnd.bg-open-wallet.trusted-time-refresh-proof.v1+jws")),
        r23Json("profile_id" to r23Text(horizon.profileId), "run_id" to r23Text(horizon.runId),
            "client_challenge" to r23Text(r23Encoder.encodeToString(ByteArray(32) { (seq + 7).toByte() })),
            "server_time" to r23Text(issued.toString()),
            "expires_at" to r23Text(issued.plusSeconds(60).toString()),
            "anchor_sequence" to JsonInteger(seq),
            "anchor_digest" to r23Text(r23Digest(headCompact.toByteArray(Charsets.US_ASCII)))),
    )

    fun anchorInput(fix: TemporalFixture, seq: Long, issued: Instant, prevCompact: String): ByteArray =
        timeAnchor(fix, seq, issued, exactExpiry(issued), prevCompact).substringBeforeLast('.').toByteArray(Charsets.US_ASCII)

    // 1. Live in-memory outage >24h (ordinary head seq=0 expired, still strictly before teardown at +25h).
    val outageAt = horizon.runStart.plus(Duration.ofHours(24)).plusSeconds(300)
    check(outageAt.isBefore(horizon.expiresAt))
    timeFixture.open().use { broker ->
        timeFixture.prepare(broker)
        timeFixture.world.now.set(outageAt)
        // Refresh proof MUST still be refused while head is expired.
        r23Refuses(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) {
            broker.sign(timeFixture.svid, id, purpose, "trusted-time", refreshInput(outageAt, 0, timeFixture.fixture.anchor0))
        }
        // Backdated anchor MUST be refused.
        r23Refuses(KeyBrokerRefusalReason.WRONG_OPERATION) {
            broker.sign(timeFixture.svid, id, purpose, "trusted-time",
                anchorInput(timeFixture.fixture, 1, horizon.runStart.plusSeconds(10), timeFixture.fixture.anchor0))
        }
        // Wrong sequence (skipping seq=1) MUST be refused.
        r23Refuses(KeyBrokerRefusalReason.WRONG_OPERATION) {
            broker.sign(timeFixture.svid, id, purpose, "trusted-time",
                anchorInput(timeFixture.fixture, 2, outageAt, timeFixture.fixture.anchor0))
        }
        // Recovery successor at current wall clock strictly before teardown SUCCEEDS!
        val input1 = anchorInput(timeFixture.fixture, 1, outageAt, timeFixture.fixture.anchor0)
        val sig1 = broker.sign(timeFixture.svid, id, purpose, "trusted-time", input1).signature
        val recoveryCompact = r23Compact(input1, sig1)
        // Finding 3: simulate delayed delivery (>5m later, still before teardown) of the committed recovery anchor.
        val deliveredAt = outageAt.plusSeconds(420)
        timeFixture.world.now.set(deliveredAt)
        check(broker.acceptTimeAnchor(timeFixture.manager.svid, recoveryCompact))
        // Now refresh proof succeeds again with authenticated time restored.
        check(broker.sign(timeFixture.svid, id, purpose, "trusted-time",
            refreshInput(deliveredAt, 1, recoveryCompact)).signature.isNotEmpty())
    }

    // 2. Restart outage >24h: reseed expired head -> refresh refused -> recovery successor succeeds pre-teardown,
    //    but recovery at/after teardown MUST be refused!
    val restartFixture = FinalStatusBrokerFixture(catalogue, scratch.resolve("time-restart-recovery"), domain = "trusted-time")
    val rh = restartFixture.horizon
    val rKid = RunCertificatePlan.keyVersionId(id, restartFixture.fixture.timeKey.public.encoded)
    restartFixture.open().use { broker -> restartFixture.prepare(broker) }
    val afterRestartOutage = rh.runStart.plus(Duration.ofHours(24)).plusSeconds(600)
    restartFixture.open().use { broker ->
        broker.resumeRun()
        restartFixture.world.now.set(afterRestartOutage)
        // Re-seeding expired anchor0 on trusted-time domain succeeds for recovery state without authenticating time.
        check(broker.acceptTimeAnchor(restartFixture.manager.svid, restartFixture.fixture.anchor0))
        // Refresh proof still refuses UNAUTHENTICATED_TIME!
        r23Refuses(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) {
            broker.sign(restartFixture.svid, id, purpose, "trusted-time", r23JwsInput(
                r23Json("alg" to r23Text("ES256"), "kid" to r23Text(rKid),
                    "typ" to r23Text("application/vnd.bg-open-wallet.trusted-time-refresh-proof.v1+jws")),
                r23Json("profile_id" to r23Text(rh.profileId), "run_id" to r23Text(rh.runId),
                    "client_challenge" to r23Text(r23Encoder.encodeToString(ByteArray(32) { 5 })),
                    "server_time" to r23Text(afterRestartOutage.toString()),
                    "expires_at" to r23Text(afterRestartOutage.plusSeconds(60).toString()),
                    "anchor_sequence" to JsonInteger(0),
                    "anchor_digest" to r23Text(r23Digest(restartFixture.fixture.anchor0.toByteArray(Charsets.US_ASCII)))),
            ))
        }
        // At teardown, ordinary recovery MUST be refused with NON_CURRENT_KEY_STATUS.
        restartFixture.world.now.set(rh.expiresAt)
        r23Refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
            broker.sign(restartFixture.svid, id, purpose, "trusted-time",
                anchorInput(restartFixture.fixture, 1, rh.expiresAt, restartFixture.fixture.anchor0))
        }
        // Strictly before teardown, ordinary recovery succeeds over both direct call and mTLS RPC!
        restartFixture.world.now.set(afterRestartOutage)
        val recInput = anchorInput(restartFixture.fixture, 1, afterRestartOutage, restartFixture.fixture.anchor0)
        restartFixture.serve(broker) { client ->
            val sig = client.sign(restartFixture.svid, id, purpose, "trusted-time", recInput).signature
            check(sig.isNotEmpty())
        }
    }
}

/** Finding 5: SPIRE CA signing path enforces verified run horizon, authenticated time, and horizon.expiresAt deadline. */
internal fun testRound23SpireCaSigningHorizonGate(catalogue: KeyCatalogue) = r23WithScratch { scratch ->
    val f = temporalFixture()
    val h = f.binding.horizon
    val world = World(f, h.generatedAt.minusSeconds(1))
    val issuer = TypedKeyBroker("r23-spire-horizon", catalogue).provisionStaticCatalogue()
    val root = CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as X509Certificate
    val now = Instant.now()
    val manager = issuer.issueTlsIdentity(
        WorkloadSvidLeafProfile(listOf("spiffe://bg-open-wallet.test/ops-platform"), now.minusSeconds(60), now.plusSeconds(3_600)),
    ).svid
    val caKey = p256()
    val token = object : SoftHsmToken() {
        override fun requireAbsent(keyId: String) {}
        override fun provisionP256(keyId: String): ByteArray = caKey.public.encoded
        override fun loadExistingP256(keyId: String): ByteArray = caKey.public.encoded
        override fun requirePublicRetainedWithoutPrivate(keyId: String) {}
        override fun destroyPrivateRetainingPublic(keyId: String) {}
        override fun signP256Digest(keyId: String, digest: ByteArray): ByteArray =
            Signature.getInstance("NONEwithECDSA").run { initSign(caKey.private); update(digest); sign() }
        override fun close() {}
    }
    val digest = MessageDigest.getInstance("SHA-256").digest("spire-intermediate-tbs".toByteArray())
    Pkcs11KeyBroker(catalogue, "workload-identity", token, root, SecureRandom(),
        clock = Instant::now, lifecycleClock = world.now::get, runId = h.runId,
        monotonicNanos = world.mono, tokenStateRoot = scratch.resolve("spire-horizon"),
    ).use { broker ->
        broker.provisionStaticCatalogue()
        // Before bootstrap verification: refused UNVERIFIED_RUN_HORIZON.
        r23Refuses(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {
            broker.signCaDigestForVerifiedSpire(digest)
        }
        // Prepare and verify bootstrap without seeding trusted time: refused UNAUTHENTICATED_TIME.
        check(broker.prepareProspective(manager, h, f.binding.lockSha256))
        check(broker.bindBootstrapInputs(manager, BootstrapInputs(f.binding.signerVersionId, f.binding.signerSpki,
            f.binding.trustRootRowsSha256, f.binding.lockSha256, f.binding.sequenceZeroDigests)))
        val bootstrap = RunBootstrapJws.sign(f.payload, f.binding) { input ->
            Signature.getInstance("SHA256withECDSA").run { initSign(f.key.private); update(input); sign() }
        }
        check(broker.acceptBootstrap(manager, bootstrap))
        r23Refuses(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) {
            broker.signCaDigestForVerifiedSpire(digest)
        }
        // Seed initial anchor at runStart: CA signing succeeds within [runStart, expiresAt).
        world.now.set(h.runStart.plusNanos(250_000_000))
        check(broker.acceptTimeAnchor(manager, f.anchor0))
        check(broker.signCaDigestForVerifiedSpire(digest).isNotEmpty())
        // Approach teardown and advance to exact horizon.expiresAt: MUST refuse NON_CURRENT_KEY_STATUS!
        val nearEnd = h.expiresAt.minusSeconds(60)
        world.now.set(nearEnd.plusNanos(250_000_000))
        check(broker.acceptTimeAnchor(manager, timeAnchor(f, 1, nearEnd, exactExpiry(nearEnd), f.anchor0)))
        world.now.set(h.expiresAt.plusNanos(250_000_000))
        r23Refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
            broker.signCaDigestForVerifiedSpire(digest)
        }
    }
}

/** Findings 6 & 7: Trust successor valid_until >= teardown+31d, and RunBootstrapJws enforces full canonical catalogue + roots. */
internal fun testRound23TrustSuccessorValidityAndBootstrapCatalogue() {
    val fixture = temporalFixture()
    val horizon = fixture.binding.horizon
    val teardown = horizon.expiresAt
    val requiredEnd = finalHeadExpiry(teardown)

    // Finding 6: TrustProjectionJws rejects successor valid_until == teardown or < teardown + 31d.
    val currentKid = RunCertificatePlan.keyVersionId("trust-projection-signer", fixture.currentTrustKey.public.encoded)
    val nextKid = RunCertificatePlan.keyVersionId("trust-projection-signer", fixture.nextKey.public.encoded)
    val bootstrapJws = RunBootstrapJws.sign(fixture.payload, fixture.binding) { input ->
        Signature.getInstance("SHA256withECDSA").run { initSign(fixture.key.private); update(input); sign() }
    }
    val initial = initialProjection(fixture, bootstrapJws)
    val initialSigningInput = initial.substringBeforeLast('.').toByteArray(Charsets.US_ASCII)
    val initialInfo = TrustProjectionJws.validateInitialInput(
        initialSigningInput, fixture.binding, bootstrapJws,
        currentKid, fixture.currentTrustKey.public.encoded,
        nextKid, fixture.nextKey.public.encoded,
    )
    val priorHead = ProjectionChainHead(0L, r23Digest(initial.toByteArray(Charsets.US_ASCII)), horizon.runStart, initialInfo.decisionDigest)
    val boundary = horizon.runStart.plusSeconds(86_400)
    fun editedInitialWithNextEnd(validUntil: Instant): ByteArray {
        val parts = initial.split('.')
        val env = canonicalJwsSegment(parts[1])
        val content = env.members.getValue("payload").objectValue()
        val row = content.members.getValue("key_history").arrayValue().values.map(JsonValue::objectValue)
            .single { it.members["key_version_id"] == r23Text(nextKid) }
        row.members["valid_until"] = r23Text(validUntil.toString())
        env.members["payload_digest"] = r23Text(r23Digest(CanonicalJson.bytes(content)))
        return "${parts[0]}.${r23Encoder.encodeToString(CanonicalJson.bytes(env))}".toByteArray(Charsets.US_ASCII)
    }
    // valid_until == teardown -> rejected
    check(runCatching {
        TrustProjectionJws.validateInitialInput(
            editedInitialWithNextEnd(teardown), fixture.binding, bootstrapJws,
            currentKid, fixture.currentTrustKey.public.encoded,
            nextKid, fixture.nextKey.public.encoded,
        )
    }.isFailure)
    // valid_until == teardown + 31d - 1s -> rejected
    check(runCatching {
        TrustProjectionJws.validateInitialInput(
            editedInitialWithNextEnd(requiredEnd.minusSeconds(1)), fixture.binding, bootstrapJws,
            currentKid, fixture.currentTrustKey.public.encoded,
            nextKid, fixture.nextKey.public.encoded,
        )
    }.isFailure)
    // valid_until == teardown + 31d -> accepted (initial + cutover successor)
    TrustProjectionJws.validateInitialInput(
        editedInitialWithNextEnd(requiredEnd), fixture.binding, bootstrapJws,
        currentKid, fixture.currentTrustKey.public.encoded,
        nextKid, fixture.nextKey.public.encoded,
    )
    val cutoverInput = trustProjectionSuccessor(initial, nextKid, boundary, final = false)
    check(TrustProjectionJws.requireSuccessorInput(
        cutoverInput, nextKid, horizon, bootstrapJws, priorHead, final = false,
        successorVersion = nextKid, predecessorVersion = currentKid, prepublishedNext = initialInfo.nextFingerprint,
    ) != null)

    // Finding 7: RunBootstrapJws rejects incomplete key_history, missing CA root, mismatched root vs key_history,
    // and mismatched public_jwk vs spki_sha256.
    fun signRaw(payload: ByteArray, binding: BootstrapBinding = fixture.binding): String =
        rawBootstrap(fixture, payload, binding)

    fun mutatePayload(edit: (JsonObject) -> Unit): Pair<ByteArray, BootstrapBinding> {
        val body = StrictJson.parse(fixture.payload).objectValue().also(edit)
        val roots = body.members.getValue("trust_roots").arrayValue()
        val binding = fixture.binding.copy(trustRootRowsSha256 = r23Digest(CanonicalJson.bytes(roots)))
        return CanonicalJson.bytes(body) to binding
    }

    // 7a. Missing one canonical signer key_history row -> rejected.
    val (missingKeyPayload, missingKeyBinding) = mutatePayload { body ->
        val history = body.members.getValue("key_history").arrayValue().values
        check(history.removeIf { it.objectValue().members["logical_key_id"] == r23Text("pid-status-signer") })
    }
    check(runCatching { RunBootstrapJws.verify(signRaw(missingKeyPayload, missingKeyBinding), missingKeyBinding) }.isFailure)

    // 7b. Missing a CA root row in key_history -> rejected.
    val (missingCaPayload, missingCaBinding) = mutatePayload { body ->
        val history = body.members.getValue("key_history").arrayValue().values
        check(history.removeIf { it.objectValue().members["logical_key_id"] == r23Text("wp-wua-root-ca") })
    }
    check(runCatching { RunBootstrapJws.verify(signRaw(missingCaPayload, missingCaBinding), missingCaBinding) }.isFailure)

    // 7c. Mismatched trust_roots vs key_history -> rejected.
    val (mismatchRootPayload, mismatchRootBinding) = mutatePayload { body ->
        val rootRow = body.members.getValue("trust_roots").arrayValue().values.first().objectValue()
        rootRow.members["root_der_sha256"] = r23Text("f".repeat(64))
    }
    check(runCatching { RunBootstrapJws.verify(signRaw(mismatchRootPayload, mismatchRootBinding), mismatchRootBinding) }.isFailure)

    // 7d. Mismatched public_jwk vs spki_sha256 -> rejected.
    val (badJwkPayload, badJwkBinding) = mutatePayload { body ->
        val row = body.members.getValue("key_history").arrayValue().values
            .map(JsonValue::objectValue).single { it.members["logical_key_id"] == r23Text("pid-status-signer") }
        val otherSpki = p256().public.encoded
        row.members["public_jwk"] = r23Json(
            "kty" to r23Text("EC"), "crv" to r23Text("P-256"),
            "x" to r23Text(r23Encoder.encodeToString(otherSpki.copyOfRange(27, 59))),
            "y" to r23Text(r23Encoder.encodeToString(otherSpki.copyOfRange(59, 91))),
        )
    }
    check(runCatching { RunBootstrapJws.verify(signRaw(badJwkPayload, badJwkBinding), badJwkBinding) }.isFailure)
}

/** Finding 9: broker restart preserves unexpired PER_RECORD_AEAD_AES256 keys for unwrap, revocation, erasure, and expiry. */
internal fun testRound23PerRecordAeadRestartPersistence(catalogue: KeyCatalogue) = r23WithScratch { scratch ->
    val issuer = TypedKeyBroker("r23-record-restart", catalogue).provisionStaticCatalogue()
    val root = CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as X509Certificate
    val now = Instant.now()
    val svid = issuer.issueTlsIdentity(
        WorkloadSvidLeafProfile(listOf("spiffe://bg-open-wallet.test/ops-evidence"), now.minusSeconds(60), now.plusSeconds(3_600)),
    ).svid
    val approver = TestOperatorApprover()
    val secrets = ConcurrentHashMap<String, SecretKey>()
    val clock = AtomicReference(Instant.parse("2030-06-01T00:00:00Z"))
    val domain = "evidence"

    fun token() = object : SoftHsmToken() {
        override fun requireAbsent(keyId: String) {
            if (secrets.containsKey(keyId)) throw SecurityException("key already present: $keyId")
        }
        override fun provisionSecret(keyId: String, hmac: Boolean) {
            requireAbsent(keyId)
            val gen = KeyGenerator.getInstance("AES").apply { init(256) }
            secrets[keyId] = gen.generateKey()
        }
        override fun loadExistingSecret(keyId: String, hmac: Boolean) {
            if (!secrets.containsKey(keyId)) throw SecurityException("missing secret: $keyId")
        }
        override fun encrypt(keyId: String, iv: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
            val key = secrets[keyId] ?: throw SecurityException("missing secret: $keyId")
            return Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
                updateAAD(aad)
                doFinal(plaintext)
            }
        }
        override fun decrypt(keyId: String, iv: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray {
            val key = secrets[keyId] ?: throw SecurityException("missing secret: $keyId")
            return Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                updateAAD(aad)
                doFinal(ciphertext)
            }
        }
        override fun destroyIfPresent(keyId: String): Boolean = secrets.remove(keyId) != null
        override fun close() {}
    }

    fun openBroker() = Pkcs11KeyBroker(
        catalogue, domain, token(), root, SecureRandom(),
        clock = Instant::now, lifecycleClock = clock::get,
        runId = null, tokenStateRoot = scratch,
        operatorApprovalKeys = approver.publicKeys, operatorApprovalRoles = approver.roles,
    )

    val keyActive = "syn-evidence-object-" + "a".repeat(64)
    val keyRevoke = "syn-evidence-object-" + "b".repeat(64)
    val keyErase = "syn-evidence-object-" + "c".repeat(64)
    val purpose = "SYNTHETIC_EVIDENCE_OBJECT_ENCRYPTION_AND_CRYPTO_ERASURE"
    val aad = "aad-evidence-r23".toByteArray()
    val plaintext = ByteArray(32) { (it + 1).toByte() }
    val plaintextSha = r23Digest(plaintext)
    val wrappedActive: OpaqueWrappedObject
    val wrappedRevoke: OpaqueWrappedObject
    val activeVersion: String

    openBroker().use { broker ->
        wrappedActive = broker.wrap(svid, keyActive, purpose, domain, aad, ByteArrayInputStream(plaintext), plaintextSha, 1024L)
        wrappedRevoke = broker.wrap(svid, keyRevoke, purpose, domain, aad, ByteArrayInputStream(plaintext), plaintextSha, 1024L)
        broker.wrap(svid, keyErase, purpose, domain, aad, ByteArrayInputStream(plaintext), plaintextSha, 1024L)
        activeVersion = wrappedActive.keyVersionId
        check(broker.unwrap(svid, wrappedActive, purpose, domain, aad, 1024L).contentEquals(plaintext))
        // Revoke keyRevoke and destroy keyErase before restart.
        check(broker.revoke(svid, keyRevoke, domain, setOf(
            approver.sign("maker", "MAKER", "REVOKE", domain, keyRevoke, "", wrappedRevoke.keyVersionId),
            approver.sign("checker", "CHECKER", "REVOKE", domain, keyRevoke, "", wrappedRevoke.keyVersionId),
        )))
        check(broker.destroyForCryptoErasure(svid, keyErase, purpose, domain))
        check(!secrets.containsKey(keyErase))
    }

    // Restart 10 days later (still within 180-day lifetime): keyActive MUST still unwrap!
    clock.set(clock.get().plus(Duration.ofDays(10)))
    openBroker().use { restarted ->
        check(restarted.status(keyActive) == KeyStatus.CURRENT)
        check(restarted.unwrap(svid, wrappedActive, purpose, domain, aad, 1024L).contentEquals(plaintext))
        // Revoked key remains REVOKED and refuses unwrap across restart!
        check(restarted.status(keyRevoke) == KeyStatus.REVOKED)
        r23Refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
            restarted.unwrap(svid, wrappedRevoke, purpose, domain, aad, 1024L)
        }
        // Destroyed key remains DESTROYED across restart!
        check(restarted.status(keyErase) == KeyStatus.DESTROYED)
        // Re-wrapping under any of them is refused with KEY_REUSE.
        r23Refuses(KeyBrokerRefusalReason.KEY_REUSE) {
            restarted.wrap(svid, keyActive, purpose, domain, aad, ByteArrayInputStream(plaintext), plaintextSha, 1024L)
        }
        r23Refuses(KeyBrokerRefusalReason.KEY_REUSE) {
            restarted.wrap(svid, keyRevoke, purpose, domain, aad, ByteArrayInputStream(plaintext), plaintextSha, 1024L)
        }
        r23Refuses(KeyBrokerRefusalReason.KEY_REUSE) {
            restarted.wrap(svid, keyErase, purpose, domain, aad, ByteArrayInputStream(plaintext), plaintextSha, 1024L)
        }
    }

    // Restart after 180-day expiry: keyActive and keyRevoke MUST be automatically destroyed!
    clock.set(Instant.parse("2030-06-01T00:00:00Z").plus(Duration.ofDays(180)).plusSeconds(1))
    openBroker().use { expired ->
        check(expired.status(keyActive) == KeyStatus.DESTROYED)
        check(expired.status(keyRevoke) == KeyStatus.DESTROYED)
        check(!secrets.containsKey(keyActive) && !secrets.containsKey(keyRevoke))
        r23Refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
            expired.unwrap(svid, wrappedActive, purpose, domain, aad, 1024L)
        }
    }
    check(activeVersion.startsWith("$keyActive."))
}

/** Finding 11: clock is re-checked immediately before irreversible token signing/destruction/cutover. */
internal fun testRound23ClockChecksBeforeIrreversibleWork(catalogue: KeyCatalogue) = r23WithScratch { scratch ->
    val issuer = TypedKeyBroker("r23-clock-order", catalogue).provisionStaticCatalogue()
    val root = CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as X509Certificate
    val now = Instant.now()
    val manager = issuer.issueTlsIdentity(
        WorkloadSvidLeafProfile(listOf("spiffe://bg-open-wallet.test/ops-platform"), now.minusSeconds(60), now.plusSeconds(3_600)),
    ).svid

    // 11a. signBootstrap: clock slips past generated_at right before token.signP256 -> 0 token sign calls!
    run {
        val f = temporalFixture()
        val h = f.binding.horizon
        val world = World(f, h.generatedAt.minusSeconds(5))
        val signCalls = AtomicInteger()
        val clockReads = AtomicInteger()
        val token = object : SoftHsmToken() {
            override fun requireAbsent(keyId: String) {}
            override fun provisionP256(keyId: String): ByteArray = f.key.public.encoded
            override fun loadExistingP256(keyId: String): ByteArray = f.key.public.encoded
            override fun requirePublicRetainedWithoutPrivate(keyId: String) {}
            override fun destroyPrivateRetainingPublic(keyId: String) {}
            override fun signP256(keyId: String, payload: ByteArray): ByteArray {
                signCalls.incrementAndGet()
                return Signature.getInstance("SHA256withECDSA").run { initSign(f.key.private); update(payload); sign() }
            }
            override fun close() {}
        }
        Pkcs11KeyBroker(catalogue, "trust-bootstrap", token, root, SecureRandom(), Instant::now,
            lifecycleClock = {
                val read = clockReads.incrementAndGet()
                val current = world.now.get()
                // On the second clock read during signBootstrap (inside the sign lambda right before token.signP256),
                // slip 1 second past generated_at!
                if (current == h.generatedAt && read >= 2) h.generatedAt.plusSeconds(1) else current
            },
            runId = h.runId, monotonicNanos = world.mono, tokenStateRoot = scratch.resolve("boot-slip"),
        ).use { broker ->
            check(broker.prepareProspective(manager, h, f.binding.lockSha256))
            check(broker.bindBootstrapInputs(manager, BootstrapInputs(f.binding.signerVersionId, f.binding.signerSpki,
                f.binding.trustRootRowsSha256, f.binding.lockSha256, f.binding.sequenceZeroDigests)))
            clockReads.set(0)
            world.now.set(h.generatedAt)
            r23Refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { broker.signBootstrap(manager, f.payload) }
            check(signCalls.get() == 0) { "token.signP256 was called after clock slipped past generated_at" }
        }
    }

    // 11b. retireBootstrap: called at generated_at or >= run_start -> refused BEFORE destroying private key!
    for (badTime in listOf("at-generated-at", "at-run-start")) {
        val f = temporalFixture()
        val h = f.binding.horizon
        val world = World(f, h.generatedAt.minusSeconds(5))
        val destroyed = mutableSetOf<String>()
        val token = object : SoftHsmToken() {
            override fun requireAbsent(keyId: String) {}
            override fun provisionP256(keyId: String): ByteArray = f.key.public.encoded
            override fun loadExistingP256(keyId: String): ByteArray = f.key.public.encoded
            override fun requirePublicRetainedWithoutPrivate(keyId: String) {}
            override fun destroyPrivateRetainingPublic(keyId: String) { destroyed += keyId }
            override fun signP256(keyId: String, payload: ByteArray): ByteArray =
                Signature.getInstance("SHA256withECDSA").run { initSign(f.key.private); update(payload); sign() }
            override fun close() {}
        }
        Pkcs11KeyBroker(catalogue, "trust-bootstrap", token, root, SecureRandom(), Instant::now,
            lifecycleClock = world.now::get, runId = h.runId, monotonicNanos = world.mono,
            tokenStateRoot = scratch.resolve("retire-$badTime"),
        ).use { broker ->
            check(broker.prepareProspective(manager, h, f.binding.lockSha256))
            check(broker.bindBootstrapInputs(manager, BootstrapInputs(f.binding.signerVersionId, f.binding.signerSpki,
                f.binding.trustRootRowsSha256, f.binding.lockSha256, f.binding.sequenceZeroDigests)))
            world.now.set(h.generatedAt)
            val compact = broker.signBootstrap(manager, f.payload)
            world.now.set(if (badTime == "at-generated-at") h.generatedAt else h.runStart)
            r23Refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { broker.retireBootstrap(manager, compact) }
            check("synthetic-run-bootstrap-signer" !in destroyed) { "bootstrap key destroyed outside retirement window" }
            check(broker.status("synthetic-run-bootstrap-signer") == KeyStatus.CURRENT)
        }
    }

    // 11c. cutoverTrust: clock past cutover second -> refused BEFORE destroying old key!
    run {
        val trustFix = FinalStatusBrokerFixture(catalogue, scratch.resolve("cutover-slip"), domain = "trust")
        val h = trustFix.horizon
        val boundary = h.runStart.plusSeconds(86_400)
        trustFix.open().use { broker ->
            val bootstrap = trustFix.prepare(broker, seedTime = false)
            val kid = broker.stageTrustNext(trustFix.manager.svid).keyVersionId
            trustFix.acceptInitialAnchor(broker)
            check(broker.recordInitialProjection(trustFix.manager.svid, initialProjection(trustFix.fixture, bootstrap)))
            trustFix.world.now.set(boundary)
            val anchorAtCutover = timeAnchor(trustFix.fixture, 1, boundary, exactExpiry(boundary), trustFix.fixture.anchor0)
            check(broker.acceptTimeAnchor(trustFix.manager.svid, anchorAtCutover))
            // Advance clock 1s past boundary before calling cutoverTrust -> refused BEFORE destroying old key!
            trustFix.world.now.set(boundary.plusSeconds(1))
            r23Refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { broker.cutoverTrust(trustFix.manager.svid, kid) }
            check("trust-projection-signer" !in trustFix.destroyed) { "old trust key destroyed past cutover second" }
        }
    }
}

/** Findings 12 & 13: CUTOVER missed teardown still reaps successor at teardown+31d, and temporal state enforces byte cap. */
internal fun testRound23CutoverMissedTeardownReaperAndStateSizeBound(catalogue: KeyCatalogue) = r23WithScratch { scratch ->
    // Finding 12: trust broker reaches CUTOVER and misses teardown (never calls finalSign).
    for (reboot in listOf(false, true)) {
        val fix = FinalStatusBrokerFixture(catalogue, scratch.resolve("cutover-missed-$reboot"), domain = "trust")
        val id = "trust-projection-signer"
        val objectId = "$id#next"
        val teardown = fix.horizon.expiresAt
        val expiry = finalHeadExpiry(teardown)
        fix.open().use { broker ->
            val bootstrap = fix.prepare(broker, seedTime = false)
            val kid = broker.stageTrustNext(fix.manager.svid).keyVersionId
            fix.acceptInitialAnchor(broker)
            check(broker.recordInitialProjection(fix.manager.svid, initialProjection(fix.fixture, bootstrap)))
            val boundary = fix.horizon.runStart.plusSeconds(86_400)
            fix.world.now.set(boundary)
            check(broker.acceptTimeAnchor(fix.manager.svid,
                timeAnchor(fix.fixture, 1, boundary, exactExpiry(boundary), fix.fixture.anchor0)))
            check(broker.cutoverTrust(fix.manager.svid, kid))
            // Intentionally NEVER call finalSign (missed teardown — broker remains in CUTOVER).
            fix.world.now.set(expiry.minusSeconds(1))
            Thread.sleep(150)
            check(broker.status(id) == KeyStatus.CURRENT && objectId !in fix.destroyed)
            if (!reboot) {
                fix.world.now.set(expiry)
                r23WaitForDestroyed(broker, id)
                check(objectId in fix.destroyed)
            }
        }
        if (reboot) {
            fix.bootId = "00000000-0000-0000-0000-000000000002"
            fix.world.now.set(expiry.plusSeconds(1))
            fix.open().use { rebooted ->
                rebooted.resumeRun()
                r23WaitForDestroyed(rebooted, id)
                check(objectId in fix.destroyed)
            }
        }
        fix.open().use { after ->
            after.resumeRun()
            check(after.status(id) == KeyStatus.DESTROYED)
        }
    }

    // Finding 13: TemporalRunState enforces maxStateBytes BEFORE persisting and reserves headroom for lifecycle state.
    val f = temporalFixture()
    val h = f.binding.horizon
    val world = World(f, h.generatedAt)
    val stateDir = scratch.resolve("size-bound")
    val initialState = TemporalRunState(stateDir, h.runId, "wia-status", world.now::get, monotonicNanos = world.mono)
    initialState.prepareProspective(h, f.binding.lockSha256)
    initialState.bindBootstrapInputs(f.binding)
    initialState.acceptSignedBootstrap(RunBootstrapJws.sign(f.payload, f.binding) { input ->
        Signature.getInstance("SHA256withECDSA").run { initSign(f.key.private); update(input); sign() }
    })
    world.now.set(h.runStart)
    initialState.acceptTimeAnchor(f.anchor0)
    val baseBytes = Files.size(stateDir.resolve("run-state.json")).toInt()
    val cap = baseBytes + 40_000
    val state = TemporalRunState(stateDir, h.runId, "wia-status", world.now::get,
        monotonicNanos = world.mono, maxStateBytes = cap)
    val at1 = h.runStart.plusSeconds(10)
    world.now.set(at1)
    val anchor1 = timeAnchor(f, 1, at1, exactExpiry(at1), f.anchor0)
    state.acceptTimeAnchor(anchor1)
    val currentVersion = RunCertificatePlan.keyVersionId("trust-projection-signer", f.currentTrustKey.public.encoded)
    var added = 0
    var refused = false
    for (i in 1..600) {
        val digestHex = r23Digest("ref-$i".toByteArray())
        val result = runCatching { state.retainReference(currentVersion, digestHex, h.expiresAt.plus(Duration.ofDays(31)), false) }
        if (result.isSuccess) {
            added++
        } else {
            val ex = result.exceptionOrNull() as? KeyBrokerRefusalException
                ?: throw AssertionError("unexpected exception: ${result.exceptionOrNull()}")
            check(ex.reason == KeyBrokerRefusalReason.INVALID_REFERENCE) {
                "expected INVALID_REFERENCE at state cap, got ${ex.reason}"
            }
            refused = true
            break
        }
    }
    check(added > 0 && refused) { "expected some references retained ($added) and then refusal ($refused)" }
    val persistedSize = Files.size(stateDir.resolve("run-state.json"))
    check(persistedSize <= cap.toLong()) { "persisted state $persistedSize exceeded cap $cap" }
    // Subsequent lifecycle transition (acceptTimeAnchor) MUST still succeed within reserved headroom!
    val nextAt = h.runStart.plusSeconds(300)
    world.now.set(nextAt)
    state.acceptTimeAnchor(timeAnchor(f, 2, nextAt, exactExpiry(nextAt), anchor1))
    check(Files.size(stateDir.resolve("run-state.json")) <= cap.toLong())
    // Reloading the persisted file MUST succeed cleanly!
    val reloaded = TemporalRunState(stateDir, h.runId, "wia-status", world.now::get,
        monotonicNanos = world.mono, maxStateBytes = cap)
    check(reloaded.phase() == TemporalPhase.VERIFIED)
}
