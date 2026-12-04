package bg.openwallet.infra.keys

import java.io.ByteArrayInputStream
import java.io.InputStream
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
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private val r24Encoder = Base64.getUrlEncoder().withoutPadding()
private fun r24Digest(bytes: ByteArray): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
private fun r24Text(value: String) = JsonString(value)

private fun r24WithScratch(body: (Path) -> Unit) {
    val root = Files.createTempDirectory("bgow-round24-ops-keys-")
    try { body(root) } finally {
        Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

private fun r24Refuses(expected: KeyBrokerRefusalReason, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    val refusal = failure as? KeyBrokerRefusalException
        ?: throw AssertionError("expected refusal $expected but got ${failure ?: "success"}")
    check(refusal.reason == expected) { "expected refusal $expected but got ${refusal.reason}" }
}

/**
 * Findings 8, 9, 13 & 14 (ops-keys side):
 * - RunBootstrapJws enforces exact canonical trust_roots (root_artifact_id, root_logical_key_id, purposes).
 * - RunBootstrapJws enforces exact canonical key_history (exact catalogue for overlay, activation_sequence == 1,
 *   signing_not_before == valid_from, signing_not_after == valid_until, canonical artifact_ids).
 * - TrustProjectionJws enforces exact successor valid_from == run_start and valid_until == teardown + 31d.
 */
internal fun testRound24BootstrapRootsCatalogueAndSuccessorHorizon() {
    val fixture = temporalFixture()
    val horizon = fixture.binding.horizon
    val teardown = horizon.expiresAt
    val requiredEnd = finalHeadExpiry(teardown)

    fun mutateAndVerify(edit: (JsonObject) -> Unit): Result<ByteArray> = runCatching {
        val body = StrictJson.parse(fixture.payload).objectValue().also(edit)
        val roots = body.members.getValue("trust_roots").arrayValue()
        val binding = fixture.binding.copy(trustRootRowsSha256 = r24Digest(CanonicalJson.bytes(roots)))
        val payload = CanonicalJson.bytes(body)
        val compact = rawBootstrap(fixture, payload, binding)
        RunBootstrapJws.verify(compact, binding)
    }

    // Baseline fixture passes.
    check(mutateAndVerify {}.isSuccess) { "canonical fixture must verify" }

    // Finding 8a: wrong root_artifact_id -> rejected!
    check(mutateAndVerify { body ->
        val root = body.members.getValue("trust_roots").arrayValue().values.first().objectValue()
        root.members["root_artifact_id"] = r24Text("ROOT_WRONG_ARTIFACT")
    }.isFailure) { "wrong root_artifact_id must be rejected" }

    // Finding 8b: swapped / wrong purpose on a trust root -> rejected!
    check(mutateAndVerify { body ->
        val root = body.members.getValue("trust_roots").arrayValue().values
            .map(JsonValue::objectValue).single { it.text("trust_domain_id") == "PID_MDOC" }
        root.members["purposes"] = JsonArray(mutableListOf(r24Text("VERIFY_PID_SD_JWT_VC")))
    }.isFailure) { "swapped trust root purpose must be rejected" }

    // Finding 8c: missing one purpose from multi-purpose domain (RP_ACCESS) -> rejected!
    check(mutateAndVerify { body ->
        val root = body.members.getValue("trust_roots").arrayValue().values
            .map(JsonValue::objectValue).single { it.text("trust_domain_id") == "RP_ACCESS" }
        root.members["purposes"] = JsonArray(mutableListOf(r24Text("VERIFY_REMOTE_JAR_ACCESS_CERTIFICATE")))
    }.isFailure) { "incomplete trust root purposes must be rejected" }

    // Finding 8d: extra purpose -> rejected!
    check(mutateAndVerify { body ->
        val root = body.members.getValue("trust_roots").arrayValue().values
            .map(JsonValue::objectValue).single { it.text("trust_domain_id") == "SPIFFE_WORKLOAD" }
        root.members["purposes"] = JsonArray(mutableListOf(
            r24Text("VERIFY_EXTRA"), r24Text("VERIFY_SPIFFE_X509_SVID"),
        ))
    }.isFailure) { "extra trust root purpose must be rejected" }

    // Finding 9a: activation_sequence != 1 -> rejected!
    check(mutateAndVerify { body ->
        val row = body.members.getValue("key_history").arrayValue().values
            .map(JsonValue::objectValue).single { it.text("logical_key_id") == "release-manifest-signer" }
        row.members["activation_sequence"] = JsonInteger(2)
    }.isFailure) { "activation_sequence != 1 must be rejected" }

    // Finding 9b: signing_not_after < valid_until -> rejected!
    check(mutateAndVerify { body ->
        val row = body.members.getValue("key_history").arrayValue().values
            .map(JsonValue::objectValue).single { it.text("logical_key_id") == "trust-projection-signer" }
        row.members["signing_not_after"] = r24Text(teardown.toString())
    }.isFailure) { "shortened signing_not_after must be rejected" }

    // Finding 13: synthetic DEMO_... artifact ID -> rejected!
    check(mutateAndVerify { body ->
        val row = body.members.getValue("key_history").arrayValue().values
            .map(JsonValue::objectValue).single { it.text("logical_key_id") == "release-manifest-signer" }
        row.members["artifact_ids"] = JsonArray(mutableListOf(r24Text("DEMO_RELEASE_MANIFEST_SIGNER")))
    }.isFailure) { "synthetic DEMO_ artifact ID must be rejected" }

    // Finding 14: TrustProjectionJws enforces exact valid_from == run_start and valid_until == teardown + 31d.
    val currentKid = RunCertificatePlan.keyVersionId("trust-projection-signer", fixture.currentTrustKey.public.encoded)
    val nextKid = RunCertificatePlan.keyVersionId("trust-projection-signer", fixture.nextKey.public.encoded)
    val bootstrapJws = RunBootstrapJws.sign(fixture.payload, fixture.binding) { input ->
        Signature.getInstance("SHA256withECDSA").run { initSign(fixture.key.private); update(input); sign() }
    }
    val initial = initialProjection(fixture, bootstrapJws)

    fun editedInitialWithNextWindow(validFrom: Instant, validUntil: Instant): ByteArray {
        val parts = initial.split('.')
        val env = canonicalJwsSegment(parts[1])
        val content = env.members.getValue("payload").objectValue()
        val row = content.members.getValue("key_history").arrayValue().values.map(JsonValue::objectValue)
            .single { it.members["key_version_id"] == r24Text(nextKid) }
        row.members["valid_from"] = r24Text(validFrom.toString())
        row.members["valid_until"] = r24Text(validUntil.toString())
        env.members["payload_digest"] = r24Text(r24Digest(CanonicalJson.bytes(content)))
        return "${parts[0]}.${r24Encoder.encodeToString(CanonicalJson.bytes(env))}".toByteArray(Charsets.US_ASCII)
    }

    // valid_from < run_start -> rejected!
    check(runCatching {
        TrustProjectionJws.validateInitialInput(
            editedInitialWithNextWindow(horizon.runStart.minusSeconds(1), requiredEnd),
            fixture.binding, bootstrapJws, currentKid, fixture.currentTrustKey.public.encoded,
            nextKid, fixture.nextKey.public.encoded,
        )
    }.isFailure) { "successor valid_from < run_start must be rejected" }

    // valid_from > run_start -> rejected!
    check(runCatching {
        TrustProjectionJws.validateInitialInput(
            editedInitialWithNextWindow(horizon.runStart.plusSeconds(1), requiredEnd),
            fixture.binding, bootstrapJws, currentKid, fixture.currentTrustKey.public.encoded,
            nextKid, fixture.nextKey.public.encoded,
        )
    }.isFailure) { "successor valid_from > run_start must be rejected" }

    // valid_until > teardown + 31d -> rejected!
    check(runCatching {
        TrustProjectionJws.validateInitialInput(
            editedInitialWithNextWindow(horizon.runStart, requiredEnd.plusSeconds(1)),
            fixture.binding, bootstrapJws, currentKid, fixture.currentTrustKey.public.encoded,
            nextKid, fixture.nextKey.public.encoded,
        )
    }.isFailure) { "successor valid_until > teardown + 31d must be rejected" }

    // Exact valid_from == run_start and valid_until == teardown + 31d -> accepted!
    TrustProjectionJws.validateInitialInput(
        editedInitialWithNextWindow(horizon.runStart, requiredEnd),
        fixture.binding, bootstrapJws, currentKid, fixture.currentTrustKey.public.encoded,
        nextKid, fixture.nextKey.public.encoded,
    )
}

/**
 * Finding 12: Both per-record wrap and envelope wrap re-check the run horizon immediately before
 * irreversible token key creation / token encryption when the clock crosses teardown while reading
 * the plaintext stream.
 */
internal fun testRound24WrapReChecksHorizonBeforeTokenEncryption(catalogue: KeyCatalogue) = r24WithScratch { scratch ->
    val f = temporalFixture()
    val h = f.binding.horizon
    val world = World(f, h.generatedAt.minusSeconds(1))
    val issuer = TypedKeyBroker("r24-wrap-horizon", catalogue).provisionStaticCatalogue()
    val root = CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as X509Certificate
    val now = Instant.now()
    val manager = issuer.issueTlsIdentity(
        WorkloadSvidLeafProfile(listOf("spiffe://bg-open-wallet.test/ops-platform"), now.minusSeconds(60), now.plusSeconds(3_600)),
    ).svid
    val evidenceSvid = issuer.issueTlsIdentity(
        WorkloadSvidLeafProfile(listOf("spiffe://bg-open-wallet.test/ops-evidence"), now.minusSeconds(60), now.plusSeconds(3_600)),
    ).svid
    val wpSvid = issuer.issueTlsIdentity(
        WorkloadSvidLeafProfile(listOf("spiffe://bg-open-wallet.test/svc-wp"), now.minusSeconds(60), now.plusSeconds(3_600)),
    ).svid

    val bootstrapJws = RunBootstrapJws.sign(f.payload, f.binding) { input ->
        Signature.getInstance("SHA256withECDSA").run { initSign(f.key.private); update(input); sign() }
    }
    val nearTeardown = h.expiresAt.minusSeconds(1)
    val nearAnchor = timeAnchor(f, 1, nearTeardown, exactExpiry(nearTeardown), f.anchor0)

    fun makeAesToken(encryptCalls: AtomicInteger, provisionCalls: AtomicInteger): SoftHsmToken {
        val secrets = ConcurrentHashMap<String, SecretKey>()
        val asymKeys = ConcurrentHashMap<String, ByteArray>()
        return object : SoftHsmToken() {
            override fun requireAbsent(keyId: String) {
                if (secrets.containsKey(keyId) || asymKeys.containsKey(keyId)) throw IllegalStateException("present: $keyId")
            }
            override fun provisionP256(keyId: String): ByteArray {
                requireAbsent(keyId)
                return f.key.public.encoded.also { asymKeys[keyId] = it }
            }
            override fun loadExistingP256(keyId: String): ByteArray =
                asymKeys[keyId] ?: throw SecurityException("absent: $keyId")
            override fun provisionSecret(keyId: String, hmac: Boolean) {
                requireAbsent(keyId)
                if (!hmac) provisionCalls.incrementAndGet()
                secrets[keyId] = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            }
            override fun loadExistingSecret(keyId: String, hmac: Boolean) {
                if (!secrets.containsKey(keyId)) throw SecurityException("absent: $keyId")
            }
            override fun encrypt(keyId: String, iv: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
                encryptCalls.incrementAndGet()
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, secrets.getValue(keyId), GCMParameterSpec(128, iv))
                cipher.updateAAD(aad)
                return cipher.doFinal(plaintext)
            }
            override fun decrypt(keyId: String, iv: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, secrets.getValue(keyId), GCMParameterSpec(128, iv))
                cipher.updateAAD(aad)
                return cipher.doFinal(ciphertext)
            }
            override fun destroyIfPresent(keyId: String): Boolean =
                (secrets.remove(keyId) != null) || (asymKeys.remove(keyId) != null)
            override fun close() {}
        }
    }

    fun activateBroker(broker: Pkcs11KeyBroker) {
        world.now.set(h.generatedAt.minusSeconds(1))
        check(broker.prepareProspective(manager, h, f.binding.lockSha256))
        check(broker.bindBootstrapInputs(manager, BootstrapInputs(
            f.binding.signerVersionId, f.binding.signerSpki,
            f.binding.trustRootRowsSha256, f.binding.lockSha256, f.binding.sequenceZeroDigests,
        )))
        check(broker.acceptBootstrap(manager, bootstrapJws))
        world.now.set(h.runStart)
        check(broker.acceptTimeAnchor(manager, f.anchor0))
        world.now.set(nearTeardown)
        check(broker.acceptTimeAnchor(manager, nearAnchor))
    }

    val payload = "sensitive-record-crossing-teardown".toByteArray()
    val payloadSha = r24Digest(payload)
    fun advancingStream(onRead: () -> Unit): InputStream = object : InputStream() {
        private val inner = ByteArrayInputStream(payload)
        private var advanced = false
        override fun read(): Int {
            if (!advanced) { advanced = true; onRead() }
            return inner.read()
        }
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (!advanced) { advanced = true; onRead() }
            return inner.read(b, off, len)
        }
    }

    // 1. Per-record wrap: clock crosses horizon.expiresAt while reading plaintext stream.
    val recordEncrypts = AtomicInteger(0)
    val recordProvisions = AtomicInteger(0)
    Pkcs11KeyBroker(
        catalogue, "evidence", makeAesToken(recordEncrypts, recordProvisions), root, SecureRandom(),
        clock = Instant::now, lifecycleClock = world.now::get, runId = h.runId,
        monotonicNanos = world.mono, tokenStateRoot = scratch.resolve("per-record-wrap"),
    ).use { broker ->
        activateBroker(broker)
        recordProvisions.set(0)
        recordEncrypts.set(0)
        r24Refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
            broker.wrap(
                evidenceSvid, "syn-evidence-object-crossing-1",
                "SYNTHETIC_EVIDENCE_OBJECT_ENCRYPTION_AND_CRYPTO_ERASURE", "evidence",
                "aad".toByteArray(), advancingStream { world.now.set(h.expiresAt) }, payloadSha, 1024L,
            )
        }
        check(recordProvisions.get() == 0 && recordEncrypts.get() == 0) {
            "per-record wrap must not provision or encrypt after crossing teardown: prov=${recordProvisions.get()} enc=${recordEncrypts.get()}"
        }
    }

    // 2. Envelope wrap: clock crosses horizon.expiresAt while reading plaintext stream.
    val envEncrypts = AtomicInteger(0)
    val envProvisions = AtomicInteger(0)
    Pkcs11KeyBroker(
        catalogue, "wallet-data", makeAesToken(envEncrypts, envProvisions), root, SecureRandom(),
        clock = Instant::now, lifecycleClock = world.now::get, runId = h.runId,
        monotonicNanos = world.mono, tokenStateRoot = scratch.resolve("envelope-wrap"),
    ).use { broker ->
        activateBroker(broker)
        envProvisions.set(0)
        envEncrypts.set(0)
        r24Refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
            broker.wrap(
                wpSvid, "syn-data-wallet-provider",
                "WALLET_PROVIDER_DATA_ENVELOPE_ENCRYPTION", "wallet-data",
                "aad".toByteArray(), advancingStream { world.now.set(h.expiresAt) }, payloadSha, 1024L,
            )
        }
        check(envProvisions.get() == 0 && envEncrypts.get() == 0) {
            "envelope wrap must not provision or encrypt after crossing teardown: prov=${envProvisions.get()} enc=${envEncrypts.get()}"
        }
    }
}
