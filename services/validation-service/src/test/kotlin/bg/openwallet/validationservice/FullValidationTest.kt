package bg.openwallet.validationservice

import com.upokecenter.cbor.CBORObject
import java.io.InputStream
import java.nio.charset.StandardCharsets.US_ASCII
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

internal val scaTests: Map<String, () -> Unit> = linkedMapOf(
    "sca-holder-binding" to { ScaFixture().run { check(verify().valid) } },
    "sca-jti-replay-and-retention" to { ScaFixture().run {
        check(verify().valid)
        check(verify().finding == FullCredentialFinding.REPLAYED_JTI)
        check(verifier.replayEntries() == 1)
        clock.now = clock.now.plusSeconds(86_399)
        verifier.purgeExpired()
        check(verifier.replayEntries() == 1)
        clock.now = clock.now.plusSeconds(1)
        verifier.purgeExpired()
        check(verifier.replayEntries() == 0)
    } },
    "sca-duplicate-factor" to { ScaFixture().run {
        check(verify(kb = mapOf("amr" to listOf(knowledge, possession, knowledge))).finding ==
            FullCredentialFinding.DUPLICATE_FACTOR_CATEGORY)
    } },
    "sca-altered-amount" to { ScaFixture().alteredTransaction("""{"amount":10.01,"payee":"A"}""") },
    "sca-altered-payee" to { ScaFixture().alteredTransaction("""{"amount":10.00,"payee":"B"}""") },
    "sca-altered-payload" to { ScaFixture().alteredTransaction("""{"amount":10.00,"payee":"A","unexpected":true}""") },
    "sca-expired-consent" to { ScaFixture().run {
        check(verify(context = context.copy(consentExpiresAt = NOW)).finding == FullCredentialFinding.EXPIRED_CONSENT)
    } },
    "sca-missing-factor" to { ScaFixture().run {
        check(verify(kb = mapOf("amr" to listOf(knowledge))).finding == FullCredentialFinding.MISSING_FACTOR)
    } },
    "sca-response-mode" to { ScaFixture().run {
        check(verify(kb = mapOf("response_mode" to "direct_post")).finding == FullCredentialFinding.RESPONSE_MODE_MISMATCH)
    } },
    "sca-audience-nonce" to { ScaFixture().run {
        check(verify(kb = mapOf("aud" to "other")).finding == FullCredentialFinding.INVALID_HOLDER_BINDING)
        check(verify(kb = mapOf("nonce" to "other")).finding == FullCredentialFinding.INVALID_HOLDER_BINDING)
    } },
    "sca-wrong-provider-or-status" to { ScaFixture().run {
        status = LocalStatus.UNKNOWN
        check(verify().finding == FullCredentialFinding.STATUS_UNAVAILABLE)
        status = LocalStatus.INVALID
        check(verify().finding == FullCredentialFinding.CREDENTIAL_REVOKED)
        admitted = false
        check(verify().finding == FullCredentialFinding.PROVIDER_NOT_ADMITTED)
    } },
)

internal val ageTests: Map<String, () -> Unit> = linkedMapOf(
    "age-minimal-result" to { AgeFixture().use { fixture ->
        val result = fixture.verify()
        check(result.outcome == ValidationOutcome.INDETERMINATE && result.predicate == true)
        check(result.findings == AgeProofFindings("VALID", "EXPERIMENTAL_NOT_APPROVED", "NOT_EVALUATED_SYNTHETIC_ONLY", "NON_PRODUCTION"))
        check(AgeProofResult::class.java.declaredFields.map { it.name }.toSet() ==
            setOf("outcome", "reason", "predicate", "findings"))
        check(fixture.loads == 1 && fixture.calls == 1)
    } },
    "age-malformed-cbor" to { AgeFixture().use {
        check(it.verifier.verify(it.context, byteArrayOf(0x9f.toByte())).reason == "AGE_PROOF_MALFORMED_CBOR")
        check(it.calls == 0)
    } },
    "age-wrong-circuit" to { AgeFixture().use { check(it.verify("circuit" to "0".repeat(64)).reason == "AGE_PROOF_CIRCUIT_MISMATCH") } },
    "age-wrong-parameter-and-version" to {
        AgeFixture().use { check(it.verify("parameters" to "wrong").reason == "AGE_PROOF_PARAMETER_MISMATCH") }
        AgeFixture().use { check(it.verify("version" to 2).reason == "AGE_PROOF_PARAMETER_MISMATCH") }
    },
    "age-stale-state" to { AgeFixture().use {
        it.clock.now = it.policy.expiresAt
        check(it.verify().reason == "AGE_PROOF_STALE" && it.calls == 0)
    } },
    "age-binding-mixup" to {
        listOf("session", "origin", "audience", "nonce", "request_digest").forEach { key ->
            AgeFixture().use { check(it.verify(key to "wrong").reason == "AGE_PROOF_BINDING_MISMATCH") }
        }
    },
    "age-replay" to { AgeFixture().use {
        check(it.verify().outcome == ValidationOutcome.INDETERMINATE)
        check(it.verify().reason == "AGE_PROOF_REPLAY" && it.calls == 1)
    } },
    "age-revoked-or-stale-input" to {
        AgeFixture().use { it.input = AgeProofInputState.REVOKED; check(it.verify().reason == "AGE_PROOF_INPUT_REVOKED") }
        AgeFixture().use { it.input = AgeProofInputState.STALE; check(it.verify().reason == "AGE_PROOF_INPUT_STALE") }
    },
    "age-cancellation" to { AgeFixture().use {
        val result = java.util.concurrent.FutureTask<AgeProofResult> {
            Thread.currentThread().interrupt()
            it.verify()
        }
        Thread(result).start()
        check(result.get(2, TimeUnit.SECONDS).reason == "UNSUPPORTED_IN_CURRENT_CONTEXT")
        check(it.calls == 0)
    } },
    "age-tampered-startup-circuit" to { AgeFixture().use {
        val failure = runCatching {
            AgeProofVerifier(it.clock, it.policy, mapOf(it.policy.circuitSha256 to byteArrayOf(1)),
                object : AgeCircuitEngine {
                    override fun loadVerifiedCircuit(bytes: ByteArray): LoadedAgeCircuit = error("tampered circuit loaded")
                }, { AgeProofInputState.CURRENT })
        }.exceptionOrNull()
        check(failure is IllegalArgumentException && failure.message == "installed age circuit digest mismatch")
    } },
    "age-unsupported-profile" to { AgeFixture().use {
        check(it.verify("profile" to "other-profile").outcome == ValidationOutcome.UNSUPPORTED && it.calls == 0)
    } },
    "age-invalid-cryptography" to { AgeFixture(valid = false).use {
        val result = it.verify()
        check(result.outcome == ValidationOutcome.INVALID && result.predicate == null && result.findings == null)
    } },
    "age-request-proof-resource-ceilings" to {
        AgeFixture().use {
            val input = object : InputStream() { override fun read(): Int = error("oversize input read") }
            check(it.verifier.verify(it.context, AGE_PROOF_REQUEST_LIMIT + 1, input).reason == "UNSUPPORTED_IN_CURRENT_CONTEXT")
            check(it.verify("proof" to ByteArray(AGE_PROOF_BYTES_LIMIT + 1)).reason == "UNSUPPORTED_IN_CURRENT_CONTEXT")
            check(it.calls == 0)
        }
    },
    "age-isolated-worker-limits" to ::isolatedWorkerLimits,
    "age-timeout-and-concurrency" to {
        val entered = CountDownLatch(1)
        val interrupted = CountDownLatch(1)
        AgeFixture(timeout = Duration.ofMillis(300), beforeVerify = {
            entered.countDown()
            try { Thread.sleep(30_000) } catch (_: InterruptedException) { interrupted.countDown() }
        }).use { fixture ->
            val result = java.util.concurrent.FutureTask { fixture.verify() }
            Thread(result).start()
            check(entered.await(1, TimeUnit.SECONDS))
            val extra = fixture.context.copy(requestId = "B".repeat(43))
            check(fixture.verifier.verify(extra, byteArrayOf(1)).reason == "UNSUPPORTED_IN_CURRENT_CONTEXT")
            check(result.get(2, TimeUnit.SECONDS).reason == "UNSUPPORTED_IN_CURRENT_CONTEXT")
            check(interrupted.await(1, TimeUnit.SECONDS))
        }
    },
)

private class TestClock(var now: Instant = NOW) : Clock() {
    override fun instant(): Instant = now
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = fixed(now, zone)
}

private class AgeFixture(
    valid: Boolean = true,
    timeout: Duration = Duration.ofSeconds(1),
    beforeVerify: () -> Unit = {},
) : AutoCloseable {
    val clock = TestClock()
    private val circuit = byteArrayOf(1, 2, 3)
    val policy = AgeProofPolicy(Digests.sha256Hex(circuit), "b".repeat(64), "c".repeat(64), "d".repeat(64),
        "Longfellow-v0.9-circuit-7", NOW.minusSeconds(1), NOW.plusSeconds(301), timeout)
    val context = AgeProofContext("A".repeat(43), "audience", "N".repeat(43), "https://membership.rp.bg-open-wallet.test",
        "e".repeat(64), NOW, NOW.plusSeconds(300))
    var input = AgeProofInputState.CURRENT
    var loads = 0
    @Volatile var calls = 0
    val verifier = AgeProofVerifier(clock, policy, mapOf(policy.circuitSha256 to circuit), object : AgeCircuitEngine {
        override fun loadVerifiedCircuit(bytes: ByteArray): LoadedAgeCircuit {
            check(bytes.contentEquals(circuit))
            loads++
            return LoadedAgeCircuit { proof, transcript ->
                calls++
                beforeVerify()
                valid && proof.contentEquals(byteArrayOf(42)) &&
                    "BGOW_AGE_AT_LEAST_18_V1" in transcript.toString(Charsets.UTF_8) &&
                    context.signedRequestSha256 in transcript.toString(Charsets.UTF_8)
            }
        }
    }, { input })

    fun verify(vararg replacements: Pair<String, Any>): AgeProofResult {
        val fields: LinkedHashMap<String, Any> = linkedMapOf(
            "profile" to AGE_PROOF_PROFILE, "version" to 1, "parameters" to policy.parameterVersion,
            "circuit" to policy.circuitSha256, "definition" to policy.definitionSha256, "state" to policy.stateSha256,
            "deployment" to policy.deploymentSha256, "session" to context.requestId, "origin" to context.origin,
            "audience" to context.audience, "nonce" to context.nonce, "request_digest" to context.signedRequestSha256,
            "proof" to byteArrayOf(42),
        )
        fields.putAll(replacements)
        val wire = CBORObject.NewArray()
        fields.values.forEach { wire.Add(CBORObject.FromObject(it)) }
        return verifier.verify(context, wire.EncodeToBytes())
    }

    override fun close() = verifier.close()
}

private class ScaFixture {
    val clock = TestClock()
    private val chain = Oracle.chain()
    private val holder = Oracle.p256()
    private val kid = "test-aspsp-signer"
    var status = LocalStatus.VALID
    var admitted = true
    val verifier = FullSdJwtVerifier(clock, object : FullCredentialTrust {
        override fun issuer(type: FullCredentialType, now: Instant): FullIssuerBinding? =
            if (admitted && type == FullCredentialType.PSP_SCA) FullIssuerBinding(kid,
                Digests.sha256Hex(chain.leafPair.public.encoded), NOW.plusSeconds(3_600), chain.root.encoded) else null
        override fun status(type: FullCredentialType, referenceUri: String, index: Int, now: Instant): LocalStatus {
            check(type == FullCredentialType.PSP_SCA && referenceUri == "urn:test:psp-status" && index == 6)
            return status
        }
    })
    val knowledge = mapOf("knowledge" to "pin_6_or_more_digits")
    val possession = mapOf("possession" to "other")
    val context = ScaProofContext(FullCredentialContext("payment-audience", "payment-nonce"), "direct_post.jwt",
        hash("""{"amount":10.00,"payee":"A"}"""), NOW.plusSeconds(100))

    fun verify(context: ScaProofContext = this.context, kb: Map<String, Any?> = emptyMap()): FullCredentialResult {
        val token = Oracle.jws(mapOf("alg" to "ES256", "kid" to kid, "typ" to "dc+sd-jwt",
            "x5c" to listOf(java.util.Base64.getEncoder().encodeToString(chain.leaf.encoded))), mapOf(
            "_sd" to listOf(hash("hidden-payer")), "_sd_alg" to "sha-256",
            "cnf" to mapOf("jwk" to Oracle.jwk(holder)),
            "iat" to NOW.epochSecond, "nbf" to NOW.epochSecond, "exp" to NOW.epochSecond + 3500,
            "iss" to FullCredentialType.PSP_SCA.issuerOrigin, "vct" to FullCredentialType.PSP_SCA.vct,
            "status" to mapOf("status_list" to mapOf("idx" to 6, "uri" to "urn:test:psp-status")),
        ), chain.leafPair).toString(US_ASCII) + "~"
        val binding = Oracle.jws(mapOf("alg" to "ES256", "typ" to "kb+jwt"), mapOf(
            "aud" to this.context.presentation.audience, "nonce" to this.context.presentation.nonce,
            "sd_hash" to hash(token), "iat" to NOW.epochSecond, "jti" to "unique-jti-for-one-payment",
            "response_mode" to this.context.responseMode, "amr" to listOf(knowledge, possession),
            "transaction_data_hashes" to listOf(this.context.transactionHash), "transaction_data_hashes_alg" to "sha-256",
        ) + kb, holder).toString(US_ASCII)
        return verifier.verifySca(token + binding, context)
    }

    fun alteredTransaction(payload: String) {
        check(verify(context.copy(transactionHash = hash(payload))).finding == FullCredentialFinding.TRANSACTION_MISMATCH)
    }

    private fun hash(value: String): String = Encoding.b64Url(Digests.sha256(value.toByteArray(US_ASCII)))
}


private fun isolatedWorkerLimits() {
    val directory = java.nio.file.Files.createTempDirectory("bgow-age-worker-test")
    try {
        val source = directory.resolve("ProofWorker.java")
        java.nio.file.Files.writeString(source, """
            import java.io.DataInputStream;
            import java.nio.file.Files;
            import java.nio.file.Path;

            public class ProofWorker {
                public static void main(String[] args) throws Exception {
                    var limits = Files.readString(Path.of("/proc/self/limits"));
                    if (!limits.lines().anyMatch(line -> line.startsWith("Max address space") &&
                        line.contains("536870912"))) System.exit(2);
                    var input = new DataInputStream(System.in);
                    if (input.readLong() != 0x42474f5741474531L) System.exit(2);
                    var circuit = input.readNBytes(input.readInt());
                    var transcript = input.readNBytes(input.readInt());
                    var proof = input.readNBytes(input.readInt());
                    System.out.write(circuit.length == 3 && transcript.length == 1 && proof[0] == 42 ? 1 : 0);
                    System.out.flush();
                }
            }
        """.trimIndent())
        val compiler = checkNotNull(javax.tools.ToolProvider.getSystemJavaCompiler())
        check(compiler.run(null, null, null, "-d", directory.toString(), source.toString()) == 0)
        val worker = directory.resolve("worker.jar")
        val manifest = java.util.jar.Manifest().apply {
            mainAttributes[java.util.jar.Attributes.Name.MANIFEST_VERSION] = "1.0"
            mainAttributes[java.util.jar.Attributes.Name.MAIN_CLASS] = "ProofWorker"
        }
        java.util.jar.JarOutputStream(java.nio.file.Files.newOutputStream(worker), manifest).use { jar ->
            jar.putNextEntry(java.util.jar.JarEntry("ProofWorker.class"))
            java.nio.file.Files.copy(directory.resolve("ProofWorker.class"), jar)
            jar.closeEntry()
        }
        val javaExecutable = java.nio.file.Path.of(System.getProperty("java.home"), "bin", "java")
        val digest = Digests.sha256Hex(java.nio.file.Files.readAllBytes(worker))
        val engine = IsolatedAgeCircuitEngine(javaExecutable, worker, digest)
        val circuit = byteArrayOf(1, 2, 3)
        val loaded = engine.loadVerifiedCircuit(circuit)
        check(loaded.verify(byteArrayOf(42), byteArrayOf(7)))
        check(!loaded.verify(byteArrayOf(43), byteArrayOf(7)))
        java.nio.file.Files.write(worker, byteArrayOf(0))
        check(runCatching { loaded.verify(byteArrayOf(42), byteArrayOf(7)) }.isFailure)
    } finally {
        java.nio.file.Files.walk(directory).use { files ->
            files.sorted(Comparator.reverseOrder()).forEach(java.nio.file.Files::delete)
        }
    }
}
