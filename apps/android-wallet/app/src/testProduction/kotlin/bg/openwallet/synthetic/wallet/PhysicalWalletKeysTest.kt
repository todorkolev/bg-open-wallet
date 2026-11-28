package bg.openwallet.synthetic.wallet

import bg.openwallet.androidwallet.CatalogueCheckpoint
import bg.openwallet.androidwallet.CatalogueCheckpointStore
import bg.openwallet.androidwallet.WalletUnitActivationState
import bg.openwallet.synthetic.wallet.gateway.ActivationIssue
import bg.openwallet.synthetic.wallet.gateway.ActivationStep
import bg.openwallet.synthetic.wallet.net.LiveIssue
import bg.openwallet.synthetic.wallet.net.LiveRefusal
import bg.openwallet.synthetic.wallet.net.LiveService
import bg.openwallet.synthetic.wallet.net.LiveSettings
import bg.openwallet.synthetic.wallet.net.LiveSyntheticHttpGateway
import bg.openwallet.synthetic.wallet.net.LiveTransportPolicy
import bg.openwallet.synthetic.wallet.net.ProductionTransport
import com.sun.net.httpserver.HttpServer
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.URI
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECPrivateKeySpec
import java.time.Instant
import java.util.Base64
import java.util.concurrent.ConcurrentLinkedQueue
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class PhysicalWalletKeysTest {
    @Test
    fun prefersStrongBoxAndKeepsTheFullLeafFirstChain() {
        val backend = TestBackend(hasStrongBox = true)
        val evidence = manager(backend).create("unit", WalletKeyPurpose.UNIT_POP, "pop", challenge())
        assertEquals(listOf(true), backend.strongBoxAttempts)
        assertEquals(HardwareSecurityLevel.STRONGBOX, evidence.securityLevel)
        assertEquals("NONE", evidence.assuranceClaim.name)
        assertArrayEquals(certificate("2-1").publicKey.encoded, evidence.publicKeySpkiDer)
        assertArrayEquals(challenge(), evidence.attestationChallenge)
        assertEquals(listOf(certificate("2-1").encoded, certificate("root").encoded)
            .map(Base64.getEncoder()::encodeToString), evidence.certificateChainBase64)
        assertTrue(backend.aliases().single().startsWith("bgow.physical.unit."))
    }

    @Test
    fun fallsBackToTeeAndUsesPerOperationBiometricsOnlyForHolderProofs() {
        val backend = TestBackend(hasStrongBox = true).apply { strongBoxUnavailable = true }
        val seen = mutableListOf<Signature>()
        val keys = manager(backend) { seen += it }
        val holder = keys.create("unit", WalletKeyPurpose.CREDENTIAL_HOLDER, "holder", challenge())
        assertEquals(HardwareSecurityLevel.TRUSTED_ENVIRONMENT, holder.securityLevel)
        assertEquals(listOf(true, false), backend.strongBoxAttempts)
        assertTrue(backend.aliases().single().startsWith("bgow.physical.holder."))
        keys.create("unit", WalletKeyPurpose.UNIT_POP, "pop", challenge(2))
        val payload = byteArrayOf(4, 5)
        assertTrue(backend.verifies(payload, keys.sign("unit", WalletKeyPurpose.UNIT_POP, "pop", payload)))
        assertTrue(seen.isEmpty())
        repeat(2) {
            assertTrue(backend.verifies(payload, keys.sign("unit", WalletKeyPurpose.CREDENTIAL_HOLDER, "holder", payload)))
        }
        assertEquals(2, seen.size)
        assertNotSame(seen[0], seen[1])
    }

    @Test
    fun rejectsSoftwareAndMissingHardwareBiometricEnforcement() {
        val software = TestBackend(hasStrongBox = true).apply { hardware = false }
        assertThrows(IllegalStateException::class.java) {
            manager(software).create("unit", WalletKeyPurpose.UNIT_POP, "pop", challenge())
        }
        assertTrue(software.aliases().isEmpty())
        assertEquals(listOf(true), software.strongBoxAttempts)
        val weakAuth = TestBackend().apply { hardwareBiometric = false }
        assertThrows(IllegalStateException::class.java) {
            manager(weakAuth).create("unit", WalletKeyPurpose.CREDENTIAL_HOLDER, "holder", challenge())
        }
        assertTrue(weakAuth.aliases().isEmpty())
    }

    @Test
    fun refusesInvalidOrSpentChallengesAndPreservesExistingKeys() {
        val backend = TestBackend()
        val spent = mutableSetOf<String>()
        val keys = manager(backend, spent)
        val purpose = WalletKeyPurpose.UNIT_POP
        for (size in listOf(0, 15, 129)) {
            assertThrows(IllegalArgumentException::class.java) { keys.create("unit", purpose, "key", ByteArray(size)) }
        }
        assertTrue(backend.strongBoxAttempts.isEmpty())
        keys.create("unit", purpose, "key", challenge())
        assertThrows(IllegalArgumentException::class.java) { keys.create("unit", purpose, "key", challenge(2)) }
        assertThrows(IllegalArgumentException::class.java) {
            keys.create("unit", WalletKeyPurpose.CREDENTIAL_HOLDER, "other", challenge())
        }
        assertEquals(1, backend.aliases().size)
        keys.destroy("unit", purpose, "key")
        assertThrows(IllegalArgumentException::class.java) {
            manager(backend, spent).create("unit", purpose, "other", challenge())
        }
        // Rejection of the duplicate alias did not consume its distinct challenge.
        keys.create("unit", purpose, "key", challenge(2))
    }

    @Test
    fun refusesMissingMalformedMismatchedOrUnboundCertificatesAndDestroysTheAlias() {
        val leaf = certificate("1-1")
        val root = certificate("root")
        val wrongChallenge = certificate("1-2")
        val wrongLevel = certificate("2-1")
        val chains = listOf(
            emptyList(),
            listOf(root.encoded, leaf.encoded),
            listOf(leaf.encoded, byteArrayOf(0)),
            listOf(wrongChallenge.encoded, root.encoded),
            listOf(wrongLevel.encoded, root.encoded),
            listOf(root.encoded), // Same key via the backend override, but no Android extension.
        )
        for (chain in chains) {
            val backend = TestBackend().apply {
                chainOverride = chain
                if (chain.size == 1) publicKeyOverride = root.publicKey.encoded
            }
            assertThrows(Exception::class.java) {
                manager(backend).create("unit", WalletKeyPurpose.UNIT_POP, "pop", challenge())
            }
            assertTrue(backend.aliases().isEmpty())
        }
    }

    @Test
    fun revocationInvalidatesPendingHolderProofAndResetPreservesUnrelatedAliases() {
        val backend = TestBackend().apply { entries["storage-key"] = null }
        lateinit var keys: AndroidHardwareKeyStore
        keys = manager(backend) { keys.destroyUnit("revoked") }
        keys.create("revoked", WalletKeyPurpose.UNIT_POP, "pop", challenge())
        keys.create("revoked", WalletKeyPurpose.CREDENTIAL_HOLDER, "holder", challenge(2))
        keys.create("other", WalletKeyPurpose.UNIT_POP, "pop", challenge(3))
        assertThrows(IllegalStateException::class.java) {
            keys.sign("revoked", WalletKeyPurpose.CREDENTIAL_HOLDER, "holder", byteArrayOf(1))
        }
        assertThrows(IllegalStateException::class.java) {
            keys.sign("revoked", WalletKeyPurpose.UNIT_POP, "pop", byteArrayOf(1))
        }
        assertEquals(2, backend.aliases().size)
        keys.reset()
        assertEquals(listOf("storage-key"), backend.aliases())
    }

    @Test
    fun gatewayPackagesOnlyPhysicalKeyEvidenceAndRefusesWithoutPhysicalCapability() {
        val backend = TestBackend()
        val gateway = gateway(manager(backend))
        val challenge = DEVICE_CHALLENGE.toByteArray(Charsets.US_ASCII)
        val payload = runBlocking {
            gateway.createPhysicalDeviceEvidence("unit", WalletKeyPurpose.UNIT_POP, "pop", challenge)
        }
        val doc = objectOf(payload)
        assertEquals(setOf("physical_device_evidence"), doc.keys)
        assertDeviceEvidence(doc.getValue("physical_device_evidence"), "unit", "pop")
        runBlocking { gateway.revokePhysicalUnitKeys("unit") }
        assertTrue(backend.aliases().isEmpty())
        liveFailure(LiveIssue.FLOW_UNAVAILABLE) {
            gateway(null).createPhysicalDeviceEvidence("unit", WalletKeyPurpose.UNIT_POP, "pop", challenge)
        }
    }

    @Test
    fun liveActivationSubmitsAttestedUnitProofAndCommitsTheBoundSession() {
        ActivationProvider().use { provider ->
            val backend = TestBackend()
            val gateway = gateway(manager(backend), provider)
            runBlocking {
                assertEquals(WalletUnitActivationState.INSTALLED, gateway.snapshot().activation.state)
                val started = gateway.beginActivation()
                assertEquals(ActivationStep.COMPLETE, started.step)
                assertEquals("wallet-unit", started.unitHandle)
                assertEquals("wallet-account", started.accountHandle)
                assertEquals(DEVICE_CHALLENGE, started.deviceChallenge)
                assertEquals("bootstrap-webauthn-challenge", started.webAuthnChallenge)
                assertEquals(Instant.parse("2040-01-01T00:05:00Z"), started.expiresAt)
                assertEquals(started, gateway.snapshot().activation)
                assertTrue(backend.aliases().isEmpty())
                val active = gateway.finishActivation()
                assertEquals(WalletUnitActivationState.OPERATIONAL, active.state)
                assertEquals(started.unitHandle, active.unitHandle)
                assertEquals(started.accountHandle, active.accountHandle)
                assertNull(active.deviceChallenge)
                assertEquals("wallet-session", active.sessionHandle)
                assertEquals(Instant.parse("2040-01-01T01:00:00Z"), active.sessionExpiresAt)
                assertEquals(active, gateway.snapshot().activation)
                assertEquals(active, gateway.cancelActivation())
            }
            liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
            assertEquals(listOf(false), backend.strongBoxAttempts)
            assertArrayEquals(DEVICE_CHALLENGE.toByteArray(Charsets.US_ASCII), backend.generatedChallenges.single())
            assertEquals(1, backend.aliases().size)
            val (bootstrap, activate) = provider.requests.toList()
            assertEquals(2, provider.requests.size)
            assertEquals(Request("/wallet_provider/v1/bootstrap", "POST", "application/json", "{}"), bootstrap)
            assertEquals("/wallet_provider/v1/bootstrap/activate", activate.path)
            assertEquals("POST", activate.method)
            assertEquals("application/json", activate.contentType)
            val body = objectOf(activate.body.toByteArray())
            assertEquals(setOf("attempt_id", "binding_secret", "physical_device_evidence"), body.keys)
            assertEquals("bootstrap-attempt", body["attempt_id"])
            assertEquals("bootstrap-secret", body["binding_secret"])
            assertDeviceEvidence(body.getValue("physical_device_evidence"), "wallet-unit", "unit-pop-1")
        }
    }

    @Test
    fun failedOrUnboundActivationDestroysTheStagedKeyAndConsumesTheAttempt() {
        val responses = listOf(
            Triple(403, emptyMap(), LiveIssue.REQUEST_REFUSED),
            Triple(503, emptyMap(), LiveIssue.SERVICE_UNAVAILABLE),
            Triple(200, mapOf("unit_handle" to "different-unit"), LiveIssue.MALFORMED_RESPONSE),
            Triple(200, mapOf("account_handle" to "different-account"), LiveIssue.MALFORMED_RESPONSE),
            Triple(200, mapOf("state" to "REVOKED"), LiveIssue.MALFORMED_RESPONSE),
        )
        for ((status, changes, issue) in responses) {
            ActivationProvider().use { provider ->
                provider.activationStatus = status
                provider.activationResponse = json(provider.activeFields + changes)
                val backend = TestBackend().apply { entries["unrelated-key"] = null }
                val gateway = gateway(manager(backend), provider)
                runBlocking { gateway.beginActivation() }
                liveFailure(issue) { gateway.finishActivation() }
                assertEquals(listOf("unrelated-key"), backend.aliases())
                assertTrue(backend.destroyedAliases.single().startsWith("bgow.physical.unit."))
                assertEquals(WalletUnitActivationState.FAILED_NON_OPERATIONAL, runBlocking { gateway.snapshot().activation.state })
                liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
                assertEquals(2, provider.requests.size)
            }
        }
    }

    @Test
    fun signingFailureDestroysTheKeyBeforeContactingTheActivationRoute() {
        ActivationProvider().use { provider ->
            val backend = TestBackend().apply { signerUnavailable = true }
            val gateway = gateway(manager(backend), provider)
            runBlocking { gateway.beginActivation() }
            liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
            assertTrue(backend.aliases().isEmpty())
            assertEquals(1, backend.destroyedAliases.size)
            assertEquals("/wallet_provider/v1/bootstrap", provider.requests.single().path)
        }
    }

    @Test
    fun bootstrapCanBeReplacedCancelledOrAbortedBeforeGeneratingAKey() {
        ActivationProvider().use { provider ->
            val backend = TestBackend()
            val gateway = gateway(manager(backend), provider)
            liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
            liveFailure(LiveIssue.FLOW_UNAVAILABLE) { gateway(null, provider).beginActivation() }
            liveFailure(LiveIssue.FLOW_UNAVAILABLE) { gateway(null, provider).finishActivation() }
            runBlocking {
                assertEquals("wallet-unit", gateway.beginActivation().unitHandle)
                provider.bootstrap = provider.bootstrap + ("unit_handle" to "replacement-unit")
                assertEquals("replacement-unit", gateway.beginActivation().unitHandle)
                assertEquals(WalletUnitActivationState.CANCELLED_NON_OPERATIONAL, gateway.cancelActivation().state)
            }
            liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
            runBlocking {
                gateway.beginActivation()
                val failed = gateway.finishActivation(failBootstrap = true)
                assertEquals(WalletUnitActivationState.FAILED_NON_OPERATIONAL, failed.state)
                assertEquals(ActivationIssue.BOOTSTRAP_FAILED, failed.issue)
                assertEquals(failed, gateway.snapshot().activation)
            }
            liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
            assertEquals(List(3) { "/wallet_provider/v1/bootstrap" }, provider.requests.map { it.path })
            assertTrue(backend.strongBoxAttempts.isEmpty())
        }
    }

    @Test
    fun refusesMalformedBootstrapFieldsBeforeStagingOrGeneratingAKey() {
        ActivationProvider().use { provider ->
            val backend = TestBackend()
            val gateway = gateway(manager(backend), provider)
            val bootstrap = provider.bootstrap
            for ((field, invalid) in mapOf(
                "attempt_id" to "",
                "binding_secret" to "x".repeat(257),
                "device_challenge" to "x".repeat(15),
                "unit_handle" to "unit\ninjection",
                "account_handle" to "портфейл",
                "webauthn_challenge" to false,
                "expires_at" to "not-a-timestamp",
            )) {
                provider.bootstrap = bootstrap + (field to invalid)
                liveFailure(LiveIssue.MALFORMED_RESPONSE) { gateway.beginActivation() }
                liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
            }
            assertEquals(WalletUnitActivationState.INSTALLED, runBlocking { gateway.snapshot().activation.state })
            assertTrue(backend.strongBoxAttempts.isEmpty())
        }
    }

    @Test
    fun acceptsNullSessionFieldsInTheProviderResponse() {
        ActivationProvider().use { provider ->
            provider.activationResponse = """{
                "state": "OPERATIONAL", "unit_handle": "wallet-unit", "account_handle": "wallet-account",
                "session_token": null, "session_handle": null, "session_expires_at": null
            }""".toByteArray()
            val gateway = gateway(manager(TestBackend()), provider)
            runBlocking {
                gateway.beginActivation()
                val active = gateway.finishActivation()
                assertEquals(WalletUnitActivationState.OPERATIONAL, active.state)
                assertNull(active.sessionHandle)
                assertNull(active.sessionExpiresAt)
            }
        }
    }

    private fun assertDeviceEvidence(value: Any, unit: String, keyId: String) {
        val evidence = value as Map<*, *>
        val proof = evidence["proof_signature"] as String
        val leaf = certificate("activation-leaf")
        val root = certificate("activation-root")
        val base64 = Base64.getEncoder()
        assertEquals(mapOf(
            "platform" to "ANDROID_KEY_ATTESTATION",
            "assurance_claim" to "NONE",
            "unit_handle" to unit,
            "key_id" to keyId,
            "key_purpose" to "UNIT_POP",
            "public_key_spki_der" to base64.encodeToString(leaf.publicKey.encoded),
            "certificate_chain" to listOf(leaf, root).map { base64.encodeToString(it.encoded) },
            "proof_signature" to proof,
            "user_control" to true,
        ), evidence)
        leaf.verify(root.publicKey)
        val decoder = Base64.getDecoder()
        val spki = publicKey(decoder.decode(evidence["public_key_spki_der"] as String)) as ECPublicKey
        assertEquals(256, spki.params.curve.field.fieldSize)
        val signature = decoder.decode(proof)
        assertEquals(proof, base64.encodeToString(signature))
        assertTrue(Signature.getInstance("SHA256withECDSA").run {
            initVerify(spki)
            update("bgow-physical-activate-v1\n$unit\n$DEVICE_CHALLENGE".toByteArray(Charsets.UTF_8))
            verify(signature)
        })
    }

    private fun liveFailure(issue: LiveIssue, operation: suspend () -> Unit) {
        val refusal = assertThrows(LiveRefusal::class.java) { runBlocking { operation() } }
        assertEquals(issue, refusal.issue)
    }

    private fun gateway(keys: AndroidHardwareKeyStore?, provider: ActivationProvider? = null) = LiveSyntheticHttpGateway(
        provider?.settings ?: LiveSettings(), provider?.transport ?: ProductionTransport, object : CatalogueCheckpointStore {
            override fun read(): CatalogueCheckpoint? = null
            override fun commit(expected: CatalogueCheckpoint?, checkpoint: CatalogueCheckpoint) = false
        }, physicalWalletKeys = keys,
    )

    private data class Request(val path: String, val method: String, val contentType: String?, val body: String)

    private class ActivationProvider : AutoCloseable {
        private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val requests = ConcurrentLinkedQueue<Request>()
        val settings = LiveSettings(bases = LiveService.entries.associateWith { "http://127.0.0.1:${server.address.port}/${it.name.lowercase()}" })
        val transport = object : LiveTransportPolicy {
            override val userAgent = "WalletActivationTest"
            override fun admits(uri: URI, host: String) = uri.scheme == "http" && host == "127.0.0.1" && uri.port == server.address.port
            override fun socketFactory(settings: LiveSettings) = null
        }
        @Volatile var bootstrap: Map<String, Any> = mapOf(
            "attempt_id" to "bootstrap-attempt",
            "binding_secret" to "bootstrap-secret",
            "device_challenge" to DEVICE_CHALLENGE,
            "webauthn_challenge" to "bootstrap-webauthn-challenge",
            "unit_handle" to "wallet-unit",
            "account_handle" to "wallet-account",
            "expires_at" to "2040-01-01T00:05:00Z",
        )
        val activeFields = mapOf(
            "state" to "OPERATIONAL",
            "unit_handle" to "wallet-unit",
            "account_handle" to "wallet-account",
            "session_handle" to "wallet-session",
            "session_expires_at" to "2040-01-01T01:00:00Z",
        )
        @Volatile var activationStatus = 200
        @Volatile var activationResponse = json(activeFields)

        init {
            server.createContext("/") { exchange ->
                exchange.use {
                    val path = exchange.requestURI.path
                    val payload = exchange.requestBody.readBytes().decodeToString()
                    requests.add(Request(path, exchange.requestMethod, exchange.requestHeaders.getFirst("Content-Type"), payload))
                    val (code, response) = when (path) {
                        "/wallet_provider/v1/bootstrap" -> 200 to json(bootstrap)
                        "/wallet_provider/v1/bootstrap/activate" -> activationStatus to activationResponse
                        else -> 404 to json(emptyMap<String, String>())
                    }
                    exchange.responseHeaders.set("Content-Type", "application/json")
                    exchange.sendResponseHeaders(code, response.size.toLong())
                    exchange.responseBody.write(response)
                }
            }
            server.start()
        }

        override fun close() = server.stop(0)
    }

    private fun manager(
        backend: TestBackend,
        spent: MutableSet<String> = mutableSetOf(),
        authenticate: (Signature) -> Unit = { error("Unexpected biometric prompt") },
    ) = AndroidHardwareKeyStore(backend, spent::add, authenticate)

    private class TestBackend(override val hasStrongBox: Boolean = false) : HardwareKeyBackend {
        data class Entry(val level: HardwareSecurityLevel, val biometric: Boolean, val leaf: X509Certificate)
        val entries = mutableMapOf<String, Entry?>()
        val strongBoxAttempts = mutableListOf<Boolean>()
        val generatedChallenges = mutableListOf<ByteArray>()
        val destroyedAliases = mutableListOf<String>()
        var hardware = true
        var hardwareBiometric = true
        var strongBoxUnavailable = false
        var signerUnavailable = false
        var chainOverride: List<ByteArray>? = null
        var publicKeyOverride: ByteArray? = null
        private val signerKey = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()

        override fun aliases() = entries.keys.toList()
        override fun contains(alias: String) = entries.containsKey(alias)

        override fun generate(alias: String, biometric: Boolean, strongBox: Boolean, challenge: ByteArray?): ByteArray {
            strongBoxAttempts += strongBox
            if (strongBoxUnavailable && strongBox) {
                entries[alias] = null // A partial generation must be rolled back before retrying.
                throw StrongBoxUnavailable()
            }
            check(!contains(alias))
            val level = if (strongBox) HardwareSecurityLevel.STRONGBOX else HardwareSecurityLevel.TRUSTED_ENVIRONMENT
            val challengeBytes = requireNotNull(challenge)
            generatedChallenges += challengeBytes.copyOf()
            val leafName = if (challengeBytes.contentEquals(DEVICE_CHALLENGE.toByteArray(Charsets.US_ASCII))) "activation-leaf"
                else "${level.attestationValue}-${challengeBytes.first()}"
            entries[alias] = Entry(level, biometric, certificate(leafName))
            return publicKey(alias)
        }

        override fun isHardware(alias: String, biometric: Boolean, expected: HardwareSecurityLevel?): Boolean {
            val stored = entries[alias] ?: return false
            return hardware && stored.biometric == biometric && (!biometric || hardwareBiometric) &&
                (expected == null || stored.level == expected)
        }

        override fun certificateChain(alias: String): List<ByteArray> {
            val leaf = requireNotNull(entries[alias]).leaf
            val rootName = if (leaf == certificate("activation-leaf")) "activation-root" else "root"
            return chainOverride ?: listOf(leaf.encoded, certificate(rootName).encoded)
        }

        override fun publicKey(alias: String) = publicKeyOverride ?: requireNotNull(entries[alias]).leaf.publicKey.encoded

        override fun signer(alias: String) = Signature.getInstance("SHA256withECDSA").apply {
            check(!signerUnavailable)
            val leaf = requireNotNull(entries[alias]).leaf
            val key = if (leaf == certificate("activation-leaf")) {
                // Test-only scalar corresponding to the activation fixture's public key.
                val params = (leaf.publicKey as ECPublicKey).params
                KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(BigInteger.ONE, params))
            } else signerKey.private
            initSign(key)
        }

        fun verifies(payload: ByteArray, signature: ByteArray) = Signature.getInstance("SHA256withECDSA").run {
            initVerify(signerKey.public)
            update(payload)
            verify(signature)
        }

        override fun destroy(alias: String) {
            destroyedAliases += alias
            entries.remove(alias)
        }
    }

    private companion object {
        const val DEVICE_CHALLENGE = "bootstrap-device-challenge"

        fun challenge(start: Int = 1) = ByteArray(16) { (start + it).toByte() }

        fun certificate(name: String): X509Certificate =
            requireNotNull(PhysicalWalletKeysTest::class.java.getResourceAsStream("/attestation/$name.pem")).use {
                CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
            }
    }
}
