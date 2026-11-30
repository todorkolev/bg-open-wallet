package bg.openwallet.synthetic.wallet

import android.app.Application
import bg.openwallet.androidwallet.CatalogueCheckpoint
import bg.openwallet.androidwallet.CatalogueCheckpointStore
import bg.openwallet.androidwallet.WalletUnitActivationState
import bg.openwallet.synthetic.wallet.gateway.ActivationIssue
import bg.openwallet.synthetic.wallet.gateway.ActivationStep
import bg.openwallet.synthetic.wallet.net.EncryptedLiveActivationStateStore
import bg.openwallet.synthetic.wallet.net.InMemoryLiveActivationStateStore
import bg.openwallet.synthetic.wallet.net.LiveActivationState
import bg.openwallet.synthetic.wallet.net.LiveActivationStateStore
import bg.openwallet.synthetic.wallet.net.LiveIssue
import bg.openwallet.synthetic.wallet.net.LiveRecoveryEnrollment
import bg.openwallet.synthetic.wallet.net.LiveRecoveryRegistrar
import bg.openwallet.synthetic.wallet.net.LiveRefusal
import bg.openwallet.synthetic.wallet.net.LiveService
import bg.openwallet.synthetic.wallet.net.LiveSettings
import bg.openwallet.synthetic.wallet.net.LiveSyntheticHttpGateway
import bg.openwallet.synthetic.wallet.net.LiveTransportPolicy
import bg.openwallet.synthetic.wallet.net.PendingLiveActivation
import bg.openwallet.synthetic.wallet.net.ProductionTransport
import bg.openwallet.synthetic.wallet.storage.AesGcmWalletCipher
import bg.openwallet.synthetic.wallet.storage.EncryptedWalletStorage
import com.sun.net.httpserver.HttpServer
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.URI
import java.nio.file.Files
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECPrivateKeySpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.concurrent.ConcurrentLinkedQueue
import javax.crypto.KeyGenerator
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
    fun liveActivationRequiresRecoveryAndAuthenticatesTheNextProviderRequest() {
        ActivationProvider().use { provider ->
            val backend = TestBackend()
            var registrations = 0
            val gateway = gateway(manager(backend), provider, registrar = LiveRecoveryRegistrar { attempt, account, bindingSecret, unit, challenge ->
                registrations++
                assertEquals("bootstrap-attempt", attempt)
                assertEquals("wallet-account", account)
                assertEquals("bootstrap-secret", bindingSecret)
                assertEquals("wallet-unit", unit)
                assertEquals(WEBAUTHN_CHALLENGE, challenge)
                standardEnrollment(challenge)
            })
            assertEquals(WalletUnitActivationState.INSTALLED, runBlocking { gateway.snapshot().activation.state })
            val started = runBlocking { gateway.beginActivation() }
            assertEquals(ActivationStep.RECOVERY, started.step)
            assertEquals("wallet-unit", started.unitHandle)
            assertEquals("wallet-account", started.accountHandle)
            assertEquals(DEVICE_CHALLENGE, started.deviceChallenge)
            assertEquals(WEBAUTHN_CHALLENGE, started.webAuthnChallenge)
            assertEquals(Instant.parse("2040-01-01T00:05:00Z"), started.expiresAt)
            liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
            assertTrue(backend.aliases().isEmpty())
            assertEquals(1, provider.requests.size)

            runBlocking {
                val recovered = gateway.confirmRecovery()
                assertEquals(ActivationStep.COMPLETE, recovered.step)
                assertEquals(recovered, gateway.confirmRecovery())
                val active = gateway.finishActivation()
                assertEquals(WalletUnitActivationState.OPERATIONAL, active.state)
                assertEquals(started.unitHandle, active.unitHandle)
                assertEquals(started.accountHandle, active.accountHandle)
                assertNull(active.deviceChallenge)
                assertEquals("wallet-session", active.sessionHandle)
                assertEquals(Instant.parse("2040-01-01T01:00:00Z"), active.sessionExpiresAt)
                assertEquals(active, gateway.snapshot().activation)
                assertEquals(active, gateway.cancelActivation())
                gateway.authenticatedWalletProviderRequest(AUTHENTICATED_PATH, emptyMap())
            }
            liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
            assertEquals(1, registrations)
            assertArrayEquals(DEVICE_CHALLENGE.toByteArray(Charsets.US_ASCII), backend.generatedChallenges.single())
            assertEquals(1, backend.aliases().size)
            assertEquals(1, backend.signCount)
            val (bootstrap, activate, authenticated) = provider.requests.toList()
            assertEquals(3, provider.requests.size)
            assertProviderRequest(bootstrap, "/v1/bootstrap")
            assertEquals("{}", bootstrap.body)
            assertProviderRequest(activate, "/v1/bootstrap/activate")
            val body = objectOf(activate.body.toByteArray())
            assertEquals(setOf("attempt_id", "binding_secret", "physical_device_evidence", "client_data_json", "attestation_object"), body.keys)
            assertEquals("bootstrap-attempt", body["attempt_id"])
            assertEquals("bootstrap-secret", body["binding_secret"])
            val base64 = Base64.getUrlEncoder().withoutPadding()
            assertEquals(base64.encodeToString(clientData(WEBAUTHN_CHALLENGE)), body["client_data_json"])
            assertEquals(base64.encodeToString(byteArrayOf(-1, 0)), body["attestation_object"])
            assertDeviceEvidence(body.getValue("physical_device_evidence"), "wallet-unit", "unit-pop-1")
            assertProviderRequest(authenticated, AUTHENTICATED_PATH, bearer = "first-bearer")
            gateway.close()
            liveFailure(LiveIssue.FLOW_UNAVAILABLE) { gateway.authenticatedWalletProviderRequest(AUTHENTICATED_PATH, emptyMap()) }
        }
    }

    @Test
    fun productionFactoryWiresRecoveryForBothEnrollmentModes() {
        val application = Application()
        val factory = WalletGatewayFactory(application, PlatformSigningPrompt(application))
        for (fullSelfCare in listOf(false, true)) {
            val store = InMemoryLiveActivationStateStore().apply {
                save(LiveActivationState(pending = PendingLiveActivation(
                    attemptId = "bootstrap-attempt",
                    bindingSecret = "bootstrap-secret",
                    unitHandle = "wallet-unit",
                    accountHandle = "wallet-account",
                    deviceChallenge = DEVICE_CHALLENGE,
                    webauthnChallenge = WEBAUTHN_CHALLENGE,
                    expiresAt = Instant.MAX,
                    fullSelfCareOverlay = fullSelfCare,
                )))
            }
            val live = factory.liveGateway(
                LiveSettings(), checkpoints, manager(TestBackend()),
                signingKeys = null, ageProver = null, deferredMembership = null, activationStore = store,
            )
            // The JVM's Android stub cannot run Credential Manager, so the wired registrar refuses the platform.
            liveFailure(LiveIssue.FLOW_UNAVAILABLE) { live.confirmRecovery() }
            assertFalse(checkNotNull(store.load().pending).recoveryConfirmed)
        }
    }

    @Test
    fun platformRegistrarCreatesStandardWebAuthnRegistrationForTheBootstrapUnit() {
        ActivationProvider().use { provider ->
            val passkeys = TestRecoveryPasskeys()
            val registrar = PlatformRecoveryRegistrar(passkeys, { _, _, _ -> error("Unexpected Self-Care request") })
            val gateway = gateway(manager(TestBackend()), provider, registrar = registrar)
            runBlocking {
                gateway.beginActivation()
                assertEquals(ActivationStep.COMPLETE, gateway.confirmRecovery().step)
                assertEquals(WalletUnitActivationState.OPERATIONAL, gateway.finishActivation().state)
            }
            val (request, options) = passkeys.requests.single()
            assertEquals(PasskeyRequest.CREATE, request)
            assertRegistrationOptions(options, "wallet-unit", WEBAUTHN_CHALLENGE)
            val payload = objectOf(provider.requests.last().body.toByteArray())
            assertEquals(b64(clientData(WEBAUTHN_CHALLENGE, origin = ANDROID_ORIGIN)), payload["client_data_json"])
            assertEquals(b64(byteArrayOf(-1, 0)), payload["attestation_object"])
        }
    }

    @Test
    fun platformRegistrarEnrollsFullSelfCareWithRegistrationAndBoundAssertion() {
        activateThroughFullSelfCare(loseCompleteResponse = false)
    }

    @Test
    fun platformRegistrarRecoversLostFullSelfCareCompletionFromStartReceipt() {
        activateThroughFullSelfCare(loseCompleteResponse = true)
    }

    private fun activateThroughFullSelfCare(loseCompleteResponse: Boolean) {
        ActivationProvider().use { provider ->
            val passkeys = TestRecoveryPasskeys()
            val clock = Clock.fixed(Instant.parse("2040-01-01T00:00:00Z"), ZoneOffset.UTC)
            val binding = mapOf("attemptId" to "bootstrap-attempt", "accountReference" to "wallet-account")
            val origin = mapOf("Origin" to SELF_CARE_ORIGIN)
            val confirmation = "enrollment-confirmation"
            val challenge = "enrollment-registration"
            val paths = mutableListOf<String>()
            var committed = false
            val registrar = PlatformRecoveryRegistrar(passkeys, { path, fields, headers ->
                paths += path
                when (path) {
                    "/api/selfcare/enrollment/start" -> {
                        assertEquals(binding + ("bindingSecret" to "bootstrap-secret"), fields)
                        assertEquals(origin, headers)
                        if (committed) mapOf("state" to "ENROLLED") else mapOf(
                            "challenge" to challenge, "confirmation" to confirmation, "csrfToken" to "bound-csrf",
                            "expiresAt" to clock.millis() + 60_000,
                        )
                    }
                    "/api/selfcare/enrollment/complete" -> {
                        assertFalse(committed)
                        assertEquals(origin + ("X-CSRF-Token" to "bound-csrf"), headers)
                        assertEquals(binding + mapOf(
                            "challenge" to challenge,
                            "credentialId" to PASSKEY_ID,
                            "clientDataJSON" to b64(clientData(challenge, origin = ANDROID_ORIGIN)),
                            "attestationObject" to b64(byteArrayOf(-1, 0)),
                            "confirmationCredentialId" to PASSKEY_ID,
                            "confirmationClientDataJSON" to b64(clientData(confirmation, "webauthn.get", ANDROID_ORIGIN)),
                            "confirmationAuthenticatorData" to b64(byteArrayOf(1, 2)),
                            "confirmationSignature" to b64(byteArrayOf(3, 4)),
                        ), fields)
                        committed = true
                        if (loseCompleteResponse) throw LiveRefusal(LiveIssue.UNREACHABLE)
                        mapOf("state" to "ENROLLED")
                    }
                    else -> error("Unexpected enrollment path")
                }
            }, clock)
            val backend = TestBackend()
            val store = InMemoryLiveActivationStateStore()
            fun open() = gateway(
                manager(backend), provider, registrar = registrar, overlay = true, store = store,
                fullSelfCareRegistrar = LiveRecoveryRegistrar(registrar::enrollFullSelfCare),
            )
            var live = open()
            runBlocking { live.beginActivation() }
            if (loseCompleteResponse) {
                liveFailure(LiveIssue.FLOW_UNAVAILABLE) { live.confirmRecovery() }
                assertFalse(checkNotNull(store.load().pending).recoveryConfirmed)
                assertTrue(backend.aliases().isEmpty())
                live.close()
                live = open()
            }
            runBlocking {
                assertEquals(ActivationStep.COMPLETE, live.confirmRecovery().step)
                assertEquals(WalletUnitActivationState.OPERATIONAL, live.finishActivation().state)
            }
            val expectedPaths = listOf("/api/selfcare/enrollment/start", "/api/selfcare/enrollment/complete")
            assertEquals(if (loseCompleteResponse) expectedPaths + expectedPaths.first() else expectedPaths, paths)
            assertEquals(listOf(PasskeyRequest.CREATE, PasskeyRequest.GET), passkeys.requests.map { it.first })
            assertRegistrationOptions(passkeys.requests.first().second, "wallet-account", challenge)
            assertEquals(mapOf(
                "rpId" to SELF_CARE_RP_ID, "challenge" to confirmation, "userVerification" to "required",
                "allowCredentials" to listOf(mapOf("type" to "public-key", "id" to PASSKEY_ID)),
            ), passkeys.requests.last().second)
            assertEquals(setOf("attempt_id", "binding_secret", "physical_device_evidence"),
                objectOf(provider.requests.last().body.toByteArray()).keys)
        }
    }

    private fun assertRegistrationOptions(options: Map<String, Any>, userHandle: String, challenge: String) {
        assertEquals(challenge, options["challenge"])
        assertEquals(SELF_CARE_RP_ID, (options["rp"] as Map<*, *>)["id"])
        assertEquals(userHandle, (options["user"] as Map<*, *>)["id"])
        assertEquals("none", options["attestation"])
        assertEquals(mapOf("residentKey" to "required", "userVerification" to "required"), options["authenticatorSelection"])
        assertEquals(listOf(mapOf("type" to "public-key", "alg" to -7L)), options["pubKeyCredParams"])
    }

    private class TestRecoveryPasskeys : RecoveryPasskeys {
        val requests = mutableListOf<Pair<PasskeyRequest, Map<String, Any>>>()

        override fun requireAvailable() = Unit

        override suspend fun exchange(request: PasskeyRequest, options: String): String {
            val fields = objectOf(options.toByteArray())
            requests += request to fields
            val challenge = fields.getValue("challenge") as String
            val response = when (request) {
                PasskeyRequest.CREATE -> mapOf(
                    "clientDataJSON" to b64(clientData(challenge, origin = ANDROID_ORIGIN)),
                    "attestationObject" to b64(byteArrayOf(-1, 0)),
                )
                PasskeyRequest.GET -> mapOf(
                    "clientDataJSON" to b64(clientData(challenge, "webauthn.get", ANDROID_ORIGIN)),
                    "authenticatorData" to b64(byteArrayOf(1, 2)), "signature" to b64(byteArrayOf(3, 4)),
                )
            }
            val responseJson = json(response).decodeToString()
            val fieldsWithOptionalUser = if (request == PasskeyRequest.GET) {
                responseJson.dropLast(1) + ""","userHandle":null}"""
            } else responseJson
            return """{"type":"public-key","rawId":"$PASSKEY_ID","response":$fieldsWithOptionalUser}"""
        }
    }

    @Test
    fun fullSelfCareOmitsRegistrationOnlyAfterConfirmationForThePendingAttempt() {
        ActivationProvider().use { provider ->
            var enrolledAttempt = "unrelated-attempt"
            val gateway = gateway(
                manager(TestBackend()), provider,
                registrar = LiveRecoveryRegistrar { _, _, _, _, _ -> LiveRecoveryEnrollment.FullSelfCareConfirmed(enrolledAttempt) },
                overlay = true,
            )
            runBlocking { gateway.beginActivation() }
            liveFailure(LiveIssue.AUTHORIZATION_REQUIRED) { gateway.confirmRecovery() }
            liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
            assertEquals(ActivationStep.RECOVERY, runBlocking { gateway.snapshot().activation.step })
            enrolledAttempt = "bootstrap-attempt"
            runBlocking {
                assertEquals(ActivationStep.COMPLETE, gateway.confirmRecovery().step)
                assertEquals(WalletUnitActivationState.OPERATIONAL, gateway.finishActivation().state)
            }
            assertEquals(
                setOf("attempt_id", "binding_secret", "physical_device_evidence"),
                objectOf(provider.requests.last().body.toByteArray()).keys,
            )
        }
    }

    @Test
    fun absentFailedOrUnboundRecoveryEnrollmentLeavesFinishUnavailable() {
        val cases = listOf(
            null to LiveIssue.AUTHORIZATION_REQUIRED,
            LiveRecoveryRegistrar { _, _, _, _, _ -> error("Registration provider unavailable") } to LiveIssue.FLOW_UNAVAILABLE,
            LiveRecoveryRegistrar { _, _, _, _, _ -> standardEnrollment("other-challenge") } to LiveIssue.AUTHORIZATION_REQUIRED,
        )
        for ((registrar, issue) in cases) {
            ActivationProvider().use { provider ->
                val backend = TestBackend()
                val gateway = gateway(manager(backend), provider, registrar = registrar)
                liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.confirmRecovery() }
                runBlocking { gateway.beginActivation() }
                liveFailure(issue) { gateway.confirmRecovery() }
                liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
                assertEquals(ActivationStep.RECOVERY, runBlocking { gateway.snapshot().activation.step })
                assertEquals(1, provider.requests.size)
                assertTrue(backend.aliases().isEmpty())
            }
        }
    }

    @Test
    fun lostResponseReplaysAnIdenticalRequestAfterRestartAndRecoversTheBearer() {
        ActivationProvider().use { provider ->
            val backend = TestBackend()
            val spent = mutableSetOf<String>()
            val journalFile = Files.createTempFile("activation-test", ".vault")
            val cipher = AesGcmWalletCipher(KeyGenerator.getInstance("AES").apply { init(256) }.generateKey())
            val vault = EncryptedWalletStorage(
                { Files.readAllBytes(journalFile).takeIf { it.isNotEmpty() } },
                { Files.write(journalFile, it) },
                cipher,
            )
            fun journal() = EncryptedLiveActivationStateStore(vault, "provider-scope")
            try {
                val first = gateway(manager(backend, spent), provider, store = journal())
                runBlocking { first.beginActivation(); first.confirmRecovery() }
                provider.dropActivationResponse = true
                liveFailure(LiveIssue.UNREACHABLE) { first.finishActivation() }
                assertTrue(runBlocking { first.snapshot().activation.activationSubmitted })
                liveFailure(LiveIssue.REQUEST_REFUSED) { first.cancelActivation() }
                first.close()
                val pending = checkNotNull(journal().load().pending)
                assertTrue(pending.recoveryConfirmed)
                assertEquals("unit-pop-1", pending.keyId)
                assertArrayEquals(provider.requests.last().body.toByteArray(), pending.activationRequest)
                assertEquals(1, backend.aliases().size)
                assertEquals(1, backend.signCount)

                provider.dropActivationResponse = false
                provider.activationResponse = ("""{
                    "state": "OPERATIONAL", "unit_handle": "wallet-unit", "account_handle": "wallet-account",
                    "idempotent_replay": true, "session_token": null, "session_handle": "original-session",
                    "session_expires_at": "2040-01-01T01:00:00Z"
                }""").toByteArray()
                val reopened = gateway(manager(backend, spent), provider, registrar = null, store = journal())
                runBlocking {
                    assertEquals(ActivationStep.COMPLETE, reopened.beginActivation().step)
                    val active = reopened.finishActivation()
                    assertEquals(WalletUnitActivationState.OPERATIONAL, active.state)
                    assertEquals("renewed-session", active.sessionHandle)
                    assertEquals(Instant.parse("2040-01-01T02:00:00Z"), active.sessionExpiresAt)
                    reopened.authenticatedWalletProviderRequest(AUTHENTICATED_PATH, emptyMap())
                }
                assertNull(journal().load().pending)
                assertEquals("renewed-session", journal().load().unit?.sessionHandle)
                assertEquals(1, backend.generatedChallenges.size)
                assertEquals(1, backend.aliases().size)
                assertTrue(backend.destroyedAliases.isEmpty())
                assertEquals(2, backend.signCount)

                val requests = provider.requests.toList()
                assertEquals(6, requests.size)
                assertProviderRequest(requests[1], "/v1/bootstrap/activate")
                assertProviderRequest(requests[2], "/v1/bootstrap/activate")
                assertEquals(requests[1].body, requests[2].body)
                assertReauthentication(requests[3], requests[4])
                assertProviderRequest(requests[5], AUTHENTICATED_PATH, bearer = "renewed-bearer")
                reopened.close()

                // The operational unit survives, and the bearer must be obtained again after restart.
                val operational = gateway(manager(backend, spent), provider, store = journal())
                runBlocking { operational.authenticatedWalletProviderRequest(AUTHENTICATED_PATH, emptyMap()) }
                val refreshed = provider.requests.toList().drop(6)
                assertEquals(3, refreshed.size)
                assertReauthentication(refreshed[0], refreshed[1])
                assertProviderRequest(refreshed[2], AUTHENTICATED_PATH, bearer = "renewed-bearer")
            } finally {
                Files.delete(journalFile)
            }
        }
    }

    @Test
    fun deterministicHttpRefusalDestroysTheStagedKeyAndClearsTheAttempt() {
        ActivationProvider().use { provider ->
            provider.activationStatus = 400
            provider.activationResponse = json(mapOf("error" to "WUA_INVALID_REQUEST"))
            val backend = TestBackend().apply { entries["unrelated-key"] = null }
            val store = InMemoryLiveActivationStateStore()
            val gateway = gateway(manager(backend), provider, store = store)
            runBlocking { gateway.beginActivation(); gateway.confirmRecovery() }
            liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
            assertNull(store.load().pending)
            assertEquals(listOf("unrelated-key"), backend.aliases())
            assertTrue(backend.destroyedAliases.single().startsWith("bgow.physical.unit."))
            assertEquals(WalletUnitActivationState.FAILED_NON_OPERATIONAL, runBlocking { gateway.snapshot().activation.state })
            liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
            assertEquals(2, provider.requests.size)
        }
    }

    @Test
    fun retryableClientStatusesPreserveTheExactStagedKeyAndPayload() {
        for (status in listOf(408, 425, 429, 499)) {
            ActivationProvider().use { provider ->
                provider.activationStatus = status
                val backend = TestBackend()
                val store = InMemoryLiveActivationStateStore()
                val gateway = gateway(manager(backend), provider, store = store)
                runBlocking { gateway.beginActivation(); gateway.confirmRecovery() }
                liveFailure(LiveIssue.SERVICE_UNAVAILABLE) { gateway.finishActivation() }
                val stagedAliases = backend.aliases()
                assertEquals("HTTP $status", 1, stagedAliases.size)
                assertTrue(backend.destroyedAliases.isEmpty())
                val submitted = checkNotNull(store.load().pending)
                val original = provider.requests.last().body
                assertArrayEquals(original.toByteArray(), submitted.activationRequest)
                assertTrue(runBlocking { gateway.snapshot().activation.activationSubmitted })

                provider.activationStatus = 200
                assertEquals(WalletUnitActivationState.OPERATIONAL, runBlocking { gateway.finishActivation().state })
                assertEquals(original, provider.requests.last().body)
                assertEquals(stagedAliases, backend.aliases())
                assertEquals(1, backend.generatedChallenges.size)
                assertEquals(1, backend.signCount)
                assertTrue(backend.destroyedAliases.isEmpty())
                assertNull(store.load().pending)
            }
        }
    }

    @Test
    fun revokedActivationReplayRetiresTheStagedKeyAndAllowsFreshEnrollment() {
        ActivationProvider().use { provider ->
            val backend = TestBackend().apply { entries["unrelated-key"] = null }
            val keys = manager(backend)
            var ciphertext: ByteArray? = null
            val vault = EncryptedWalletStorage(
                { ciphertext?.copyOf() }, { ciphertext = it.copyOf() },
                AesGcmWalletCipher(KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()),
            )
            fun journal() = EncryptedLiveActivationStateStore(vault, "provider-scope")
            val gateway = gateway(keys, provider, store = journal())
            runBlocking { gateway.beginActivation(); gateway.confirmRecovery() }
            provider.dropActivationResponse = true
            liveFailure(LiveIssue.UNREACHABLE) { gateway.finishActivation() }
            val stagedAlias = backend.aliases().single { it != "unrelated-key" }
            val original = provider.requests.last().body

            provider.dropActivationResponse = false
            provider.activationResponse = json(mapOf(
                "state" to "REVOKED", "idempotent_replay" to true,
                "unit_handle" to "wallet-unit", "account_handle" to "wallet-account",
            ))
            val revoked = runBlocking { gateway.finishActivation() }
            assertEquals(WalletUnitActivationState.FAILED_NON_OPERATIONAL, revoked.state)
            assertEquals(ActivationIssue.UNIT_REVOKED, revoked.issue)
            assertEquals(ActivationStep.DEVICE, revoked.step)
            assertEquals(original, provider.requests.last().body)
            assertEquals(3, provider.requests.size)
            assertEquals(listOf("unrelated-key"), backend.aliases())
            assertEquals(listOf(stagedAlias), backend.destroyedAliases)
            assertNull(journal().load().pending)
            assertNull(journal().load().unit)
            gateway.close()

            val reopened = gateway(keys, provider, store = journal())
            assertEquals(revoked, runBlocking { reopened.snapshot().activation })
            provider.bootstrap = provider.bootstrap + mapOf(
                "attempt_id" to "new-bootstrap-attempt", "unit_handle" to "new-wallet-unit",
            )
            val fresh = runBlocking { reopened.beginActivation() }
            assertEquals(ActivationStep.RECOVERY, fresh.step)
            assertEquals("new-wallet-unit", fresh.unitHandle)
            assertNull(fresh.issue)
            assertEquals("new-bootstrap-attempt", journal().load().pending?.attemptId)
            assertProviderRequest(provider.requests.last(), "/v1/bootstrap")
        }
    }

    @Test
    fun transientOrUnboundActivationRepliesPreserveThePendingKeyAndRequest() {
        val responses = listOf(
            Triple(503, emptyMap(), LiveIssue.SERVICE_UNAVAILABLE),
            Triple(409, mapOf("code" to "WUA_AMBIGUOUS_RESULT"), LiveIssue.SERVICE_UNAVAILABLE),
            Triple(200, mapOf("unit_handle" to "different-unit"), LiveIssue.MALFORMED_RESPONSE),
            Triple(200, mapOf("account_handle" to "different-account"), LiveIssue.MALFORMED_RESPONSE),
            Triple(200, mapOf("state" to "REVOKED", "account_handle" to "different-account"), LiveIssue.MALFORMED_RESPONSE),
        )
        for ((status, changes, issue) in responses) {
            ActivationProvider().use { provider ->
                provider.activationStatus = status
                provider.activationResponse = json(provider.activeFields + changes)
                val backend = TestBackend()
                val store = InMemoryLiveActivationStateStore()
                val gateway = gateway(manager(backend), provider, store = store)
                runBlocking { gateway.beginActivation(); gateway.confirmRecovery() }
                liveFailure(issue) { gateway.finishActivation() }
                assertEquals(1, backend.aliases().size)
                assertTrue(backend.destroyedAliases.isEmpty())
                assertNotNull(store.load().pending?.activationRequest)
                assertNull(store.load().unit)
            }
        }
    }

    @Test
    fun replayCommitsTheUnitEvenIfReauthenticationFailsAndTheNextRequestRecoversIt() {
        ActivationProvider().use { provider ->
            provider.activationResponse = json(provider.activeFields - "session_token" + ("idempotent_replay" to true))
            provider.sessionChallengeStatus = 503
            val backend = TestBackend()
            val store = InMemoryLiveActivationStateStore()
            val gateway = gateway(manager(backend), provider, store = store)
            runBlocking { gateway.beginActivation(); gateway.confirmRecovery() }
            liveFailure(LiveIssue.SERVICE_UNAVAILABLE) { gateway.finishActivation() }
            assertEquals(WalletUnitActivationState.OPERATIONAL, runBlocking { gateway.snapshot().activation.state })
            assertEquals(1, backend.aliases().size)
            assertNull(store.load().pending)
            provider.sessionChallengeStatus = 200
            runBlocking {
                gateway.authenticatedWalletProviderRequest(AUTHENTICATED_PATH, emptyMap())
                gateway.clearSession()
                gateway.authenticatedWalletProviderRequest(AUTHENTICATED_PATH, emptyMap())
            }
            val resumed = provider.requests.toList().drop(3)
            assertEquals(6, resumed.size)
            resumed.chunked(3).forEach { (challenge, reauthenticate, authenticated) ->
                assertReauthentication(challenge, reauthenticate)
                assertProviderRequest(authenticated, AUTHENTICATED_PATH, bearer = "renewed-bearer")
            }
        }
    }

    @Test
    fun restartAfterKeyGenerationReusesTheReservedAliasBeforeTheFirstWireRequest() {
        ActivationProvider().use { provider ->
            val backend = TestBackend()
            val spent = mutableSetOf<String>()
            val keys = manager(backend, spent)
            val store = InMemoryLiveActivationStateStore()
            runBlocking {
                val first = gateway(keys, provider, store = store)
                first.beginActivation()
                first.confirmRecovery()
            }
            val reserved = checkNotNull(store.load().pending).copy(keyId = "unit-pop-1")
            store.save(LiveActivationState(pending = reserved))
            keys.create(reserved.unitHandle, WalletKeyPurpose.UNIT_POP, checkNotNull(reserved.keyId), DEVICE_CHALLENGE.toByteArray())
            val restarted = gateway(manager(backend, spent), provider, store = store)
            assertEquals(WalletUnitActivationState.OPERATIONAL, runBlocking { restarted.finishActivation().state })
            assertEquals(1, backend.generatedChallenges.size)
            assertEquals(1, backend.signCount)
        }
    }

    @Test
    fun signingFailureDestroysTheKeyBeforeContactingTheActivationRoute() {
        ActivationProvider().use { provider ->
            val backend = TestBackend().apply { signerUnavailable = true }
            val gateway = gateway(manager(backend), provider)
            runBlocking { gateway.beginActivation(); gateway.confirmRecovery() }
            liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
            assertTrue(backend.aliases().isEmpty())
            assertEquals(1, backend.destroyedAliases.size)
            assertEquals("/wallet_provider/v1/bootstrap", provider.requests.single().path)
        }
    }

    @Test
    fun bootstrapCanBeResumedCancelledOrAbortedBeforeGeneratingAKey() {
        ActivationProvider().use { provider ->
            val backend = TestBackend()
            val gateway = gateway(manager(backend), provider)
            liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
            liveFailure(LiveIssue.FLOW_UNAVAILABLE) { gateway(null, provider).beginActivation() }
            liveFailure(LiveIssue.FLOW_UNAVAILABLE) { gateway(null, provider).finishActivation() }
            runBlocking {
                val pending = gateway.beginActivation()
                assertEquals(pending, gateway.beginActivation())
                assertEquals(WalletUnitActivationState.CANCELLED_NON_OPERATIONAL, gateway.cancelActivation().state)
            }
            liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
            runBlocking {
                gateway.beginActivation()
                gateway.confirmRecovery()
                val failed = gateway.finishActivation(failBootstrap = true)
                assertEquals(WalletUnitActivationState.FAILED_NON_OPERATIONAL, failed.state)
                assertEquals(ActivationIssue.BOOTSTRAP_FAILED, failed.issue)
                assertEquals(failed, gateway.snapshot().activation)
            }
            liveFailure(LiveIssue.REQUEST_REFUSED) { gateway.finishActivation() }
            assertEquals(List(2) { "/wallet_provider/v1/bootstrap" }, provider.requests.map { it.path })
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

    private fun assertProviderRequest(request: Request, path: String, bearer: String? = null) {
        assertEquals("/wallet_provider$path", request.path)
        assertEquals("POST", request.method)
        val allowed = setOf("host", "user-agent", "accept", "accept-encoding", "content-type", "content-length")
        assertEquals(if (bearer == null) allowed else allowed + "authorization", request.headers.keys)
        assertTrue(request.headers.values.all { it.size == 1 })
        assertEquals("application/json", request.headers.getValue("content-type").single())
        assertEquals("identity", request.headers.getValue("accept-encoding").single())
        assertEquals(request.body.toByteArray().size.toString(), request.headers.getValue("content-length").single())
        if (bearer != null) assertEquals("Bearer $bearer", request.headers.getValue("authorization").single())
    }

    private fun assertReauthentication(challenge: Request, reauthenticate: Request) {
        assertProviderRequest(challenge, "/v1/unit/session/challenge")
        assertEquals(mapOf("unit_handle" to "wallet-unit"), objectOf(challenge.body.toByteArray()))
        assertProviderRequest(reauthenticate, "/v1/unit/session/reauthenticate")
        val fields = objectOf(reauthenticate.body.toByteArray())
        assertEquals(setOf("unit_handle", "challenge_id", "key_id", "proof_signature"), fields.keys)
        assertEquals("wallet-unit", fields["unit_handle"])
        assertEquals(SESSION_CHALLENGE_ID, fields["challenge_id"])
        assertEquals("unit-pop-1", fields["key_id"])
        val proof = fields["proof_signature"] as String
        val signature = Base64.getDecoder().decode(proof)
        assertEquals(proof, Base64.getEncoder().encodeToString(signature))
        assertTrue(Signature.getInstance("SHA256withECDSA").run {
            initVerify(certificate("activation-leaf").publicKey)
            update("bgow-unit-session-v1\nwallet-unit\n$SESSION_CHALLENGE_ID\n$SESSION_CHALLENGE".toByteArray(Charsets.UTF_8))
            verify(signature)
        })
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

    private fun gateway(
        keys: AndroidHardwareKeyStore?,
        provider: ActivationProvider? = null,
        registrar: LiveRecoveryRegistrar? = LiveRecoveryRegistrar { _, _, _, _, challenge -> standardEnrollment(challenge) },
        overlay: Boolean = false,
        store: LiveActivationStateStore = InMemoryLiveActivationStateStore(),
        fullSelfCareRegistrar: LiveRecoveryRegistrar? = registrar,
    ) = LiveSyntheticHttpGateway(
        provider?.settings ?: LiveSettings(), provider?.transport ?: ProductionTransport, checkpoints,
        physicalWalletKeys = keys, recoveryRegistrar = registrar, fullSelfCareOverlay = overlay, activationStore = store,
        fullSelfCareRegistrar = fullSelfCareRegistrar,
        clock = Clock.fixed(Instant.parse("2040-01-01T00:00:00Z"), ZoneOffset.UTC),
    )

    private data class Request(val path: String, val method: String, val headers: Map<String, List<String>>, val body: String)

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
            "webauthn_challenge" to WEBAUTHN_CHALLENGE,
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
            "session_token" to "first-bearer",
        )
        @Volatile var activationStatus = 200
        @Volatile var activationResponse = json(activeFields)
        @Volatile var dropActivationResponse = false
        @Volatile var sessionChallengeStatus = 200

        init {
            server.createContext("/") { exchange ->
                exchange.use {
                    val path = exchange.requestURI.path
                    val payload = exchange.requestBody.readBytes().decodeToString()
                    val headers = exchange.requestHeaders.entries.associate { (name, values) -> name.lowercase() to values.toList() }
                    requests.add(Request(path, exchange.requestMethod, headers, payload))
                    if (path == "/wallet_provider/v1/bootstrap/activate" && dropActivationResponse) return@use
                    val (code, response) = when (path) {
                        "/wallet_provider/v1/bootstrap" -> 200 to json(bootstrap)
                        "/wallet_provider/v1/bootstrap/activate" -> activationStatus to activationResponse
                        "/wallet_provider/v1/unit/session/challenge" -> sessionChallengeStatus to json(mapOf(
                            "challenge_id" to SESSION_CHALLENGE_ID,
                            "challenge" to SESSION_CHALLENGE,
                            "expires_at" to "2040-01-01T00:02:00Z",
                        ))
                        "/wallet_provider/v1/unit/session/reauthenticate" -> 200 to json(mapOf(
                            "session_handle" to "renewed-session",
                            "session_expires_at" to "2040-01-01T02:00:00Z",
                            "session_token" to "renewed-bearer",
                        ))
                        "/wallet_provider$AUTHENTICATED_PATH" -> 200 to json(emptyMap<String, String>())
                        else -> 404 to json(emptyMap<String, String>())
                    }
                    exchange.responseHeaders.set("Content-Type", "application/json")
                    val chunked = path == "/wallet_provider/v1/unit/session/reauthenticate"
                    exchange.sendResponseHeaders(code, if (chunked) 0 else response.size.toLong())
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
        var signCount = 0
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
            signCount++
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
        val checkpoints = object : CatalogueCheckpointStore {
            override fun read(): CatalogueCheckpoint? = null
            override fun commit(expected: CatalogueCheckpoint?, checkpoint: CatalogueCheckpoint) = false
        }

        const val DEVICE_CHALLENGE = "bootstrap-device-challenge"
        const val WEBAUTHN_CHALLENGE = "bootstrap-webauthn-challenge"
        const val SESSION_CHALLENGE = "session-challenge-value"
        const val SESSION_CHALLENGE_ID = "session-challenge-id"
        const val AUTHENTICATED_PATH = "/v1/device-evidence/apple-assertion/challenge"
        const val PASSKEY_ID = "AQIDBA"
        const val ANDROID_ORIGIN = "android:apk-key-hash:wallet-signing-certificate"

        fun clientData(challenge: String, type: String = "webauthn.create", origin: String = SELF_CARE_ORIGIN) = json(mapOf(
            "type" to type, "challenge" to challenge, "origin" to origin,
        ))

        fun b64(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

        fun standardEnrollment(challenge: String) = LiveRecoveryEnrollment.WebAuthn(clientData(challenge), byteArrayOf(-1, 0))

        fun challenge(start: Int = 1) = ByteArray(16) { (start + it).toByte() }

        fun certificate(name: String): X509Certificate =
            requireNotNull(PhysicalWalletKeysTest::class.java.getResourceAsStream("/attestation/$name.pem")).use {
                CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
            }
    }
}
