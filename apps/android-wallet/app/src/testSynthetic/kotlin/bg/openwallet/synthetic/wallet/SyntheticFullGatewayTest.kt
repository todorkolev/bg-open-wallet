package bg.openwallet.synthetic.wallet

import bg.openwallet.androidwallet.*
import bg.openwallet.androidwallet.demo.DemoCbor
import bg.openwallet.androidwallet.demo.SyntheticCorePrimitives
import bg.openwallet.synthetic.wallet.demo.*
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.storage.AesGcmWalletCipher
import bg.openwallet.synthetic.wallet.storage.EncryptedWalletStorage
import bg.openwallet.synthetic.wallet.zkp.AgePredicateProver
import bg.openwallet.synthetic.wallet.zkp.LongfellowAndroidProver
import bg.openwallet.synthetic.wallet.zkp.PredicateProofDetails
import bg.openwallet.synthetic.wallet.zkp.VerifiedAgeProof
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import javax.crypto.KeyGenerator
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class SyntheticFullGatewayTest {
    private class TestClock(var epoch: Long = Instant.now().epochSecond) : Clock() {
        override fun instant() = Instant.ofEpochSecond(epoch)
        override fun getZone(): ZoneId = ZoneId.of("UTC")
        override fun withZone(zone: ZoneId) = fixed(instant(), zone)
    }

    private class Vault {
        val clock = TestClock()
        private var bytes: ByteArray? = null
        private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val storage = EncryptedDemoStorage(EncryptedWalletStorage({ bytes?.copyOf() }, { bytes = it.copyOf() }, AesGcmWalletCipher(key)))
        val proofDetails = PredicateProofDetails("test engine", LongfellowAndroidProver.CIRCUIT_SHA256, 4, 2)
        val proofInputs = mutableListOf<Pair<ByteArray, ByteArray>>()
        var proofFailure: FullIssue? = null
        var advanceWhileProving = 0L
        private val prover = AgePredicateProver { input ->
            proofInputs.add(input.issuerSigned.copyOf() to input.transcript.copyOf())
            proofFailure?.let { throw FullRefusal(it) }
            clock.epoch += advanceWhileProving
            VerifiedAgeProof(byteArrayOf(1, 2, 3), proofDetails)
        }
        fun open() = SyntheticDemoGateway(storage, clock, ageProver = prover)

        suspend fun activated() = open().also {
            it.beginActivation()
            it.confirmRecovery()
            assertEquals(WalletUnitActivationState.OPERATIONAL, it.finishActivation().state)
        }
    }

    @Test
    fun catalogueBlocksForeignBeforeIssuingAndDomesticCardsRoundTrip() = runBlocking {
        val vault = Vault()
        val wallet = vault.activated()
        val flow = wallet.full
        assertEquals(DemoIssuer.entries.map(DemoIssuer::descriptor), flow.issuerCatalogue())
        refuse(FullIssue.CROSS_BORDER_ISSUANCE_BLOCKED) { flow.startMembership(DemoIssuer.CROSS_BORDER.descriptor, MembershipMode.IMMEDIATE) }
        assertTrue(wallet.snapshot().history.isEmpty())
        assertTrue(wallet.snapshot().credentials.isEmpty())

        val pending = flow.startMembership(DemoIssuer.MEMBERSHIP_A.descriptor, MembershipMode.DEFERRED)
        assertTrue(pending.pending)
        assertTrue(wallet.snapshot().credentials.isEmpty())
        refuse(FullIssue.REQUEST_EXPIRED) { flow.finishMembership("wrong-reference") }
        assertEquals(1, flow.finishMembership(pending.reference).count)
        refuse(FullIssue.REQUEST_EXPIRED) { flow.finishMembership(pending.reference) }
        assertEquals(2, flow.startMembership(DemoIssuer.MEMBERSHIP_B.descriptor, MembershipMode.BATCH).count)
        assertEquals(1, flow.startMembership(DemoIssuer.MEMBERSHIP_B.descriptor, MembershipMode.REISSUE).count)
        refuse(FullIssue.INVALID_ISSUANCE_MODE) { flow.startMembership(DemoIssuer.MEMBERSHIP_B.descriptor, MembershipMode.IMMEDIATE) }

        val restarted = vault.open()
        assertEquals(setOf(DemoIssuer.MEMBERSHIP_A.descriptor.id, DemoIssuer.MEMBERSHIP_B.descriptor.id), restarted.snapshot().credentials.map { it.id }.toSet())
        assertEquals(listOf(1, 2, 1), restarted.snapshot().history.map { (it.payload as CredentialIssuancePayload).issuedCount })
        assertEquals(TransactionType.CredentialReissuance, restarted.snapshot().history.last().envelope.transactionType)
        restarted.removeCredential(CredentialKind.MEMBERSHIP, DemoIssuer.MEMBERSHIP_A.descriptor.id)
        assertEquals(DemoIssuer.MEMBERSHIP_B.descriptor.id, vault.open().snapshot().credentials.single().id)
        assertEquals(1, vault.open().full.startMembership(DemoIssuer.MEMBERSHIP_A.descriptor, MembershipMode.IMMEDIATE).count)
    }

    @Test
    fun peerModesUseRealEngagementAndPurgeReceivedBufferOnAllOutcomes() = runBlocking {
        val wallet = Vault().activated()
        val flow = wallet.full
        refuse(FullIssue.AGE_REQUIRED) { flow.startPeerHolder() }
        wallet.issueProofOfAge()
        val engagement = flow.startPeerHolder()
        assertArrayEquals(engagement.encodedDeviceEngagement, unb64(engagement.qrUri.removePrefix("mdoc:")))
        assertTrue(flow.authorizePeerHolder(engagement.qrUri, PeerTrust.CURRENT, true))
        refuse(FullIssue.PEER_REPLAY) { flow.authorizePeerHolder(engagement.qrUri, PeerTrust.CURRENT, true) }
        assertTrue(runCatching { engagement.establish(p256().public) }.isFailure)
        val declined = flow.startPeerHolder()
        assertFalse(flow.authorizePeerHolder(declined.qrUri, PeerTrust.CURRENT, false))
        assertTrue(runCatching { declined.establish(p256().public) }.isFailure)

        val current = flow.makeDemoPeer(PeerTrust.CURRENT)
        val replay = current.copyOf()
        assertTrue(flow.verifyPeer(current))
        assertTrue(current.all { it == 0.toByte() })
        refuse(FullIssue.PEER_REPLAY) { flow.verifyPeer(replay) }
        assertTrue(replay.all { it == 0.toByte() })
        listOf(PeerTrust.UNTRUSTED to FullIssue.PEER_UNTRUSTED, PeerTrust.REVOKED to FullIssue.PEER_REVOKED).forEach { (trust, issue) ->
            val rejected = flow.makeDemoPeer(trust)
            refuse(issue) { flow.verifyPeer(rejected) }
            assertTrue(rejected.all { it == 0.toByte() })
        }
        val malformed = "invalid".toByteArray()
        refuse(FullIssue.INVALID_ENGAGEMENT) { flow.verifyPeer(malformed) }
        assertTrue(malformed.all { it == 0.toByte() })
        val history = wallet.snapshot().history.filter { it.envelope.transactionType == TransactionType.Presentation }
        assertTrue(history.isNotEmpty())
        assertTrue(history.all { (it.payload as PresentationPayload).requestedClaimIdentifiers == listOf("age_over_18") })
        history.forEach { assertFalse(String(SyntheticCorePrimitives.history(it)).contains("mdoc:")) }
    }

    @Test
    fun peerQuotaCountsAmbiguousAndFailedDeliveryAcrossRestartAndExpires() = runBlocking {
        val vault = Vault()
        val flow = vault.activated().full
        repeat(5) { flow.makeDemoPeer(PeerTrust.CURRENT).fill(0) }
        val restarted = vault.open().full
        refuse(FullIssue.PEER_QUOTA_EXCEEDED) { restarted.makeDemoPeer(PeerTrust.CURRENT) }
        vault.clock.epoch += 3600
        assertTrue(restarted.verifyPeer(restarted.makeDemoPeer(PeerTrust.CURRENT)))
    }

    @Test
    fun predicateRequiresConsentAndConsumesASeparateAgeKeyBeforeReturn() = runBlocking {
        val vault = Vault()
        val wallet = vault.activated()
        val flow = wallet.full
        refuse(FullIssue.AGE_REQUIRED) { flow.startAgePredicate() }
        wallet.issueProofOfAge()
        val denied = flow.startAgePredicate()
        assertNull(flow.finishAgePredicate(denied.id, false))
        assertTrue(vault.proofInputs.isEmpty())
        assertEquals(0, vault.storage.load().wallet.full.consumedAgeOrdinal)
        val request = flow.startAgePredicate()
        assertEquals(vault.proofDetails, flow.finishAgePredicate(request.id, true))
        refuse(FullIssue.PREDICATE_REPLAY) { flow.finishAgePredicate(request.id, true) }
        val restarted = vault.open()
        refuse(FullIssue.PREDICATE_REPLAY) { restarted.full.finishAgePredicate(request.id, true) }
        val state = vault.storage.load().wallet
        assertEquals(1, state.full.consumedAgeOrdinal)
        val age = state.credentials.single() as StoredCredential.Age
        assertTrue(age.privateKeys.first().isEmpty())
        assertTrue(age.ageMdocs.first().isEmpty())
        val (issuerSigned, transcript) = vault.proofInputs.single()
        assertEquals(age.verifiedCredentials().first()["mdoc_sha256"], digest(issuerSigned))
        val mdoc = DemoCbor.decode(issuerSigned) as Map<*, *>
        val namespace = mdoc["nameSpaces"] as Map<*, *>
        assertEquals(setOf(AGE_TYPE), namespace.keys)
        val item = (namespace[AGE_TYPE] as List<*>).single() as DemoCbor.Tag
        val claim = DemoCbor.decode(item.value as ByteArray) as Map<*, *>
        assertEquals(DisclosureMinimizer.AGE_ATTRIBUTE, claim["elementIdentifier"])
        assertEquals(true, claim["elementValue"])
        val handover = (DemoCbor.decode(transcript) as List<*>).last() as List<*>
        assertTrue(handover.containsAll(listOf(AGE_PREDICATE, request.id, request.expires)))
        val history = restarted.snapshot().history.filter { it.envelope.transactionType == TransactionType.Presentation }
        val success = history.single { it.envelope.transactionResult == TransactionResult.Completed }
        assertEquals(listOf(AGE_PREDICATE_CLAIM), (success.payload as PresentationPayload).presentedClaimIdentifiers)
        val projection = String(SyntheticCorePrimitives.history(success))
        assertFalse(projection.contains("1980") || projection.contains("1990") || projection.contains(request.id))
        assertEquals(vault.proofDetails, restarted.full.finishAgePredicate(restarted.full.startAgePredicate().id, true))
        assertFalse(issuerSigned.contentEquals(vault.proofInputs.last().first))
        assertFalse(transcript.contentEquals(vault.proofInputs.last().second))
    }

    @Test
    fun predicateExpiresWithoutConsumingAnAgeKey() = runBlocking {
        val vault = Vault()
        val wallet = vault.activated()
        wallet.issueProofOfAge()
        val request = wallet.full.startAgePredicate()
        vault.clock.epoch = request.expires
        refuse(FullIssue.REQUEST_EXPIRED) { wallet.full.finishAgePredicate(request.id, true) }
        assertEquals(0, vault.storage.load().wallet.full.consumedAgeOrdinal)
    }

    @Test
    fun nativeProofFailureAndExpiryDuringProvingLeaveTheSlotAvailable() = runBlocking {
        val vault = Vault()
        val wallet = vault.activated()
        wallet.issueProofOfAge()
        val flow = wallet.full
        val failed = flow.startAgePredicate()
        vault.proofFailure = FullIssue.PREDICATE_PROOF_FAILED
        refuse(FullIssue.PREDICATE_PROOF_FAILED) { flow.finishAgePredicate(failed.id, true) }
        assertEquals(0, vault.storage.load().wallet.full.consumedAgeOrdinal)

        vault.proofFailure = null
        vault.advanceWhileProving = 120
        val stale = flow.startAgePredicate()
        refuse(FullIssue.REQUEST_EXPIRED) { flow.finishAgePredicate(stale.id, true) }
        assertEquals(0, vault.storage.load().wallet.full.consumedAgeOrdinal)
        assertArrayEquals(vault.proofInputs.first().first, vault.proofInputs.last().first)
    }

    @Test
    fun allPinnedTs12TypesBindExactPayloadAndDistinctFactors() = runBlocking {
        val wallet = Vault().activated()
        val flow = wallet.full
        for (type in PaymentType.entries) {
            val review = flow.startPayment(type, PaymentScenario.SIGNED)
            val pin = DEMO_PIN.toCharArray()
            val response = flow.authorizePayment(review, true, pin, false)
            assertTrue(pin.all { it == '0' })
            val claims = objectOf(unb64(response.response.split('.')[1]))
            assertEquals(listOf("pop", "pin"), claims["amr"])
            assertEquals(listOf(b64(sha(json(mapOf("type" to type.urn, "payload" to review.payload))))), claims["transaction_data_hashes"])
            assertEquals(review.id, claims["transaction_id"])
            assertEquals(PAYMENT_PARTY.contact, claims["aud"])
            assertEquals("direct_post.jwt", claims["response_mode"])
            assertNotNull(claims["nonce"])
            assertFalse(response.response.contains(DEMO_PIN))
            flow.acceptPayment(response, PaymentStatus.CURRENT)
            refuse(FullIssue.DUPLICATE_JTI) { flow.acceptPayment(response, PaymentStatus.CURRENT) }
        }
        val history = wallet.snapshot().history
        assertEquals(4, history.size)
        history.forEach {
            val raw = String(SyntheticCorePrimitives.history(it))
            assertFalse(raw.contains(DEMO_PIN) || raw.contains("BG00TEST") || raw.contains(DEMO_PAYEE_NAME))
        }
    }

    @Test
    fun paymentRejectsAlterationWrongSignatureMissingFactorAndUnconfirmedUnsignedRequest() = runBlocking {
        val flow = Vault().activated().full
        refuse(FullIssue.INVALID_REQUEST_SIGNATURE) { flow.startPayment(PaymentType.PAYMENT, PaymentScenario.INVALID_SIGNATURE) }
        val review = flow.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
        val altered = review.copy(payload = review.payload + ("amount" to 900L))
        refuse(FullIssue.ALTERED_PAYMENT) { flow.authorizePayment(altered, true, DEMO_PIN.toCharArray(), false) }
        refuse(FullIssue.REQUEST_EXPIRED) { flow.authorizePayment(review, true, DEMO_PIN.toCharArray(), false) }

        val unsigned = flow.startPayment(PaymentType.PAYMENT, PaymentScenario.UNSIGNED)
        assertTrue(unsigned.unsigned)
        refuse(FullIssue.UNSIGNED_CONFIRMATION_REQUIRED) { flow.authorizePayment(unsigned, true, DEMO_PIN.toCharArray(), false) }
        refuse(FullIssue.MISSING_FACTOR) { flow.authorizePayment(unsigned, false, DEMO_PIN.toCharArray(), true) }
        flow.acceptPayment(flow.authorizePayment(unsigned, true, DEMO_PIN.toCharArray(), true), PaymentStatus.CURRENT)
    }

    @Test
    fun paymentStatusFailsClosedAndConsumesResponseEvenWhenUnavailable() = runBlocking {
        val vault = Vault()
        val flow = vault.activated().full
        for (status in listOf(PaymentStatus.STALE, PaymentStatus.UNKNOWN)) {
            val review = flow.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
            val response = flow.authorizePayment(review, true, DEMO_PIN.toCharArray(), false)
            refuse(FullIssue.PSP_STATUS_UNAVAILABLE) { flow.acceptPayment(response, status) }
            refuse(FullIssue.DUPLICATE_JTI) { flow.acceptPayment(response, PaymentStatus.CURRENT) }
        }
        assertEquals(2, vault.storage.load().wallet.full.paymentReplay.size)
    }

    @Test
    fun localPinLocksAfterFiveFailuresAndPaymentCancellationClearsConsent() = runBlocking {
        val vault = Vault()
        val flow = vault.activated().full
        val review = flow.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
        repeat(5) { refuse(FullIssue.MISSING_FACTOR) { flow.authorizePayment(review, true, "000000".toCharArray(), false) } }
        refuse(FullIssue.PIN_LOCKED) { flow.authorizePayment(review, true, DEMO_PIN.toCharArray(), false) }
        vault.clock.epoch += 600
        val next = flow.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
        flow.cancelPayment(next.id)
        refuse(FullIssue.REQUEST_EXPIRED) { flow.authorizePayment(next, true, DEMO_PIN.toCharArray(), false) }
        val fresh = flow.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
        assertNotNull(flow.authorizePayment(fresh, true, DEMO_PIN.toCharArray(), false))
    }

    @Test
    fun localPinCounterAndLockoutSurviveWalletRestart() = runBlocking {
        val vault = Vault()
        vault.activated()
        repeat(5) { index ->
            val flow = vault.open().full
            val review = flow.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
            refuse(FullIssue.MISSING_FACTOR) { flow.authorizePayment(review, true, "000000".toCharArray(), false) }
            assertEquals(index + 1, vault.storage.load().wallet.full.paymentPinFailures.size)
        }

        vault.clock.epoch += 599
        val locked = vault.open().full
        val lockedReview = locked.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
        refuse(FullIssue.PIN_LOCKED) { locked.authorizePayment(lockedReview, true, DEMO_PIN.toCharArray(), false) }

        vault.clock.epoch++
        val reopened = vault.open().full
        val review = reopened.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
        assertNotNull(reopened.authorizePayment(review, true, DEMO_PIN.toCharArray(), false))
    }

    @Test
    fun userConfiguredPaymentPinPersistsReplacesSamplePinAndRequiresCurrentPinToChange() = runBlocking {
        val vault = Vault()
        val wallet = vault.activated()
        assertFalse(wallet.snapshot().hasPaymentPin)

        refuse(FullIssue.INVALID_PIN) { wallet.full.configurePaymentPin(null, "1234".toCharArray()) }
        val customPin = "739104".toCharArray()
        wallet.full.configurePaymentPin(null, customPin)
        assertTrue(customPin.all { it == '0' })
        assertTrue(wallet.snapshot().hasPaymentPin)

        val reopened = vault.open()
        assertTrue(reopened.snapshot().hasPaymentPin)
        val review = reopened.full.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
        refuse(FullIssue.MISSING_FACTOR) { reopened.full.authorizePayment(review, true, DEMO_PIN.toCharArray(), false) }
        val response = reopened.full.authorizePayment(review, true, "739104".toCharArray(), false)
        reopened.full.acceptPayment(response, PaymentStatus.CURRENT)

        refuse(FullIssue.MISSING_FACTOR) { reopened.full.configurePaymentPin(null, "551199".toCharArray()) }
        refuse(FullIssue.MISSING_FACTOR) { reopened.full.configurePaymentPin("000000".toCharArray(), "551199".toCharArray()) }
        reopened.full.configurePaymentPin("739104".toCharArray(), "551199".toCharArray())

        val afterChange = vault.open().full
        val next = afterChange.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
        refuse(FullIssue.MISSING_FACTOR) { afterChange.authorizePayment(next, true, "739104".toCharArray(), false) }
        assertNotNull(afterChange.authorizePayment(next, true, "551199".toCharArray(), false))
    }

    @Test
    fun confirmPaymentWithDeviceBiometricAndCredentialEmitDistinctAmrAndEnforceBinding() = runBlocking {
        val vault = Vault()
        val wallet = vault.activated()
        val flow = wallet.full

        // Biometric confirmation emits amr = ["pop", "bio"] across all TS12 transaction types.
        for (type in PaymentType.entries) {
            val review = flow.startPayment(type, PaymentScenario.SIGNED)
            val response = flow.confirmPaymentWithDevice(review, PaymentDeviceAuthKind.BIOMETRIC, false)
            val claims = objectOf(unb64(response.response.split('.')[1]))
            assertEquals(listOf("pop", "bio"), claims["amr"])
            assertEquals(
                listOf(b64(sha(json(mapOf("type" to type.urn, "payload" to review.payload))))),
                claims["transaction_data_hashes"],
            )
            assertEquals(review.id, claims["transaction_id"])
            assertEquals(PAYMENT_PARTY.contact, claims["aud"])
            assertEquals("direct_post.jwt", claims["response_mode"])
            assertNotNull(claims["nonce"])
            flow.acceptPayment(response, PaymentStatus.CURRENT)
            refuse(FullIssue.DUPLICATE_JTI) { flow.acceptPayment(response, PaymentStatus.CURRENT) }
        }

        // Device credential (OS PIN/pattern/passcode) emits amr = ["pop", "pin"].
        val credReview = flow.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
        val credResponse = flow.confirmPaymentWithDevice(credReview, PaymentDeviceAuthKind.DEVICE_CREDENTIAL, false)
        val credClaims = objectOf(unb64(credResponse.response.split('.')[1]))
        assertEquals(listOf("pop", "pin"), credClaims["amr"])
        assertEquals(credReview.id, credClaims["transaction_id"])
        flow.acceptPayment(credResponse, PaymentStatus.CURRENT)
        refuse(FullIssue.DUPLICATE_JTI) { flow.acceptPayment(credResponse, PaymentStatus.CURRENT) }

        // Tampered payload, expiry, and unconfirmed unsigned request are all rejected cleanly.
        val signed = flow.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
        val altered = signed.copy(payload = signed.payload + ("amount" to 999L))
        refuse(FullIssue.ALTERED_PAYMENT) { flow.confirmPaymentWithDevice(altered, PaymentDeviceAuthKind.BIOMETRIC, false) }
        refuse(FullIssue.REQUEST_EXPIRED) { flow.confirmPaymentWithDevice(signed, PaymentDeviceAuthKind.BIOMETRIC, false) }

        val expiring = flow.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
        vault.clock.epoch += 120
        refuse(FullIssue.REQUEST_EXPIRED) { flow.confirmPaymentWithDevice(expiring, PaymentDeviceAuthKind.BIOMETRIC, false) }

        val unsigned = flow.startPayment(PaymentType.PAYMENT, PaymentScenario.UNSIGNED)
        refuse(FullIssue.UNSIGNED_CONFIRMATION_REQUIRED) { flow.confirmPaymentWithDevice(unsigned, PaymentDeviceAuthKind.BIOMETRIC, false) }
        val unsignedAuth = flow.confirmPaymentWithDevice(unsigned, PaymentDeviceAuthKind.BIOMETRIC, true)
        assertEquals(listOf("pop", "bio"), objectOf(unb64(unsignedAuth.response.split('.')[1]))["amr"])
        flow.acceptPayment(unsignedAuth, PaymentStatus.CURRENT)
    }

    @Test
    fun browserRequestBindsOriginActorsAndDisjointScopesBeforeConsent() = runBlocking {
        val wallet = Vault().activated()
        wallet.beginPid(PidScenario.STANDARD)
        repeat(3) { wallet.advancePid() }

        val accepted = wallet.requestDisclosure(RequestScenario.BROWSER) as DisclosureRequest.Consent
        val browser = requireNotNull(accepted.browser)
        assertEquals(BROWSER_ORIGIN, browser.origin)
        assertEquals(BROWSER_INTERMEDIARY, browser.intermediary)
        assertEquals(RP_AUTHORITY, accepted.relyingParty)
        assertEquals(PID_DISCLOSURE_CLAIMS, browser.relyingPartyClaims + browser.intermediaryClaims)
        assertTrue(browser.relyingPartyClaims.intersect(browser.intermediaryClaims).isEmpty())
        wallet.allowDisclosure(accepted.id, accepted.claims.keys)

        assertEquals(DisclosureRequest.Refusal(DisclosureIssue.INTERMEDIARY_UNVERIFIED),
            wallet.requestDisclosure(RequestScenario.INTERMEDIARY_MISMATCH))
        val events = wallet.snapshot().history.filter { it.envelope.transactionType == TransactionType.Presentation }
        val payloads = events.map { it.payload as PresentationPayload }
        assertTrue(payloads.all { it.intermediaryPresent && it.intermediary == BROWSER_INTERMEDIARY })
        assertEquals(emptyList<String>(), payloads.last().presentedClaimIdentifiers)
    }

    @Test
    fun secondDeviceRequiresIndependentRecoveryAndRejectsCloneAndThirdUnit() = runBlocking {
        val vault = Vault()
        val wallet = vault.activated()
        val flow = wallet.full
        val original = wallet.snapshot().units.single()
        val challenge = flow.beginSecondUnit()
        refuse(FullIssue.KEY_CLONING_FORBIDDEN) { flow.enrollSecondUnit(challenge, true, original.keyId) }
        refuse(FullIssue.RECOVERY_REQUIRED) { flow.enrollSecondUnit(challenge, false) }
        refuse(FullIssue.RECOVERY_REQUIRED) { flow.enrollSecondUnit("unbound", true) }
        flow.enrollSecondUnit(challenge, true)
        val restarted = vault.open()
        assertEquals(original, restarted.snapshot().units.first())
        assertEquals(2, restarted.snapshot().units.map { it.keyId }.toSet().size)
        refuse(FullIssue.MAX_UNITS_EXCEEDED) { restarted.full.beginSecondUnit() }
        assertTrue(restarted.snapshot().credentials.isEmpty())
    }

    @Test
    fun encryptedMigrationTransfersOnlyEligibleCredentialsAndPersistsRealDispositions() = runBlocking {
        val source = Vault().activated()
        source.issueProofOfAge()
        source.full.startMembership(DemoIssuer.MEMBERSHIP_A.descriptor, MembershipMode.IMMEDIATE)
        source.full.startMembership(DemoIssuer.MEMBERSHIP_B.descriptor, MembershipMode.IMMEDIATE)
        val destinationVault = Vault()
        val destination = destinationVault.activated()
        destination.full.startMembership(DemoIssuer.MEMBERSHIP_B.descriptor, MembershipMode.IMMEDIATE)
        val destinationKeys = destination.snapshot().units
        val phrase = "demo migration phrase"
        val documents = source.full.migrationDocuments()
        assertFalse(documents.single { it.kind == CredentialKind.AGE }.fullTransferAvailable)
        assertTrue(documents.filter { it.kind == CredentialKind.MEMBERSHIP }.all { it.fullTransferAvailable })
        val choices = documents.associate { it.id to
            if (it.fullTransferAvailable) MigrationChoice.FULL_TRANSFER else MigrationChoice.METADATA_AND_REISSUE }
        refuse(FullIssue.REAUTH_REQUIRED) { source.full.exportMigration("missing", phrase.toCharArray()) }
        val illegal = source.full.authorizeMigration(mapOf(CredentialKind.AGE.name to MigrationChoice.FULL_TRANSFER))
        assertEquals(MigrationReason.MALFORMED, migrationFailure { source.full.exportMigration(illegal, phrase.toCharArray()) })
        val token = source.full.authorizeMigration(choices)
        val secret = phrase.toCharArray()
        val packet = source.full.exportMigration(token, secret)
        assertTrue(secret.all { it == '0' })
        val segments = packet.compact.toString(Charsets.US_ASCII).split('.')
        assertEquals(5, segments.size)
        val header = objectOf(unb64(segments.first()))
        assertEquals(SyntheticHistoryExport.ALG, header["alg"])
        assertEquals(SyntheticHistoryExport.ENC, header["enc"])
        assertEquals(digest(packet.compact), packet.ownerLock.objectSha256)
        refuse(FullIssue.REAUTH_REQUIRED) { source.full.exportMigration(token, phrase.toCharArray()) }

        val changed = packet.compact.copyOf().apply { this[lastIndex] = (last().toInt() xor 1).toByte() }
        assertEquals(MigrationReason.OWNER_LOCK_MISMATCH, migrationFailure {
            destination.full.importMigration(changed.inputStream(), packet.ownerLock, phrase.toCharArray())
        })
        assertEquals(MigrationReason.AUTHENTICATION_FAILED, migrationFailure {
            destination.full.importMigration(packet.compact.inputStream(), packet.ownerLock, "wrong password".toCharArray())
        })
        val imported = destination.full.importMigration(packet.compact.inputStream(), packet.ownerLock, phrase.toCharArray())
        assertEquals(MigrationDisposition.PENDING, imported.disposition)
        assertEquals(listOf(MigrationDisposition.PENDING, MigrationDisposition.SUCCESS, MigrationDisposition.FAILURE),
            imported.items.map { it.disposition })
        assertEquals(MigrationReason.REISSUANCE_REQUIRED, imported.items[0].reason)
        assertEquals(MigrationReason.STORAGE_FAILURE, imported.items[2].reason)
        val reopened = destinationVault.open()
        assertEquals(destinationKeys, reopened.snapshot().units)
        assertEquals(setOf(DemoIssuer.MEMBERSHIP_A.descriptor.id, DemoIssuer.MEMBERSHIP_B.descriptor.id),
            reopened.snapshot().credentials.map { it.id }.toSet())
        val records = reopened.snapshot().history.filter { it.envelope.transactionType == TransactionType.OtherTransaction }
        assertEquals(listOf("failure", "failure", "pending"),
            records.map { (it.payload as OtherTransactionPayload).projectFields.getValue("project_event").substringAfterLast('.') })
        assertEquals(imported.items, destinationVault.storage.load().wallet.full.migrationItems.values
            .map { it.result }.sortedBy { it.position })
        assertEquals(imported, reopened.full.importMigration(packet.compact.inputStream(), packet.ownerLock, phrase.toCharArray()))
    }

    @Test
    fun remoteConsumerCommitsBeforeSendingAndBurnsEntryWhenTransportFails() {
        val clock = TestClock()
        val (age, _) = issueAge(clock.epoch)
        val catalogue = DemoCatalogue(clock).apply { refresh() }
        var consuming = false
        val journal = object : PoaRemoteConsumptionJournal {
            override fun wasConsuming(generationId: Long, ordinal: Int) = ordinal == 0 && consuming
            override fun commitConsuming(generationId: Long, ordinal: Int) {
                assertEquals(0, ordinal)
                assertFalse(consuming)
                consuming = true
            }
        }
        val request = PredicateRequest("age-proof-test", clock.epoch + 120)
        val prover = AgePredicateProver {
            VerifiedAgeProof(byteArrayOf(42), PredicateProofDetails("test engine", LongfellowAndroidProver.CIRCUIT_SHA256, 0, 0))
        }
        var borrowed: ByteArray? = null
        val failure = runCatching {
            demonstrateAgePredicate(age, 0, request, catalogue, journal, prover, { clock.epoch }) {
                assertTrue(consuming)
                assertTrue(it.any { byte -> byte != 0.toByte() })
                borrowed = it
                throw java.io.IOException("offline")
            }
        }.exceptionOrNull()
        assertTrue(failure is java.io.IOException)
        assertTrue(requireNotNull(borrowed).all { it == 0.toByte() })
        assertThrows(IllegalArgumentException::class.java) {
            demonstrateAgePredicate(age, 0, request, catalogue, journal, prover, { clock.epoch }) { error("spent response would have been sent") }
        }
    }

    private suspend fun migrationFailure(operation: suspend () -> Unit): MigrationReason =
        (runCatching { operation() }.exceptionOrNull() as MigrationFailure).reason

    @Test
    fun engagementQrMatchesReferenceByteModeMatrices() {
        val vectors = mapOf(
            "mdoc:QR_reference-vector-0123456789" to "6159367ea3bfe0e8f8fc795e84e8d5dc3cb2dec78607d1edc826f4c72c5859ee",
            ("mdoc:" + "X".repeat(225)) to "8aaf21e9dd50d0df8775ef0722c848c98f2ce259121c3585d04fade5b252281e",
        )
        vectors.forEach { (input, expected) ->
            val matrix = EngagementQr.encode(input)
            val bits = matrix.joinToString("") { row -> row.joinToString("") { if (it) "1" else "0" } }
            assertEquals(expected, digest(bits.toByteArray()))
        }
    }

    @Test
    fun pinLockoutBlocksConfigureWithoutAndWithStoredPinAndPreservesFailureHistory() = runBlocking {
        // Case 1: Lockout enforced on configurePaymentPin even when no PIN hash has been stored yet.
        val unsetVault = Vault()
        val unsetWallet = unsetVault.activated()
        val unsetFlow = unsetWallet.full
        assertFalse(unsetWallet.snapshot().hasPaymentPin)
        val review = unsetFlow.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
        repeat(5) {
            refuse(FullIssue.MISSING_FACTOR) { unsetFlow.authorizePayment(review, true, "111111".toCharArray(), false) }
        }
        refuse(FullIssue.PIN_LOCKED) { unsetFlow.authorizePayment(review, true, "111111".toCharArray(), false) }
        // Bypass attempt: calling configurePaymentPin(null, newPin) while locked out must fail with PIN_LOCKED.
        refuse(FullIssue.PIN_LOCKED) { unsetFlow.configurePaymentPin(null, "739204".toCharArray()) }
        assertFalse(unsetWallet.snapshot().hasPaymentPin)
        // After the 10-minute window expires, setup is permitted again.
        unsetVault.clock.epoch += 600
        unsetFlow.configurePaymentPin(null, "739204".toCharArray())
        assertTrue(unsetWallet.snapshot().hasPaymentPin)

        // Case 2: Lockout also blocks configurePaymentPin when a PIN hash is already configured (even with valid current PIN).
        val review2 = unsetFlow.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
        repeat(5) {
            refuse(FullIssue.MISSING_FACTOR) { unsetFlow.authorizePayment(review2, true, "222222".toCharArray(), false) }
        }
        refuse(FullIssue.PIN_LOCKED) { unsetFlow.authorizePayment(review2, true, "222222".toCharArray(), false) }
        refuse(FullIssue.PIN_LOCKED) { unsetFlow.configurePaymentPin("739204".toCharArray(), "918273".toCharArray()) }

        // Case 3: < 5 failures before initial setup are NOT wiped by initial configurePaymentPin(null, ...).
        val freshVault = Vault()
        val freshWallet = freshVault.activated()
        val freshFlow = freshWallet.full
        val review3 = freshFlow.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
        repeat(4) {
            refuse(FullIssue.MISSING_FACTOR) { freshFlow.authorizePayment(review3, true, "000000".toCharArray(), false) }
        }
        freshFlow.configurePaymentPin(null, "739204".toCharArray())
        assertEquals(4, freshVault.storage.load().wallet.full.paymentPinFailures.size)
        // One more wrong PIN records the 5th failure, and the next attempt is immediately locked out.
        refuse(FullIssue.MISSING_FACTOR) { freshFlow.authorizePayment(review3, true, "999999".toCharArray(), false) }
        refuse(FullIssue.PIN_LOCKED) { freshFlow.authorizePayment(review3, true, "739204".toCharArray(), false) }
    }

    @Test
    fun pinHashUses600000IterationsAndVerifiesLegacy100000IterationVault() = runBlocking {
        val vault = Vault()
        val wallet = vault.activated()
        val flow = wallet.full
        flow.configurePaymentPin(null, "739204".toCharArray())
        val stored = requireNotNull(vault.storage.load().wallet.full.paymentPinHash)
        assertEquals(600_000, stored.iterations)

        // Verify a legacy vault record lacking the `iterations` field defaults to 100_000 and still verifies.
        val legacySalt = ByteArray(16) { (it + 3).toByte() }
        val legacyPin = "517283".toCharArray()
        val spec = javax.crypto.spec.PBEKeySpec(legacyPin, legacySalt, 100_000, 256)
        val legacyHash = javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        spec.clearPassword()
        val loaded = vault.storage.load()
        vault.storage.save(loaded.copy(wallet = loaded.wallet.copy(
            full = loaded.wallet.full.copy(paymentPinHash = StoredPinHash(b64(legacySalt), b64(legacyHash), 100_000)),
        )))
        val reopened = vault.open().full
        val review = reopened.startPayment(PaymentType.PAYMENT, PaymentScenario.SIGNED)
        val auth = reopened.authorizePayment(review, true, "517283".toCharArray(), false)
        reopened.acceptPayment(auth, PaymentStatus.CURRENT)
        // Changing PIN upgrades the stored hash to 600_000 iterations.
        reopened.configurePaymentPin("517283".toCharArray(), "628394".toCharArray())
        assertEquals(600_000, vault.storage.load().wallet.full.paymentPinHash?.iterations)
    }

    private suspend fun refuse(issue: FullIssue, operation: suspend () -> Unit) {
        val failure = runCatching { operation() }.exceptionOrNull()
        assertEquals("Observed $failure", issue, (failure as? FullRefusal)?.issue)
    }
}
