package bg.openwallet.synthetic.wallet

import bg.openwallet.androidwallet.*
import bg.openwallet.androidwallet.demo.SyntheticCorePrimitives
import bg.openwallet.synthetic.wallet.demo.*
import java.nio.charset.StandardCharsets
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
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
        val storage = EncryptedDemoStorage({ bytes?.copyOf() }, { bytes = it.copyOf() }, key)
        fun open() = SyntheticDemoGateway(storage, clock)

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
        assertEquals(FullIssuer.entries, flow.issuerCatalogue())
        refuse(FullIssue.CROSS_BORDER_ISSUANCE_BLOCKED) { flow.startMembership(FullIssuer.CROSS_BORDER, MembershipMode.IMMEDIATE) }
        assertTrue(wallet.snapshot().history.isEmpty())
        assertTrue(wallet.snapshot().credentials.isEmpty())

        val pending = flow.startMembership(FullIssuer.MEMBERSHIP_A, MembershipMode.DEFERRED)
        assertTrue(pending.pending)
        assertTrue(wallet.snapshot().credentials.isEmpty())
        refuse(FullIssue.REQUEST_EXPIRED) { flow.finishMembership("wrong-reference") }
        assertEquals(1, flow.finishMembership(pending.reference).count)
        refuse(FullIssue.REQUEST_EXPIRED) { flow.finishMembership(pending.reference) }
        assertEquals(2, flow.startMembership(FullIssuer.MEMBERSHIP_B, MembershipMode.BATCH).count)
        assertEquals(1, flow.startMembership(FullIssuer.MEMBERSHIP_B, MembershipMode.REISSUE).count)
        refuse(FullIssue.INVALID_ISSUANCE_MODE) { flow.startMembership(FullIssuer.MEMBERSHIP_B, MembershipMode.IMMEDIATE) }

        val restarted = vault.open()
        assertEquals(setOf(FullIssuer.MEMBERSHIP_A.id, FullIssuer.MEMBERSHIP_B.id), restarted.snapshot().credentials.map { it.id }.toSet())
        assertEquals(listOf(1, 2, 1), restarted.snapshot().history.map { (it.payload as CredentialIssuancePayload).issuedCount })
        assertEquals(TransactionType.CredentialReissuance, restarted.snapshot().history.last().envelope.transactionType)
        restarted.removeCredential(CredentialKind.MEMBERSHIP, FullIssuer.MEMBERSHIP_A.id)
        assertEquals(FullIssuer.MEMBERSHIP_B.id, vault.open().snapshot().credentials.single().id)
        assertEquals(1, vault.open().full.startMembership(FullIssuer.MEMBERSHIP_A, MembershipMode.IMMEDIATE).count)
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
        assertFalse(flow.finishAgePredicate(denied.id, false))
        assertEquals(0, vault.storage.load().wallet.full.consumedAgeOrdinal)
        val request = flow.startAgePredicate()
        assertTrue(flow.finishAgePredicate(request.id, true))
        refuse(FullIssue.PREDICATE_REPLAY) { flow.finishAgePredicate(request.id, true) }
        val restarted = vault.open()
        refuse(FullIssue.PREDICATE_REPLAY) { restarted.full.finishAgePredicate(request.id, true) }
        val state = vault.storage.load().wallet
        assertEquals(1, state.full.consumedAgeOrdinal)
        assertEquals(0, (state.credentials.single() as StoredCredential.Age).privateKeys.first().size)
        val history = restarted.snapshot().history.filter { it.envelope.transactionType == TransactionType.Presentation }
        val success = history.single { it.envelope.transactionResult == TransactionResult.Completed }
        assertEquals(listOf(AGE_PREDICATE_CLAIM), (success.payload as PresentationPayload).presentedClaimIdentifiers)
        val projection = String(SyntheticCorePrimitives.history(success))
        assertFalse(projection.contains("1980") || projection.contains("1990") || projection.contains(request.id))
        assertTrue(restarted.full.finishAgePredicate(restarted.full.startAgePredicate().id, true))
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
            assertFalse(raw.contains(DEMO_PIN) || raw.contains("BG00TEST") || raw.contains("Synthetic Civic Services"))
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
    fun browserRequestBindsOriginActorsAndDisjointScopesBeforeConsent() = runBlocking {
        val wallet = Vault().activated()
        wallet.beginPid(PidScenario.STANDARD)
        repeat(3) { wallet.advancePid() }

        val accepted = wallet.requestDisclosure(RequestScenario.BROWSER) as DisclosureRequest.Consent
        val browser = requireNotNull(accepted.browser)
        assertEquals(BROWSER_ORIGIN, browser.origin)
        assertEquals(BROWSER_INTERMEDIARY, browser.intermediary)
        assertEquals(RP_AUTHORITY, accepted.relyingParty)
        assertEquals(PID_CLAIMS, browser.relyingPartyClaims + browser.intermediaryClaims)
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
    fun encryptedMigrationExcludesKeysAndRestoresOnlySelectedStateInFreshUnit() = runBlocking {
        val source = Vault().activated()
        source.issueProofOfAge()
        source.full.setMigrationPreferences(MigrationPreferences(reminders = true))
        val destination = Vault().activated()
        val destinationKeys = destination.snapshot().units
        val scope = MigrationScope.entries.toSet()
        val phrase = "demo migration phrase"
        refuse(FullIssue.REAUTH_REQUIRED) { source.full.exportMigration("missing", phrase.toCharArray()) }
        val token = source.full.reauthenticateMigration(scope, DEMO_PIN.toCharArray())
        val secret = phrase.toCharArray()
        val packet = source.full.exportMigration(token, secret)
        assertTrue(secret.all { it == '0' })
        assertFalse(String(packet, StandardCharsets.US_ASCII).contains("documentTypes"))
        refuse(FullIssue.REAUTH_REQUIRED) { source.full.exportMigration(token, phrase.toCharArray()) }

        val plain = inspectMigrationPacket(packet, phrase)
        assertEquals(setOf("profile", "version", "createdAt", "scope", "metadata", "preferences", "documentTypes"), plain.keys)
        assertEquals(listOf("AGE"), plain["documentTypes"])
        assertTrue(source.snapshot().units.none { String(json(plain)).contains(it.keyId) })
        for (bad in listOf(packet.copyOf().apply { this[lastIndex] = (last().toInt() xor 1).toByte() }, packet)) {
            refuse(FullIssue.MIGRATION_UNREADABLE) { destination.full.previewMigration(bad,
                (if (bad === packet) "wrong password" else phrase).toCharArray()) }
        }
        refuse(FullIssue.MIGRATION_TOO_LARGE) { destination.full.previewMigration(ByteArray(DemoMigration.MAX_BYTES + 1), phrase.toCharArray()) }
        refuse(FullIssue.MIGRATION_UNSUPPORTED) { destination.full.previewMigration(packet.copyOf().apply { this[0] = 0 }, phrase.toCharArray()) }

        val preview = destination.full.previewMigration(packet, phrase.toCharArray())
        assertEquals(scope, preview.scope)
        assertEquals(listOf("AGE"), preview.documentTypes)
        val receipt = destination.full.restoreMigration(preview.id)
        assertEquals(receipt, destination.snapshot().migrationReceipt)
        assertEquals(destinationKeys, destination.snapshot().units)
        assertTrue(destination.snapshot().credentials.isEmpty())
        assertTrue(destination.snapshot().migrationPreferences.reminders)
        refuse(FullIssue.REAUTH_REQUIRED) { destination.full.restoreMigration(preview.id) }
    }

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

    private fun inspectMigrationPacket(bytes: ByteArray, password: String): Map<String, Any> {
        val prefix = "BGOW-TS10-DEMO-v1".toByteArray()
        val saltOffset = prefix.size
        val ivOffset = saltOffset + 16
        val dataOffset = ivOffset + 12
        val spec = PBEKeySpec(password.toCharArray(), bytes.copyOfRange(saltOffset, ivOffset), 210_000, 256)
        val key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        return Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, bytes.copyOfRange(ivOffset, dataOffset)))
            updateAAD(prefix)
            objectOf(doFinal(bytes.copyOfRange(dataOffset, bytes.size)))
        }
    }

    private suspend fun refuse(issue: FullIssue, operation: suspend () -> Unit) {
        val failure = runCatching { operation() }.exceptionOrNull()
        assertEquals("Observed $failure", issue, (failure as? FullRefusal)?.issue)
    }
}
