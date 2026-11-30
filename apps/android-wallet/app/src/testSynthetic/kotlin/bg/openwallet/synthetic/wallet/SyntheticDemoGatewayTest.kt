package bg.openwallet.synthetic.wallet

import bg.openwallet.androidwallet.*
import bg.openwallet.synthetic.wallet.demo.*
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.storage.AesGcmWalletCipher
import bg.openwallet.synthetic.wallet.storage.EncryptedWalletStorage
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import javax.crypto.KeyGenerator
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class SyntheticDemoGatewayTest {
    private class Vault {
        var bytes: ByteArray? = null
        private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        fun storage() = EncryptedDemoStorage(EncryptedWalletStorage({ bytes?.copyOf() }, { bytes = it.copyOf() }, AesGcmWalletCipher(key)))
        fun open(clock: Clock = Clock.systemUTC()) = SyntheticDemoGateway(storage(), clock)
    }

    private class DemoClock(var current: Instant = Instant.now()) : Clock() {
        override fun instant() = current
        override fun getZone(): ZoneId = ZoneId.of("UTC")
        override fun withZone(zone: ZoneId): Clock = fixed(current, zone)
    }

    @Test
    fun completeLifecycleRoundTripsAndQuarantinePreservesVerifiedDocuments() = runBlocking<Unit> {
        val vault = Vault()
        var gateway = vault.open()
        val activation = activate(gateway)
        val pair = issuePid(gateway)
        assertEquals(PID_CLAIMS, pair.claims.keys)
        assertEquals(pair.claims, pair.pidFormatClaims.getValue(PidFormat.PID_MDOC))
        assertEquals(pair.claims, pair.pidFormatClaims.getValue(PidFormat.PID_SD_JWT_VC))
        assertNotNull(pair.receiptDigest)

        val age = gateway.issueProofOfAge()
        assertEquals(PoaEpochState.COMMITTED, age.epoch.state)
        assertEquals(30, age.epoch.issuedCredentialCount)
        assertEquals(30, age.epoch.requestedCredentialCount)
        assertEquals(1L, age.credential.generation?.activeGenerationId)
        assertEquals(1, age.credential.generation?.selectableGenerationCount)
        assertEquals(mapOf("age_over_18" to BooleanDisclosureValue(true)), age.credential.claims)
        assertFalse(String(requireNotNull(vault.bytes)).contains("SYN-BG-0001"))
        assertFalse(String(requireNotNull(vault.bytes)).contains("age_over_18"))

        gateway = vault.open()
        assertEquals(activation, gateway.snapshot().activation.receipt)
        assertEquals(listOf(pair, age.credential), gateway.snapshot().credentials)
        val consent = gateway.requestDisclosure(RequestScenario.STANDARD) as DisclosureRequest.Consent
        assertEquals(PID_CLAIMS, consent.claims.keys)
        assertEquals(RP_LAWFUL_BASIS, consent.lawfulBasis)
        assertEquals(0L, consent.retentionSeconds)
        expectFailure<IllegalArgumentException> { gateway.allowDisclosure(consent.id, setOf("family_name")) }
        val disclosed = gateway.allowDisclosure(consent.id, consent.claims.keys)
        assertEquals(PID_CLAIMS, disclosed.fields)
        val jwe = String(disclosed.compactJwe).split('.')
        assertEquals(5, jwe.size)
        assertEquals("", jwe[1])
        assertEquals("ECDH-ES", objectOf(unb64(jwe[0]))["alg"])
        assertEquals("A256GCM", objectOf(unb64(jwe[0]))["enc"])
        expectFailure<IllegalArgumentException> { gateway.allowDisclosure(consent.id, consent.claims.keys) }

        val refusalCases = mapOf(
            RequestScenario.OUTSIDE_REGISTRATION to DisclosureRequest.Refusal(DisclosureIssue.OUTSIDE_REGISTRATION),
            RequestScenario.EXCESSIVE_RETENTION to DisclosureRequest.Refusal(DisclosureIssue.RETENTION_MISMATCH),
            RequestScenario.DOWNGRADE to DisclosureRequest.Refusal(DisclosureIssue.CORE_REFUSAL, OpenId4VpRejection.RESPONSE_ENCRYPTION_DOWNGRADE),
            RequestScenario.UNTRUSTED to DisclosureRequest.Refusal(DisclosureIssue.CORE_REFUSAL, OpenId4VpRejection.X5C_CHAIN_INVALID),
        )
        refusalCases.forEach { (scenario, expected) -> assertEquals(scenario.name, expected, gateway.requestDisclosure(scenario)) }

        val report = gateway.handoff(HandoffKind.BLOCKED_REQUEST)
        assertEquals("rights.bg-open-wallet.test", report.transport.authority)
        assertEquals(HandoffTransportState.RECEIVED, report.transport.transportState)
        assertEquals(RightsRequestDisposition.HAND_OFF, report.controller?.disposition)
        assertEquals(setOf("action", "controller_reference"), report.transport.selectedScope)
        val recovery = gateway.handoff(HandoffKind.SELF_CARE)
        assertEquals(HandoffChannel.SELF_CARE, recovery.transport.channel)
        assertEquals(setOf("unit_reference"), recovery.transport.selectedScope)
        assertNull(recovery.controller)
        val support = gateway.handoff(HandoffKind.SUPPORT)
        assertEquals(setOf("case_summary"), support.transport.selectedScope)
        assertNotEquals(support.reference, recovery.reference)
        val controller = gateway.handoff(HandoffKind.CONTROLLER)
        assertEquals(HandoffTransportState.RECEIVED, controller.transport.transportState)
        assertEquals(RightsRequestDisposition.HAND_OFF, controller.controller?.disposition)

        val review = gateway.reviewSigning()
        assertEquals("synthetic-device-signing-v1", review.profile)
        val signed = gateway.sign(review.id)
        assertEquals(TypedValidationResult.VALID, signed.validation)
        assertNotEquals(review.digest, signed.signedDocumentDigest)

        gateway = vault.open()
        val records = gateway.snapshot().history
        assertEquals(6, records.size)
        records.forEach(LocalHistoryFieldOracle::verify)
        val historyPresentation = records.first { it.payload is PresentationPayload }.payload as PresentationPayload
        assertEquals(PID_CLAIMS, historyPresentation.presentedClaimIdentifiers.toSet())
        val reportRecord = records.first { it.payload is DpaReportPayload }.payload as DpaReportPayload
        assertEquals(PID_CLAIMS, reportRecord.requestedClaimIdentifiers.toSet())

        val signing = records.last()
        val selection = setOf(records.first().envelope.transactionIdentifier, signing.envelope.transactionIdentifier)
        val passphrase = "long synthetic export passphrase"
        val grant = gateway.reauthenticateExport(selection)
        val plaintext = passphrase.toByteArray()
        val export = gateway.exportHistory(grant, plaintext)
        assertTrue(plaintext.all { it == 0.toByte() })
        assertEquals(selection, export.metadata.selectedRecordIds.toSet())
        assertEquals(export.metadata, SyntheticHistoryExport.importBytes(export.ciphertext) { passphrase.toByteArray() })
        expectFailure<IllegalArgumentException> { gateway.exportHistory(grant, passphrase.toByteArray()) }
        assertEquals("PBES2-HS256+A128KW", objectOf(unb64(String(export.ciphertext).substringBefore('.')))["alg"])

        val id = signing.envelope.transactionIdentifier
        assertEquals(HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING,
            gateway.deleteHistory(id, ConsequenceWarning(false, "acknowledgement")))
        assertEquals(HistoryDeletionOutcome.DELETED, gateway.deleteHistory(id, ConsequenceWarning(true, "Delete local record")))
        gateway = vault.open()
        assertFalse(gateway.snapshot().history.any { it.envelope.transactionIdentifier == id })
        expectFailure<IllegalArgumentException> { gateway.reauthenticateExport(setOf(id)) }

        val evidence = gateway.quarantineHistory()
        assertTrue(evidence.byteCount > 28)
        assertEquals(64, evidence.ciphertextDigest.length)
        gateway = vault.open()
        assertEquals(evidence, gateway.snapshot().quarantine)
        assertEquals(listOf(pair, age.credential), gateway.snapshot().credentials)
        assertTrue(gateway.snapshot().history.isEmpty())
        gateway.removeCredential(CredentialKind.PID)
        gateway = vault.open()
        assertEquals(listOf(age.credential), gateway.snapshot().credentials)
        assertEquals(TransactionType.CredentialDeletion, gateway.snapshot().history.single().envelope.transactionType)
    }

    @Test
    fun activationRequiresIndependentConfirmationAndRejectsConflict() = runBlocking<Unit> {
        val vault = Vault()
        val gateway = vault.open()
        assertEquals(WalletUnitActivationState.INSTALLED, gateway.snapshot().activation.state)
        assertEquals(ActivationStep.RECOVERY, gateway.beginActivation().step)
        expectFailure<IllegalStateException> { gateway.finishActivation() }
        assertEquals(WalletUnitActivationState.CANCELLED_NON_OPERATIONAL, gateway.cancelActivation().state)
        assertEquals(WalletUnitActivationState.CANCELLED_NON_OPERATIONAL, vault.open().snapshot().activation.state)
        gateway.beginActivation()
        gateway.confirmRecovery()
        val failed = gateway.finishActivation(failBootstrap = true)
        assertEquals(ActivationIssue.BOOTSTRAP_FAILED, failed.issue)
        assertEquals(WalletUnitActivationState.FAILED_NON_OPERATIONAL, failed.state)
        val receipt = activate(gateway)
        val replay = gateway.rejectActivationReplay()
        assertEquals(ActivationIssue.REPLAY_REJECTED, replay.issue)
        assertEquals(receipt, replay.receipt)
        assertEquals(WalletUnitActivationState.OPERATIONAL, replay.state)
    }

    @Test
    fun authenticatedNonceAllowsOneExplicitRestartButDeniedAndExpiredCannotIssue() = runBlocking<Unit> {
        val gateway = Vault().open()
        activate(gateway)
        assertEquals(PidIssue.DENIED_AUTHORIZATION, gateway.beginPid(PidScenario.DENIED_AUTHORIZATION).issue)
        assertEquals(null, gateway.snapshot().credentials.firstOrNull())
        gateway.beginPid(PidScenario.EXPIRED_WIA_KA)
        val expired = gateway.advancePid()
        assertEquals(PidIssue.EXPIRED_WIA_KA, expired.issue)
        assertEquals(PidTransactionState.TERMINATED, expired.core?.state)
        assertTrue(gateway.snapshot().history.isEmpty())
        gateway.beginPid(PidScenario.INVALID_NONCE)
        val rejected = gateway.advancePid()
        assertEquals(PidIssue.AUTHENTICATED_INVALID_NONCE, rejected.issue)
        assertEquals(1, rejected.core?.invalidNonceRecoveryCount)
        assertEquals(0, rejected.core?.issuedCount())
        val retry = gateway.advancePid()
        assertNull(retry.issue)
        assertEquals(1, retry.core?.invalidNonceRecoveryCount)
        assertEquals(1, retry.core?.parCount)
        assertEquals(1, retry.core?.tokenCount)
        assertEquals(PidTransactionState.PAIR_PENDING, gateway.advancePid().core?.state)
        assertTrue(gateway.snapshot().credentials.isEmpty())
        assertEquals(PidTransactionState.ACTIVE, gateway.advancePid().core?.state)
    }

    @Test
    fun denialAndFreshExportFailClosed() = runBlocking<Unit> {
        val clock = DemoClock()
        val gateway = Vault().open(clock)
        activate(gateway)
        issuePid(gateway)
        val consent = gateway.requestDisclosure(RequestScenario.STANDARD) as DisclosureRequest.Consent
        val selection = DisclosureSelection(consent.claims.keys)
        assertFalse(selection.allows(emptySet()))
        assertFalse(selection.allows(consent.claims.keys - "family_name"))
        assertFalse(selection.allows(consent.claims.keys + "age_over_18"))
        assertTrue(selection.allows(consent.claims.keys))
        gateway.denyDisclosure(consent.id)
        val denial = gateway.snapshot().history.last()
        assertEquals(TransactionResult.NotCompleted, denial.envelope.transactionResult)
        assertTrue((denial.payload as PresentationPayload).presentedClaimIdentifiers.isEmpty())
        expectFailure<IllegalArgumentException> { gateway.allowDisclosure(consent.id, consent.claims.keys) }

        val selected = setOf(denial.envelope.transactionIdentifier)
        val grant = gateway.reauthenticateExport(selected)
        expectFailure<IllegalArgumentException> { gateway.exportHistory(grant, "too short".toByteArray()) }
        val expired = gateway.reauthenticateExport(selected)
        clock.current = clock.current.plus(Duration.ofSeconds(60))
        expectFailure<IllegalArgumentException> { gateway.exportHistory(expired, "long synthetic passphrase".toByteArray()) }

        val newRequest = gateway.requestDisclosure(RequestScenario.STANDARD) as DisclosureRequest.Consent
        clock.current = clock.current.plus(Duration.ofSeconds(300))
        expectFailure<DisclosureExpired> { gateway.allowDisclosure(newRequest.id, newRequest.claims.keys) }
    }

    @Test
    fun pidActivationAutomaticallyPreparesAgePoolAndReplenishesWhenRemoved() = runBlocking<Unit> {
        val vault = Vault()
        val gateway = vault.open()
        activate(gateway)
        val pid = issuePid(gateway)
        val credentials = gateway.snapshot().credentials
        assertEquals(setOf(CredentialKind.PID, CredentialKind.AGE), credentials.map { it.kind }.toSet())
        val derivedAge = credentials.single { it.kind == CredentialKind.AGE }
        assertEquals(30, derivedAge.batchCount)
        assertEquals(30, derivedAge.remainingCount)
        assertEquals(1L, derivedAge.generation?.activeGenerationId)
        assertEquals(mapOf("age_over_18" to BooleanDisclosureValue(true)), derivedAge.claims)
        val historyCountAfterPid = gateway.snapshot().history.size
        assertEquals(3, historyCountAfterPid)

        // Calling issueProofOfAge() while a fresh 30/30 pool exists is idempotent.
        val idempotent = gateway.issueProofOfAge()
        assertEquals(PoaEpochState.COMMITTED, idempotent.epoch.state)
        assertEquals(30, idempotent.epoch.issuedCredentialCount)
        assertEquals(derivedAge, idempotent.credential)
        assertEquals(historyCountAfterPid, gateway.snapshot().history.size)

        // Removing the 18+ pool and calling issueProofOfAge() replenishes a fresh 30-item pool.
        gateway.removeCredential(CredentialKind.AGE)
        assertEquals(listOf(pid), gateway.snapshot().credentials)
        val replenished = gateway.issueProofOfAge()
        assertEquals(PoaEpochState.COMMITTED, replenished.epoch.state)
        assertEquals(30, replenished.credential.remainingCount)
        assertEquals(setOf(CredentialKind.PID, CredentialKind.AGE), vault.open().snapshot().credentials.map { it.kind }.toSet())
        gateway.snapshot().history.forEach(LocalHistoryFieldOracle::verify)
    }

    @Test
    fun mdlAndEhicIssuePersistSelectivelyDiscloseAndRefuseBeforeIssuance() = runBlocking<Unit> {
        val clock = DemoClock()
        val vault = Vault()
        var gateway = vault.open(clock)
        activate(gateway)

        // Refusal before issuance.
        assertEquals(DisclosureRequest.Refusal(DisclosureIssue.MDL_REQUIRED), gateway.requestDisclosure(RequestScenario.MDL))
        assertEquals(DisclosureRequest.Refusal(DisclosureIssue.EHIC_REQUIRED), gateway.requestDisclosure(RequestScenario.EHIC))

        // Issue mDL (ISO/IEC 18013-5 mDoc) and EHIC (SD-JWT VC).
        val mdl = gateway.issueDrivingLicence()
        assertEquals(CredentialKind.MDL, mdl.kind)
        assertEquals(MDL_ISSUER, mdl.issuer)
        assertEquals(MDL_CLAIMS, mdl.claims.keys)
        assertEquals(TextDisclosureValue("BG284719034"), mdl.claims["document_number"])
        assertEquals(TextDisclosureValue("AM,B"), mdl.claims["driving_privileges"])
        assertEquals(TextDisclosureValue("BG"), mdl.claims["issuing_country"])

        val ehic = gateway.issueHealthCard()
        assertEquals(CredentialKind.EHIC, ehic.kind)
        assertEquals(EHIC_ISSUER, ehic.issuer)
        assertEquals(EHIC_CLAIMS, ehic.claims.keys)
        assertEquals(TextDisclosureValue("80100001234567890123"), ehic.claims["document_number"])
        assertEquals(TextDisclosureValue(EHIC_AUTHENTIC_SOURCE_CODE), ehic.claims["authentic_source"])
        assertEquals(TextDisclosureValue("SYN-BG-0001"), ehic.claims["personal_administrative_number"])

        // Encrypted vault must not leak plaintext claims.
        val rawVault = String(requireNotNull(vault.bytes))
        assertFalse(rawVault.contains("BG284719034"))
        assertFalse(rawVault.contains("80100001234567890123"))

        // Reload across vault restart and verify both credentials survive intact.
        gateway = vault.open(clock)
        assertEquals(listOf(mdl, ehic), gateway.snapshot().credentials)

        // Selective disclosure for mDL: only driving_privileges, document_number, expiry_date.
        val mdlConsent = gateway.requestDisclosure(RequestScenario.MDL) as DisclosureRequest.Consent
        assertEquals(MDL_RP_AUTHORITY, mdlConsent.relyingParty)
        assertEquals(MDL_DISCLOSURE_CLAIMS, mdlConsent.claims.keys)
        assertFalse("family_name" in mdlConsent.claims)
        assertFalse("given_name" in mdlConsent.claims)
        expectFailure<IllegalArgumentException> { gateway.allowDisclosure(mdlConsent.id, setOf("document_number")) }
        val mdlResult = gateway.allowDisclosure(mdlConsent.id, mdlConsent.claims.keys)
        assertEquals(MDL_DISCLOSURE_CLAIMS, mdlResult.fields)
        val mdlJwe = String(mdlResult.compactJwe).split('.')
        assertEquals(5, mdlJwe.size)
        assertEquals("ECDH-ES", objectOf(unb64(mdlJwe[0]))["alg"])
        assertEquals("A256GCM", objectOf(unb64(mdlJwe[0]))["enc"])

        // Selective disclosure for EHIC: only document_number, authentic_source, personal_administrative_number, ending_date.
        val ehicConsent = gateway.requestDisclosure(RequestScenario.EHIC) as DisclosureRequest.Consent
        assertEquals(EHIC_RP_AUTHORITY, ehicConsent.relyingParty)
        assertEquals(EHIC_DISCLOSURE_CLAIMS, ehicConsent.claims.keys)
        assertFalse("family_name" in ehicConsent.claims)
        assertFalse("given_name" in ehicConsent.claims)
        val ehicResult = gateway.allowDisclosure(ehicConsent.id, ehicConsent.claims.keys)
        assertEquals(EHIC_DISCLOSURE_CLAIMS, ehicResult.fields)
        val ehicJwe = String(ehicResult.compactJwe).split('.')
        assertEquals(5, ehicJwe.size)

        // Denial and expiry checks.
        val deniedMdl = gateway.requestDisclosure(RequestScenario.MDL) as DisclosureRequest.Consent
        gateway.denyDisclosure(deniedMdl.id)
        val expiringEhic = gateway.requestDisclosure(RequestScenario.EHIC) as DisclosureRequest.Consent
        clock.current = clock.current.plus(Duration.ofSeconds(300))
        expectFailure<DisclosureExpired> { gateway.allowDisclosure(expiringEhic.id, expiringEhic.claims.keys) }

        // Migration documents include MDL and EHIC as device-bound (metadata & reissue).
        val migrationDocs = gateway.full.migrationDocuments()
        assertFalse(migrationDocs.single { it.kind == CredentialKind.MDL }.fullTransferAvailable)
        assertFalse(migrationDocs.single { it.kind == CredentialKind.EHIC }.fullTransferAvailable)

        // Deleting MDL and EHIC causes subsequent disclosure requests to refuse cleanly.
        gateway.removeCredential(CredentialKind.MDL)
        gateway.removeCredential(CredentialKind.EHIC)
        assertEquals(DisclosureRequest.Refusal(DisclosureIssue.MDL_REQUIRED), gateway.requestDisclosure(RequestScenario.MDL))
        assertEquals(DisclosureRequest.Refusal(DisclosureIssue.EHIC_REQUIRED), gateway.requestDisclosure(RequestScenario.EHIC))
        gateway.snapshot().history.forEach(LocalHistoryFieldOracle::verify)
    }

    private suspend fun activate(gateway: SyntheticDemoGateway): ActivationReceipt {
        assertEquals(ActivationStep.RECOVERY, gateway.beginActivation().step)
        assertEquals(ActivationStep.COMPLETE, gateway.confirmRecovery().step)
        assertEquals(WalletUnitActivationState.INSTALLED, gateway.snapshot().activation.state)
        return requireNotNull(gateway.finishActivation().receipt)
    }

    private suspend fun issuePid(gateway: SyntheticDemoGateway): WalletCredential {
        assertEquals(PidTransactionState.MDOC_PENDING, gateway.beginPid(PidScenario.STANDARD).core?.state)
        assertEquals(PidTransactionState.SD_JWT_PENDING, gateway.advancePid().core?.state)
        val gate = requireNotNull(gateway.advancePid().core)
        assertEquals(PidTransactionState.PAIR_PENDING, gate.state)
        assertEquals(2, gate.pendingCredentialCount)
        assertEquals(0, gate.activeCredentialCount)
        assertTrue(gateway.snapshot().credentials.isEmpty())
        assertEquals(DisclosureRequest.Refusal(DisclosureIssue.PID_REQUIRED), gateway.requestDisclosure(RequestScenario.STANDARD))
        assertEquals(PidTransactionState.ACTIVE, gateway.advancePid().core?.state)
        return gateway.snapshot().credentials.single { it.kind == CredentialKind.PID }
    }

    private fun PidClientSnapshot.issuedCount() = pendingCredentialCount + activeCredentialCount

    private suspend inline fun <reified E : Exception> expectFailure(crossinline operation: suspend () -> Unit) {
        val exception = runCatching { operation() }.exceptionOrNull()
        assertTrue("Expected ${E::class.simpleName}, observed $exception", exception is E)
    }
}
