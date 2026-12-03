package bg.openwallet.wallet

import bg.openwallet.androidwallet.*
import bg.openwallet.wallet.demo.*
import bg.openwallet.wallet.gateway.*
import bg.openwallet.wallet.storage.AesGcmWalletCipher
import bg.openwallet.wallet.storage.EncryptedWalletStorage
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
        assertEquals(TextDisclosureValue("Петров"), pair.claims["family_name"])
        assertEquals(TextDisclosureValue("Иван Георгиев"), pair.claims["given_name"])
        assertEquals(TextDisclosureValue("9099990001"), pair.claims["personal_administrative_number"])
        assertEquals(TextDisclosureValue("1990-05-14"), pair.claims["birth_date"])
        assertEquals(TextDisclosureValue("София, България"), pair.claims["birth_place"])
        assertEquals(TextDisclosureValue("BG"), pair.claims["nationality"])
        assertEquals(TextDisclosureValue("M"), pair.claims["sex"])
        assertEquals(TextDisclosureValue("гр. София, бул. Витоша 1"), pair.claims["resident_address"])
        assertEquals(TextDisclosureValue("648219034"), pair.claims["document_number"])
        assertEquals(TextDisclosureValue("2025-05-14"), pair.claims["issuance_date"])
        assertEquals(TextDisclosureValue("2035-05-14"), pair.claims["expiry_date"])
        assertEquals(TextDisclosureValue("МВР София"), pair.claims["issuing_authority"])
        assertEquals(TextDisclosureValue("BG"), pair.claims["issuing_country"])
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
        assertFalse(String(requireNotNull(vault.bytes)).contains("9099990001"))
        assertFalse(String(requireNotNull(vault.bytes)).contains("Петров"))
        assertFalse(String(requireNotNull(vault.bytes)).contains("648219034"))
        assertFalse(String(requireNotNull(vault.bytes)).contains("age_over_18"))

        gateway = vault.open()
        assertEquals(activation, gateway.snapshot().activation.receipt)
        assertEquals(listOf(pair, age.credential), gateway.snapshot().credentials)
        val consent = gateway.requestDisclosure(RequestScenario.STANDARD) as DisclosureRequest.Consent
        assertEquals(PID_DISCLOSURE_CLAIMS, consent.claims.keys)
        assertFalse("birth_date" in consent.claims)
        assertFalse("resident_address" in consent.claims)
        assertFalse("document_number" in consent.claims)
        assertEquals(RP_LAWFUL_BASIS, consent.lawfulBasis)
        assertEquals(0L, consent.retentionSeconds)
        expectFailure<IllegalArgumentException> { gateway.allowDisclosure(consent.id, setOf("family_name")) }
        val disclosed = gateway.allowDisclosure(consent.id, consent.claims.keys)
        assertEquals(PID_DISCLOSURE_CLAIMS, disclosed.fields)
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
        assertEquals(PID_DISCLOSURE_CLAIMS, historyPresentation.presentedClaimIdentifiers.toSet())
        val reportRecord = records.first { it.payload is DpaReportPayload }.payload as DpaReportPayload
        assertEquals(PID_DISCLOSURE_CLAIMS, reportRecord.requestedClaimIdentifiers.toSet())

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
        assertEquals(TextDisclosureValue("Петров"), mdl.claims["family_name"])
        assertEquals(TextDisclosureValue("Иван Георгиев"), mdl.claims["given_name"])
        assertEquals(TextDisclosureValue("1990-05-14"), mdl.claims["birth_date"])
        assertEquals(TextDisclosureValue("София, България"), mdl.claims["birth_place"])
        assertEquals(TextDisclosureValue("9099990001"), mdl.claims["personal_administrative_number"])
        assertEquals(TextDisclosureValue("284910375"), mdl.claims["document_number"])
        assertEquals(TextDisclosureValue("AM, B1, B"), mdl.claims["driving_privileges"])
        assertEquals(TextDisclosureValue("2022-06-01"), mdl.claims["issue_date"])
        assertEquals(TextDisclosureValue("2032-06-01"), mdl.claims["expiry_date"])
        assertEquals(TextDisclosureValue("МВР София"), mdl.claims["issuing_authority"])
        assertEquals(TextDisclosureValue("BG"), mdl.claims["issuing_country"])
        assertEquals(TextDisclosureValue("BG"), mdl.claims["un_distinguishing_sign"])

        val ehic = gateway.issueHealthCard()
        assertEquals(CredentialKind.EHIC, ehic.kind)
        assertEquals(EHIC_ISSUER, ehic.issuer)
        assertEquals(EHIC_CLAIMS, ehic.claims.keys)
        assertEquals(TextDisclosureValue("Петров"), ehic.claims["family_name"])
        assertEquals(TextDisclosureValue("Иван Георгиев"), ehic.claims["given_name"])
        assertEquals(TextDisclosureValue("1990-05-14"), ehic.claims["birth_date"])
        assertEquals(TextDisclosureValue("9099990001"), ehic.claims["personal_administrative_number"])
        assertEquals(TextDisclosureValue(EHIC_AUTHENTIC_SOURCE_CODE), ehic.claims["authentic_source"])
        assertEquals(TextDisclosureValue("80100100009099990001"), ehic.claims["document_number"])
        assertEquals(TextDisclosureValue("2026-01-01"), ehic.claims["starting_date"])
        assertEquals(TextDisclosureValue("2028-01-01"), ehic.claims["ending_date"])
        assertEquals(TextDisclosureValue("BG"), ehic.claims["issuing_country"])

        // Encrypted vault must not leak plaintext claims.
        val rawVault = String(requireNotNull(vault.bytes))
        assertFalse(rawVault.contains("284910375"))
        assertFalse(rawVault.contains("80100100009099990001"))
        assertFalse(rawVault.contains("9099990001"))
        assertFalse(rawVault.contains("Петров"))

        // Reload across vault restart and verify both credentials survive intact.
        gateway = vault.open(clock)
        assertEquals(listOf(mdl, ehic), gateway.snapshot().credentials)

        // Selective disclosure for mDL: only family_name, given_name, document_number, driving_privileges, expiry_date.
        val mdlConsent = gateway.requestDisclosure(RequestScenario.MDL) as DisclosureRequest.Consent
        assertEquals(MDL_RP_AUTHORITY, mdlConsent.relyingParty)
        assertEquals(MDL_DISCLOSURE_CLAIMS, mdlConsent.claims.keys)
        assertFalse("personal_administrative_number" in mdlConsent.claims)
        assertFalse("birth_date" in mdlConsent.claims)
        assertFalse("birth_place" in mdlConsent.claims)
        assertFalse("issuing_authority" in mdlConsent.claims)
        expectFailure<IllegalArgumentException> { gateway.allowDisclosure(mdlConsent.id, setOf("document_number")) }
        val mdlResult = gateway.allowDisclosure(mdlConsent.id, mdlConsent.claims.keys)
        assertEquals(MDL_DISCLOSURE_CLAIMS, mdlResult.fields)
        val mdlJwe = String(mdlResult.compactJwe).split('.')
        assertEquals(5, mdlJwe.size)
        assertEquals("ECDH-ES", objectOf(unb64(mdlJwe[0]))["alg"])
        assertEquals("A256GCM", objectOf(unb64(mdlJwe[0]))["enc"])

        // Selective disclosure for EHIC: only personal_administrative_number, document_number, authentic_source, ending_date.
        val ehicConsent = gateway.requestDisclosure(RequestScenario.EHIC) as DisclosureRequest.Consent
        assertEquals(EHIC_RP_AUTHORITY, ehicConsent.relyingParty)
        assertEquals(EHIC_DISCLOSURE_CLAIMS, ehicConsent.claims.keys)
        assertFalse("family_name" in ehicConsent.claims)
        assertFalse("given_name" in ehicConsent.claims)
        assertFalse("birth_date" in ehicConsent.claims)
        assertFalse("starting_date" in ehicConsent.claims)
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

    @Test
    fun pidCommitOrAgeFailureLeavesPidRecoverableWithoutPartialState() = runBlocking<Unit> {
        // Case 1: Failure during auto-derived 18+ PoA issuance must not leave PID stuck in ACTIVE or partially committed.
        val clock = DemoClock()
        var failAge = true
        val vault = Vault()
        val gateway = SyntheticDemoGateway(
            vault.storage(),
            clock,
            issueAgeFn = { now ->
                if (failAge) throw IllegalStateException("age issuance fault")
                issueAge(now)
            },
        )
        activate(gateway)
        assertEquals(PidTransactionState.MDOC_PENDING, gateway.beginPid(PidScenario.STANDARD).core?.state)
        assertEquals(PidTransactionState.SD_JWT_PENDING, gateway.advancePid().core?.state)
        assertEquals(PidTransactionState.PAIR_PENDING, gateway.advancePid().core?.state)

        expectFailure<IllegalStateException> { gateway.advancePid() }
        assertTrue(gateway.snapshot().credentials.isEmpty())

        // Recoverable: once fault clears, advancing PID succeeds and commits both PID and Age atomically.
        failAge = false
        assertEquals(PidTransactionState.ACTIVE, gateway.advancePid().core?.state)
        assertEquals(setOf(CredentialKind.PID, CredentialKind.AGE), gateway.snapshot().credentials.map { it.kind }.toSet())

        // Case 2: Storage commit failure during PAIR_PENDING leaves transaction recoverable and vault clean.
        var failWrite = false
        var bytes: ByteArray? = null
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val flakyStorage = EncryptedDemoStorage(EncryptedWalletStorage(
            { bytes?.copyOf() },
            {
                if (failWrite) throw java.io.IOException("disk full")
                bytes = it.copyOf()
            },
            AesGcmWalletCipher(key),
        ))
        val flakyGateway = SyntheticDemoGateway(flakyStorage, clock)
        activate(flakyGateway)
        flakyGateway.beginPid(PidScenario.STANDARD)
        flakyGateway.advancePid()
        assertEquals(PidTransactionState.PAIR_PENDING, flakyGateway.advancePid().core?.state)

        failWrite = true
        expectFailure<java.io.IOException> { flakyGateway.advancePid() }
        failWrite = false
        assertTrue(flakyGateway.snapshot().credentials.isEmpty())
        assertEquals(PidTransactionState.ACTIVE, flakyGateway.advancePid().core?.state)
        assertEquals(setOf(CredentialKind.PID, CredentialKind.AGE), flakyGateway.snapshot().credentials.map { it.kind }.toSet())
    }

    @Test
    fun mdlAndEhicSelectiveDisclosureRejectExpiredTamperedDuplicateAndMismatchedKeys() = runBlocking<Unit> {
        val clock = DemoClock()
        val now = clock.instant().epochSecond

        // 1. Expired mDL is rejected by StoredMdoc.verifySelectivePresentation(..., now).
        val mdl = issueMdl(now)
        val mdlProjected = mdl.project()
        val expiredNow = mdlProjected.validUntil + 10
        val presentation = mdl.mdoc.presentSelective(
            MDL_DISCLOSURE_CLAIMS,
            privateKey(mdl.holderPrivate),
            "nonce-1",
            MDL_RP_AUTHORITY,
            MDL_DOC_TYPE,
        )
        assertThrows(IllegalArgumentException::class.java) {
            StoredMdoc.verifySelectivePresentation(
                presentation,
                publicKey(mdl.issuerSpki),
                mdl.mdoc.issuerRoot,
                MDL_DOC_TYPE,
                MDL_DISCLOSURE_CLAIMS,
                "nonce-1",
                MDL_RP_AUTHORITY,
                expiredNow,
            )
        }

        // 2. Mismatched holderPrivate key rejected on project() for PID, mDL, and EHIC.
        val wrongPrivate = p256().private.encoded
        assertThrows(IllegalArgumentException::class.java) { mdl.copy(holderPrivate = wrongPrivate).project() }
        val ehic = issueEhic(now)
        assertThrows(IllegalArgumentException::class.java) { ehic.copy(holderPrivate = wrongPrivate).project() }
        val pidTx = DemoPidTransaction(PidScenario.STANDARD) { now }
        pidTx.submit()
        pidTx.submit()
        val (pidCred, _) = pidTx.prepareActivation()
        assertThrows(IllegalArgumentException::class.java) { pidCred.copy(holderPrivate = wrongPrivate).project() }

        // 3. JWE decryption enforces exact kid and apv == nonce.
        val rpKey = p256()
        val nonce = "nonce-jwe-check"
        val ephemeral = p256()
        val apu = OsCsprng.next(16)
        val iv = OsCsprng.next(12)
        val apv = nonce.toByteArray(Charsets.UTF_8)
        val protectedHeader = b64(json(mapOf(
            "alg" to "ECDH-ES", "apu" to b64(apu), "apv" to b64(apv), "enc" to "A256GCM",
            "epk" to ecJwk(ephemeral.public), "kid" to "rp-kid-1",
        )))
        val shared = javax.crypto.KeyAgreement.getInstance("ECDH").run {
            init(ephemeral.private)
            doPhase(rpKey.public, true)
            generateSecret()
        }
        val cek = deriveSelectiveA256GcmKey(shared, apu, apv)
        val encrypted = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding").run {
            init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(cek, "AES"), javax.crypto.spec.GCMParameterSpec(128, iv))
            updateAAD(protectedHeader.toByteArray(Charsets.US_ASCII))
            doFinal(json(mapOf("vp_token" to mapOf("ehic" to listOf("x")))))
        }
        val validJwe = "$protectedHeader..${b64(iv)}.${b64(encrypted.copyOfRange(0, encrypted.size - 16))}.${b64(encrypted.copyOfRange(encrypted.size - 16, encrypted.size))}"
            .toByteArray(Charsets.US_ASCII)
        assertEquals(mapOf("vp_token" to mapOf("ehic" to listOf("x"))), decryptSelectiveJwe(validJwe, rpKey.private, "rp-kid-1", nonce))
        assertThrows(IllegalArgumentException::class.java) {
            decryptSelectiveJwe(validJwe, rpKey.private, "wrong-kid", nonce)
        }
        assertThrows(IllegalArgumentException::class.java) {
            decryptSelectiveJwe(validJwe, rpKey.private, "rp-kid-1", "wrong-nonce")
        }

        // 4. EHIC RP verification rejects duplicate disclosures, wrong salt length, expired exp, wrong iss, and bad kb+jwt iat.
        val issuerKey = p256()
        val holderKey = p256()
        fun buildEhicToken(
            iss: String = EHIC_AUTHORITY,
            iat: Long = now - 60,
            exp: Long = now + 3600,
            kbIat: Long = now,
            saltBytes: ByteArray = ByteArray(16) { it.toByte() },
            duplicateDisclosure: Boolean = false,
        ): String {
            val d1 = b64(json(listOf(b64(saltBytes), "document_number", "80100100009099990001")))
            val d2 = b64(json(listOf(b64(ByteArray(16) { (it + 1).toByte() }), "authentic_source", EHIC_AUTHENTIC_SOURCE_CODE)))
            val d3 = b64(json(listOf(b64(ByteArray(16) { (it + 2).toByte() }), "personal_administrative_number", "9099990001")))
            val d4 = b64(json(listOf(b64(ByteArray(16) { (it + 3).toByte() }), "ending_date", "2028-01-01")))
            val d1Dup = b64(json(listOf(b64(ByteArray(16) { (it + 4).toByte() }), "document_number", "80100100009099990001")))
            val disclosures = if (duplicateDisclosure) listOf(d1, d1Dup, d2, d3, d4) else listOf(d1, d2, d3, d4)
            val sd = disclosures.map { b64(sha(it.toByteArray(Charsets.US_ASCII))) }
            val jwt = jws(
                mapOf("alg" to "ES256", "typ" to "dc+sd-jwt"),
                mapOf(
                    "iss" to iss,
                    "vct" to EHIC_TYPE,
                    "iat" to iat,
                    "exp" to exp,
                    "_sd_alg" to "sha-256",
                    "_sd" to sd,
                    "cnf" to mapOf("jwk" to ecJwk(holderKey.public)),
                ),
                issuerKey.private,
            )
            val prefix = (listOf(jwt) + disclosures).joinToString("~") + "~"
            val kb = jws(
                mapOf("alg" to "ES256", "typ" to "kb+jwt"),
                mapOf(
                    "aud" to EHIC_RP_AUTHORITY,
                    "nonce" to nonce,
                    "iat" to kbIat,
                    "sd_hash" to b64(sha(prefix.toByteArray(Charsets.US_ASCII))),
                ),
                holderKey.private,
            )
            return prefix + kb
        }

        // Valid baseline passes
        val verified = verifyEhicSelectivePresentation(
            buildEhicToken(), issuerKey.public, EHIC_DISCLOSURE_CLAIMS, nonce, EHIC_RP_AUTHORITY, now,
        )
        assertEquals(EHIC_DISCLOSURE_CLAIMS, verified.keys)

        // Wrong iss rejected
        assertThrows(IllegalArgumentException::class.java) {
            verifyEhicSelectivePresentation(
                buildEhicToken(iss = "https://evil.example"), issuerKey.public, EHIC_DISCLOSURE_CLAIMS, nonce, EHIC_RP_AUTHORITY, now,
            )
        }
        // Expired exp rejected
        assertThrows(IllegalArgumentException::class.java) {
            verifyEhicSelectivePresentation(
                buildEhicToken(exp = now - 1), issuerKey.public, EHIC_DISCLOSURE_CLAIMS, nonce, EHIC_RP_AUTHORITY, now,
            )
        }
        // Stale kb+jwt iat rejected
        assertThrows(IllegalArgumentException::class.java) {
            verifyEhicSelectivePresentation(
                buildEhicToken(kbIat = now - 600), issuerKey.public, EHIC_DISCLOSURE_CLAIMS, nonce, EHIC_RP_AUTHORITY, now,
            )
        }
        // Short salt rejected (not 16 bytes)
        assertThrows(IllegalArgumentException::class.java) {
            verifyEhicSelectivePresentation(
                buildEhicToken(saltBytes = ByteArray(8)), issuerKey.public, EHIC_DISCLOSURE_CLAIMS, nonce, EHIC_RP_AUTHORITY, now,
            )
        }
        // Duplicate claim disclosure rejected
        assertThrows(IllegalArgumentException::class.java) {
            verifyEhicSelectivePresentation(
                buildEhicToken(duplicateDisclosure = true), issuerKey.public, EHIC_DISCLOSURE_CLAIMS, nonce, EHIC_RP_AUTHORITY, now,
            )
        }
    }

    @Test
    fun mdlSelectivePresentationRejectsNonEmptyOrMalformedDeviceSignedNameSpaces() {
        val now = DemoClock().instant().epochSecond
        val mdl = issueMdl(now)
        val nonce = "nonce-mdl-r2"
        val validBytes = mdl.mdoc.presentSelective(
            MDL_DISCLOSURE_CLAIMS,
            privateKey(mdl.holderPrivate),
            nonce,
            MDL_RP_AUTHORITY,
            MDL_DOC_TYPE,
        )
        // Baseline passes.
        val baseline = StoredMdoc.verifySelectivePresentation(
            validBytes,
            publicKey(mdl.issuerSpki),
            mdl.mdoc.issuerRoot,
            MDL_DOC_TYPE,
            MDL_DISCLOSURE_CLAIMS,
            nonce,
            MDL_RP_AUTHORITY,
            now,
        )
        assertEquals(MDL_DISCLOSURE_CLAIMS, baseline.keys)

        // Decode valid DeviceResponse and tamper with deviceSigned while preserving the valid deviceSignature.
        val decoded = bg.openwallet.androidwallet.demo.DemoCbor.decode(validBytes) as Map<*, *>
        val document = (decoded["documents"] as List<*>).single() as Map<*, *>
        val deviceSigned = document["deviceSigned"] as Map<*, *>
        val deviceAuth = deviceSigned["deviceAuth"] as Map<*, *>

        fun rebuildWithDeviceSigned(modifiedDeviceSigned: Map<String, Any?>): ByteArray {
            val modifiedDoc = document.toMutableMap().apply { put("deviceSigned", modifiedDeviceSigned) }
            val modifiedResp = decoded.toMutableMap().apply { put("documents", listOf(modifiedDoc)) }
            return bg.openwallet.androidwallet.demo.DemoCbor.encode(modifiedResp)
        }

        // 1. Non-empty deviceSigned.nameSpaces must be rejected.
        val injectedNameSpaces = bg.openwallet.androidwallet.demo.DemoCbor.Tag(
            24,
            bg.openwallet.androidwallet.demo.DemoCbor.encode(
                mapOf(MDL_DOC_TYPE to mapOf("injected_claim" to "forged")),
            ),
        )
        val withInjected = rebuildWithDeviceSigned(
            mapOf("nameSpaces" to injectedNameSpaces, "deviceAuth" to deviceAuth),
        )
        assertThrows(IllegalArgumentException::class.java) {
            StoredMdoc.verifySelectivePresentation(
                withInjected,
                publicKey(mdl.issuerSpki),
                mdl.mdoc.issuerRoot,
                MDL_DOC_TYPE,
                MDL_DISCLOSURE_CLAIMS,
                nonce,
                MDL_RP_AUTHORITY,
                now,
            )
        }

        // 2. Extra key in deviceSigned must be rejected.
        val withExtraDeviceSignedKey = rebuildWithDeviceSigned(
            mapOf("nameSpaces" to deviceSigned["nameSpaces"], "deviceAuth" to deviceAuth, "extra" to true),
        )
        assertThrows(IllegalArgumentException::class.java) {
            StoredMdoc.verifySelectivePresentation(
                withExtraDeviceSignedKey,
                publicKey(mdl.issuerSpki),
                mdl.mdoc.issuerRoot,
                MDL_DOC_TYPE,
                MDL_DISCLOSURE_CLAIMS,
                nonce,
                MDL_RP_AUTHORITY,
                now,
            )
        }

        // 3. Extra key in deviceAuth must be rejected.
        val withExtraDeviceAuthKey = rebuildWithDeviceSigned(
            mapOf(
                "nameSpaces" to deviceSigned["nameSpaces"],
                "deviceAuth" to mapOf("deviceSignature" to deviceAuth["deviceSignature"], "deviceMac" to byteArrayOf(1)),
            ),
        )
        assertThrows(IllegalArgumentException::class.java) {
            StoredMdoc.verifySelectivePresentation(
                withExtraDeviceAuthKey,
                publicKey(mdl.issuerSpki),
                mdl.mdoc.issuerRoot,
                MDL_DOC_TYPE,
                MDL_DISCLOSURE_CLAIMS,
                nonce,
                MDL_RP_AUTHORITY,
                now,
            )
        }
    }

    @Test
    fun selectiveJweDecryptRejectsTruncatedTagsAndNon96BitIvs() {
        val rpKey = p256()
        val nonce = "nonce-jwe-r3"
        val kid = "rp-kid-r3"
        val ephemeral = p256()
        val apu = OsCsprng.next(16)
        val apv = nonce.toByteArray(Charsets.UTF_8)
        val protectedHeader = b64(json(mapOf(
            "alg" to "ECDH-ES", "apu" to b64(apu), "apv" to b64(apv), "enc" to "A256GCM",
            "epk" to ecJwk(ephemeral.public), "kid" to kid,
        )))
        val shared = javax.crypto.KeyAgreement.getInstance("ECDH").run {
            init(ephemeral.private)
            doPhase(rpKey.public, true)
            generateSecret()
        }
        val cek = deriveSelectiveA256GcmKey(shared, apu, apv)
        val payloadBytes = json(mapOf("vp_token" to mapOf("ehic" to listOf("x"))))

        fun encryptWith(iv: ByteArray): Pair<ByteArray, ByteArray> {
            val out = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding").run {
                init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(cek, "AES"), javax.crypto.spec.GCMParameterSpec(128, iv))
                updateAAD(protectedHeader.toByteArray(Charsets.US_ASCII))
                doFinal(payloadBytes)
            }
            return out.copyOfRange(0, out.size - 16) to out.copyOfRange(out.size - 16, out.size)
        }

        val validIv = OsCsprng.next(12)
        val (ciphertext, validTag) = encryptWith(validIv)
        val validJwe = "$protectedHeader..${b64(validIv)}.${b64(ciphertext)}.${b64(validTag)}".toByteArray(Charsets.US_ASCII)
        assertEquals(mapOf("vp_token" to mapOf("ehic" to listOf("x"))), decryptSelectiveJwe(validJwe, rpKey.private, kid, nonce))

        // Truncated tags (1-byte, 12-byte, 15-byte) and oversized tag (17-byte) must be rejected.
        for (badTag in listOf(validTag.copyOf(1), validTag.copyOf(12), validTag.copyOf(15), validTag + byteArrayOf(0))) {
            val mutated = "$protectedHeader..${b64(validIv)}.${b64(ciphertext)}.${b64(badTag)}".toByteArray(Charsets.US_ASCII)
            assertThrows(IllegalArgumentException::class.java) {
                decryptSelectiveJwe(mutated, rpKey.private, kid, nonce)
            }
        }

        // Non-12-byte IVs (including 16-byte IV validly encrypted under JCA GCM!) must be rejected.
        for (badIvLen in listOf(8, 16)) {
            val badIv = OsCsprng.next(badIvLen)
            val (badCt, badTag) = encryptWith(badIv)
            val mutated = "$protectedHeader..${b64(badIv)}.${b64(badCt)}.${b64(badTag)}".toByteArray(Charsets.US_ASCII)
            assertThrows(IllegalArgumentException::class.java) {
                decryptSelectiveJwe(mutated, rpKey.private, kid, nonce)
            }
        }
    }

    @Test
    fun expiredPidMdlAndEhicCanBeRenewedCleanlyInSyntheticDemoGateway() = runBlocking<Unit> {
        val clock = DemoClock()
        val vault = Vault()
        val gateway = vault.open(clock)
        activate(gateway)

        val initialPid = issuePid(gateway)
        val initialMdl = gateway.issueDrivingLicence()
        val initialEhic = gateway.issueHealthCard()
        assertFalse(isCredentialExpired(initialPid.validUntil, clock.current.epochSecond))
        assertFalse(isCredentialExpired(initialMdl.validUntil, clock.current.epochSecond))
        assertFalse(isCredentialExpired(initialEhic.validUntil, clock.current.epochSecond))

        // While unexpired, re-issuance is still refused.
        expectFailure<IllegalStateException> { gateway.beginPid(PidScenario.STANDARD) }
        expectFailure<IllegalStateException> { gateway.issueDrivingLicence() }
        expectFailure<IllegalStateException> { gateway.issueHealthCard() }

        // Advance clock past the expiry of all three credentials.
        val afterExpiry = maxOf(initialPid.validUntil, initialMdl.validUntil, initialEhic.validUntil) + 60
        clock.current = Instant.ofEpochSecond(afterExpiry)
        val expiredCredentials = gateway.snapshot().credentials
        assertTrue(canIssueCredential(expiredCredentials, CredentialKind.PID, live = false, nowEpochSeconds = afterExpiry))
        assertTrue(canIssueCredential(expiredCredentials, CredentialKind.MDL, live = false, nowEpochSeconds = afterExpiry))
        assertTrue(canIssueCredential(expiredCredentials, CredentialKind.EHIC, live = false, nowEpochSeconds = afterExpiry))

        // Renewing PID, mDL, and EHIC succeeds cleanly and replaces the expired entries without duplicates.
        assertEquals(PidTransactionState.MDOC_PENDING, gateway.beginPid(PidScenario.STANDARD).core?.state)
        assertEquals(PidTransactionState.SD_JWT_PENDING, gateway.advancePid().core?.state)
        assertEquals(PidTransactionState.PAIR_PENDING, gateway.advancePid().core?.state)
        assertEquals(PidTransactionState.ACTIVE, gateway.advancePid().core?.state)
        val renewedMdl = gateway.issueDrivingLicence()
        val renewedEhic = gateway.issueHealthCard()

        val renewed = gateway.snapshot().credentials
        val renewedPid = renewed.single { it.kind == CredentialKind.PID }
        assertEquals(1, renewed.count { it.kind == CredentialKind.PID })
        assertEquals(1, renewed.count { it.kind == CredentialKind.MDL })
        assertEquals(1, renewed.count { it.kind == CredentialKind.EHIC })
        assertTrue(renewedPid.validUntil > afterExpiry)
        assertTrue(renewedMdl.validUntil > afterExpiry)
        assertTrue(renewedEhic.validUntil > afterExpiry)
        assertFalse(canIssueCredential(renewed, CredentialKind.PID, live = false, nowEpochSeconds = afterExpiry))
        assertFalse(canIssueCredential(renewed, CredentialKind.MDL, live = false, nowEpochSeconds = afterExpiry))
        assertFalse(canIssueCredential(renewed, CredentialKind.EHIC, live = false, nowEpochSeconds = afterExpiry))
        assertTrue(gateway.requestDisclosure(RequestScenario.STANDARD) is DisclosureRequest.Consent)
        assertTrue(gateway.requestDisclosure(RequestScenario.MDL) is DisclosureRequest.Consent)
        assertTrue(gateway.requestDisclosure(RequestScenario.EHIC) is DisclosureRequest.Consent)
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
