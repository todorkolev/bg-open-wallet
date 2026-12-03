package bg.openwallet.verifier

import android.app.Application
import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.MdocDeviceRequestVerifier
import bg.openwallet.androidwallet.MdocDeviceResponseBuilder
import bg.openwallet.androidwallet.MdocRefusalReason
import bg.openwallet.androidwallet.MdocRequestRefused
import bg.openwallet.androidwallet.ParsedMdocDeviceRequest
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.androidwallet.testing.MdocTestIssuer
import bg.openwallet.androidwallet.testing.MdocTestPki
import bg.openwallet.androidwallet.testing.TestLote
import bg.openwallet.androidwallet.testing.TestX509
import bg.openwallet.verifier.proximity.AgeCheckProfile
import bg.openwallet.verifier.proximity.CheckOutcome
import bg.openwallet.verifier.proximity.CompletedCheck
import bg.openwallet.verifier.proximity.CredentialStatusChecker
import bg.openwallet.verifier.proximity.OfflineTokenStatusListChecker
import bg.openwallet.verifier.proximity.PoaVerifierTrust
import bg.openwallet.verifier.proximity.VerifierStatusListBundle
import bg.openwallet.verifier.proximity.ProvisioningTextStore
import bg.openwallet.verifier.proximity.ReaderAuthKey
import bg.openwallet.verifier.proximity.ReaderProvisioningKeyStore
import bg.openwallet.verifier.proximity.RefusalCode
import bg.openwallet.verifier.proximity.StatusListFetcher
import bg.openwallet.verifier.proximity.VerifierMdocQrParser
import bg.openwallet.verifier.proximity.VerifierProximityController
import bg.openwallet.verifier.proximity.VerifierRadioState
import bg.openwallet.verifier.proximity.VerifierRadioStatus
import bg.openwallet.verifier.proximity.VerifierReaderProvisioning
import bg.openwallet.verifier.proximity.VerifierTrustListLoader
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.security.KeyPair
import java.security.PublicKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.time.Instant
import java.util.Base64
import java.util.zip.Deflater
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Round-3 H1 (mandatory Token Status List), M1 (runtime trust refresh), M2 (PID `age_over_18`
 * profile) and M3 (distinct refusal labels) exercised through the real verifier session, the real
 * wallet request parser and response builder, and signed status-list tokens.
 */
class StatusProfileAndTrustRefreshTest {
    private val now = Instant.now()
    private val statusIssuer = "https://status.example.test"
    private val statusUri = "$statusIssuer/poa/v1/$poaTestRun/list-7"
    private val issuer = MdocTestPki.create(now)
    private val statusPki = MdocTestPki.create(now, dsEku = false, name = "Test PoA Status CA")
    private val trust = poaTestTrust(issuer, statusPki, statusIssuer, now)

    private fun statusList(value: Int) = ByteArray(4).also { it[1] = (value shl 1).toByte() }

    @Test
    fun credentialStatusIsMandatoryAndFailsClosed() {
        val device = TestX509.p256()
        val withStatus = credential(device, DisclosureMinimizer.AGE_DOCUMENT_TYPE, status = 9L to statusUri)
        val withoutStatus = credential(device, DisclosureMinimizer.AGE_DOCUMENT_TYPE, status = null)

        fun checker(token: ByteArray) = offlineChecker(token)

        val outcomes = LinkedHashMap<String, CheckOutcome?>()
        present(withStatus, device) { session, payload, transcript ->
            fun run(label: String, checker: CredentialStatusChecker?) {
                outcomes[label] = session.verifyProximityResponse(payload, transcript, statusChecker = checker).outcome
            }
            run("valid", checker(token(statusList(0))))
            run("revoked", checker(token(statusList(1))))
            run("two-bit", checker(token(statusList(0), bits = 2)))
            run("document-iaca", checker(token(statusList(0), pki = issuer)))
            run("expired", checker(token(statusList(0), iat = now.minusSeconds(7_200), exp = now.minusSeconds(60))))
            run("bad-signature", checker(token(statusList(0), tamper = true)))
            run("null-checker", null)
            run("missing-bundle", OfflineTokenStatusListChecker { null })
            run("unexpected-runtime") { _, _, _ -> throw NullPointerException("verification state") }
        }
        assertEquals(CheckOutcome.Verified(ageOver18 = true), outcomes["valid"])
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_REVOKED), outcomes["revoked"])
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_STATUS_UNKNOWN), outcomes["two-bit"])
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_STATUS_UNKNOWN), outcomes["document-iaca"])
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_STATUS_UNKNOWN), outcomes["expired"])
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_STATUS_UNKNOWN), outcomes["bad-signature"])
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_STATUS_UNKNOWN), outcomes["null-checker"])
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_STATUS_UNKNOWN), outcomes["missing-bundle"])
        assertEquals(CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED), outcomes["unexpected-runtime"])

        var missingReference: CheckOutcome? = null
        present(withoutStatus, device) { session, payload, transcript ->
            missingReference = session.verifyProximityResponse(payload, transcript, statusChecker = checker(token(statusList(0)))).outcome
        }
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_STATUS_UNKNOWN), missingReference)
    }

    @Test
    fun validCredentialStatusCannotAuthorizeARevokedOrOutOfIntervalDocumentSigner() {
        val device = TestX509.p256()
        val signed = credential(device, DisclosureMinimizer.AGE_DOCUMENT_TYPE, status = 9L to statusUri)
        val valid = offlineChecker(token(statusList(0)))
        present(signed, device) { session, payload, transcript ->
            session.documentTrust = poaTestTrust(issuer, statusPki, statusIssuer, now, revoked = true)
            assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_REVOKED),
                session.verifyProximityResponse(payload, transcript, statusChecker = valid).outcome)
            session.documentTrust = poaTestTrust(issuer, statusPki, statusIssuer, now, documentSigningStart = now)
            assertEquals(CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED),
                session.verifyProximityResponse(payload, transcript, statusChecker = valid).outcome)
        }
    }

    @Test
    fun ageRouteRejectsFullPidAndAcceptsOnlyTheAgeAttestation() {
        val device = TestX509.p256()
        val valid = offlineChecker(token(statusList(0)))
        val age = credential(device, DisclosureMinimizer.AGE_DOCUMENT_TYPE, status = 9L to statusUri)
        val pid = credential(device, DisclosureMinimizer.PID_DOCUMENT_TYPE, status = 9L to statusUri)
        assertThrows(IllegalArgumentException::class.java) {
            VerifierSession().signedReaderRequest(byteArrayOf(1), AgeCheckProfile.PID)
        }
        present(age, device, inspect = { request, _ ->
            val namespace = DisclosureMinimizer.AGE_DOCUMENT_TYPE
            assertEquals(namespace, request.docType)
            assertEquals(mapOf(namespace to listOf(DisclosureMinimizer.AGE_ATTRIBUTE)), request.requestedElements)
            assertTrue(request.readerAuthVerified)
            assertTrue(!request.anyIntentToRetain)
        }) { session, payload, transcript ->
            assertEquals(CheckOutcome.Verified(ageOver18 = true),
                session.verifyProximityResponse(payload, transcript, statusChecker = valid).outcome)
        }
        val pidNamespace = DisclosureMinimizer.PID_DOCUMENT_TYPE
        present(pid, device, mutate = { request ->
            request.copy(docType = pidNamespace,
                requestedElements = mapOf(pidNamespace to listOf(DisclosureMinimizer.AGE_ATTRIBUTE)))
        }) { session, payload, transcript ->
            assertEquals(CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED),
                session.verifyProximityResponse(payload, transcript, statusChecker = valid).outcome)
        }
    }

    @Test
    fun aGenuinelySignedFalseAgeClaimIsNeverVerified() {
        val device = TestX509.p256()
        val underage = credential(device, DisclosureMinimizer.AGE_DOCUMENT_TYPE, 9L to statusUri, MdocTestIssuer.FALSE)
        present(underage, device) { session, payload, transcript ->
            assertEquals(CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED),
                session.verifyProximityResponse(payload, transcript, statusChecker = offlineChecker(token(statusList(0)))).outcome)
        }
    }

    @Test
    fun extraAttributesAndMismatchedDocTypesAreRejectedOnBothSides() {
        val device = TestX509.p256()
        val ageNamespace = DisclosureMinimizer.AGE_DOCUMENT_TYPE
        val age = credential(device, ageNamespace, status = 9L to statusUri)
        val valid = offlineChecker(token(statusList(0)))
        var overDisclosure: CheckOutcome? = null
        present(
            age, device,
            mutate = { it.copy(requestedElements = mapOf(ageNamespace to listOf(DisclosureMinimizer.AGE_ATTRIBUTE, "family_name"))) },
        ) { session, payload, transcript ->
            overDisclosure = session.verifyProximityResponse(payload, transcript, statusChecker = valid).outcome
        }
        assertEquals(CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED), overDisclosure)
        val pidNs = DisclosureMinimizer.PID_DOCUMENT_TYPE

        // Wallet side: the age profile admits exactly {docType: [age_over_18]} for av.1 or pid.1.
        val base = ParsedMdocDeviceRequest(
            version = "1.0", docType = pidNs, requestedElements = mapOf(pidNs to listOf(DisclosureMinimizer.AGE_ATTRIBUTE)),
            readerAuthPresent = true, readerIdentity = "Reader", readerAuthVerified = true,
        )
        MdocDeviceRequestVerifier.requireAgeProfile(base)
        MdocDeviceRequestVerifier.requireAgeProfile(
            base.copy(docType = DisclosureMinimizer.AGE_DOCUMENT_TYPE, requestedElements = mapOf(DisclosureMinimizer.AGE_DOCUMENT_TYPE to listOf(DisclosureMinimizer.AGE_ATTRIBUTE))),
        )
        fun refusal(request: ParsedMdocDeviceRequest) =
            assertThrows(MdocRequestRefused::class.java) { MdocDeviceRequestVerifier.requireAgeProfile(request) }.reason
        assertEquals(MdocRefusalReason.ELEMENT_NOT_AVAILABLE, refusal(base.copy(requestedElements = mapOf(pidNs to listOf(DisclosureMinimizer.AGE_ATTRIBUTE, "family_name")))))
        assertEquals(MdocRefusalReason.ELEMENT_NOT_AVAILABLE, refusal(base.copy(requestedElements = mapOf(DisclosureMinimizer.AGE_DOCUMENT_TYPE to listOf(DisclosureMinimizer.AGE_ATTRIBUTE)))))
        assertEquals(MdocRefusalReason.DOCTYPE_MISMATCH, refusal(base.copy(docType = "org.iso.18013.5.1.mDL", requestedElements = mapOf("org.iso.18013.5.1" to listOf(DisclosureMinimizer.AGE_ATTRIBUTE)))))
    }

    @Test
    fun refusalCameraAndProfileLabelsAreDistinct() {
        val labels = listOf(RefusalCode.READER_KEY_UNAVAILABLE, RefusalCode.HOLDER_DECLINED, RefusalCode.EXCHANGE_FAILED).map { it.label() }
        assertEquals(3, labels.toSet().size)
        assertNotEquals(RefusalCode.CREDENTIAL_STATUS_UNKNOWN.label(), RefusalCode.CREDENTIAL_REVOKED.label())
        assertEquals(RefusalCode.entries.size, RefusalCode.entries.map { it.label() }.toSet().size)
        assertNull(VerifierRadioState().cameraLabel())
        assertEquals(R.string.radio_camera_scanning, VerifierRadioState(cameraStatus = VerifierRadioStatus.SCANNING).cameraLabel())
        assertEquals(R.string.radio_camera_permission, VerifierRadioState(cameraStatus = VerifierRadioStatus.PERMISSION_REQUIRED).cameraLabel())

        val source = String(Files.readAllBytes(java.io.File(System.getProperty("verifier.mainSources"), "kotlin/bg/openwallet/verifier/VerifierApp.kt").toPath()))
        assertTrue("radio refusal is rendered through RefusalCode.label()", source.contains("radioState.refusal?.let") && source.contains("code.label()"))
        assertTrue(source.contains("verifier_camera_status") && source.contains("verifier_handover_detected"))
    }

    @Test
    fun offlineTrustImportRejectsRollbackAndSurvivesRestart() {
        val operator = TestLote.Operator(now)
        val directory = Files.createTempDirectory("verifier-trust").toFile()
        val loader = VerifierTrustListLoader(listOf(operator.anchor), clock = { now })
        val reader = VerifierReaderProvisioning(SoftwareKeys(), MemoryStore(), clock = { now })
        fun list(sequence: Long, root: X509Certificate) = operator.sign(
            listOf(TestLote.Entity("iaca", TestLote.PID, listOf(root))), now.minusSeconds(60), now.plusSeconds(86_400), sequence,
        )
        val configuration = VerifierTrustConfiguration(
            directory, reader, loader, { now }, packagedTrustList = { list(4, issuer.iaca) }, poaTrust = trust,
        )
        try {
            assertEquals(4L, configuration.currentTrustList()?.sequenceNumber)
            assertEquals(listOf(issuer.iaca), configuration.iacaRoots())
            assertThrows(RuntimeException::class.java) { configuration.importTrustList(list(3, issuer.iaca)) }
            configuration.importTrustList(list(4, issuer.iaca))
            val snapshot = token(statusList(0)).toString(Charsets.US_ASCII)
            configuration.importStatusBundle(snapshot)
            assertThrows(RuntimeException::class.java) { configuration.importStatusBundle("a.b.c") }
            val reopened = VerifierTrustConfiguration(directory, reader, loader, { now })
            assertNotNull(reopened.currentStatusBundle())
            val rotated = MdocTestPki.create(now, name = "Rotated IACA").iaca
            assertThrows(RuntimeException::class.java) { reopened.importTrustList(list(3, rotated)) }
            assertThrows(RuntimeException::class.java) { reopened.importTrustList("a.b.c") }
            assertEquals(listOf(issuer.iaca), reopened.iacaRoots())
            reopened.importTrustList(list(5, rotated))
            assertEquals(listOf(rotated), reopened.iacaRoots())
        } finally {
            directory.deleteRecursively()
        }
    }

    private fun offlineChecker(token: ByteArray) = OfflineTokenStatusListChecker({ trust }) {
        VerifierStatusListBundle.parse(token.toString(Charsets.US_ASCII))
    }

    private fun credential(device: KeyPair, docType: String, status: Pair<Long, String>?, age: ByteArray = MdocTestIssuer.TRUE): ByteArray =
        MdocTestIssuer.issuerSigned(
            issuer, docType, docType,
            listOf(
                DisclosureMinimizer.AGE_ATTRIBUTE to age,
                "family_name" to CborEncoding.text("Ivanova"),
            ),
            device.public as ECPublicKey, now.minusSeconds(60), now.plusSeconds(86_400),
            status = status,
        )

    /** Runs one real QR/BLE exchange; [verify] receives the decrypted DeviceResponse and transcript. */
    private fun present(
        issuerSigned: ByteArray,
        device: KeyPair,
        mutate: (ParsedMdocDeviceRequest) -> ParsedMdocDeviceRequest = { it },
        enforceProfile: Boolean = true,
        inspect: (ParsedMdocDeviceRequest, ByteArray) -> Unit = { _, _ -> },
        verify: (VerifierSession, ByteArray, ByteArray) -> Unit,
    ) {
        val (provisioning, rpRoot) = provisionReader()
        val session = VerifierSession(scheduleExpiryOverride = {})
        session.provisionedReaderSigner = { provisioning.signer() }
        session.trustedIacaSource = { listOf(issuer.iaca) }
        session.documentTrust = trust
        var delivered = false
        val controller = VerifierProximityController(
            context = Application(),
            readerRequestSigner = { transcript -> session.signedReaderRequest(transcript) },
            onResponsePayload = { payload, transcript, _ ->
                delivered = true
                verify(session, payload, transcript)
            },
        )
        val wallet = WalletOwnedMdocEngagement.start()
        controller.handleScannedQrEngagement(VerifierMdocQrParser.parse(wallet.qrUri))
        val establishment = requireNotNull(controller.pendingSessionEstablishmentForTest())
        val sessionData = wallet.openIncomingSessionEstablishment(establishment, handoverCbor = null).use { opened ->
            val transcript = opened.session.sessionTranscript
            val parsed = MdocDeviceRequestVerifier.parse(opened.deviceRequest, transcript, trustedReaderRoots = listOf(rpRoot))
            if (enforceProfile) MdocDeviceRequestVerifier.requireAgeProfile(parsed)
            val request = mutate(parsed)
            val response = MdocDeviceResponseBuilder.build(request, issuerSigned, transcript) { sigStructure ->
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(device.private)
                    update(sigStructure)
                    sign()
                }
            }
            inspect(parsed, response)
            opened.session.encryptDeviceResponse(response).encoded
        }
        controller.handleIncomingBleResponse(sessionData)
        assertTrue("the response reached the verifier", delivered)
    }

    private fun token(
        list: ByteArray,
        iat: Instant = now.minusSeconds(60),
        exp: Instant = iat.plusSeconds(2_678_400),
        tamper: Boolean = false,
        pki: MdocTestPki = statusPki,
        bits: Int = 1,
    ): ByteArray {
        val b64 = Base64.getUrlEncoder().withoutPadding()
        val kid = PoaVerifierTrust.keyVersion(PoaVerifierTrust.STATUS_SIGNER, pki.ds.publicKey.encoded)
        val header = """{"alg":"ES256","kid":"$kid","typ":"statuslist+jwt","x5c":["${Base64.getEncoder().encodeToString(pki.ds.encoded)}"]}"""
        val payload = """{"exp":${exp.epochSecond},"iat":${iat.epochSecond},"iss":"$statusIssuer","profile_id":"onboarding-synthetic-v1","run_id":"$poaTestRun","status_list":{"bits":$bits,"lst":"${b64.encodeToString(zlib(list))}"},"sub":"$statusUri","ttl":900}"""
        val input = b64.encodeToString(header.toByteArray()) + "." + b64.encodeToString(payload.toByteArray())
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(pki.dsKey.private)
            update(input.toByteArray(Charsets.US_ASCII))
            sign()
        }
        val signature = TestX509.derToP1363(der).also { if (tamper) it[5] = (it[5].toInt() xor 0x40).toByte() }
        return "$input.${b64.encodeToString(signature)}".toByteArray(Charsets.US_ASCII)
    }

    private fun provisionReader(): Pair<VerifierReaderProvisioning, X509Certificate> {
        val provisioning = VerifierReaderProvisioning(SoftwareKeys(), MemoryStore(), clock = { now })
        val csrKey = TestX509.verifiedCsrPublicKey(provisioning.certificationRequest("Status Age Reader", "Test RP"))
        val rpKey = TestX509.p256()
        val rpName = TestX509.name("Test RP Access CA")
        val rpRoot = TestX509.issue(rpName, rpName, rpKey.public, rpKey.private, 1, now.minusSeconds(86_400), now.plusSeconds(86_400 * 365L), ca = true, pathLen = 0)
        val readerLeaf = TestX509.issue(
            TestX509.name("Status Age Reader", "Test RP"), rpName, csrKey, rpKey.private, 2,
            now.minusSeconds(3_600), now.plusSeconds(86_400 * 30L), ca = false, ekus = listOf(TestX509.READER_EKU),
        )
        provisioning.importIssuedChain(listOf(readerLeaf.encoded, rpRoot.encoded))
        return provisioning to rpRoot
    }

    private fun zlib(data: ByteArray): ByteArray {
        val deflater = Deflater()
        deflater.setInput(data)
        deflater.finish()
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(256)
        while (!deflater.finished()) out.write(buffer, 0, deflater.deflate(buffer))
        deflater.end()
        return out.toByteArray()
    }

    private class SoftwareKeys : ReaderProvisioningKeyStore {
        private val pairs = HashMap<String, KeyPair>()
        override fun open(alias: String): ReaderAuthKey? = pairs[alias]?.let(::wrap)
        override fun generate(alias: String): ReaderAuthKey = wrap(pairs.getOrPut(alias) { TestX509.p256() })
        override fun delete(alias: String) {
            pairs.remove(alias)
        }

        private fun wrap(pair: KeyPair) = object : ReaderAuthKey {
            override val publicKey: PublicKey = pair.public
            override fun signEs256Der(message: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
                initSign(pair.private)
                update(message)
                sign()
            }
        }
    }

    private class MemoryStore : ProvisioningTextStore {
        private var value: String? = null
        override fun load(): String? = value
        override fun save(value: String) {
            this.value = value
        }
        override fun clear() {
            value = null
        }
    }
}

internal const val poaTestRun = "AAAAAAAAAAAAAAAAAAAAAA"

internal fun poaTestTrust(
    issuer: MdocTestPki, statusPki: MdocTestPki, statusIssuer: String, now: Instant,
    revoked: Boolean = false, documentSigningStart: Instant = now.minusSeconds(600),
): PoaVerifierTrust {
    val algorithm = TestX509.seq(TestX509.oid("1.2.840.10045.4.3.2"))
    val times = arrayOf(TestX509.utc(now.minusSeconds(120)), TestX509.utc(now.plusSeconds(600)))
    val revokedEntries = if (revoked) arrayOf(TestX509.seq(TestX509.seq(
        TestX509.int(issuer.ds.serialNumber), TestX509.utc(now.minusSeconds(90)),
    ))) else emptyArray()
    val tbs = TestX509.seq(TestX509.int(java.math.BigInteger.ONE), algorithm,
        issuer.iaca.subjectX500Principal.encoded, *times, *revokedEntries)
    val signature = Signature.getInstance("SHA256withECDSA").run {
        initSign(issuer.iacaKey.private)
        update(tbs)
        sign()
    }
    val der = TestX509.seq(tbs, algorithm, TestX509.bits(signature))
    val crl = java.security.cert.CertificateFactory.getInstance("X.509").generateCRL(der.inputStream()) as java.security.cert.X509CRL
    fun row(id: String, cert: X509Certificate, from: Instant): PoaVerifierTrust.Signer {
        fun digest(bytes: ByteArray) = java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        return PoaVerifierTrust.Signer(id, PoaVerifierTrust.keyVersion(id, cert.publicKey.encoded),
            digest(cert.encoded), digest(cert.publicKey.encoded), "CURRENT", from, now.plusSeconds(600))
    }
    return PoaVerifierTrust(poaTestRun, statusIssuer, listOf(statusPki.iaca),
        listOf(row(PoaVerifierTrust.STATUS_SIGNER, statusPki.ds, now.minusSeconds(600)),
            row(PoaVerifierTrust.DOCUMENT_SIGNER, issuer.ds, documentSigningStart)), crl)
}
