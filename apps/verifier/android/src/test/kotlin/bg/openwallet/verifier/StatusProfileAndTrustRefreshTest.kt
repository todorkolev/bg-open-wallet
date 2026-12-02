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
import bg.openwallet.verifier.proximity.HttpTokenStatusListChecker
import bg.openwallet.verifier.proximity.ProvisioningTextStore
import bg.openwallet.verifier.proximity.ReaderAuthKey
import bg.openwallet.verifier.proximity.ReaderProvisioningKeyStore
import bg.openwallet.verifier.proximity.RefusalCode
import bg.openwallet.verifier.proximity.StatusListFetcher
import bg.openwallet.verifier.proximity.TokenStatusListVerifier
import bg.openwallet.verifier.proximity.VerifierMdocQrParser
import bg.openwallet.verifier.proximity.VerifierProximityController
import bg.openwallet.verifier.proximity.VerifierRadioState
import bg.openwallet.verifier.proximity.VerifierRadioStatus
import bg.openwallet.verifier.proximity.VerifierReaderProvisioning
import bg.openwallet.verifier.proximity.VerifierTrustListLoader
import java.io.ByteArrayOutputStream
import java.net.URI
import java.nio.file.Files
import java.security.KeyPair
import java.security.PrivateKey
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
    private val statusUri = "https://status.example.test/lists/7"
    private val issuer = MdocTestPki.create(now)
    private val statusSignerKey = TestX509.p256()
    private val statusSigner = TestX509.issue(
        TestX509.name("Status List Signer"), TestX509.name("Test IACA"), statusSignerKey.public, issuer.iacaKey.private, 11,
        now.minusSeconds(86_400), now.plusSeconds(86_400 * 30L), ca = false,
    )

    // Credential index 9 in a 2-bit list.
    private fun statusList(value: Int) = ByteArray(4).also { it[2] = (value shl 2).toByte() }

    @Test
    fun credentialStatusIsMandatoryAndFailsClosed() {
        val device = TestX509.p256()
        val withStatus = credential(device, DisclosureMinimizer.AGE_DOCUMENT_TYPE, status = 9L to statusUri)
        val withoutStatus = credential(device, DisclosureMinimizer.AGE_DOCUMENT_TYPE, status = null)

        fun checker(token: ByteArray) = HttpTokenStatusListChecker(
            TokenStatusListVerifier({ listOf(issuer.iaca) }),
            fetcher = StatusListFetcher { _, _, _ -> token },
        )
        val outcomes = LinkedHashMap<String, CheckOutcome?>()
        present(withStatus, device) { session, payload, transcript ->
            fun run(label: String, checker: CredentialStatusChecker?) {
                outcomes[label] = session.verifyProximityResponse(payload, transcript, statusChecker = checker).outcome
            }
            run("valid", checker(token(statusList(0))))
            run("revoked", checker(token(statusList(1))))
            run("suspended", checker(token(statusList(2))))
            run("expired", checker(token(statusList(0), iat = now.minusSeconds(7_200), exp = now.minusSeconds(60))))
            run("bad-signature", checker(token(statusList(0), tamper = true)))
            run("null-checker", null)
        }
        assertEquals(CheckOutcome.Verified(ageOver18 = true), outcomes["valid"])
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_REVOKED), outcomes["revoked"])
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_REVOKED), outcomes["suspended"])
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_STATUS_UNKNOWN), outcomes["expired"])
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_STATUS_UNKNOWN), outcomes["bad-signature"])
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_STATUS_UNKNOWN), outcomes["null-checker"])

        var missingReference: CheckOutcome? = null
        present(withoutStatus, device) { session, payload, transcript ->
            missingReference = session.verifyProximityResponse(payload, transcript, statusChecker = checker(token(statusList(0)))).outcome
        }
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_STATUS_UNKNOWN), missingReference)
    }

    @Test
    fun pidProfileRequestsAndVerifiesOnlyAgeOver18FromThePidNamespace() {
        val device = TestX509.p256()
        val pid = credential(device, DisclosureMinimizer.PID_DOCUMENT_TYPE, status = 9L to statusUri)
        val valid = HttpTokenStatusListChecker(TokenStatusListVerifier({ listOf(issuer.iaca) }), fetcher = { _, _, _ -> token(statusList(0)) })
        var verified: CompletedCheck? = null
        var wrongProfile: CompletedCheck? = null
        var parsed: ParsedMdocDeviceRequest? = null
        var disclosed = ByteArray(0)
        present(pid, device, profile = AgeCheckProfile.PID, inspect = { request, response -> parsed = request; disclosed = response }) { session, payload, transcript ->
            wrongProfile = session.verifyProximityResponse(payload, transcript, statusChecker = valid, expectedProfile = AgeCheckProfile.AGE_VERIFICATION)
            verified = session.verifyProximityResponse(payload, transcript, statusChecker = valid)
        }
        val request = requireNotNull(parsed)
        assertEquals(DisclosureMinimizer.PID_DOCUMENT_TYPE, request.docType)
        assertEquals(mapOf(DisclosureMinimizer.PID_DOCUMENT_TYPE to listOf(DisclosureMinimizer.AGE_ATTRIBUTE)), request.requestedElements)
        assertTrue(request.readerAuthVerified)
        assertTrue(!request.anyIntentToRetain)
        val text = String(disclosed, Charsets.ISO_8859_1)
        assertTrue(text.contains(DisclosureMinimizer.AGE_ATTRIBUTE))
        assertTrue("PID attributes beyond age_over_18 are never released", !text.contains("family_name") && !text.contains("Ivanova"))
        assertEquals(CheckOutcome.Verified(ageOver18 = true), verified?.outcome)
        assertEquals("docType must equal the requested profile", CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED), wrongProfile?.outcome)
    }

    @Test
    fun extraAttributesAndMismatchedDocTypesAreRejectedOnBothSides() {
        val device = TestX509.p256()
        val pid = credential(device, DisclosureMinimizer.PID_DOCUMENT_TYPE, status = 9L to statusUri)
        val valid = HttpTokenStatusListChecker(TokenStatusListVerifier({ listOf(issuer.iaca) }), fetcher = { _, _, _ -> token(statusList(0)) })
        val pidNs = DisclosureMinimizer.PID_DOCUMENT_TYPE
        var overDisclosure: CheckOutcome? = null
        present(
            pid, device, profile = AgeCheckProfile.PID,
            // A non-conforming holder releases an extra PID attribute alongside age_over_18.
            mutate = { it.copy(requestedElements = mapOf(pidNs to listOf(DisclosureMinimizer.AGE_ATTRIBUTE, "family_name"))) },
            enforceProfile = false,
        ) { session, payload, transcript ->
            overDisclosure = session.verifyProximityResponse(payload, transcript, statusChecker = valid).outcome
        }
        assertEquals(CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED), overDisclosure)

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
        assertNotEquals(AgeCheckProfile.PID.label(), AgeCheckProfile.AGE_VERIFICATION.label())

        val source = String(Files.readAllBytes(java.io.File(System.getProperty("verifier.mainSources"), "kotlin/bg/openwallet/verifier/VerifierApp.kt").toPath()))
        assertTrue("radio refusal is rendered through RefusalCode.label()", source.contains("radioState.refusal?.let") && source.contains("code.label()"))
        assertTrue(source.contains("verifier_camera_status") && source.contains("verifier_handover_detected"))
    }

    @Test
    fun runtimeRefreshImportsOnlyNewerVerifiedTrustLists() {
        val operator = TestLote.Operator(now)
        val directory = Files.createTempDirectory("verifier-trust").toFile()
        var served = ByteArray(0)
        var requested: URI? = null
        val configuration = VerifierTrustConfiguration(
            directory = directory,
            reader = VerifierReaderProvisioning(SoftwareKeys(), MemoryStore(), clock = { now }),
            loader = VerifierTrustListLoader(listOf(operator.anchor), clock = { now }),
            clock = { now },
            trustListUri = URI("https://trust.example.test/lote/verifier.jws"),
            fetcher = { uri, maxBytes, _ ->
                requested = uri
                assertEquals(VerifierTrustConfiguration.MAX_TRUST_LIST_BYTES, maxBytes)
                served
            },
        )
        fun list(sequence: Long, root: X509Certificate) = operator.sign(
            listOf(TestLote.Entity("iaca", TestLote.PID, listOf(root))), now.minusSeconds(60), now.plusSeconds(86_400), sequence,
        ).toByteArray(Charsets.US_ASCII)
        try {
            served = list(4, issuer.iaca)
            assertEquals(4L, configuration.refreshTrustList()?.sequenceNumber)
            assertEquals(URI("https://trust.example.test/lote/verifier.jws"), requested)
            assertEquals(listOf(issuer.iaca), configuration.iacaRoots())
            assertNull("the same sequence is not re-imported", configuration.refreshTrustList())
            val rotated = MdocTestPki.create(now, name = "Rotated IACA").iaca
            served = list(3, rotated)
            assertThrows("rollback is refused", RuntimeException::class.java) { configuration.refreshTrustList() }
            served = "a.b.c".toByteArray()
            assertThrows("unsigned lists are refused", RuntimeException::class.java) { configuration.refreshTrustList() }
            assertEquals(listOf(issuer.iaca), configuration.iacaRoots())
            served = list(5, rotated)
            assertNotNull(configuration.refreshTrustList())
            assertEquals(listOf(rotated), configuration.iacaRoots())

            val manualOnly = VerifierTrustConfiguration(directory, configuration.reader, VerifierTrustListLoader(listOf(operator.anchor), clock = { now }), { now })
            assertNull("no distribution point configured", manualOnly.refreshTrustList())
        } finally {
            directory.deleteRecursively()
        }
    }

    private fun credential(device: KeyPair, docType: String, status: Pair<Long, String>?): ByteArray =
        MdocTestIssuer.issuerSigned(
            issuer, docType, docType,
            listOf(
                DisclosureMinimizer.AGE_ATTRIBUTE to MdocTestIssuer.TRUE,
                "family_name" to CborEncoding.text("Ivanova"),
            ),
            device.public as ECPublicKey, now.minusSeconds(60), now.plusSeconds(86_400),
            status = status,
        )

    /** Runs one real QR/BLE exchange; [verify] receives the decrypted DeviceResponse and transcript. */
    private fun present(
        issuerSigned: ByteArray,
        device: KeyPair,
        profile: AgeCheckProfile = AgeCheckProfile.AGE_VERIFICATION,
        mutate: (ParsedMdocDeviceRequest) -> ParsedMdocDeviceRequest = { it },
        enforceProfile: Boolean = true,
        inspect: (ParsedMdocDeviceRequest, ByteArray) -> Unit = { _, _ -> },
        verify: (VerifierSession, ByteArray, ByteArray) -> Unit,
    ) {
        val (provisioning, rpRoot) = provisionReader()
        val session = VerifierSession(scheduleExpiryOverride = {})
        session.provisionedReaderSigner = { provisioning.signer() }
        session.trustedIacaSource = { listOf(issuer.iaca) }
        session.selectAgeProfile(profile)
        assertEquals(profile, session.ageProfile.value)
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
        exp: Instant = now.plusSeconds(3_600),
        tamper: Boolean = false,
        signingKey: PrivateKey = statusSignerKey.private,
    ): ByteArray {
        val b64 = Base64.getUrlEncoder().withoutPadding()
        val header = """{"alg":"ES256","typ":"statuslist+jwt","x5c":["${Base64.getEncoder().encodeToString(statusSigner.encoded)}"]}"""
        val payload = """{"exp":${exp.epochSecond},"iat":${iat.epochSecond},"status_list":{"bits":2,"lst":"${b64.encodeToString(zlib(list))}"},"sub":"$statusUri"}"""
        val input = b64.encodeToString(header.toByteArray()) + "." + b64.encodeToString(payload.toByteArray())
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(signingKey)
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
