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
    private val now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
    private val activationTime = now.minusSeconds(600)
    private val statusIssuer = "https://status.example.test"
    private val statusUri = "$statusIssuer/poa/v1/$poaTestRun/list-7"
    private val issuer = MdocTestPki.create(now, dsExtensions = listOf(poaCrlDistributionPointExtension()))
    private val statusPki = MdocTestPki.create(now, dsEku = false, name = "Test PoA Status CA")
    private val trust = poaTestTrust(issuer, statusPki, statusIssuer, now, documentSigningStart = activationTime)

    private fun statusList(value: Int) = ByteArray(2_048).also { it[1] = (value shl 1).toByte() }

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
            run("short", checker(token(ByteArray(4))))
            run("extension", checker(token(statusList(0), extension = true)))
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
        assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_STATUS_UNKNOWN), outcomes["short"])
        assertEquals(CheckOutcome.Verified(ageOver18 = true), outcomes["extension"])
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
            session.documentTrustSource = { poaTestTrust(issuer, statusPki, statusIssuer, now, revoked = true) }
            assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_REVOKED),
                session.verifyProximityResponse(payload, transcript, statusChecker = valid).outcome)
            session.documentTrustSource = { poaTestTrust(issuer, statusPki, statusIssuer, now, documentSigningStart = now) }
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
        val age = credential(device, ageNamespace, status = 9L to statusUri, extraClaim = true)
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
        val reader = VerifierReaderProvisioning(SoftwareKeys(), MemoryStore(), approvedAccessRoots = { emptyList() }, clock = { now })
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

    @Test
    fun statusBundleRejectsRollbackForkAndPartialImportAfterRestart() {
        val operator = TestLote.Operator(now)
        val directory = Files.createTempDirectory("verifier-status").toFile()
        val loader = VerifierTrustListLoader(listOf(operator.anchor), clock = { now })
        val (reader, _) = provisionReader()
        fun configuration() = VerifierTrustConfiguration(directory, reader, loader, { now }, poaTrust = trust)
        val secondUri = "$statusIssuer/poa/v1/$poaTestRun/list-8"
        fun signed(value: Int, at: Instant, uri: String = statusUri) = token(statusList(value), iat = at, uri = uri).toString(Charsets.US_ASCII)
        val at = now.minusSeconds(60)
        val first = signed(0, at)
        val second = signed(0, at, secondUri)
        try {
            configuration().importStatusBundle("$first\n$second")
            val reopened = configuration()
            val active = requireNotNull(reopened.currentStatusBundle()).heads
            for (bad in listOf(
                "${signed(0, at.minusSeconds(1))}\n$second", "${signed(1, at)}\n$second",
                signed(0, at.plusSeconds(1)), "$first\n${token(statusList(0), uri = secondUri, tamper = true).toString(Charsets.US_ASCII)}",
            )) {
                assertThrows(IllegalArgumentException::class.java) { reopened.importStatusBundle(bad) }
                assertEquals(active, reopened.currentStatusBundle()?.heads)
            }
            reopened.importStatusBundle("${signed(1, at.plusSeconds(1))}\n$second")
            assertEquals(at.epochSecond + 1, configuration().currentStatusBundle()?.heads?.get(statusUri)?.issuedAt?.epochSecond)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun trustImportUpdatesCrlAndSigningHistoryAndRejectsCrlRollback() {
        val directory = Files.createTempDirectory("verifier-crl").toFile()
        val operator = TestLote.Operator(now)
        val loader = VerifierTrustListLoader(listOf(operator.anchor), clock = { now })
        val (reader, _) = provisionReader()
        val trustList = operator.sign(listOf(TestLote.Entity("iaca", TestLote.PID, listOf(issuer.iaca))),
            now.minusSeconds(60), now.plusSeconds(86_400), 4)
        val pin = statusPki.iaca
        fun configuration() = VerifierTrustConfiguration(directory, reader, loader, { now },
            packagedTrustList = { trustList }, poaTrust = trust, operatorAnchors = listOf(pin))
        val status = token(statusList(0)).toString(Charsets.US_ASCII)
        fun refresh(sequence: Int, crl: ByteArray, signingStart: Instant = now.minusSeconds(600)): String {
            val url = Base64.getUrlEncoder().withoutPadding()
            val header = url.encodeToString("""{"alg":"ES256","typ":"bgow-verifier-poa-trust+jwt"}""".toByteArray())
            val projection = poaTestProjection(issuer, statusPki, statusIssuer, now, signingStart).replace("\"", "\\\"")
            val payload = url.encodeToString("""{"sequence":$sequence,"projection":"$projection","document_signer_crl":"${Base64.getEncoder().encodeToString(crl)}"}""".toByteArray())
            val input = "$header.$payload"
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(statusPki.iacaKey.private)
                update(input.toByteArray(Charsets.US_ASCII))
                TestX509.derToP1363(sign())
            }
            return "poa-trust-refresh $input.${url.encodeToString(signature)}\n$status"
        }
        try {
            val first = configuration()
            assertThrows(IllegalArgumentException::class.java) { first.importStatusBundle(refresh(1, poaTestCrl(issuer, now, number = null))) }
            assertThrows(IllegalArgumentException::class.java) { first.importStatusBundle(refresh(1, poaTestCrl(issuer, now, number = 1, point = "$poaCrlPoint.other"))) }
            first.importStatusBundle(refresh(1, poaTestCrl(issuer, now, number = 2), signingStart = now.minusSeconds(30)))
            val device = TestX509.p256()
            val document = credential(device, DisclosureMinimizer.AGE_DOCUMENT_TYPE, 9L to statusUri)
            present(document, device) { session, payload, transcript ->
                session.documentTrustSource = { first.poaTrust }
                val checker = offlineChecker(token(statusList(0)))
                first.importStatusBundle(refresh(2, poaTestCrl(issuer, now, number = 3)))
                assertEquals(CheckOutcome.Verified(true), session.verifyProximityResponse(payload, transcript, statusChecker = checker).outcome)
                first.importStatusBundle(refresh(3, poaTestCrl(issuer, now, number = 4, revoked = true)))
                assertEquals(CheckOutcome.Refused(RefusalCode.CREDENTIAL_REVOKED),
                    session.verifyProximityResponse(payload, transcript, statusChecker = checker).outcome)
            }
            val reopened = configuration()
            val latest = requireNotNull(reopened.poaTrust)
            assertEquals(4L, latest.crlHead(listOf(issuer.iaca), now).number.toLong())
            assertThrows(bg.openwallet.verifier.proximity.CredentialRevoked::class.java) { latest.requireDocumentSigner(issuer.ds, issuer.iaca, now.minusSeconds(60), now) }
            assertThrows(IllegalArgumentException::class.java) { reopened.importStatusBundle(refresh(2, poaTestCrl(issuer, now, number = 1))) }
            assertEquals(4L, reopened.poaTrust?.crlHead(listOf(issuer.iaca), now)?.number?.toLong())
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun provisionedSnapshotsRetainAllListsAcrossRollover() {
        fun bundle(count: Int) = VerifierStatusListBundle.parse((1..count).joinToString("\n") { number ->
            token(statusList(0), uri = "$statusIssuer/poa/v1/$poaTestRun/list-$number", extension = true)
                .toString(Charsets.US_ASCII)
        })
        val successor = bundle(64)
        // Independently signed snapshots with the same issued time would fork. Use an exact retained body.
        val first = (1..33).map { token(statusList(0), uri = "$statusIssuer/poa/v1/$poaTestRun/list-$it").toString(Charsets.US_ASCII) }
        val tail = (34..64).map { token(statusList(0), uri = "$statusIssuer/poa/v1/$poaTestRun/list-$it").toString(Charsets.US_ASCII) }
        VerifierStatusListBundle.parse((first + tail).joinToString("\n")).requireSuccessor(
            VerifierStatusListBundle.parse(first.joinToString("\n")),
        )
        successor.authenticate(trust, now)
    }

    @Test
    fun offlinePresentationRefusesWhenNoVerifiedTimeIsBound() {
        val session = VerifierSession(scheduleExpiryOverride = {})
        assertEquals(CheckOutcome.Refused(RefusalCode.TRUST_UNCONFIGURED),
            session.verifyProximityResponse(byteArrayOf(), byteArrayOf()).outcome)
    }

    @Test
    fun standaloneProofOfAgeRejectsExtraMsoDigestsAndEmbeddedIaca() {
        val device = TestX509.p256()
        val doc = DisclosureMinimizer.AGE_DOCUMENT_TYPE
        val valid = offlineChecker(token(statusList(0)))
        val malformed = listOf(
            credential(device, doc, 9L to statusUri, extraClaim = true, omitLastItem = true),
            credential(device, doc, 9L to statusUri, appendIaca = true),
        )
        for (encoded in malformed) present(encoded, device) { session, payload, transcript ->
            assertEquals(CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED),
                session.verifyProximityResponse(payload, transcript, statusChecker = valid).outcome)
        }
    }

    @Test
    fun verifierEnforcesMsoFieldsAndCertificateInterval() {
        val device = TestX509.p256()
        val doc = DisclosureMinimizer.AGE_DOCUMENT_TYPE
        val valid = offlineChecker(token(statusList(0)))
        val malformed = listOf("keyInfo", "keyAuthorizations", "expectedUpdate").map {
            credential(device, doc, 9L to statusUri, forbiddenMsoField = it)
        } + listOf(
            credential(device, doc, 9L to statusUri, expiry = issuer.ds.notAfter.toInstant().plusSeconds(1)),
            // Finding #20: validFrom != authenticated document signer activation timestamp rejected
            credential(device, doc, 9L to statusUri, validFrom = activationTime.plusSeconds(30)),
            // Finding #20: validUntil != deterministic cap min(validFrom+30d, ds.notAfter, iaca.notAfter, teardown) rejected
            credential(device, doc, 9L to statusUri, expiry = activationTime.plusSeconds(86_400)),
        )
        for (encoded in malformed) present(encoded, device) { session, payload, transcript ->
            assertEquals(CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED),
                session.verifyProximityResponse(payload, transcript, statusChecker = valid).outcome)
        }
    }

    private fun offlineChecker(token: ByteArray) = OfflineTokenStatusListChecker({ trust }) {
        VerifierStatusListBundle.parse(token.toString(Charsets.US_ASCII))
    }

    private fun credential(
        device: KeyPair, docType: String, status: Pair<Long, String>?, age: ByteArray = MdocTestIssuer.TRUE,
        extraClaim: Boolean = false, omitLastItem: Boolean = false, appendIaca: Boolean = false,
        forbiddenMsoField: String? = null,
        validFrom: Instant = activationTime,
        expiry: Instant = minOf(validFrom.plusSeconds(30L * 86_400), issuer.ds.notAfter.toInstant(), issuer.iaca.notAfter.toInstant()),
    ): ByteArray = MdocTestIssuer.issuerSigned(
            issuer, docType, docType, buildList {
                add(DisclosureMinimizer.AGE_ATTRIBUTE to age)
                if (extraClaim || docType == DisclosureMinimizer.PID_DOCUMENT_TYPE) add("family_name" to CborEncoding.text("Ivanova"))
            },
            device.public as ECPublicKey, validFrom, expiry,
            status = status, omitLastItem = omitLastItem, appendIaca = appendIaca, forbiddenMsoField = forbiddenMsoField,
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
        val (provisioning, rpRoot, policy) = provisionReader()
        val session = VerifierSession(scheduleExpiryOverride = {})
        session.presentationTimeSource = { now }
        session.provisionedReaderSigner = { provisioning.signer() }
        session.trustedIacaSource = { listOf(issuer.iaca) }
        session.documentTrustSource = { trust }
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
            val parsed = MdocDeviceRequestVerifier.parse(
                opened.deviceRequest,
                transcript,
                trustedReaderRoots = listOf(rpRoot),
                now = now,
                readerAccessPolicy = policy,
            )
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
        uri: String = statusUri,
        extension: Boolean = false,
    ): ByteArray {
        val b64 = Base64.getUrlEncoder().withoutPadding()
        val kid = PoaVerifierTrust.keyVersion(PoaVerifierTrust.STATUS_SIGNER, pki.ds.publicKey.encoded)
        val header = """{"alg":"ES256","kid":"$kid","typ":"statuslist+jwt","x5c":["${Base64.getEncoder().encodeToString(pki.ds.encoded)}"]}"""
        val extensionField = if (extension) ""","extension":{"ratio":0.25,"values":[1e+12,-2.5E-7]}""" else ""
        val payload = """{"exp":${exp.epochSecond},"iat":${iat.epochSecond},"iss":"$statusIssuer","profile_id":"onboarding-synthetic-v1","run_id":"$poaTestRun","status_list":{"bits":$bits,"lst":"${b64.encodeToString(zlib(list))}"$extensionField},"sub":"$uri","ttl":900}"""
        val input = b64.encodeToString(header.toByteArray()) + "." + b64.encodeToString(payload.toByteArray())
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(pki.dsKey.private)
            update(input.toByteArray(Charsets.US_ASCII))
            sign()
        }
        val signature = TestX509.derToP1363(der).also { if (tamper) it[5] = (it[5].toInt() xor 0x40).toByte() }
        return "$input.${b64.encodeToString(signature)}".toByteArray(Charsets.US_ASCII)
    }

    private fun provisionReader(): Triple<VerifierReaderProvisioning, X509Certificate, bg.openwallet.androidwallet.ProximityReaderAccessPolicy> {
        val rpKey = TestX509.p256()
        val rpName = TestX509.name("Test RP Access CA")
        val rpRoot = TestX509.issue(rpName, rpName, rpKey.public, rpKey.private, 1, now.minusSeconds(86_400), now.plusSeconds(86_400 * 365L), ca = true, pathLen = 0)
        var policy: bg.openwallet.androidwallet.ProximityReaderAccessPolicy? = null
        val provisioning = VerifierReaderProvisioning(
            SoftwareKeys(),
            MemoryStore(),
            approvedAccessRoots = { listOf(rpRoot) },
            clock = { now },
            readerAccessPolicy = { policy },
        )
        val csrKey = TestX509.verifiedCsrPublicKey(provisioning.certificationRequest("Status Age Reader", "Test RP"))
        val readerLeaf = TestX509.issue(
            TestX509.name("Status Age Reader", "Test RP"), rpName, csrKey, rpKey.private, 2,
            now.minusSeconds(3_600), now.plusSeconds(86_400 * 29L), ca = false, ekus = listOf(TestX509.READER_EKU),
        )
        val crl = TestX509.crl(rpRoot, rpKey.private, now.minusSeconds(60), now.plusSeconds(3_600))
        policy = TestX509.readerAccessPolicy(readerLeaf, crl, now)
        provisioning.importIssuedChain(listOf(readerLeaf.encoded, rpRoot.encoded))
        return Triple(provisioning, rpRoot, policy)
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
): PoaVerifierTrust = PoaVerifierTrust.fromRelease(
    poaTestProjection(issuer, statusPki, statusIssuer, now, documentSigningStart),
    poaTestCrl(issuer, now, revoked = revoked),
)

private val poaCrlPoint = "https://trust.bg-open-wallet.test/mdoc/eu.europa.ec.av.1/crl/$poaTestRun.crl"

private fun poaCrlFullName(point: String) = TestX509.tlv(0xa0, TestX509.tlv(0xa0, TestX509.tlv(0x86, point.toByteArray())))

internal fun poaCrlDistributionPointExtension() = TestX509.ext(
    "2.5.29.31", false, TestX509.seq(TestX509.seq(poaCrlFullName(poaCrlPoint))),
)

private fun poaTestCrl(
    issuer: MdocTestPki, now: Instant, number: Long? = 0, revoked: Boolean = false,
    point: String = poaCrlPoint,
): ByteArray {
    val algorithm = TestX509.seq(TestX509.oid("1.2.840.10045.4.3.2"))
    val times = arrayOf(TestX509.utc(now.minusSeconds(120)), TestX509.utc(now.plusSeconds(600)))
    val revokedEntries = if (revoked) arrayOf(TestX509.seq(TestX509.seq(
        TestX509.int(issuer.ds.serialNumber), TestX509.utc(now.minusSeconds(90)),
    ))) else emptyArray()
    val extensions = listOfNotNull(
        number?.let { TestX509.ext("2.5.29.20", false, TestX509.int(java.math.BigInteger.valueOf(it))) },
        TestX509.ext("2.5.29.28", true, TestX509.seq(poaCrlFullName(point))),
    )
    val tbs = TestX509.seq(TestX509.int(java.math.BigInteger.ONE), algorithm,
        issuer.iaca.subjectX500Principal.encoded, *times, *revokedEntries,
        TestX509.tlv(0xa0, TestX509.seq(*extensions.toTypedArray())))
    val signature = Signature.getInstance("SHA256withECDSA").run {
        initSign(issuer.iacaKey.private)
        update(tbs)
        sign()
    }
    return TestX509.seq(tbs, algorithm, TestX509.bits(signature))
}

private fun poaTestProjection(
    issuer: MdocTestPki, statusPki: MdocTestPki, statusIssuer: String, now: Instant,
    documentSigningStart: Instant = now.minusSeconds(600),
): String {
    fun row(id: String, cert: X509Certificate, from: Instant): String {
        fun digest(bytes: ByteArray) = java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        val kid = PoaVerifierTrust.keyVersion(id, cert.publicKey.encoded)
        return """{"logical_key_id":"$id","key_version_id":"$kid","certificate_der_sha256":"${digest(cert.encoded)}","spki_sha256":"${digest(cert.publicKey.encoded)}","state":"CURRENT","signing_not_before":"$from","signing_not_after":"${now.plusSeconds(600)}"}"""
    }
    val statusRoot = Base64.getEncoder().encodeToString(statusPki.iaca.encoded)
    val status = row(PoaVerifierTrust.STATUS_SIGNER, statusPki.ds, now.minusSeconds(600))
    val doc = row(PoaVerifierTrust.DOCUMENT_SIGNER, issuer.ds, documentSigningStart)
    return """{"profile_id":"${PoaVerifierTrust.PROFILE}","run_id":"$poaTestRun","status_issuer":"$statusIssuer","status_roots":["$statusRoot"],"key_history":[$status,$doc]}"""
}
