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
    fun trustImportUpdatesCrlAndSigningHistoryAndRejectsCrlRollbackAndLegacyAuthority() {
        val directory = Files.createTempDirectory("verifier-crl").toFile()
        val operator = TestLote.Operator(now)
        val loader = VerifierTrustListLoader(listOf(operator.anchor), clock = { now })
        val (reader, _) = provisionReader()
        val trustList = operator.sign(
            listOf(TestLote.Entity("iaca", TestLote.PID, listOf(issuer.iaca))),
            now.minusSeconds(60), now.plusSeconds(86_400), 4,
        )
        val projKey = TestX509.p256()
        val timeKey = TestX509.p256()
        val canonicalIssuer = PoaVerifierTrust.CANONICAL_STATUS_ISSUER
        val canonicalStatusUri = "$canonicalIssuer/poa/v1/$poaTestRun/list-7"
        val proj0 = canonicalProjectionJws(
            signer = projKey, sequence = 0, previousDigest = "0".repeat(64),
            issuedAt = now.minusSeconds(300), docSigningStart = now.minusSeconds(30),
            timeSigners = listOf(Triple(timeKey, "CURRENT", 1)),
        )
        val genesisDigest = sha256Hex(proj0.toByteArray(Charsets.US_ASCII))
        val proj1 = canonicalProjectionJws(
            signer = projKey, sequence = 1, previousDigest = genesisDigest,
            issuedAt = now.minusSeconds(120), docSigningStart = now.minusSeconds(600),
            timeSigners = listOf(Triple(timeKey, "CURRENT", 1)),
        )
        val digest1 = sha256Hex(proj1.toByteArray(Charsets.US_ASCII))
        val proj2 = canonicalProjectionJws(
            signer = projKey, sequence = 2, previousDigest = digest1,
            issuedAt = now.minusSeconds(60), docSigningStart = now.minusSeconds(600),
            timeSigners = listOf(Triple(timeKey, "CURRENT", 1)),
        )
        val initialTrust = PoaVerifierTrust(
            runId = poaTestRun,
            statusIssuer = canonicalIssuer,
            statusRoots = listOf(statusPki.iaca),
            signingHistory = emptyList(),
            documentSignerCrl = java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCRL(poaTestCrl(issuer, now, number = 0).inputStream()) as java.security.cert.X509CRL,
            trustProjectionSigners = listOf(
                PoaVerifierTrust.TrustProjectionSigner(
                    kid = PoaVerifierTrust.keyVersion(PoaVerifierTrust.TRUST_PROJECTION_SIGNER, projKey.public.encoded),
                    publicKey = projKey.public,
                    state = "CURRENT",
                    signingNotBefore = now.minusSeconds(3_600),
                    signingNotAfter = now.plusSeconds(86_400 * 30L),
                ),
            ),
            initialTrustProjectionDigest = genesisDigest,
        )
        fun configuration() = VerifierTrustConfiguration(
            directory, reader, loader, { now },
            packagedTrustList = { trustList }, poaTrust = initialTrust, operatorAnchors = listOf(statusPki.iaca),
        )
        val status = token(statusList(0), issuerOrigin = canonicalIssuer, uri = canonicalStatusUri).toString(Charsets.US_ASCII)
        // Finding #5: legacy bgow-verifier-poa-trust+jwt LoTE-operator trust refresh MUST be rejected!
        fun legacyRefresh(sequence: Int, crl: ByteArray): String {
            val url = Base64.getUrlEncoder().withoutPadding()
            val header = url.encodeToString("""{"alg":"ES256","typ":"bgow-verifier-poa-trust+jwt"}""".toByteArray())
            val projection = poaTestProjection(issuer, statusPki, canonicalIssuer, now).replace("\"", "\\\"")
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
            assertThrows(IllegalArgumentException::class.java) {
                first.importStatusBundle(legacyRefresh(1, poaTestCrl(issuer, now, number = 1)))
            }
            assertThrows(IllegalArgumentException::class.java) {
                first.importStatusBundle("poa-trust-projection $proj0\n$status", poaTestCrl(issuer, now, number = null))
            }
            assertThrows(IllegalArgumentException::class.java) {
                first.importStatusBundle("poa-trust-projection $proj0\n$status", poaTestCrl(issuer, now, number = 1, point = "$poaCrlPoint.other"))
            }
            first.importStatusBundle("poa-trust-projection $proj0\n$status", poaTestCrl(issuer, now, number = 2))
            val device = TestX509.p256()
            val document = credential(device, DisclosureMinimizer.AGE_DOCUMENT_TYPE, 9L to canonicalStatusUri)
            present(document, device) { session, payload, transcript ->
                session.documentTrustSource = { first.poaTrust }
                val checker = OfflineTokenStatusListChecker({ first.poaTrust }) {
                    VerifierStatusListBundle.parse(status)
                }
                first.importStatusBundle("poa-trust-projection $proj1\n$status", poaTestCrl(issuer, now, number = 3))
                assertEquals(CheckOutcome.Verified(true), session.verifyProximityResponse(payload, transcript, statusChecker = checker).outcome)
                first.importStatusBundle("poa-trust-projection $proj2\n$status", poaTestCrl(issuer, now, number = 4, revoked = true))
                assertEquals(
                    CheckOutcome.Refused(RefusalCode.CREDENTIAL_REVOKED),
                    session.verifyProximityResponse(payload, transcript, statusChecker = checker).outcome,
                )
            }
            val reopened = configuration()
            val latest = requireNotNull(reopened.poaTrust)
            assertEquals(4L, latest.crlHead(listOf(issuer.iaca), now).number.toLong())
            assertThrows(bg.openwallet.verifier.proximity.CredentialRevoked::class.java) {
                latest.requireDocumentSigner(issuer.ds, issuer.iaca, now.minusSeconds(60), now)
            }
            val proj3 = canonicalProjectionJws(
                signer = projKey, sequence = 3, previousDigest = sha256Hex(proj2.toByteArray(Charsets.US_ASCII)),
                issuedAt = now.minusSeconds(30), docSigningStart = now.minusSeconds(600),
                timeSigners = listOf(Triple(timeKey, "CURRENT", 1)),
            )
            assertThrows(IllegalArgumentException::class.java) {
                reopened.importStatusBundle("poa-trust-projection $proj3\n$status", poaTestCrl(issuer, now, number = 1))
            }
            assertEquals(4L, reopened.poaTrust?.crlHead(listOf(issuer.iaca), now)?.number?.toLong())
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun round24Findings7_8_9_atomicImportExpiryAcrossLifetimeAndRestartAndTrustedTimeSignerSync() {
        val directory = Files.createTempDirectory("verifier-round24").toFile()
        val operator = TestLote.Operator(now)
        val (reader, _) = provisionReader()
        val projKey = TestX509.p256()
        val timeKeyA = TestX509.p256()
        val timeKeyB = TestX509.p256()
        val canonicalIssuer = PoaVerifierTrust.CANONICAL_STATUS_ISSUER
        val canonicalStatusUri = "$canonicalIssuer/poa/v1/$poaTestRun/list-7"

        var currentClock = now
        val loader = VerifierTrustListLoader(listOf(operator.anchor), clock = { currentClock })
        val trustList = operator.sign(
            listOf(TestLote.Entity("iaca", TestLote.PID, listOf(issuer.iaca))),
            now.minusSeconds(60), now.plusSeconds(86_400 * 10L), 4,
        )

        val proj0 = canonicalProjectionJws(
            signer = projKey, sequence = 0, previousDigest = "0".repeat(64),
            issuedAt = now.minusSeconds(300), docSigningStart = now.minusSeconds(600),
            timeSigners = listOf(Triple(timeKeyA, "CURRENT", 1)),
        )
        val d0 = sha256Hex(proj0.toByteArray(Charsets.US_ASCII))
        val proj1 = canonicalProjectionJws(
            signer = projKey, sequence = 1, previousDigest = d0,
            issuedAt = now.minusSeconds(120), docSigningStart = now.minusSeconds(600),
            timeSigners = listOf(Triple(timeKeyA, "REVOKED", 1), Triple(timeKeyB, "CURRENT", 2)),
        )
        val d1 = sha256Hex(proj1.toByteArray(Charsets.US_ASCII))
        // Recovery projection after proj1 expires (>24h later)
        val recoveryNow = now.plusSeconds(86_400 + 600)
        val proj2 = canonicalProjectionJws(
            signer = projKey, sequence = 2, previousDigest = d1,
            issuedAt = recoveryNow.minusSeconds(60), docSigningStart = now.minusSeconds(600),
            timeSigners = listOf(Triple(timeKeyA, "REVOKED", 1), Triple(timeKeyB, "CURRENT", 2)),
        )

        // Seed trustedTime with timeKeyA
        val b64Url = Base64.getUrlEncoder().withoutPadding()
        fun signTime(pair: KeyPair, type: String, payload: String): String {
            val kid = bg.openwallet.verifier.proximity.VerifierTrustedTime.keyVersion(pair.public as ECPublicKey)
            val header = """{"alg":"ES256","kid":"$kid","typ":"application/vnd.bg-open-wallet.trusted-time-$type.v1+jws"}"""
            val input = "${b64Url.encodeToString(header.toByteArray())}.${b64Url.encodeToString(payload.toByteArray())}"
            val sig = TestX509.derToP1363(
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(pair.private)
                    update(input.toByteArray(Charsets.US_ASCII))
                    sign()
                },
                normalizeLowS = true,
            )
            return "$input.${b64Url.encodeToString(sig)}"
        }
        val anchor0 = signTime(
            timeKeyA, "anchor",
            """{"expires_at":"${now.plusSeconds(86_400)}","issued_at":"$now","previous_digest":"${"0".repeat(64)}","profile_id":"onboarding-synthetic-v1","run_id":"$poaTestRun","sequence":0}""",
        )
        val anchorDigest0 = sha256Hex(anchor0.toByteArray(Charsets.US_ASCII))
        var monoTick = 10_000L
        val trustedTime = bg.openwallet.verifier.proximity.VerifierTrustedTime(
            runId = poaTestRun,
            signers = listOf(
                bg.openwallet.verifier.proximity.TrustedTimeSigner(
                    publicKey = timeKeyA.public as ECPublicKey,
                    state = bg.openwallet.verifier.proximity.TrustedTimeSigner.STATE_CURRENT,
                    signingNotBefore = now.minusSeconds(3_600),
                    signingNotAfter = now.plusSeconds(86_400 * 30L),
                ),
            ),
            genesisDigest = anchorDigest0,
            monotonicMillis = { monoTick },
        )
        trustedTime.captureChain(listOf(anchor0))
        val req0 = trustedTime.begin()
        val ch0 = Regex(""""client_challenge":"([^"]+)"""").find(req0.toString(Charsets.UTF_8))!!.groupValues[1]
        trustedTime.accept(
            signTime(
                timeKeyA, "refresh-proof",
                """{"anchor_digest":"$anchorDigest0","anchor_sequence":0,"client_challenge":"$ch0","expires_at":"${now.plusSeconds(60)}","profile_id":"onboarding-synthetic-v1","run_id":"$poaTestRun","server_time":"$now"}""",
            ),
        )
        assertEquals(now, trustedTime.now())

        val packagedTrust = PoaVerifierTrust(
            runId = poaTestRun,
            statusIssuer = canonicalIssuer,
            statusRoots = listOf(statusPki.iaca),
            signingHistory = emptyList(),
            documentSignerCrl = java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCRL(poaTestCrl(issuer, now, number = 0).inputStream()) as java.security.cert.X509CRL,
            trustProjectionSigners = listOf(
                PoaVerifierTrust.TrustProjectionSigner(
                    kid = PoaVerifierTrust.keyVersion(PoaVerifierTrust.TRUST_PROJECTION_SIGNER, projKey.public.encoded),
                    publicKey = projKey.public,
                    state = "CURRENT",
                    signingNotBefore = now.minusSeconds(3_600),
                    signingNotAfter = now.plusSeconds(86_400 * 30L),
                ),
            ),
            initialTrustProjectionDigest = d0,
        )
        fun config() = VerifierTrustConfiguration(
            directory = directory, reader = reader, loader = loader, clock = { currentClock },
            packagedTrustList = { trustList }, poaTrust = packagedTrust, trustedTime = trustedTime,
        )

        val validStatus0 = token(statusList(0), iat = now.minusSeconds(60), issuerOrigin = canonicalIssuer, uri = canonicalStatusUri).toString(Charsets.US_ASCII)
        val tamperedStatus = token(statusList(0), iat = now.minusSeconds(30), tamper = true, issuerOrigin = canonicalIssuer, uri = canonicalStatusUri).toString(Charsets.US_ASCII)
        val validStatus1 = token(statusList(0), iat = now.minusSeconds(20), issuerOrigin = canonicalIssuer, uri = canonicalStatusUri).toString(Charsets.US_ASCII)
        try {
            val cfg = config()
            // Commit genesis projection (seq 0) + status
            cfg.importStatusBundle("poa-trust-projection $proj0\n$validStatus0")
            assertEquals(0L, cfg.currentTrustProjection()?.head?.sequence)

            // Finding #7: valid proj1 paired with REJECTED status MUST NOT advance trust head or revoke trustedTime!
            assertThrows(RuntimeException::class.java) {
                cfg.importStatusBundle("poa-trust-projection $proj1\n$tamperedStatus")
            }
            assertEquals(0L, cfg.currentTrustProjection()?.head?.sequence)
            assertEquals(now, trustedTime.now())

            // Finding #9: committing valid proj1 + validStatus1 revokes timeKeyA -> trustedTime.now() immediately becomes null!
            cfg.importStatusBundle("poa-trust-projection $proj1\n$validStatus1")
            assertEquals(1L, cfg.currentTrustProjection()?.head?.sequence)
            assertNull(trustedTime.now())

            // Finding #8 (in-process): advance clock past proj1.expiresAt -> currentTrustProjection() and poaTrust MUST become null (never cached forever, never falling back to packagedTrust)!
            currentClock = recoveryNow
            assertNull(cfg.currentTrustProjection())
            assertNull(cfg.poaTrust)

            // Finding #8 (across restart): reopen from disk while expired -> MUST remain null (no fallback to packagedTrust), yet retain expired seq=1 head to authenticate valid seq=2 recovery!
            val reopened = config()
            assertNull(reopened.currentTrustProjection())
            assertNull(reopened.poaTrust)
            val recoveryStatus = token(statusList(0), iat = recoveryNow.minusSeconds(60), issuerOrigin = canonicalIssuer, uri = canonicalStatusUri).toString(Charsets.US_ASCII)
            reopened.importStatusBundle("poa-trust-projection $proj2\n$recoveryStatus", poaTestCrl(issuer, recoveryNow, number = 1))
            assertEquals(2L, reopened.currentTrustProjection()?.head?.sequence)
            assertNotNull(reopened.poaTrust)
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

    private fun sha256Hex(bytes: ByteArray): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun p256JwkJson(pub: PublicKey): String {
        val ec = pub as ECPublicKey
        val b64 = Base64.getUrlEncoder().withoutPadding()
        fun coord(v: java.math.BigInteger): String {
            val raw = v.toByteArray()
            val fixed = ByteArray(32)
            val srcPos = maxOf(0, raw.size - 32)
            val len = minOf(32, raw.size)
            System.arraycopy(raw, srcPos, fixed, 32 - len, len)
            return b64.encodeToString(fixed)
        }
        return """{"crv":"P-256","kty":"EC","x":"${coord(ec.w.affineX)}","y":"${coord(ec.w.affineY)}"}"""
    }

    private fun canonicalProjectionJws(
        signer: KeyPair,
        sequence: Long,
        previousDigest: String,
        issuedAt: Instant,
        docSigningStart: Instant,
        timeSigners: List<Triple<KeyPair, String, Int>>,
    ): String {
        val b64Url = Base64.getUrlEncoder().withoutPadding()
        fun row(logicalId: String, pub: PublicKey, certDer: ByteArray?, state: String, seq: Int, artifacts: List<String>, purpose: String, from: Instant = now.minusSeconds(3_600)): String {
            val kid = PoaVerifierTrust.keyVersion(logicalId, pub.encoded)
            val certSha = certDer?.let(::sha256Hex) ?: "NONE"
            val until = now.plusSeconds(86_400 * 30L)
            return """{"activation_sequence":$seq,"algorithm":"ES256","artifact_ids":[${artifacts.sorted().joinToString(",") { "\"$it\"" }}],"certificate_der_sha256":"$certSha","key_version_id":"$kid","logical_key_id":"$logicalId","public_jwk":${p256JwkJson(pub)},"purpose":"$purpose","signing_not_after":"$until","signing_not_before":"$from","spki_sha256":"${sha256Hex(pub.encoded)}","state":"$state","valid_from":"$from","valid_until":"$until"}"""
        }
        val docRow = row(PoaVerifierTrust.DOCUMENT_SIGNER, issuer.ds.publicKey, issuer.ds.encoded, "CURRENT", 1, listOf("CREDENTIAL_PROOF_OF_AGE_MDOC_ISSUER_AUTH"), "VERIFY_PROOF_OF_AGE_MDOC_ISSUER_AUTH", from = docSigningStart)
        val statusRow = row(PoaVerifierTrust.STATUS_SIGNER, statusPki.ds.publicKey, statusPki.ds.encoded, "CURRENT", 1, listOf("STATUS_PROOF_OF_AGE_TOKEN_STATUS_LIST_JWT"), "VERIFY_PROOF_OF_AGE_STATUS_LIST_JWT")
        val projRow = row(PoaVerifierTrust.TRUST_PROJECTION_SIGNER, signer.public, null, "CURRENT", 1, listOf("PROJECTION_TRUST"), "SIGN_TRUST_PROJECTION")
        val timeRows = timeSigners.map { (kp, state, seq) ->
            row(PoaVerifierTrust.TRUSTED_TIME_SIGNER, kp.public, null, state, seq, listOf("CONTROL_TRUSTED_TIME_REFRESH_PROOF", "TRUSTED_TIME_SIGNED_ANCHOR"), "SIGN_TRUSTED_TIME")
        }
        val statusRootKid = PoaVerifierTrust.keyVersion("status-root-ca", statusPki.iaca.publicKey.encoded)
        val statusDomain = """{"leaf_records":[],"purposes":["VERIFY_PROOF_OF_AGE_STATUS_LIST_JWT"],"root_artifact_id":"ROOT_TOKEN_STATUS_LIST_CA_CERTIFICATE","root_der_sha256":"${sha256Hex(statusPki.iaca.encoded)}","root_key_version_id":"$statusRootKid","root_logical_key_id":"status-root-ca","root_spki_sha256":"${sha256Hex(statusPki.iaca.publicKey.encoded)}","status":"CURRENT","trust_domain_id":"TOKEN_STATUS_LISTS","valid_from":"${statusPki.iaca.notBefore.toInstant()}","valid_until":"${statusPki.iaca.notAfter.toInstant()}"}"""
        val history = (listOf(docRow, statusRow, projRow) + timeRows).joinToString(",")
        val payloadObj = """{"bootstrap_digest":"${"a".repeat(64)}","final_teardown_publication":"NONE","key_history":[$history],"profile_id":"onboarding-synthetic-v1","run_id":"$poaTestRun","schema_version":1,"trust_domains":[$statusDomain]}"""
        val payloadDigest = sha256Hex(payloadObj.toByteArray(Charsets.UTF_8))
        val envelope = """{"expires_at":"${issuedAt.plusSeconds(86_400)}","issued_at":"$issuedAt","payload":$payloadObj,"payload_digest":"$payloadDigest","previous_digest":"$previousDigest","profile_id":"onboarding-synthetic-v1","run_id":"$poaTestRun","sequence":$sequence}"""
        val kid = PoaVerifierTrust.keyVersion(PoaVerifierTrust.TRUST_PROJECTION_SIGNER, signer.public.encoded)
        val header = """{"alg":"ES256","kid":"$kid","typ":"${PoaVerifierTrust.TRUST_PROJECTION_TYP}"}"""
        val input = "${b64Url.encodeToString(header.toByteArray())}.${b64Url.encodeToString(envelope.toByteArray())}"
        val sig = TestX509.derToP1363(
            Signature.getInstance("SHA256withECDSA").run {
                initSign(signer.private)
                update(input.toByteArray(Charsets.US_ASCII))
                sign()
            },
            normalizeLowS = true,
        )
        return "$input.${b64Url.encodeToString(sig)}"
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
        issuerOrigin: String = statusIssuer,
    ): ByteArray {
        val b64 = Base64.getUrlEncoder().withoutPadding()
        val kid = PoaVerifierTrust.keyVersion(PoaVerifierTrust.STATUS_SIGNER, pki.ds.publicKey.encoded)
        val header = """{"alg":"ES256","kid":"$kid","typ":"statuslist+jwt","x5c":["${Base64.getEncoder().encodeToString(pki.ds.encoded)}"]}"""
        val extensionField = if (extension) ""","extension":{"ratio":0.25,"values":[1e+12,-2.5E-7]}""" else ""
        val payload = """{"exp":${exp.epochSecond},"iat":${iat.epochSecond},"iss":"$issuerOrigin","profile_id":"onboarding-synthetic-v1","run_id":"$poaTestRun","status_list":{"bits":$bits,"lst":"${b64.encodeToString(zlib(list))}"$extensionField},"sub":"$uri","ttl":900}"""
        val input = b64.encodeToString(header.toByteArray()) + "." + b64.encodeToString(payload.toByteArray())
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(pki.dsKey.private)
            update(input.toByteArray(Charsets.US_ASCII))
            sign()
        }
        val signature = TestX509.derToP1363(der).also { if (tamper) it[5] = (it[5].toInt() xor 0x40).toByte() }
        return "$input.${b64.encodeToString(signature)}".toByteArray(Charsets.US_ASCII)
    }

    @Test
    fun zone3Finding3_freshlyProvisionedReaderSucceedsAndPersistsRpProjectionCheckpoint() {
        val directory = Files.createTempDirectory("verifier-fresh-reader").toFile()
        val rpKey = TestX509.p256()
        val rpName = TestX509.name("Fresh RP Access CA")
        val rpRoot = TestX509.issue(
            rpName, rpName, rpKey.public, rpKey.private, 1,
            now.minusSeconds(86_400), now.plusSeconds(86_400 * 365L), ca = true, pathLen = 0,
        )
        val keys = SoftwareKeys()
        val chainStore = MemoryStore()
        val crlCheckpoints = FileReaderAccessCrlCheckpointStore(java.io.File(directory, "rp-access-crl-checkpoints.json"))
        val projCheckpoints = FileRpProjectionCheckpointStore(java.io.File(directory, "rp-projection-checkpoints.tsv"))
        var policy: bg.openwallet.androidwallet.ProximityReaderAccessPolicy? = null
        val provisioning = VerifierReaderProvisioning(
            keys = keys,
            store = chainStore,
            approvedAccessRoots = { listOf(rpRoot) },
            clock = { now },
            readerAccessPolicy = { policy },
        )
        try {
            val csrKey = TestX509.verifiedCsrPublicKey(provisioning.certificationRequest("Fresh Verifier", "Test RP"))
            val readerLeaf = TestX509.issue(
                TestX509.name("Fresh Verifier", "Test RP"), rpName, csrKey, rpKey.private, 2,
                now.minusSeconds(3_600), now.plusSeconds(29L * 86_400), ca = false, ekus = listOf(TestX509.READER_EKU),
            )
            val crl = TestX509.crl(rpRoot, rpKey.private, now.minusSeconds(60), now.plusSeconds(3_600))
            val projSigner = TestX509.p256()
            val (rpJws, _) = TestX509.rpRegistryProjectionJws(
                leaf = readerLeaf,
                crlDer = crl,
                now = now,
                sequence = 0L,
                projectionKey = projSigner,
            )
            val b64 = Base64.getEncoder()
            policy = VerifierTrustConfiguration.buildPackagedReaderAccessPolicy(
                crlBase64 = b64.encodeToString(crl),
                rpRegistryProjectionJws = rpJws,
                projectionSignersBase64 = b64.encodeToString(projSigner.public.encoded),
                expectedGenesisDigest = null,
                expectedRunId = TestX509.DEFAULT_TEST_RUN_ID,
                crlCheckpointStore = crlCheckpoints,
                projectionCheckpointStore = projCheckpoints,
            )
            // Freshly provisioned reader succeeds end-to-end and persists sequence-0 RP checkpoint on disk.
            val imported = provisioning.importIssuedChain(listOf(readerLeaf.encoded, rpRoot.encoded))
            assertEquals(2, imported.size)
            assertNotNull(provisioning.signer())
            val persistedCheckpoint = FileRpProjectionCheckpointStore(java.io.File(directory, "rp-projection-checkpoints.tsv"))
                .load(bg.openwallet.androidwallet.ProximityReaderAccessPolicy.DEFAULT_PROFILE_ID, TestX509.DEFAULT_TEST_RUN_ID)
            assertNotNull(persistedCheckpoint)
            assertEquals(0L, persistedCheckpoint?.sequence)
            assertEquals(sha256Hex(rpJws.toByteArray(Charsets.US_ASCII)), persistedCheckpoint?.compactDigest)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun zone3Finding5_fiftyFiveConsecutiveProjectionsStayConstantSizeAndSurviveRestart() {
        val directory = Files.createTempDirectory("verifier-o1-storage").toFile()
        val operator = TestLote.Operator(now)
        val (reader, _) = provisionReader()
        val projKey = TestX509.p256()
        val timeKey = TestX509.p256()
        val canonicalIssuer = PoaVerifierTrust.CANONICAL_STATUS_ISSUER
        var currentClock = now
        val loader = VerifierTrustListLoader(listOf(operator.anchor), clock = { currentClock })
        val trustList = operator.sign(
            listOf(TestLote.Entity("iaca", TestLote.PID, listOf(issuer.iaca))),
            now.minusSeconds(60), now.plusSeconds(86_400 * 30L), 4,
        )

        val firstIssued = now.minusSeconds(300)
        val proj0 = canonicalProjectionJws(
            signer = projKey, sequence = 0, previousDigest = "0".repeat(64),
            issuedAt = firstIssued, docSigningStart = now.minusSeconds(600),
            timeSigners = listOf(Triple(timeKey, "CURRENT", 1)),
        )
        val genesisDigest = sha256Hex(proj0.toByteArray(Charsets.US_ASCII))
        val packagedTrust = PoaVerifierTrust(
            runId = poaTestRun,
            statusIssuer = canonicalIssuer,
            statusRoots = listOf(statusPki.iaca),
            signingHistory = emptyList(),
            documentSignerCrl = java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCRL(poaTestCrl(issuer, now, number = 0).inputStream()) as java.security.cert.X509CRL,
            trustProjectionSigners = listOf(
                PoaVerifierTrust.TrustProjectionSigner(
                    kid = PoaVerifierTrust.keyVersion(PoaVerifierTrust.TRUST_PROJECTION_SIGNER, projKey.public.encoded),
                    publicKey = projKey.public,
                    state = "CURRENT",
                    signingNotBefore = now.minusSeconds(3_600),
                    signingNotAfter = now.plusSeconds(86_400 * 30L),
                ),
            ),
            initialTrustProjectionDigest = genesisDigest,
        )
        fun config() = VerifierTrustConfiguration(
            directory = directory, reader = reader, loader = loader, clock = { currentClock },
            packagedTrustList = { trustList }, poaTrust = packagedTrust,
        )
        try {
            val cfg = config()
            cfg.importTrustProjectionChain(listOf(proj0), poaTestCrl(issuer, now, number = 1))
            var prevDigest = genesisDigest
            for (seq in 1L..55L) {
                val issuedAt = firstIssued.plusSeconds(seq * 900L)
                currentClock = issuedAt.plusSeconds(5)
                val nextProj = canonicalProjectionJws(
                    signer = projKey, sequence = seq, previousDigest = prevDigest,
                    issuedAt = issuedAt, docSigningStart = now.minusSeconds(600),
                    timeSigners = listOf(Triple(timeKey, "CURRENT", 1)),
                )
                cfg.importTrustProjectionChain(listOf(nextProj), poaTestCrl(issuer, currentClock, number = seq + 1))
                prevDigest = sha256Hex(nextProj.toByteArray(Charsets.US_ASCII))
            }
            val epochFile = java.io.File(directory, "trust-status-epoch.json")
            assertTrue(epochFile.isFile)
            assertTrue(
                "Persisted epoch file must remain O(1) bounded (<256 KiB), was ${epochFile.length()} bytes",
                epochFile.length() < 256 * 1024L,
            )
            assertEquals(55L, cfg.currentTrustProjection()?.head?.sequence)

            // Reopen from disk and accept sequence 56 cleanly.
            val reopened = config()
            assertEquals(55L, reopened.currentTrustProjection()?.head?.sequence)
            val seq56Issued = firstIssued.plusSeconds(56L * 900L)
            currentClock = seq56Issued.plusSeconds(5)
            val proj56 = canonicalProjectionJws(
                signer = projKey, sequence = 56L, previousDigest = prevDigest,
                issuedAt = seq56Issued, docSigningStart = now.minusSeconds(600),
                timeSigners = listOf(Triple(timeKey, "CURRENT", 1)),
            )
            reopened.importTrustProjectionChain(listOf(proj56), poaTestCrl(issuer, currentClock, number = 57L))
            assertEquals(56L, reopened.currentTrustProjection()?.head?.sequence)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun zone3Finding6_upgradeMigratesLegacyProjectionAndStatusCheckpointsWithoutRollback() {
        val directory = Files.createTempDirectory("verifier-legacy-upgrade").toFile()
        val operator = TestLote.Operator(now)
        val (reader, _) = provisionReader()
        val projKey = TestX509.p256()
        val timeKey = TestX509.p256()
        val canonicalIssuer = PoaVerifierTrust.CANONICAL_STATUS_ISSUER
        val canonicalStatusUri = "$canonicalIssuer/poa/v1/$poaTestRun/list-7"
        val loader = VerifierTrustListLoader(listOf(operator.anchor), clock = { now })
        val trustList = operator.sign(
            listOf(TestLote.Entity("iaca", TestLote.PID, listOf(issuer.iaca))),
            now.minusSeconds(60), now.plusSeconds(86_400 * 10L), 4,
        )
        val proj0 = canonicalProjectionJws(
            signer = projKey, sequence = 0, previousDigest = "0".repeat(64),
            issuedAt = now.minusSeconds(300), docSigningStart = now.minusSeconds(600),
            timeSigners = listOf(Triple(timeKey, "CURRENT", 1)),
        )
        val d0 = sha256Hex(proj0.toByteArray(Charsets.US_ASCII))
        val proj1 = canonicalProjectionJws(
            signer = projKey, sequence = 1, previousDigest = d0,
            issuedAt = now.minusSeconds(180), docSigningStart = now.minusSeconds(600),
            timeSigners = listOf(Triple(timeKey, "CURRENT", 1)),
        )
        val d1 = sha256Hex(proj1.toByteArray(Charsets.US_ASCII))
        val proj2 = canonicalProjectionJws(
            signer = projKey, sequence = 2, previousDigest = d1,
            issuedAt = now.minusSeconds(60), docSigningStart = now.minusSeconds(600),
            timeSigners = listOf(Triple(timeKey, "CURRENT", 1)),
        )
        val packagedTrust = PoaVerifierTrust(
            runId = poaTestRun,
            statusIssuer = canonicalIssuer,
            statusRoots = listOf(statusPki.iaca),
            signingHistory = emptyList(),
            documentSignerCrl = java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCRL(poaTestCrl(issuer, now, number = 0).inputStream()) as java.security.cert.X509CRL,
            trustProjectionSigners = listOf(
                PoaVerifierTrust.TrustProjectionSigner(
                    kid = PoaVerifierTrust.keyVersion(PoaVerifierTrust.TRUST_PROJECTION_SIGNER, projKey.public.encoded),
                    publicKey = projKey.public,
                    state = "CURRENT",
                    signingNotBefore = now.minusSeconds(3_600),
                    signingNotAfter = now.plusSeconds(86_400 * 30L),
                ),
            ),
            initialTrustProjectionDigest = d0,
        )
        val statusAt = now.minusSeconds(60)
        val legacyStatus = token(statusList(0), iat = statusAt, issuerOrigin = canonicalIssuer, uri = canonicalStatusUri)
            .toString(Charsets.US_ASCII)
        try {
            // Seed pre-upgrade legacy files ONLY (no trust-status-epoch.json).
            val legacyProjFile = java.io.File(directory, "trust-projection-chain.jws")
            val legacyStatusFile = java.io.File(directory, "status-lists.jws")
            legacyProjFile.writeText(listOf(proj0, proj1, proj2).joinToString("\n"))
            legacyStatusFile.writeText(legacyStatus)

            val upgraded = VerifierTrustConfiguration(
                directory = directory, reader = reader, loader = loader, clock = { now },
                packagedTrustList = { trustList }, poaTrust = packagedTrust,
            )
            // Migrated cleanly to seq=2 and retained status bundle iat checkpoint.
            assertEquals(2L, upgraded.currentTrustProjection()?.head?.sequence)
            assertEquals(statusAt.epochSecond, upgraded.currentStatusBundle()?.heads?.get(canonicalStatusUri)?.issuedAt?.epochSecond)
            assertTrue(java.io.File(directory, "trust-status-epoch.json").isFile)
            assertTrue(!legacyProjFile.exists() && !legacyStatusFile.exists())

            // Rollback to seq=1 projection MUST be rejected!
            assertThrows(IllegalArgumentException::class.java) {
                upgraded.importTrustProjectionChain(listOf(proj1))
            }
            // Rollback to earlier status iat MUST be rejected!
            val olderStatus = token(statusList(0), iat = statusAt.minusSeconds(10), issuerOrigin = canonicalIssuer, uri = canonicalStatusUri)
                .toString(Charsets.US_ASCII)
            assertThrows(IllegalArgumentException::class.java) {
                upgraded.importStatusBundle(olderStatus)
            }
        } finally {
            directory.deleteRecursively()
        }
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
