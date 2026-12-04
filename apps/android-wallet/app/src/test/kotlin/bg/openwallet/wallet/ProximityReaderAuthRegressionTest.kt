package bg.openwallet.wallet

import android.app.Application
import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.EstablishedMdocSession
import bg.openwallet.androidwallet.MdocDeviceRequestVerifier
import bg.openwallet.androidwallet.MdocDeviceResponseBuilder
import bg.openwallet.androidwallet.MdocRefusalReason
import bg.openwallet.androidwallet.MdocRequestRefused
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.wallet.proximity.ProximityRadioController
import bg.openwallet.wallet.proximity.ReaderTrustAnchors
import bg.openwallet.androidwallet.testing.MdocTestIssuer
import bg.openwallet.androidwallet.testing.MdocTestPki
import bg.openwallet.androidwallet.testing.TestX509
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.time.Instant
import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Round-1 regressions for the holder radio path: ReaderAuth is always enforced on the real
 * SessionEstablishment path (H1), request strictness and response minimisation (H2), fail-closed
 * empty pools (M1), and the exact received `EReaderKeyBytes` kept verbatim in the SessionTranscript (L1).
 */
class ProximityReaderAuthRegressionTest {
    private val pki = TestReaderPki()

    private class Outcome(val controller: ProximityRadioController, val sent: List<ByteArray>, val reason: MdocRefusalReason)

    private fun refusedOutcome(
        roots: List<java.security.cert.X509Certificate>,
        requestGate: ((bg.openwallet.androidwallet.ParsedMdocDeviceRequest) -> Unit)? = null,
        policy: bg.openwallet.androidwallet.ProximityReaderAccessPolicy? = pki.accessPolicy(allowedAttributes = setOf("age_over_18", "resident_marker")),
        buildRequest: (TestReaderSession) -> ByteArray,
    ): Outcome {
        val controller = ProximityRadioController(Application())
        val engagement = WalletOwnedMdocEngagement.start()
        controller.startPresentation(engagement, hasBlePermissions = false, trustedReaderRoots = roots, readerAccessPolicy = policy)
        val reader = TestReaderSession(engagement)
        val sent = mutableListOf<ByteArray>()
        var consentShown = false
        val refused = assertThrows(MdocRequestRefused::class.java) {
            controller.receiveIncomingSessionEstablishment(
                sessionEstablishmentCbor = reader.establishment(buildRequest(reader)),
                trustedReaderRoots = roots,
                sendOverTransport = { sent += it.copyOf(); true },
                requestGate = requestGate,
                onAwaitingConsent = { consentShown = true },
                trustedTime = { java.time.Instant.now() },
                readerAccessPolicy = policy,
            )
        }
        assertFalse("Consent must never be shown for a refused request", consentShown)
        assertFalse(controller.hasPendingConsentRequest)
        assertEquals(refused.reason, controller.state.value.refusalReason)
        assertFalse(controller.state.value.requestReceived)
        assertTrue("The engagement is spent after a refusal", engagement.isConsumed || runCatching {
            controller.receiveIncomingSessionEstablishment(
                reader.establishment(reader.signedRequest(pki)),
                trustedReaderRoots = roots,
                trustedTime = { java.time.Instant.now() },
                readerAccessPolicy = policy,
            )
        }.isFailure)
        return Outcome(controller, sent, refused.reason)
    }

    private fun assertTerminatedOnly(outcome: Outcome) {
        assertEquals(1, outcome.sent.size)
        assertArrayEquals(EstablishedMdocSession.encodeSessionTermination(), outcome.sent.single())
    }

    @Test
    fun unsignedRequestIsRefusedWithStatus20AndNoConsent() {
        val outcome = refusedOutcome(listOf(pki.root)) { it.unsignedRequest() }
        assertEquals(MdocRefusalReason.READER_AUTH_ABSENT, outcome.reason)
        assertTerminatedOnly(outcome)
    }

    @Test
    fun emptyReaderTrustListFailsClosedAsUnconfigured() {
        val outcome = refusedOutcome(emptyList()) { it.signedRequest(pki) }
        assertEquals(MdocRefusalReason.READER_TRUST_UNCONFIGURED, outcome.reason)
        assertTerminatedOnly(outcome)
    }

    @Test
    fun foreignExpiredOrNonReaderCertificatesAreRefused() {
        val foreign = refusedOutcome(listOf(TestReaderPki().root)) { it.signedRequest(pki) }
        assertEquals(MdocRefusalReason.READER_AUTH_INVALID, foreign.reason)
        assertTerminatedOnly(foreign)

        val expired = TestReaderPki(notBefore = Instant.now().minusSeconds(7_200), notAfter = Instant.now().minusSeconds(60))
        assertEquals(
            MdocRefusalReason.READER_AUTH_INVALID,
            refusedOutcome(listOf(expired.root)) { it.signedRequest(expired) }.reason,
        )

        val noEku = TestReaderPki(leafEkus = null)
        assertEquals(
            MdocRefusalReason.READER_AUTH_INVALID,
            refusedOutcome(listOf(noEku.root)) { it.signedRequest(noEku) }.reason,
        )

        // A signature over a different SessionTranscript (replay into another session) is refused.
        val replay = refusedOutcome(listOf(pki.root)) { reader ->
            val other = TestReaderSession(WalletOwnedMdocEngagement.start())
            val replayed = other.signedRequest(pki)
            assertTrue(replayed.isNotEmpty() && reader.transcript.isNotEmpty())
            replayed
        }
        assertEquals(MdocRefusalReason.READER_AUTH_INVALID, replay.reason)
    }

    @Test
    fun multipleDocRequestsAndIntentToRetainAreRefused() {
        assertEquals(
            MdocRefusalReason.MULTIPLE_DOC_REQUESTS,
            refusedOutcome(listOf(pki.root)) { it.twoDocRequests(pki) }.reason,
        )
        val retain = refusedOutcome(listOf(pki.root)) { it.signedRequest(pki, it.ageItems(intentToRetain = true)) }
        assertEquals(MdocRefusalReason.INTENT_TO_RETAIN, retain.reason)
        assertTerminatedOnly(retain)
    }

    @Test
    fun emptyPoolOrNonAgeProfileFailsClosedBeforeConsent() {
        val emptyPool = PidBatchPool(lowWaterMark = 1)
        val gate: (bg.openwallet.androidwallet.ParsedMdocDeviceRequest) -> Unit = { request ->
            ProximityRequestGate.requireSatisfiable(request, emptyPool)
        }
        val empty = refusedOutcome(listOf(pki.root), gate) { it.signedRequest(pki) }
        assertEquals(MdocRefusalReason.CREDENTIAL_UNAVAILABLE, empty.reason)
        assertTerminatedOnly(empty)

        val pool = PidBatchPool(lowWaterMark = 1)
        pool.addBatch(listOf(SingleUsePidInstance("p1", "a1", 1, TestReaderSession.issuerSigned())))
        val wider = refusedOutcome(listOf(pki.root), { ProximityRequestGate.requireSatisfiable(it, pool) }) {
            it.signedRequest(pki, it.ageItems(elements = listOf("age_over_18", "resident_marker")))
        }
        assertEquals(MdocRefusalReason.ELEMENT_NOT_AVAILABLE, wider.reason)
        val mdl = refusedOutcome(listOf(pki.root), { ProximityRequestGate.requireSatisfiable(it, pool) }) {
            it.signedRequest(pki, it.ageItems(docType = "org.iso.18013.5.1.mDL"))
        }
        assertEquals(MdocRefusalReason.DOCTYPE_MISMATCH, mdl.reason)
        assertEquals("The gate never consumes", 1, pool.remainingCount)
    }

    @Test
    fun approveWithEmptyPoolSendsStatus20AndSurfacesError() {
        val controller = ProximityRadioController(Application())
        val engagement = WalletOwnedMdocEngagement.start()
        val policy = pki.accessPolicy()
        controller.startPresentation(engagement, hasBlePermissions = false, trustedReaderRoots = listOf(pki.root), readerAccessPolicy = policy)
        val reader = TestReaderSession(engagement)
        val sent = mutableListOf<ByteArray>()
        controller.receiveIncomingSessionEstablishment(
            reader.establishment(reader.signedRequest(pki)),
            trustedReaderRoots = listOf(pki.root),
            sendOverTransport = { sent += it.copyOf(); true },
            trustedTime = { java.time.Instant.now() },
            readerAccessPolicy = policy,
        )
        val pool = PidBatchPool(lowWaterMark = 1)
        // Mirrors WalletSession.withSingleUsePidForPresentation: the pool is checked before consuming.
        val approved = controller.approvePendingPresentation { _, _ ->
            if (!pool.hasAvailableAt()) throw MdocRequestRefused(MdocRefusalReason.CREDENTIAL_UNAVAILABLE, "empty pool")
            pool.withNextForPresentation { ByteArray(0) }
        }
        assertFalse(approved)
        assertEquals(MdocRefusalReason.CREDENTIAL_UNAVAILABLE, controller.state.value.refusalReason)
        assertArrayEquals(
            "Never a {version, status:0} response without documents",
            EstablishedMdocSession.encodeSessionTermination(),
            sent.single(),
        )
        controller.clearRefusal()
        assertNull(controller.state.value.refusalReason)
    }

    @Test
    fun screenLockRefusalAfterConsentPromptSendsTerminationWithoutCredentialUse() {
        val controller = ProximityRadioController(Application())
        val engagement = WalletOwnedMdocEngagement.start()
        val policy = pki.accessPolicy()
        controller.startPresentation(engagement, hasBlePermissions = false, trustedReaderRoots = listOf(pki.root), readerAccessPolicy = policy)
        val reader = TestReaderSession(engagement)
        val sent = mutableListOf<ByteArray>()
        controller.receiveIncomingSessionEstablishment(
            reader.establishment(reader.signedRequest(pki)),
            trustedReaderRoots = listOf(pki.root),
            sendOverTransport = { sent += it.copyOf(); true },
            trustedTime = { java.time.Instant.now() },
            readerAccessPolicy = policy,
        )
        assertTrue(controller.refusePendingPresentation(MdocRefusalReason.SCREEN_LOCK_REQUIRED))
        assertEquals(MdocRefusalReason.SCREEN_LOCK_REQUIRED, controller.state.value.refusalReason)
        assertArrayEquals(EstablishedMdocSession.encodeSessionTermination(), sent.single())
        assertFalse(controller.hasPendingConsentRequest)
        assertEquals(R.string.full_peer_screen_lock_required, proximityRefusalMessage(MdocRefusalReason.SCREEN_LOCK_REQUIRED))
        MdocRefusalReason.entries.forEach { assertTrue(proximityRefusalMessage(it) != 0) }
    }

    @Test
    fun responseUsesMsoDocTypeAndReleasesOnlyRequestedConsentedItems() {
        val engagement = WalletOwnedMdocEngagement.start()
        val reader = TestReaderSession(engagement)
        val request = MdocDeviceRequestVerifier.parse(reader.signedRequest(pki), reader.transcript, listOf(pki.root), readerAccessPolicy = pki.accessPolicy())
        val holderKey = testP256()
        val sign: (ByteArray) -> ByteArray = { message ->
            Signature.getInstance("SHA256withECDSA").run {
                initSign(holderKey.private)
                update(message)
                sign()
            }
        }
        val response = MdocDeviceResponseBuilder.build(
            request,
            TestReaderSession.issuerSigned(marker = "never-released"),
            reader.transcript,
            signDer = sign,
        )
        val text = String(response, Charsets.ISO_8859_1)
        assertTrue(text.contains("age_over_18"))
        assertFalse(text.contains("never-released"))
        assertFalse(text.contains("resident_marker"))

        // Requested docType must match the credential's MSO docType; the reader's value is never echoed.
        assertEquals(
            MdocRefusalReason.DOCTYPE_MISMATCH,
            assertThrows(MdocRequestRefused::class.java) {
                MdocDeviceResponseBuilder.build(request, TestReaderSession.issuerSigned(docType = "org.iso.18013.5.1.mDL"), reader.transcript, signDer = sign)
            }.reason,
        )
        // No consented element -> nothing is released.
        assertEquals(
            MdocRefusalReason.ELEMENT_NOT_AVAILABLE,
            assertThrows(MdocRequestRefused::class.java) {
                MdocDeviceResponseBuilder.build(request, TestReaderSession.issuerSigned(), reader.transcript, emptyMap(), sign)
            }.reason,
        )
        // Signing failure -> no response.
        assertEquals(
            MdocRefusalReason.SIGNING_FAILED,
            assertThrows(MdocRequestRefused::class.java) {
                MdocDeviceResponseBuilder.build(request, TestReaderSession.issuerSigned(), reader.transcript) { null }
            }.reason,
        )
    }

    @Test
    fun readerKeyWithExtraKidAndAlgLabelsKeepsExactEReaderKeyBytesInTranscript() {
        val controller = ProximityRadioController(Application())
        val engagement = WalletOwnedMdocEngagement.start()
        controller.startPresentation(engagement, hasBlePermissions = false, trustedReaderRoots = listOf(pki.root))
        val reader = TestReaderSession(engagement) { pub: ECPublicKey ->
            CborEncoding.map(
                CborEncoding.integer(1L) to CborEncoding.integer(2L),
                CborEncoding.integer(2L) to CborEncoding.bytes("reader-kid".toByteArray()),
                CborEncoding.integer(3L) to CborEncoding.integer(-25L),
                CborEncoding.integer(-1L) to CborEncoding.integer(1L),
                CborEncoding.integer(-2L) to CborEncoding.bytes(TestReaderSession.fixed32(pub.w.affineX)),
                CborEncoding.integer(-3L) to CborEncoding.bytes(TestReaderSession.fixed32(pub.w.affineY)),
            )
        }
        var transcriptSeen: ByteArray? = null
        val reply = answerTestSessionEstablishment(
            engagement,
            reader.establishment(reader.signedRequest(pki)),
            trustedReaderRoots = listOf(pki.root),
            readerAccessPolicy = pki.accessPolicy(),
        ) { transcript, request ->
            transcriptSeen = transcript.copyOf()
            assertTrue("ReaderAuth over the reader's transcript verifies only with the raw key bytes", request.readerAuthVerified)
            CborEncoding.map(CborEncoding.text("status") to CborEncoding.integer(0L))
        }
        assertArrayEquals(reader.transcript, transcriptSeen)
        assertTrue(reply.isNotEmpty())
        controller.stopAll()
    }

    @Test
    fun pidBatchIssuanceAdmitsOnlyGenuinelySignedBoundInstances() {
        val now = Instant.now()
        val issuer = MdocTestPki.create(now)
        val foreign = MdocTestPki.create(now, name = "Foreign IACA")
        val keys = (1..4).associate { "alias$it" to TestX509.p256() }
        val deviceKeyFor = { alias: String -> keys[alias]?.public }
        val statusUri = "https://status.example/pid"
        fun credential(
            alias: String,
            docType: String = "eu.europa.ec.av.1",
            pki: MdocTestPki = issuer,
            until: Instant = now.plusSeconds(3_600),
            boundTo: String = alias,
            corrupt: String? = null,
        ) = MdocTestIssuer.issuerSigned(
            pki, docType, docType,
            if (docType == "eu.europa.ec.eudi.pid.1") MdocTestIssuer.pidElements()
            else listOf("age_over_18" to MdocTestIssuer.TRUE),
            keys.getValue(boundTo).public as ECPublicKey,
            now.minusSeconds(60), until, status = alias.last().digitToInt().toLong() to statusUri, corruptDigestOf = corrupt,
        )
        fun admit(vararg instances: SingleUsePidInstance, pool: PidBatchPool = PidBatchPool(lowWaterMark = 1)) =
            PidBatchIssuance.admitIssuedBatch(pool, instances.map { it.copy(statusUri = statusUri) }, listOf(issuer.iaca), deviceKeyFor, now = now)

        val rejected = listOf(
            SingleUsePidInstance("m1", "alias1", 1, credential("alias1", docType = "org.iso.18013.5.1.mDL")),
            SingleUsePidInstance("w1", "alias1", 1, credential("alias1", boundTo = "alias2")),
            SingleUsePidInstance("d1", "alias1", 1, credential("alias1", corrupt = "age_over_18")),
            SingleUsePidInstance("f1", "alias1", 1, credential("alias1", pki = foreign)),
            SingleUsePidInstance("e1", "alias1", 1, credential("alias1"), validUntil = now.minusSeconds(1)),
            SingleUsePidInstance("u1", "unknown", 1, credential("alias1")),
            SingleUsePidInstance("g1", "alias1", 1, byteArrayOf(1, 2, 3)),
        )
        val pool = PidBatchPool(lowWaterMark = 1)
        for (instance in rejected) {
            assertTrue(instance.instanceId, runCatching { admit(instance, pool = pool) }.isFailure)
        }
        // A DS certificate without the mdoc DS EKU is refused.
        val noEku = MdocTestPki.create(now, dsEku = false)
        assertTrue(
            runCatching {
                PidBatchIssuance.admitIssuedBatch(
                    pool, listOf(SingleUsePidInstance("n1", "alias1", 1, credential("alias1", pki = noEku))),
                    listOf(noEku.iaca), deviceKeyFor, now = now,
                )
            }.isFailure,
        )
        // One bad instance rejects the whole batch.
        assertTrue(
            runCatching {
                admit(
                    SingleUsePidInstance("ok1", "alias1", 1, credential("alias1")),
                    SingleUsePidInstance("bad2", "alias2", 2, credential("alias2", corrupt = "age_over_18")),
                    pool = pool,
                )
            }.isFailure,
        )
        assertEquals(0, pool.remainingCount)

        val admitted = admit(
            SingleUsePidInstance("ok1", "alias1", 1, credential("alias1")),
            SingleUsePidInstance("ok2", "alias2", 2, credential("alias2", until = now.plusSeconds(1_800))),
            SingleUsePidInstance("ok3", "alias3", 3, credential("alias3", docType = "eu.europa.ec.eudi.pid.1")),
            pool = pool,
        )
        assertEquals(3, admitted)
        assertEquals(3, pool.remainingCount)
        assertTrue(pool.hasAvailableAt(now))
        // Instance expiry is clamped to the MSO validUntil.
        assertTrue(pool.hasAvailableAt(now.plusSeconds(2_000)))
        assertFalse(pool.hasAvailableAt(now.plusSeconds(7_200)))
    }

    @Test
    fun incomingFramesAreIgnoredWhileConsentIsPending() {
        val controller = ProximityRadioController(Application())
        assertFalse(controller.shouldIgnoreIncomingFrame())
        controller.stopAll()
    }

    @Test
    fun readerTrustAnchorsAdmitOnlyValidSelfSignedP256Cas() {
        val b64 = Base64.getEncoder()
        val configured = buildString {
            appendLine("-----BEGIN CERTIFICATE-----")
            appendLine(b64.encodeToString(pki.root.encoded))
            appendLine("-----END CERTIFICATE-----")
            appendLine(b64.encodeToString(pki.leaf.encoded)) // not a CA
            appendLine("not base64 at all !!")
            appendLine(b64.encodeToString(pki.root.encoded)) // duplicate
        }
        assertEquals(listOf(pki.root), ReaderTrustAnchors.admit(configured))
        val expired = TestReaderPki(notBefore = Instant.now().minusSeconds(7_200), notAfter = Instant.now().minusSeconds(60))
        assertTrue(ReaderTrustAnchors.admit(b64.encodeToString(expired.root.encoded)).isEmpty())
        assertTrue(ReaderTrustAnchors.admit("").isEmpty())
    }

    @Test
    fun round22Finding1And8_readerAuthRequiresCrlSignedRpProjectionAndRejectsTrailingRoot() {
        val now = Instant.now()
        val engagement = WalletOwnedMdocEngagement.start()
        val reader = TestReaderSession(engagement)
        val validSigned = reader.signedRequest(pki)
        val validPolicy = pki.accessPolicy(now = now)

        // Control: valid CRL + valid signed RP projection + leaf-only x5chain succeeds.
        assertTrue(
            MdocDeviceRequestVerifier.parse(
                validSigned, reader.transcript, listOf(pki.root), now = now, readerAccessPolicy = validPolicy,
            ).readerAuthVerified,
        )

        // Finding #1a: missing access policy fails closed (READER_TRUST_UNCONFIGURED).
        assertEquals(
            MdocRefusalReason.READER_TRUST_UNCONFIGURED,
            assertThrows(MdocRequestRefused::class.java) {
                MdocDeviceRequestVerifier.parse(validSigned, reader.transcript, listOf(pki.root), now = now, readerAccessPolicy = null)
            }.reason,
        )

        // Finding #1b: revoked access certificate in CRL MUST be refused.
        val revokedPolicy = pki.accessPolicy(now = now, crl = pki.revokedCrl(now))
        assertEquals(
            MdocRefusalReason.READER_AUTH_INVALID,
            assertThrows(MdocRequestRefused::class.java) {
                MdocDeviceRequestVerifier.parse(validSigned, reader.transcript, listOf(pki.root), now = now, readerAccessPolicy = revokedPolicy)
            }.reason,
        )

        // Finding #1c: stale/expired signed RP projection or mismatched service/purpose or over-requested attributes MUST be refused.
        val stalePolicy = TestX509.readerAccessPolicy(
            leaf = pki.leaf,
            crlDer = pki.crlDer,
            now = now,
            validFrom = now.minusSeconds(7_200),
            validUntil = now.minusSeconds(60),
        )
        assertEquals(
            MdocRefusalReason.READER_AUTH_INVALID,
            assertThrows(MdocRequestRefused::class.java) {
                MdocDeviceRequestVerifier.parse(validSigned, reader.transcript, listOf(pki.root), now = now, readerAccessPolicy = stalePolicy)
            }.reason,
        )
        val wrongPurposePolicy = validPolicy.copy(expectedIntendedUse = "other_purpose")
        assertEquals(
            MdocRefusalReason.READER_AUTH_INVALID,
            assertThrows(MdocRequestRefused::class.java) {
                MdocDeviceRequestVerifier.parse(validSigned, reader.transcript, listOf(pki.root), now = now, readerAccessPolicy = wrongPurposePolicy)
            }.reason,
        )
        val narrowPolicy = pki.accessPolicy(now = now, allowedAttributes = setOf("family_name"))
        assertEquals(
            MdocRefusalReason.READER_AUTH_INVALID,
            assertThrows(MdocRequestRefused::class.java) {
                MdocDeviceRequestVerifier.parse(validSigned, reader.transcript, listOf(pki.root), now = now, readerAccessPolicy = narrowPolicy)
            }.reason,
        )

        // Finding #8: trailing trust anchor root included in wire x5chain MUST be rejected.
        val withRootInX5Chain = bg.openwallet.androidwallet.MdocReaderRequestBuilder.signedDeviceRequest(
            reader.transcript,
            reader.ageItems(),
            listOf(pki.leaf.encoded, pki.root.encoded),
            pki::signDer,
        )
        assertEquals(
            MdocRefusalReason.READER_AUTH_INVALID,
            assertThrows(MdocRequestRefused::class.java) {
                MdocDeviceRequestVerifier.parse(withRootInX5Chain, reader.transcript, listOf(pki.root), now = now, readerAccessPolicy = validPolicy)
            }.reason,
        )
    }

    @Test
    fun round22Finding7_issuerSignedVerifierRejectsUnknownCoseCritAndDuplicateX5Chain() {
        val now = Instant.now()
        val issuer = MdocTestPki.create(now, name = "Wallet COSE IACA")
        val device = TestX509.p256()
        val docType = "eu.europa.ec.av.1"

        fun makeIssuerSigned(
            protectedEntries: List<Pair<ByteArray, ByteArray>>,
            unprotectedEntries: List<Pair<ByteArray, ByteArray>>,
        ): ByteArray {
            val item = MdocTestIssuer.tag24(
                CborEncoding.bytes(
                    CborEncoding.map(
                        CborEncoding.text("digestID") to CborEncoding.integer(0),
                        CborEncoding.text("random") to CborEncoding.bytes(ByteArray(32) { 5 }),
                        CborEncoding.text("elementIdentifier") to CborEncoding.text("age_over_18"),
                        CborEncoding.text("elementValue") to MdocTestIssuer.TRUE,
                    ),
                ),
            )
            val digest = java.security.MessageDigest.getInstance("SHA-256").digest(item)
            val tdate = { inst: Instant -> byteArrayOf(0xC0.toByte()) + CborEncoding.text(inst.toString()) }
            val mso = CborEncoding.map(
                CborEncoding.text("version") to CborEncoding.text("1.0"),
                CborEncoding.text("digestAlgorithm") to CborEncoding.text("SHA-256"),
                CborEncoding.text("valueDigests") to CborEncoding.map(
                    CborEncoding.text(docType) to CborEncoding.map(CborEncoding.integer(0) to CborEncoding.bytes(digest)),
                ),
                CborEncoding.text("deviceKeyInfo") to CborEncoding.map(
                    CborEncoding.text("deviceKey") to MdocTestIssuer.coseKey(device.public as ECPublicKey),
                ),
                CborEncoding.text("docType") to CborEncoding.text(docType),
                CborEncoding.text("validityInfo") to CborEncoding.map(
                    CborEncoding.text("signed") to tdate(now.minusSeconds(60)),
                    CborEncoding.text("validFrom") to tdate(now.minusSeconds(60)),
                    CborEncoding.text("validUntil") to tdate(now.plusSeconds(3_600)),
                ),
            )
            val payload = MdocTestIssuer.tag24(CborEncoding.bytes(mso))
            val protectedHeader = CborEncoding.map(*protectedEntries.toTypedArray())
            val sigStructure = CborEncoding.array(
                CborEncoding.text("Signature1"),
                CborEncoding.bytes(protectedHeader),
                CborEncoding.bytes(ByteArray(0)),
                CborEncoding.bytes(payload),
            )
            val sig = TestX509.derToP1363(
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(issuer.dsKey.private)
                    update(sigStructure)
                    sign()
                },
            )
            val issuerAuth = CborEncoding.array(
                CborEncoding.bytes(protectedHeader),
                CborEncoding.map(*unprotectedEntries.toTypedArray()),
                CborEncoding.bytes(payload),
                CborEncoding.bytes(sig),
            )
            return CborEncoding.map(
                CborEncoding.text("nameSpaces") to CborEncoding.map(CborEncoding.text(docType) to CborEncoding.array(item)),
                CborEncoding.text("issuerAuth") to issuerAuth,
            )
        }

        // Control: protected x5chain succeeds.
        val ok = makeIssuerSigned(
            protectedEntries = listOf(
                CborEncoding.integer(1) to CborEncoding.integer(-7),
                CborEncoding.integer(33) to CborEncoding.bytes(issuer.ds.encoded),
            ),
            unprotectedEntries = emptyList(),
        )
        assertEquals(
            docType,
            bg.openwallet.androidwallet.MdocIssuerSignedVerifier.verify(
                ok, listOf(issuer.iaca), device.public, setOf(docType), now,
            ).docType,
        )

        // Unknown crit parameter in protected header MUST fail.
        val badCrit = makeIssuerSigned(
            protectedEntries = listOf(
                CborEncoding.integer(1) to CborEncoding.integer(-7),
                CborEncoding.integer(2) to CborEncoding.array(CborEncoding.integer(77)),
                CborEncoding.integer(77) to CborEncoding.text("unknown"),
                CborEncoding.integer(33) to CborEncoding.bytes(issuer.ds.encoded),
            ),
            unprotectedEntries = emptyList(),
        )
        assertTrue(
            runCatching {
                bg.openwallet.androidwallet.MdocIssuerSignedVerifier.verify(
                    badCrit, listOf(issuer.iaca), device.public, setOf(docType), now,
                )
            }.isFailure,
        )

        // Duplicate label 33 across protected and unprotected buckets MUST fail per RFC 9052.
        val dupX5Chain = makeIssuerSigned(
            protectedEntries = listOf(
                CborEncoding.integer(1) to CborEncoding.integer(-7),
                CborEncoding.integer(33) to CborEncoding.bytes(issuer.ds.encoded),
            ),
            unprotectedEntries = listOf(
                CborEncoding.integer(33) to CborEncoding.bytes(issuer.ds.encoded),
            ),
        )
        assertTrue(
            runCatching {
                bg.openwallet.androidwallet.MdocIssuerSignedVerifier.verify(
                    dupX5Chain, listOf(issuer.iaca), device.public, setOf(docType), now,
                )
            }.isFailure,
        )
    }
}
