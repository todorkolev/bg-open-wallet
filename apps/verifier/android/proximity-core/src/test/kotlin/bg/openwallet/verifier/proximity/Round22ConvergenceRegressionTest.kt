package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.testing.MdocTestIssuer
import bg.openwallet.androidwallet.testing.MdocTestPki
import bg.openwallet.androidwallet.testing.TestX509
import java.io.ByteArrayOutputStream
import java.net.URI
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.zip.Deflater
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Round-22 Astra convergence regressions for verifier proximity-core:
 * - Finding #1: approved RP access CA enforcement in VerifierReaderProvisioning
 * - Finding #2: 24h LOW offline status availability (decoupled from ttl=900 refresh schedule)
 * - Finding #3 & #5: trusted-time signer lifecycle, independent head capture, deferred signing intervals,
 *   equal issued_at (>=), exact 24h ordinary lifetime, and exact 31-day final teardown lifetime
 * - Finding #4: VerifierReaderProvisioning fails closed without trusted-time clock
 * - Finding #6: RFC 8785 canonical protected header & exact 1-entry x5c in TokenStatusListVerifier
 * - Finding #7: COSE crit header rejection & duplicate label 33 rejection / protected x5chain precedence
 */
class Round22ConvergenceRegressionTest {
    private val now = Instant.parse("2026-04-01T12:00:00Z")
    private val runId = "AAAAAAAAAAAAAAAAAAAAAA"
    private val statusOrigin = "https://status.example.test"
    private val statusUri = "$statusOrigin/poa/v1/$runId/list-1"
    private val b64Url = Base64.getUrlEncoder().withoutPadding()
    private val b64Std = Base64.getEncoder()

    @Test
    fun finding1And4_readerProvisioningRequiresApprovedRpAccessCaAndTrustedTimeClock() {
        val approvedKey = TestX509.p256()
        val approvedName = TestX509.name("Approved RP Access CA")
        val approvedRoot = TestX509.issue(
            approvedName, approvedName, approvedKey.public, approvedKey.private, 1,
            now.minusSeconds(86_400), now.plusSeconds(86_400 * 365L), ca = true, pathLen = 0,
        )
        val rogueKey = TestX509.p256()
        val rogueName = TestX509.name("Rogue Self-Signed CA")
        val rogueRoot = TestX509.issue(
            rogueName, rogueName, rogueKey.public, rogueKey.private, 1,
            now.minusSeconds(86_400), now.plusSeconds(86_400 * 365L), ca = true, pathLen = 0,
        )

        val keys = MemoryKeys()
        val store = MemoryStore()
        var trustedClock: Instant? = now
        var currentPolicy: bg.openwallet.androidwallet.ProximityReaderAccessPolicy? = null
        val provisioning = VerifierReaderProvisioning(
            keys = keys,
            store = store,
            approvedAccessRoots = { listOf(approvedRoot) },
            clock = { trustedClock },
            readerAccessPolicy = { currentPolicy },
        )
        val csrKey = TestX509.verifiedCsrPublicKey(provisioning.certificationRequest("Age Reader", "Test RP"))

        // Finding #1: arbitrary self-signed root NOT in approvedAccessRoots MUST be rejected.
        val rogueLeaf = TestX509.issue(
            TestX509.name("Age Reader", "Test RP"), rogueName, csrKey, rogueKey.private, 2,
            now.minusSeconds(3_600), now.plusSeconds(86_400 * 29L), ca = false, ekus = listOf(TestX509.READER_EKU),
        )
        val rogueCrl = TestX509.crl(rogueRoot, rogueKey.private, now.minusSeconds(60), now.plusSeconds(3_600))
        currentPolicy = TestX509.readerAccessPolicy(rogueLeaf, rogueCrl, now)
        assertThrows(ReaderProvisioningRejected::class.java) {
            provisioning.importIssuedChain(listOf(rogueLeaf.encoded, rogueRoot.encoded))
        }

        // Finding #4: missing trusted clock fails closed during import and signer()!
        val approvedLeaf = TestX509.issue(
            TestX509.name("Age Reader", "Test RP"), approvedName, csrKey, approvedKey.private, 3,
            now.minusSeconds(3_600), now.plusSeconds(86_400 * 29L), ca = false, ekus = listOf(TestX509.READER_EKU),
        )
        val approvedCrl = TestX509.crl(approvedRoot, approvedKey.private, now.minusSeconds(60), now.plusSeconds(3_600))
        currentPolicy = TestX509.readerAccessPolicy(approvedLeaf, approvedCrl, now)
        trustedClock = null
        assertThrows(ReaderProvisioningRejected::class.java) {
            provisioning.importIssuedChain(listOf(approvedLeaf.encoded, approvedRoot.encoded))
        }

        // With valid trusted clock & approved RP access CA, import and signing succeed.
        trustedClock = now
        provisioning.importIssuedChain(listOf(approvedLeaf.encoded, approvedRoot.encoded))
        assertNotNull(provisioning.provisionedChain())
        val activeSigner = requireNotNull(provisioning.signer())

        // Once trusted clock becomes unavailable, provisionedChain(), signer(), and signing itself fail closed (no OS clock fallback).
        trustedClock = null
        assertNull(provisioning.provisionedChain())
        assertNull(provisioning.signer())
        val transcript = CborEncoding.array(CborEncoding.nullValue(), CborEncoding.nullValue(), CborEncoding.nullValue())
        assertThrows(ReaderRefused::class.java) { activeSigner.signedAgeDeviceRequest(transcript) }
    }

    @Test
    fun finding2And6_statusListAllows24hLowOfflineAvailabilityAndEnforcesCanonicalHeaderAndSingleX5c() {
        val docPki = MdocTestPki.create(now, name = "Doc IACA")
        val statusPki = MdocTestPki.create(now, dsEku = false, name = "Status IACA")
        val trust = buildPoaTrust(docPki, statusPki)
        val listBytes = ByteArray(2_048).also { it[0] = 0b0000_0100 } // index 2 revoked, index 1 valid
        val iat = now
        val exp = iat.plusSeconds(2_678_400) // exact 31 days per profile contract

        // Valid token with ttl=900s (refresh schedule)
        val statusVerifier = TokenStatusListVerifier(maxCacheLifetime = Duration.ofHours(24))
        val token = buildStatusJwt(statusPki, listBytes, iat = iat, exp = exp, ttl = 900)
        val verified = statusVerifier.verifyPoa(token, statusUri, iat.plusSeconds(60), trust)

        // Finding #2: ttl=900 is the refresh schedule (cacheUntil), while LOW offline admissibility extends to 24h!
        assertEquals(iat.plusSeconds(900), verified.cacheUntil)
        assertEquals(iat.plusSeconds(86_400), verified.admissibleUntil)

        val bundle = VerifierStatusListBundle.parse(token.toString(Charsets.US_ASCII))
        val checker = OfflineTokenStatusListChecker({ trust }, maxOfflineAge = Duration.ofHours(24)) { bundle }
        // At iat + 901s (past ttl=900s) and at iat + 23h59m, LOW offline check MUST remain admissible!
        assertEquals(CredentialStatus.VALID, checker.status(MsoStatusReference(1, statusUri), iat.plusSeconds(901), docPki.iaca))
        assertEquals(CredentialStatus.REVOKED, checker.status(MsoStatusReference(2, statusUri), iat.plusSeconds(86_399), docPki.iaca))
        // At exactly iat + 24h, local 24h cache ceiling expires -> fail closed (UNKNOWN).
        assertEquals(CredentialStatus.UNKNOWN, checker.status(MsoStatusReference(1, statusUri), iat.plusSeconds(86_400), docPki.iaca))

        // Finding #6a: non-canonical protected header (extra whitespace or reordered keys) MUST be rejected.
        val kid = PoaVerifierTrust.keyVersion(PoaVerifierTrust.STATUS_SIGNER, statusPki.ds.publicKey.encoded)
        val leafB64 = b64Std.encodeToString(statusPki.ds.encoded)
        val nonCanonicalWhitespace = buildStatusJwt(
            statusPki, listBytes, iat = iat, exp = exp, ttl = 900,
            headerOverride = """{ "alg": "ES256", "kid": "$kid", "typ": "statuslist+jwt", "x5c": ["$leafB64"] }""",
        )
        assertThrows(StatusListRejected::class.java) {
            statusVerifier.verifyPoa(nonCanonicalWhitespace, statusUri, iat.plusSeconds(60), trust)
        }
        val nonCanonicalKeyOrder = buildStatusJwt(
            statusPki, listBytes, iat = iat, exp = exp, ttl = 900,
            headerOverride = """{"typ":"statuslist+jwt","alg":"ES256","kid":"$kid","x5c":["$leafB64"]}""",
        )
        assertThrows(StatusListRejected::class.java) {
            statusVerifier.verifyPoa(nonCanonicalKeyOrder, statusUri, iat.plusSeconds(60), trust)
        }

        // Finding #6b: x5c with 2 entries MUST be rejected before path validation.
        val rootB64 = b64Std.encodeToString(statusPki.iaca.encoded)
        val twoCertX5c = buildStatusJwt(
            statusPki, listBytes, iat = iat, exp = exp, ttl = 900,
            headerOverride = """{"alg":"ES256","kid":"$kid","typ":"statuslist+jwt","x5c":["$leafB64","$rootB64"]}""",
        )
        assertThrows(StatusListRejected::class.java) {
            statusVerifier.verifyPoa(twoCertX5c, statusUri, iat.plusSeconds(60), trust)
        }
    }

    @Test
    fun finding3And5_trustedTimeSignerLifecycleIndependentHeadEqualIssuedAtAndExactLifetimes() {
        val retiredPair = TestX509.p256()
        val currentPair = TestX509.p256()
        val revokedPair = TestX509.p256()
        val nextPair = TestX509.p256()
        val t0 = Instant.parse("2026-04-01T00:00:00Z")
        val teardown = t0.plusSeconds(86_400 * 2L)

        val signers = listOf(
            TrustedTimeSigner(
                publicKey = retiredPair.public as ECPublicKey,
                state = TrustedTimeSigner.STATE_RETIRED_VALIDATION_ONLY,
                signingNotBefore = t0.minusSeconds(3_600),
                signingNotAfter = t0.plusSeconds(3_600),
            ),
            TrustedTimeSigner(
                publicKey = currentPair.public as ECPublicKey,
                state = TrustedTimeSigner.STATE_CURRENT,
                signingNotBefore = t0,
                signingNotAfter = teardown.plusSeconds(3_600),
            ),
            TrustedTimeSigner(
                publicKey = revokedPair.public as ECPublicKey,
                state = TrustedTimeSigner.STATE_REVOKED,
                signingNotBefore = t0.minusSeconds(3_600),
                signingNotAfter = teardown.plusSeconds(3_600),
            ),
            TrustedTimeSigner(
                publicKey = nextPair.public as ECPublicKey,
                state = TrustedTimeSigner.STATE_NEXT,
                signingNotBefore = t0.minusSeconds(3_600),
                signingNotAfter = teardown.plusSeconds(3_600),
            ),
        )

        fun sha256Hex(s: String) = MessageDigest.getInstance("SHA-256")
            .digest(s.toByteArray(Charsets.US_ASCII))
            .joinToString("") { "%02x".format(it) }

        fun signJws(pair: KeyPair, type: String, payload: String): String {
            val kid = VerifierTrustedTime.keyVersion(pair.public as ECPublicKey)
            val header = """{"alg":"ES256","kid":"$kid","typ":"application/vnd.bg-open-wallet.trusted-time-$type.v1+jws"}"""
            val input = "${b64Url.encodeToString(header.toByteArray())}.${b64Url.encodeToString(payload.toByteArray())}"
            val sig = Signature.getInstance("SHA256withECDSA").run {
                initSign(pair.private)
                update(input.toByteArray(Charsets.US_ASCII))
                TestX509.derToP1363(sign())
            }
            return "$input.${b64Url.encodeToString(sig)}"
        }

        fun anchor(pair: KeyPair, seq: Long, prev: String, issuedAt: Instant, expiresAt: Instant): String =
            signJws(
                pair,
                "anchor",
                """{"expires_at":"$expiresAt","issued_at":"$issuedAt","previous_digest":"$prev","profile_id":"onboarding-synthetic-v1","run_id":"$runId","sequence":$seq}""",
            )

        fun proof(pair: KeyPair, seq: Long, digest: String, request: ByteArray, serverTime: Instant): String {
            val challenge = Regex(""""client_challenge":"([^"]+)"""").find(request.toString(Charsets.UTF_8))!!.groupValues[1]
            return signJws(
                pair,
                "refresh-proof",
                """{"anchor_digest":"$digest","anchor_sequence":$seq,"client_challenge":"$challenge","expires_at":"${serverTime.plusSeconds(60)}","profile_id":"onboarding-synthetic-v1","run_id":"$runId","server_time":"$serverTime"}""",
            )
        }

        // Genesis signed by RETIRED_VALIDATION_ONLY key; successor seq=1 signed by CURRENT key with EQUAL issued_at (Finding #5 >=)!
        val a0 = anchor(retiredPair, 0, "0".repeat(64), t0, t0.plusSeconds(86_400))
        val d0 = sha256Hex(a0)
        val a1EqualIssuedAt = anchor(currentPair, 1, d0, t0, t0.plusSeconds(86_400))
        val d1 = sha256Hex(a1EqualIssuedAt)

        var tick = 1_000L
        val tt = VerifierTrustedTime(runId, signers, d0, { tick }, plannedTeardown = teardown)

        // Finding #3: begin() fails without prior captureChain().
        assertThrows(IllegalStateException::class.java) { tt.begin() }

        // Finding #3: RETIRED_VALIDATION_ONLY key cannot sign a refresh proof (only CURRENT is allowed).
        tt.captureChain(listOf(a0, a1EqualIssuedAt))
        val req1 = tt.begin()
        val retiredProof = proof(retiredPair, 1, d1, req1, t0.plusSeconds(10))
        assertThrows(IllegalArgumentException::class.java) { tt.accept(retiredProof) }
        assertNull(tt.now())

        // Finding #3: bundled chain + proof in a single accept() reply is rejected.
        tt.captureChain(listOf(a0, a1EqualIssuedAt))
        val reqBundled = tt.begin()
        val validProof1 = proof(currentPair, 1, d1, reqBundled, t0.plusSeconds(10))
        assertThrows(IllegalArgumentException::class.java) { tt.accept("$a0\n$validProof1") }
        assertNull(tt.now())

        // Finding #3 & #5: RETIRED anchor + CURRENT successor with equal issued_at + CURRENT refresh proof SUCCEEDS!
        tt.captureChain(listOf(a0, a1EqualIssuedAt))
        val reqOk = tt.begin()
        val proofOk = proof(currentPair, 1, d1, reqOk, t0.plusSeconds(10))
        tick += 100
        tt.accept(proofOk)
        assertEquals(t0.plusSeconds(10), tt.now())

        // Finding #5: ordinary anchor with non-24h lifetime (e.g. 900s) MUST be rejected.
        val badLifetime = anchor(currentPair, 2, d1, t0.plusSeconds(60), t0.plusSeconds(960))
        val badLifetimeDigest = sha256Hex(badLifetime)
        tt.captureChain(listOf(badLifetime))
        val reqBadLife = tt.begin()
        assertThrows(IllegalArgumentException::class.java) {
            tt.accept(proof(currentPair, 2, badLifetimeDigest, reqBadLife, t0.plusSeconds(65)))
        }

        // Finding #3: REVOKED and NEXT signers are rejected even for anchors.
        val revokedAnchor = anchor(revokedPair, 2, d1, t0.plusSeconds(60), t0.plusSeconds(60 + 86_400))
        assertThrows(IllegalArgumentException::class.java) { tt.captureChain(listOf(revokedAnchor)) }
        val nextAnchor = anchor(nextPair, 2, d1, t0.plusSeconds(60), t0.plusSeconds(60 + 86_400))
        assertThrows(IllegalArgumentException::class.java) { tt.captureChain(listOf(nextAnchor)) }

        // Finding #3: deferred signing-interval check rejects an anchor signed outside its signer's signing interval.
        val outOfIntervalAnchor = anchor(retiredPair, 2, d1, t0.plusSeconds(7_200), t0.plusSeconds(7_200 + 86_400))
        val outOfIntervalDigest = sha256Hex(outOfIntervalAnchor)
        tt.captureChain(listOf(outOfIntervalAnchor))
        val reqInterval = tt.begin()
        assertThrows(IllegalArgumentException::class.java) {
            tt.accept(proof(currentPair, 2, outOfIntervalDigest, reqInterval, t0.plusSeconds(7_210)))
        }

        // Finding #5: final teardown anchor at plannedTeardown MUST have exact 31-day lifetime (24h rejected, 31d accepted).
        val badTeardown = anchor(currentPair, 2, d1, teardown, teardown.plusSeconds(86_400))
        val badTeardownDigest = sha256Hex(badTeardown)
        tt.captureChain(listOf(badTeardown))
        val reqBadTd = tt.begin()
        assertThrows(IllegalArgumentException::class.java) {
            tt.accept(proof(currentPair, 2, badTeardownDigest, reqBadTd, teardown.plusSeconds(5)))
        }

        val finalTeardown = anchor(currentPair, 2, d1, teardown, teardown.plusSeconds(31L * 86_400))
        val finalTeardownDigest = sha256Hex(finalTeardown)
        tt.captureChain(listOf(finalTeardown))
        val reqGoodTd = tt.begin()
        tt.accept(proof(currentPair, 2, finalTeardownDigest, reqGoodTd, teardown.plusSeconds(5)))
        assertEquals(teardown.plusSeconds(5), tt.now())
    }

    @Test
    fun finding7_deviceResponseVerifierEnforcesCoseCritAndRejectsDuplicateX5Chain() {
        val pki = MdocTestPki.create(now, name = "COSE Test IACA")
        val deviceKey = TestX509.p256()
        val transcript = CborEncoding.array(CborEncoding.nullValue(), CborEncoding.nullValue(), CborEncoding.nullValue())
        val docType = DisclosureMinimizer.AGE_DOCUMENT_TYPE

        fun buildDeviceResponse(
            protectedEntries: List<Pair<ByteArray, ByteArray>>,
            unprotectedEntries: List<Pair<ByteArray, ByteArray>>,
        ): ByteArray {
            val item = MdocTestIssuer.tag24(
                CborEncoding.bytes(
                    CborEncoding.map(
                        CborEncoding.text("digestID") to CborEncoding.integer(0),
                        CborEncoding.text("random") to CborEncoding.bytes(ByteArray(32) { 7 }),
                        CborEncoding.text("elementIdentifier") to CborEncoding.text(DisclosureMinimizer.AGE_ATTRIBUTE),
                        CborEncoding.text("elementValue") to MdocTestIssuer.TRUE,
                    ),
                ),
            )
            val digest = MessageDigest.getInstance("SHA-256").digest(item)
            val tdate = { inst: Instant -> byteArrayOf(0xC0.toByte()) + CborEncoding.text(inst.toString()) }
            val mso = CborEncoding.map(
                CborEncoding.text("version") to CborEncoding.text("1.0"),
                CborEncoding.text("digestAlgorithm") to CborEncoding.text("SHA-256"),
                CborEncoding.text("valueDigests") to CborEncoding.map(
                    CborEncoding.text(docType) to CborEncoding.map(CborEncoding.integer(0) to CborEncoding.bytes(digest)),
                ),
                CborEncoding.text("deviceKeyInfo") to CborEncoding.map(
                    CborEncoding.text("deviceKey") to MdocTestIssuer.coseKey(deviceKey.public as ECPublicKey),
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
            val issuerSig = TestX509.derToP1363(
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(pki.dsKey.private)
                    update(sigStructure)
                    sign()
                },
            )
            val issuerAuth = CborEncoding.array(
                CborEncoding.bytes(protectedHeader),
                CborEncoding.map(*unprotectedEntries.toTypedArray()),
                CborEncoding.bytes(payload),
                CborEncoding.bytes(issuerSig),
            )
            val issuerSigned = CborEncoding.map(
                CborEncoding.text("nameSpaces") to CborEncoding.map(CborEncoding.text(docType) to CborEncoding.array(item)),
                CborEncoding.text("issuerAuth") to issuerAuth,
            )
            val deviceAuthBytes = MdocTestIssuer.tag24(
                CborEncoding.bytes(
                    CborEncoding.array(
                        CborEncoding.text("DeviceAuthentication"),
                        transcript,
                        CborEncoding.text(docType),
                        MdocTestIssuer.tag24(CborEncoding.bytes(CborEncoding.map())),
                    ),
                ),
            )
            val deviceProtected = CborEncoding.map(CborEncoding.integer(1) to CborEncoding.integer(-7))
            val deviceSigStructure = CborEncoding.array(
                CborEncoding.text("Signature1"),
                CborEncoding.bytes(deviceProtected),
                CborEncoding.bytes(ByteArray(0)),
                CborEncoding.bytes(deviceAuthBytes),
            )
            val deviceSig = TestX509.derToP1363(
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(deviceKey.private)
                    update(deviceSigStructure)
                    sign()
                },
            )
            val deviceSigned = CborEncoding.map(
                CborEncoding.text("nameSpaces") to MdocTestIssuer.tag24(CborEncoding.bytes(CborEncoding.map())),
                CborEncoding.text("deviceAuth") to CborEncoding.map(
                    CborEncoding.text("deviceSignature") to CborEncoding.array(
                        CborEncoding.bytes(deviceProtected),
                        CborEncoding.map(),
                        CborEncoding.nullValue(),
                        CborEncoding.bytes(deviceSig),
                    ),
                ),
            )
            val doc = CborEncoding.map(
                CborEncoding.text("docType") to CborEncoding.text(docType),
                CborEncoding.text("issuerSigned") to issuerSigned,
                CborEncoding.text("deviceSigned") to deviceSigned,
            )
            return CborEncoding.map(
                CborEncoding.text("version") to CborEncoding.text("1.0"),
                CborEncoding.text("documents") to CborEncoding.array(doc),
                CborEncoding.text("status") to CborEncoding.integer(0),
            )
        }

        // Control: x5chain in protected header verifies!
        val protectedX5Chain = buildDeviceResponse(
            protectedEntries = listOf(
                CborEncoding.integer(1) to CborEncoding.integer(-7),
                CborEncoding.integer(33) to CborEncoding.bytes(pki.ds.encoded),
            ),
            unprotectedEntries = emptyList(),
        )
        val ok = Iso18013DeviceResponseVerifier.verifyAgeResponse(
            deviceResponseCbor = protectedX5Chain,
            sessionTranscript = transcript,
            trustedIacaRoots = listOf(pki.iaca),
            verificationTime = now,
            requireStatusCheck = false,
        )
        assertTrue(ok.ageOver18)

        // Unknown crit parameter in protected header MUST be rejected!
        val unknownCrit = buildDeviceResponse(
            protectedEntries = listOf(
                CborEncoding.integer(1) to CborEncoding.integer(-7),
                CborEncoding.integer(2) to CborEncoding.array(CborEncoding.integer(99)),
                CborEncoding.integer(99) to CborEncoding.text("unsupported"),
                CborEncoding.integer(33) to CborEncoding.bytes(pki.ds.encoded),
            ),
            unprotectedEntries = emptyList(),
        )
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = unknownCrit,
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(pki.iaca),
                verificationTime = now,
                requireStatusCheck = false,
            )
        }

        // Duplicate label 33 across protected and unprotected buckets MUST be rejected per RFC 9052!
        val duplicateX5Chain = buildDeviceResponse(
            protectedEntries = listOf(
                CborEncoding.integer(1) to CborEncoding.integer(-7),
                CborEncoding.integer(33) to CborEncoding.bytes(pki.ds.encoded),
            ),
            unprotectedEntries = listOf(
                CborEncoding.integer(33) to CborEncoding.bytes(pki.ds.encoded),
            ),
        )
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(
                deviceResponseCbor = duplicateX5Chain,
                sessionTranscript = transcript,
                trustedIacaRoots = listOf(pki.iaca),
                verificationTime = now,
                requireStatusCheck = false,
            )
        }
    }

    private fun buildPoaTrust(docPki: MdocTestPki, statusPki: MdocTestPki): PoaVerifierTrust {
        val docKid = PoaVerifierTrust.keyVersion(PoaVerifierTrust.DOCUMENT_SIGNER, docPki.ds.publicKey.encoded)
        val statusKid = PoaVerifierTrust.keyVersion(PoaVerifierTrust.STATUS_SIGNER, statusPki.ds.publicKey.encoded)
        val history = listOf(
            PoaVerifierTrust.Signer(
                logicalId = PoaVerifierTrust.DOCUMENT_SIGNER,
                kid = docKid,
                certificateDigest = sha256Hex(docPki.ds.encoded),
                spkiDigest = sha256Hex(docPki.ds.publicKey.encoded),
                state = "CURRENT",
                signingNotBefore = now.minusSeconds(3_600),
                signingNotAfter = now.plusSeconds(86_400 * 30L),
            ),
            PoaVerifierTrust.Signer(
                logicalId = PoaVerifierTrust.STATUS_SIGNER,
                kid = statusKid,
                certificateDigest = sha256Hex(statusPki.ds.encoded),
                spkiDigest = sha256Hex(statusPki.ds.publicKey.encoded),
                state = "CURRENT",
                signingNotBefore = now.minusSeconds(3_600),
                signingNotAfter = now.plusSeconds(86_400 * 30L),
            ),
        )
        val crlDer = TestX509.crl(docPki.iaca, docPki.iacaKey.private, now.minusSeconds(60), now.plusSeconds(86_400))
        val crl = java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCRL(crlDer.inputStream()) as java.security.cert.X509CRL
        return PoaVerifierTrust(
            runId = runId,
            statusIssuer = statusOrigin,
            statusRoots = listOf(statusPki.iaca),
            signingHistory = history,
            documentSignerCrl = crl,
        )
    }

    private fun buildStatusJwt(
        pki: MdocTestPki,
        list: ByteArray,
        iat: Instant,
        exp: Instant,
        ttl: Long,
        headerOverride: String? = null,
    ): ByteArray {
        val kid = PoaVerifierTrust.keyVersion(PoaVerifierTrust.STATUS_SIGNER, pki.ds.publicKey.encoded)
        val header = headerOverride
            ?: """{"alg":"ES256","kid":"$kid","typ":"statuslist+jwt","x5c":["${b64Std.encodeToString(pki.ds.encoded)}"]}"""
        val payload = """{"exp":${exp.epochSecond},"iat":${iat.epochSecond},"iss":"$statusOrigin","profile_id":"onboarding-synthetic-v1","run_id":"$runId","status_list":{"bits":1,"lst":"${b64Url.encodeToString(zlib(list))}"},"sub":"$statusUri","ttl":$ttl}"""
        val input = "${b64Url.encodeToString(header.toByteArray())}.${b64Url.encodeToString(payload.toByteArray())}"
        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(pki.dsKey.private)
            update(input.toByteArray(Charsets.US_ASCII))
            TestX509.derToP1363(sign())
        }
        return "$input.${b64Url.encodeToString(sig)}".toByteArray(Charsets.US_ASCII)
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun zlib(data: ByteArray): ByteArray {
        val deflater = Deflater()
        deflater.setInput(data)
        deflater.finish()
        val out = ByteArrayOutputStream()
        val buf = ByteArray(256)
        while (!deflater.finished()) out.write(buf, 0, deflater.deflate(buf))
        deflater.end()
        return out.toByteArray()
    }

    private class MemoryKeys : ReaderProvisioningKeyStore {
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
