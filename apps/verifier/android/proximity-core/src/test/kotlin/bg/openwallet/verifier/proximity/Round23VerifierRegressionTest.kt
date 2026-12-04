package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.InMemoryReaderAccessCrlCheckpointStore
import bg.openwallet.androidwallet.testing.MdocTestIssuer
import bg.openwallet.androidwallet.testing.MdocTestPki
import bg.openwallet.androidwallet.testing.TestX509
import java.io.ByteArrayOutputStream
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.time.Instant
import java.util.Base64
import java.util.zip.Deflater
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Round-23 verifier regressions covering Findings #4, #5, #6, #7, #17, #20, #21, and #22.
 */
class Round23VerifierRegressionTest {
    private val now = Instant.parse("2026-04-01T12:00:00Z")
    private val runId = "AAAAAAAAAAAAAAAAAAAAAA"
    private val statusOrigin = "https://status.example.test"
    private val statusUri = "$statusOrigin/poa/v1/$runId/list-1"
    private val b64Url = Base64.getUrlEncoder().withoutPadding()
    private val b64Std = Base64.getEncoder()

    @Test
    fun finding4_readerProvisioningAndSigningEnforce30DayCapCrlAndActiveRpRegistration() {
        val rpKey = TestX509.p256()
        val rpName = TestX509.name("Approved RP Access CA")
        val rpRoot = TestX509.issue(
            rpName, rpName, rpKey.public, rpKey.private, 1,
            now.minusSeconds(86_400), now.plusSeconds(86_400 * 365L), ca = true, pathLen = 0,
        )
        val keys = MemoryKeys()
        val store = MemoryStore()
        var currentPolicy: bg.openwallet.androidwallet.ProximityReaderAccessPolicy? = null
        val provisioning = VerifierReaderProvisioning(
            keys = keys,
            store = store,
            approvedAccessRoots = { listOf(rpRoot) },
            clock = { now },
            readerAccessPolicy = { currentPolicy },
        )
        val csrKey = TestX509.verifiedCsrPublicKey(provisioning.certificationRequest("Age Reader", "Test RP"))

        // 1. >30-day leaf lifetime rejected at provisioning
        val over30DayLeaf = TestX509.issue(
            TestX509.name("Age Reader", "Test RP"), rpName, csrKey, rpKey.private, 10,
            now.minusSeconds(3_600), now.plusSeconds(30L * 86_400), ca = false, ekus = listOf(TestX509.READER_EKU),
        )
        val cleanCrl = TestX509.crl(rpRoot, rpKey.private, now.minusSeconds(60), now.plusSeconds(3_600), crlNumber = 1)
        currentPolicy = TestX509.readerAccessPolicy(over30DayLeaf, cleanCrl, now)
        assertThrows(ReaderProvisioningRejected::class.java) {
            provisioning.importIssuedChain(listOf(over30DayLeaf.encoded, rpRoot.encoded))
        }

        // Valid <=30-day leaf
        val validLeaf = TestX509.issue(
            TestX509.name("Age Reader", "Test RP"), rpName, csrKey, rpKey.private, 11,
            now.minusSeconds(3_600), now.plusSeconds(29L * 86_400), ca = false, ekus = listOf(TestX509.READER_EKU),
        )

        // 2. Revoked leaf in current CRL rejected at provisioning
        val revokedCrl = TestX509.crl(
            rpRoot, rpKey.private, now.minusSeconds(60), now.plusSeconds(3_600),
            crlNumber = 2, revokedSerials = listOf(validLeaf.serialNumber),
        )
        currentPolicy = TestX509.readerAccessPolicy(validLeaf, revokedCrl, now)
        assertThrows(ReaderProvisioningRejected::class.java) {
            provisioning.importIssuedChain(listOf(validLeaf.encoded, rpRoot.encoded))
        }

        // 3. Inactive RP registration or wrong intended use rejected at provisioning
        currentPolicy = TestX509.readerAccessPolicy(validLeaf, cleanCrl, now, registrationStatus = "REVOKED")
        assertThrows(ReaderProvisioningRejected::class.java) {
            provisioning.importIssuedChain(listOf(validLeaf.encoded, rpRoot.encoded))
        }
        currentPolicy = TestX509.readerAccessPolicy(validLeaf, cleanCrl, now, intendedUse = "SYNTHETIC_EGOV_ACCOUNT_LOGIN")
        assertThrows(ReaderProvisioningRejected::class.java) {
            provisioning.importIssuedChain(listOf(validLeaf.encoded, rpRoot.encoded))
        }

        // 4. Provision with valid policy, then verify signing fails closed when CRL revokes or RP becomes inactive
        val sharedCheckpoints = InMemoryReaderAccessCrlCheckpointStore()
        currentPolicy = TestX509.readerAccessPolicy(validLeaf, cleanCrl, now, crlCheckpointStore = sharedCheckpoints)
        provisioning.importIssuedChain(listOf(validLeaf.encoded, rpRoot.encoded))
        val signer = requireNotNull(provisioning.signer())
        val transcript = CborEncoding.array(CborEncoding.nullValue(), CborEncoding.nullValue(), CborEncoding.nullValue())
        assertTrue(signer.signedAgeDeviceRequest(transcript).isNotEmpty())

        // Revocation at signing time fails closed
        currentPolicy = TestX509.readerAccessPolicy(validLeaf, revokedCrl, now, crlCheckpointStore = sharedCheckpoints)
        assertThrows(ReaderRefused::class.java) { signer.signedAgeDeviceRequest(transcript) }

        // Inactive RP registration at signing time fails closed
        val newerCleanCrl = TestX509.crl(rpRoot, rpKey.private, now.minusSeconds(30), now.plusSeconds(3_600), crlNumber = 3)
        currentPolicy = TestX509.readerAccessPolicy(
            validLeaf, newerCleanCrl, now, registrationStatus = "SUSPENDED", crlCheckpointStore = sharedCheckpoints,
        )
        assertThrows(ReaderRefused::class.java) { signer.signedAgeDeviceRequest(transcript) }
    }

    @Test
    fun finding5_6_21_trustedTimePreventsMonotonicRollbackInvalidatesOnSignerChangeRequiresExplicitDatesAndRejectsHighS() {
        val signerA = TestX509.p256()
        val signerB = TestX509.p256()
        val t0 = Instant.parse("2026-04-01T00:00:00Z")
        val teardown = t0.plusSeconds(86_400 * 5L)

        fun sha256Hex(s: String) = MessageDigest.getInstance("SHA-256")
            .digest(s.toByteArray(Charsets.US_ASCII))
            .joinToString("") { "%02x".format(it) }

        fun signJws(pair: KeyPair, type: String, payload: String, forceHighS: Boolean = false): String {
            val kid = VerifierTrustedTime.keyVersion(pair.public as ECPublicKey)
            val header = """{"alg":"ES256","kid":"$kid","typ":"application/vnd.bg-open-wallet.trusted-time-$type.v1+jws"}"""
            val input = "${b64Url.encodeToString(header.toByteArray())}.${b64Url.encodeToString(payload.toByteArray())}"
            val rawSig = Signature.getInstance("SHA256withECDSA").run {
                initSign(pair.private)
                update(input.toByteArray(Charsets.US_ASCII))
                TestX509.derToP1363(sign(), normalizeLowS = true)
            }
            val sig = if (forceHighS) TestX509.toHighS(rawSig) else rawSig
            return "$input.${b64Url.encodeToString(sig)}"
        }

        fun anchor(pair: KeyPair, seq: Long, prev: String, issuedAt: Instant, forceHighS: Boolean = false): String =
            signJws(
                pair,
                "anchor",
                """{"expires_at":"${issuedAt.plusSeconds(86_400)}","issued_at":"$issuedAt","previous_digest":"$prev","profile_id":"onboarding-synthetic-v1","run_id":"$runId","sequence":$seq}""",
                forceHighS = forceHighS,
            )

        fun proof(pair: KeyPair, seq: Long, digest: String, request: ByteArray, serverTime: Instant, forceHighS: Boolean = false): String {
            val challenge = Regex(""""client_challenge":"([^"]+)"""").find(request.toString(Charsets.UTF_8))!!.groupValues[1]
            return signJws(
                pair,
                "refresh-proof",
                """{"anchor_digest":"$digest","anchor_sequence":$seq,"client_challenge":"$challenge","expires_at":"${serverTime.plusSeconds(60)}","profile_id":"onboarding-synthetic-v1","run_id":"$runId","server_time":"$serverTime"}""",
                forceHighS = forceHighS,
            )
        }

        // Finding #6b: fromRelease rejects bare SPKI lacking explicit signing_not_before / signing_not_after
        val bareSpkiJson = """{"run_id":"$runId","signer_spki":"${b64Std.encodeToString(signerA.public.encoded)}","genesis_sha256":"${"a".repeat(64)}"}"""
        assertThrows(IllegalArgumentException::class.java) {
            VerifierTrustedTime.fromRelease(bareSpkiJson) { 1_000L }
        }

        val a0 = anchor(signerA, 0, "0".repeat(64), t0)
        val d0 = sha256Hex(a0)
        val a1 = anchor(signerA, 1, d0, t0.plusSeconds(300))
        val d1 = sha256Hex(a1)

        var tick = 10_000L
        val initialSigners = listOf(
            TrustedTimeSigner(
                publicKey = signerA.public as ECPublicKey,
                state = TrustedTimeSigner.STATE_CURRENT,
                signingNotBefore = t0.minusSeconds(60),
                signingNotAfter = teardown,
            ),
            TrustedTimeSigner(
                publicKey = signerB.public as ECPublicKey,
                state = TrustedTimeSigner.STATE_NEXT,
                signingNotBefore = t0,
                signingNotAfter = teardown,
            ),
        )
        val tt = VerifierTrustedTime(runId, initialSigners, d0, { tick }, plannedTeardown = teardown)

        // Finding #21: high-S ECDSA signature on anchor and refresh proof MUST be rejected
        val highSAnchor = anchor(signerA, 0, "0".repeat(64), t0, forceHighS = true)
        assertThrows(IllegalArgumentException::class.java) { tt.captureChain(listOf(highSAnchor)) }

        tt.captureChain(listOf(a0))
        val reqHighS = tt.begin()
        val highSProof = proof(signerA, 0, d0, reqHighS, t0.plusSeconds(10), forceHighS = true)
        assertThrows(IllegalArgumentException::class.java) { tt.accept(highSProof) }
        assertNull(tt.now())

        // Valid seed at t0 + 10s, tick = 10_000
        tt.captureChain(listOf(a0))
        val req0 = tt.begin()
        tt.accept(proof(signerA, 0, d0, req0, t0.plusSeconds(10)))
        assertEquals(t0.plusSeconds(10), tt.now())

        // Finding #5: advance monotonic clock by 600s -> trustedNow() is t0 + 610s.
        // A refresh proof with server_time = t0 + 350s (newer than old seed t0+10s, but OLDER than current monotonic now t0+610s) MUST fail!
        tick += 600_000L
        assertEquals(t0.plusSeconds(610), tt.now())
        tt.captureChain(listOf(a1))
        val reqRollback = tt.begin()
        assertThrows(IllegalArgumentException::class.java) {
            tt.accept(proof(signerA, 1, d1, reqRollback, t0.plusSeconds(350)))
        }
        // Monotonic time stays intact at t0 + 610s after rejected rollback refresh
        assertEquals(t0.plusSeconds(610), tt.now())

        // Finding #6a: pending request / captured chain invalidated when updateSigners revokes signerA
        tt.captureChain(listOf(a1))
        val reqBeforeRevoke = tt.begin()
        assertTrue(tt.hasPendingRequest())
        tt.updateSigners(
            listOf(
                TrustedTimeSigner(
                    publicKey = signerA.public as ECPublicKey,
                    state = TrustedTimeSigner.STATE_REVOKED,
                    signingNotBefore = t0.minusSeconds(60),
                    signingNotAfter = teardown,
                ),
                TrustedTimeSigner(
                    publicKey = signerB.public as ECPublicKey,
                    state = TrustedTimeSigner.STATE_CURRENT,
                    signingNotBefore = t0,
                    signingNotAfter = teardown,
                ),
            ),
        )
        // Both pending request AND accepted binding signed by revoked signerA MUST be invalidated fail-closed!
        assertFalse(tt.hasPendingRequest())
        assertNull(tt.now())
        assertThrows(IllegalStateException::class.java) {
            tt.accept(proof(signerB, 1, d1, reqBeforeRevoke, t0.plusSeconds(620)))
        }
    }

    @Test
    fun finding7_deviceAuthSignatureEnforcesCoseCritAndUnprotectedHeaders() {
        val pki = MdocTestPki.create(now, name = "DeviceAuth Crit IACA")
        val deviceKey = TestX509.p256()
        val transcript = CborEncoding.array(CborEncoding.nullValue(), CborEncoding.nullValue(), CborEncoding.nullValue())
        val docType = DisclosureMinimizer.AGE_DOCUMENT_TYPE

        fun buildWithDeviceHeaders(
            deviceProtectedEntries: List<Pair<ByteArray, ByteArray>>,
            deviceUnprotectedEntries: List<Pair<ByteArray, ByteArray>>,
        ): ByteArray {
            val item = MdocTestIssuer.tag24(
                CborEncoding.bytes(
                    CborEncoding.map(
                        CborEncoding.text("digestID") to CborEncoding.integer(0),
                        CborEncoding.text("random") to CborEncoding.bytes(ByteArray(32) { 5 }),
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
            val issuerProtected = CborEncoding.map(CborEncoding.integer(1) to CborEncoding.integer(-7))
            val issuerSigStructure = CborEncoding.array(
                CborEncoding.text("Signature1"),
                CborEncoding.bytes(issuerProtected),
                CborEncoding.bytes(ByteArray(0)),
                CborEncoding.bytes(payload),
            )
            val issuerSig = TestX509.derToP1363(
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(pki.dsKey.private)
                    update(issuerSigStructure)
                    sign()
                },
            )
            val issuerAuth = CborEncoding.array(
                CborEncoding.bytes(issuerProtected),
                CborEncoding.map(CborEncoding.integer(33) to CborEncoding.bytes(pki.ds.encoded)),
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
            val deviceProtected = CborEncoding.map(*deviceProtectedEntries.toTypedArray())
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
                        CborEncoding.map(*deviceUnprotectedEntries.toTypedArray()),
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

        // Unknown crit in deviceSignature protected header MUST be rejected
        val unknownCrit = buildWithDeviceHeaders(
            deviceProtectedEntries = listOf(
                CborEncoding.integer(1) to CborEncoding.integer(-7),
                CborEncoding.integer(2) to CborEncoding.array(CborEncoding.integer(77)),
                CborEncoding.integer(77) to CborEncoding.text("unknown"),
            ),
            deviceUnprotectedEntries = emptyList(),
        )
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(unknownCrit, transcript, listOf(pki.iaca), now, requireStatusCheck = false)
        }

        // Empty crit array in deviceSignature protected header MUST be rejected
        val emptyCrit = buildWithDeviceHeaders(
            deviceProtectedEntries = listOf(
                CborEncoding.integer(1) to CborEncoding.integer(-7),
                CborEncoding.integer(2) to CborEncoding.array(),
            ),
            deviceUnprotectedEntries = emptyList(),
        )
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(emptyCrit, transcript, listOf(pki.iaca), now, requireStatusCheck = false)
        }

        // crit in unprotected header MUST be rejected
        val unprotectedCrit = buildWithDeviceHeaders(
            deviceProtectedEntries = listOf(CborEncoding.integer(1) to CborEncoding.integer(-7)),
            deviceUnprotectedEntries = listOf(CborEncoding.integer(2) to CborEncoding.array(CborEncoding.integer(1))),
        )
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013DeviceResponseVerifier.verifyAgeResponse(unprotectedCrit, transcript, listOf(pki.iaca), now, requireStatusCheck = false)
        }
    }

    @Test
    fun finding17_canonicalTrustProjectionSignerJwsChainVerifiesContiguousSequenceAndRotation() {
        val docPki = MdocTestPki.create(now, name = "Doc IACA")
        val statusPki = MdocTestPki.create(now, dsEku = false, name = "Status IACA")
        val projKey0 = TestX509.p256()
        val projKey1 = TestX509.p256()
        val timeKey0 = TestX509.p256()
        val bootstrapDigest = "b".repeat(64)

        fun sha256Hex(bytes: ByteArray) =
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

        fun p256JwkJson(pub: PublicKey): String {
            val ec = pub as ECPublicKey
            fun coord(value: java.math.BigInteger): String {
                val raw = value.toByteArray()
                val fixed = ByteArray(32)
                val srcPos = maxOf(0, raw.size - 32)
                val len = minOf(32, raw.size)
                System.arraycopy(raw, srcPos, fixed, 32 - len, len)
                return b64Url.encodeToString(fixed)
            }
            return """{"crv":"P-256","kty":"EC","x":"${coord(ec.w.affineX)}","y":"${coord(ec.w.affineY)}"}"""
        }

        fun keyHistoryRow(
            logicalId: String,
            pub: PublicKey,
            certDer: ByteArray?,
            state: String,
            activationSequence: Int,
            artifactIds: List<String>,
            purpose: String,
        ): String {
            val kid = PoaVerifierTrust.keyVersion(logicalId, pub.encoded)
            val spkiSha = sha256Hex(pub.encoded)
            val certSha = certDer?.let(::sha256Hex) ?: "NONE"
            val artifacts = artifactIds.sorted().joinToString(",") { "\"$it\"" }
            val validFrom = now.minusSeconds(3_600)
            val validUntil = now.plusSeconds(86_400 * 30L)
            return """{"activation_sequence":$activationSequence,"algorithm":"ES256","artifact_ids":[$artifacts],"certificate_der_sha256":"$certSha","key_version_id":"$kid","logical_key_id":"$logicalId","public_jwk":${p256JwkJson(pub)},"purpose":"$purpose","signing_not_after":"$validUntil","signing_not_before":"$validFrom","spki_sha256":"$spkiSha","state":"$state","valid_from":"$validFrom","valid_until":"$validUntil"}"""
        }

        fun buildCanonicalProjectionJws(
            signer: KeyPair,
            sequence: Long,
            previousDigest: String,
            issuedAt: Instant,
            keyHistoryExtra: List<String>,
        ): String {
            val docRow = keyHistoryRow(
                PoaVerifierTrust.DOCUMENT_SIGNER, docPki.ds.publicKey, docPki.ds.encoded,
                "CURRENT", 1, listOf("CREDENTIAL_PROOF_OF_AGE_MDOC_ISSUER_AUTH"), "VERIFY_PROOF_OF_AGE_MDOC_ISSUER_AUTH",
            )
            val statusRow = keyHistoryRow(
                PoaVerifierTrust.STATUS_SIGNER, statusPki.ds.publicKey, statusPki.ds.encoded,
                "CURRENT", 1, listOf("STATUS_PROOF_OF_AGE_TOKEN_STATUS_LIST_JWT"), "VERIFY_PROOF_OF_AGE_STATUS_LIST_JWT",
            )
            val timeRow = keyHistoryRow(
                PoaVerifierTrust.TRUSTED_TIME_SIGNER, timeKey0.public, null,
                "CURRENT", 1, listOf("CONTROL_TRUSTED_TIME_REFRESH_PROOF", "TRUSTED_TIME_SIGNED_ANCHOR"), "SIGN_TRUSTED_TIME",
            )
            val statusRootKid = PoaVerifierTrust.keyVersion("status-root-ca", statusPki.iaca.publicKey.encoded)
            val statusDomain = """{"leaf_records":[],"purposes":["VERIFY_PROOF_OF_AGE_STATUS_LIST_JWT"],"root_artifact_id":"ROOT_TOKEN_STATUS_LIST_CA_CERTIFICATE","root_der_sha256":"${sha256Hex(statusPki.iaca.encoded)}","root_key_version_id":"$statusRootKid","root_logical_key_id":"status-root-ca","root_spki_sha256":"${sha256Hex(statusPki.iaca.publicKey.encoded)}","status":"CURRENT","trust_domain_id":"TOKEN_STATUS_LISTS","valid_from":"${statusPki.iaca.notBefore.toInstant()}","valid_until":"${statusPki.iaca.notAfter.toInstant()}"}"""
            val historyJson = (listOf(docRow, statusRow, timeRow) + keyHistoryExtra).joinToString(",")
            val payloadObj = """{"bootstrap_digest":"$bootstrapDigest","final_teardown_publication":"NONE","key_history":[$historyJson],"profile_id":"onboarding-synthetic-v1","run_id":"$runId","schema_version":1,"trust_domains":[$statusDomain]}"""
            val payloadDigest = sha256Hex(payloadObj.toByteArray(Charsets.UTF_8))
            val envelope = """{"expires_at":"${issuedAt.plusSeconds(86_400)}","issued_at":"$issuedAt","payload":$payloadObj,"payload_digest":"$payloadDigest","previous_digest":"$previousDigest","profile_id":"onboarding-synthetic-v1","run_id":"$runId","sequence":$sequence}"""
            val kid = PoaVerifierTrust.keyVersion(PoaVerifierTrust.TRUST_PROJECTION_SIGNER, signer.public.encoded)
            val header = """{"alg":"ES256","kid":"$kid","typ":"${PoaVerifierTrust.TRUST_PROJECTION_TYP}"}"""
            val signingInput = "${b64Url.encodeToString(header.toByteArray())}.${b64Url.encodeToString(envelope.toByteArray())}"
            val sig = TestX509.derToP1363(
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(signer.private)
                    update(signingInput.toByteArray(Charsets.US_ASCII))
                    sign()
                },
                normalizeLowS = true,
            )
            return "$signingInput.${b64Url.encodeToString(sig)}"
        }

        val kid0 = PoaVerifierTrust.keyVersion(PoaVerifierTrust.TRUST_PROJECTION_SIGNER, projKey0.public.encoded)
        val row0Current = keyHistoryRow(
            PoaVerifierTrust.TRUST_PROJECTION_SIGNER, projKey0.public, null,
            "CURRENT", 1, listOf("PROJECTION_TRUST"), "SIGN_TRUST_PROJECTION",
        )
        val row1Next = keyHistoryRow(
            PoaVerifierTrust.TRUST_PROJECTION_SIGNER, projKey1.public, null,
            "NEXT", 2, listOf("PROJECTION_TRUST"), "SIGN_TRUST_PROJECTION",
        )
        val row0Retired = keyHistoryRow(
            PoaVerifierTrust.TRUST_PROJECTION_SIGNER, projKey0.public, null,
            "RETIRED_VALIDATION_ONLY", 1, listOf("PROJECTION_TRUST"), "SIGN_TRUST_PROJECTION",
        )
        val row1Current = keyHistoryRow(
            PoaVerifierTrust.TRUST_PROJECTION_SIGNER, projKey1.public, null,
            "CURRENT", 2, listOf("PROJECTION_TRUST"), "SIGN_TRUST_PROJECTION",
        )

        val jws0 = buildCanonicalProjectionJws(projKey0, 0, "0".repeat(64), now.minusSeconds(300), listOf(row0Current, row1Next))
        val d0 = sha256Hex(jws0.toByteArray(Charsets.US_ASCII))
        // Atomic cutover: projKey1 (was NEXT) signs sequence=1 and promotes itself to CURRENT
        val jws1 = buildCanonicalProjectionJws(projKey1, 1, d0, now.minusSeconds(120), listOf(row0Retired, row1Current))
        val d1 = sha256Hex(jws1.toByteArray(Charsets.US_ASCII))
        // Non-contiguous jump (sequence=3) or wrong previous_digest MUST be rejected
        val jwsGap = buildCanonicalProjectionJws(projKey1, 3, d1, now.minusSeconds(60), listOf(row0Retired, row1Current))
        val jwsFork = buildCanonicalProjectionJws(projKey1, 2, "f".repeat(64), now.minusSeconds(60), listOf(row0Retired, row1Current))

        val initialSigners = listOf(
            PoaVerifierTrust.TrustProjectionSigner(
                kid = kid0,
                publicKey = projKey0.public,
                state = "CURRENT",
                signingNotBefore = now.minusSeconds(3_600),
                signingNotAfter = now.plusSeconds(86_400 * 30L),
            ),
        )
        // Finding #6: wrong or missing genesis pin MUST be rejected!
        assertThrows(IllegalArgumentException::class.java) {
            PoaVerifierTrust.importTrustProjectionChain(
                chain = listOf(jws0),
                trustedSigners = initialSigners,
                knownStatusRoots = listOf(statusPki.iaca),
                now = now,
                expectedGenesisDigest = "e".repeat(64),
                expectedRunId = runId,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            PoaVerifierTrust.importTrustProjectionChain(
                chain = listOf(jws0),
                trustedSigners = initialSigners,
                knownStatusRoots = listOf(statusPki.iaca),
                now = now,
                expectedGenesisDigest = null,
                expectedRunId = runId,
            )
        }

        val verified = PoaVerifierTrust.importTrustProjectionChain(
            chain = listOf(jws0, jws1),
            trustedSigners = initialSigners,
            knownStatusRoots = listOf(statusPki.iaca),
            now = now,
            expectedGenesisDigest = d0,
            expectedRunId = runId,
        )
        assertEquals(1L, verified.head.sequence)
        assertEquals(d1, verified.head.digest)
        assertEquals(PoaVerifierTrust.CANONICAL_STATUS_ISSUER, verified.trust.statusIssuer)
        assertEquals(1, verified.trust.trustedTimeSigners.size)

        // Private legacy payload with status_roots/status_issuer/spki_der MUST be rejected!
        val legacyPayload = """{"key_history":[{"key_version_id":"$kid0","logical_key_id":"trust-projection-signer","signing_not_after":"${now.plusSeconds(86_400)}","signing_not_before":"${now.minusSeconds(600)}","spki_der":"${b64Std.encodeToString(projKey0.public.encoded)}","state":"CURRENT"}],"status_issuer":"$statusOrigin","status_roots":["${b64Std.encodeToString(statusPki.iaca.encoded)}"]}"""
        val legacyEnvelope = """{"expires_at":"${now.plusSeconds(86_400)}","issued_at":"$now","payload":$legacyPayload,"payload_digest":"${sha256Hex(legacyPayload.toByteArray())}","previous_digest":"${"0".repeat(64)}","profile_id":"onboarding-synthetic-v1","run_id":"$runId","sequence":0}"""
        val legacyHeader = """{"alg":"ES256","kid":"$kid0","typ":"${PoaVerifierTrust.TRUST_PROJECTION_TYP}"}"""
        val legacyInput = "${b64Url.encodeToString(legacyHeader.toByteArray())}.${b64Url.encodeToString(legacyEnvelope.toByteArray())}"
        val legacySig = TestX509.derToP1363(
            Signature.getInstance("SHA256withECDSA").run {
                initSign(projKey0.private)
                update(legacyInput.toByteArray(Charsets.US_ASCII))
                sign()
            },
            normalizeLowS = true,
        )
        val legacyJws = "$legacyInput.${b64Url.encodeToString(legacySig)}"
        assertThrows(IllegalArgumentException::class.java) {
            PoaVerifierTrust.importTrustProjectionChain(
                chain = listOf(legacyJws),
                trustedSigners = initialSigners,
                knownStatusRoots = listOf(statusPki.iaca),
                now = now,
                expectedGenesisDigest = sha256Hex(legacyJws.toByteArray(Charsets.US_ASCII)),
                expectedRunId = runId,
            )
        }

        assertThrows(IllegalArgumentException::class.java) {
            PoaVerifierTrust.importTrustProjectionChain(
                chain = listOf(jwsGap),
                trustedSigners = verified.trust.trustProjectionSigners,
                knownStatusRoots = listOf(statusPki.iaca),
                now = now,
                priorHead = verified.head,
                expectedRunId = runId,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            PoaVerifierTrust.importTrustProjectionChain(
                chain = listOf(jwsFork),
                trustedSigners = verified.trust.trustProjectionSigners,
                knownStatusRoots = listOf(statusPki.iaca),
                now = now,
                priorHead = verified.head,
                expectedRunId = runId,
            )
        }
    }

    @Test
    fun finding22_tokenStatusListRejectsNonCanonicalBase64UrlLst() {
        val statusPki = MdocTestPki.create(now, dsEku = false, name = "Status IACA")
        val docPki = MdocTestPki.create(now, name = "Doc IACA")
        val kid = PoaVerifierTrust.keyVersion(PoaVerifierTrust.STATUS_SIGNER, statusPki.ds.publicKey.encoded)
        val sha = { b: ByteArray -> MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) } }
        val trust = PoaVerifierTrust(
            runId = runId,
            statusIssuer = statusOrigin,
            statusRoots = listOf(statusPki.iaca),
            signingHistory = listOf(
                PoaVerifierTrust.Signer(
                    PoaVerifierTrust.STATUS_SIGNER, kid, sha(statusPki.ds.encoded), sha(statusPki.ds.publicKey.encoded),
                    "CURRENT", now.minusSeconds(3_600), now.plusSeconds(86_400 * 30L),
                ),
            ),
            documentSignerCrl = null,
        )
        val rawZlib = ByteArrayOutputStream().also { out ->
            val d = Deflater()
            d.setInput(ByteArray(2_048))
            d.finish()
            val buf = ByteArray(256)
            while (!d.finished()) out.write(buf, 0, d.deflate(buf))
            d.end()
        }.toByteArray()
        // Pick a byte length mod 3 != 0 so the last base64url char has unused trailing bits; flip a trailing bit!
        val canonicalLst = b64Url.encodeToString(rawZlib)
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        val mutatedLst = buildString {
            append(canonicalLst.dropLast(1))
            val lastIdx = alphabet.indexOf(canonicalLst.last())
            // Flip bit 0 (unused trailing bit when rawZlib.size % 3 == 1 or 2)
            val flipped = lastIdx xor 1
            append(alphabet[flipped])
        }
        // Only run the trailing-bit check if mutatedLst decodes to identical bytes (if rawZlib.size % 3 == 0, pad with non-canonical 'A' char)
        val nonCanonicalLst = if (rawZlib.size % 3 != 0) mutatedLst else canonicalLst + "AA"
        assertFalse(canonicalLst == nonCanonicalLst)

        val header = """{"alg":"ES256","kid":"$kid","typ":"statuslist+jwt","x5c":["${b64Std.encodeToString(statusPki.ds.encoded)}"]}"""
        val iat = now.minusSeconds(60)
        val exp = iat.plusSeconds(2_678_400)
        val payload = """{"exp":${exp.epochSecond},"iat":${iat.epochSecond},"iss":"$statusOrigin","profile_id":"onboarding-synthetic-v1","run_id":"$runId","status_list":{"bits":1,"lst":"$nonCanonicalLst"},"sub":"$statusUri","ttl":900}"""
        val input = "${b64Url.encodeToString(header.toByteArray())}.${b64Url.encodeToString(payload.toByteArray())}"
        val sig = TestX509.derToP1363(
            Signature.getInstance("SHA256withECDSA").run {
                initSign(statusPki.dsKey.private)
                update(input.toByteArray(Charsets.US_ASCII))
                sign()
            },
        )
        val token = "$input.${b64Url.encodeToString(sig)}".toByteArray(Charsets.US_ASCII)
        assertThrows(StatusListRejected::class.java) {
            TokenStatusListVerifier().verifyPoa(token, statusUri, now, trust)
        }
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
