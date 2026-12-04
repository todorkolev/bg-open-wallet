package bg.openwallet.wallet

import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.InMemoryReaderAccessCrlCheckpointStore
import bg.openwallet.androidwallet.InMemoryRpProjectionCheckpointStore
import bg.openwallet.androidwallet.MdocDeviceRequestVerifier
import bg.openwallet.androidwallet.MdocIssuerSignedVerifier
import bg.openwallet.androidwallet.MdocReaderRequestBuilder
import bg.openwallet.androidwallet.MdocRefusalReason
import bg.openwallet.androidwallet.MdocRequestRefused
import bg.openwallet.androidwallet.ProximityReaderAccessPolicy
import bg.openwallet.androidwallet.testing.MdocTestIssuer
import bg.openwallet.androidwallet.testing.MdocTestPki
import bg.openwallet.androidwallet.testing.TestX509
import bg.openwallet.wallet.gateway.FullIssue
import bg.openwallet.wallet.gateway.FullRefusal
import bg.openwallet.wallet.net.DeferredMembership
import bg.openwallet.wallet.net.LiveClientAttestation
import bg.openwallet.wallet.net.LiveCredentialKeys
import bg.openwallet.wallet.net.LiveCredentialProofs
import bg.openwallet.wallet.net.LiveDeferredMembership
import bg.openwallet.wallet.net.LiveHolderKey
import bg.openwallet.wallet.net.LiveIssue
import bg.openwallet.wallet.net.LiveIssuedCredentialVault
import bg.openwallet.wallet.net.LiveMembershipAuthorization
import bg.openwallet.wallet.net.LiveMembershipHeaders
import bg.openwallet.wallet.net.LiveMembershipProofs
import bg.openwallet.wallet.net.LivePidPairActivation
import bg.openwallet.wallet.net.LiveProofOfAgeTransport
import bg.openwallet.wallet.net.LiveRefusal
import bg.openwallet.wallet.net.LiveService
import bg.openwallet.wallet.net.LiveSettings
import bg.openwallet.wallet.net.LiveTransportPolicy
import bg.openwallet.wallet.net.LiveUnitPopKey
import bg.openwallet.wallet.net.LiveWalletCredentialAuthorization
import bg.openwallet.wallet.net.LiveWalletHttpGateway
import bg.openwallet.wallet.net.PidOAuthJournal
import bg.openwallet.wallet.net.PidOAuthKeys
import bg.openwallet.wallet.net.PidReplenishmentGrant
import bg.openwallet.wallet.net.PidSigningHistory
import bg.openwallet.wallet.net.PoaCoverResponse
import bg.openwallet.wallet.net.PoaField
import bg.openwallet.wallet.net.PoaIssuerTrust
import bg.openwallet.wallet.net.SyntheticTransport
import bg.openwallet.wallet.net.WalletTrustedTime
import bg.openwallet.wallet.net.WalletTrustedTimeSigner
import bg.openwallet.wallet.net.computeDerivationGrantBindingDigest
import bg.openwallet.wallet.net.computePoaTargetKeySetDigest
import bg.openwallet.wallet.net.enforcePoaRetirementBlockIfPending
import bg.openwallet.wallet.net.issueLiveProofOfAge
import bg.openwallet.wallet.net.nextPoaScheduledEpochSecond
import bg.openwallet.wallet.proximity.MdocDeviceRequestParser
import bg.openwallet.wallet.storage.EncryptedWalletStorage
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.URI
import java.net.URL
import java.security.KeyPair
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Round-24 Android wallet regressions covering Findings #1, #6, #10, #11, #12, #13, #14, #15, #16, #19, and #21.
 */
class Round24AndroidWalletRegressionTest {
    private val now = Instant.parse("2026-04-01T12:00:00Z")
    private val runId = "AAAAAAAAAAAAAAAAAAAAAA"
    private val b64Url = Base64.getUrlEncoder().withoutPadding()
    private val b64Std = Base64.getEncoder()

    @Test
    fun finding1_walletTrustedTimeProviderSeedsSignedUtcPlusMonotonicAndFailsClosedBeforeSeedOrOnReset() {
        val signer = TestX509.p256()
        val teardown = now.plusSeconds(86_400 * 5L)

        fun shaHex(text: String) = MessageDigest.getInstance("SHA-256")
            .digest(text.toByteArray(Charsets.US_ASCII))
            .joinToString("") { "%02x".format(it) }

        fun signJws(type: String, payload: String): String {
            val kid = WalletTrustedTime.keyVersion(signer.public as ECPublicKey)
            val header = """{"alg":"ES256","kid":"$kid","typ":"application/vnd.bg-open-wallet.trusted-time-$type.v1+jws"}"""
            val input = "${b64Url.encodeToString(header.toByteArray())}.${b64Url.encodeToString(payload.toByteArray())}"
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

        val anchor0 = signJws(
            "anchor",
            """{"expires_at":"${now.plusSeconds(86_400)}","issued_at":"$now","previous_digest":"${"0".repeat(64)}","profile_id":"onboarding-synthetic-v1","run_id":"$runId","sequence":0}""",
        )
        val genesisDigest = shaHex(anchor0)
        val tick = AtomicLong(50_000L)
        val pinsJson = """{"genesis_sha256":"$genesisDigest","planned_teardown":"$teardown","run_id":"$runId","signer_spki":"${b64Std.encodeToString(signer.public.encoded)}","signing_not_after":"$teardown","signing_not_before":"${now.minusSeconds(600)}"}"""
        val trustedTime = requireNotNull(WalletTrustedTime.fromRelease(b64Std.encodeToString(pinsJson.toByteArray()), tick::get))

        // Before online refresh: fail closed (null)
        assertNull(trustedTime.now())

        // Complete canonical challenge-bound refresh
        trustedTime.captureChain(listOf(anchor0))
        val reqBytes = trustedTime.begin()
        val challenge = Regex(""""client_challenge":"([^"]+)"""").find(reqBytes.toString(Charsets.UTF_8))!!.groupValues[1]
        tick.addAndGet(500L)
        val proof = signJws(
            "refresh-proof",
            """{"anchor_digest":"$genesisDigest","anchor_sequence":0,"client_challenge":"$challenge","expires_at":"${now.plusSeconds(70)}","profile_id":"onboarding-synthetic-v1","run_id":"$runId","server_time":"${now.plusSeconds(10)}"}""",
        )
        trustedTime.accept(proof)
        assertEquals(now.plusSeconds(10), trustedTime.now())

        // Advance OS monotonic clock by 45s -> trustedNow advances by exact 45s
        tick.addAndGet(45_000L)
        assertEquals(now.plusSeconds(55), trustedTime.now())

        // Monotonic clock reset -> fail closed (null)
        tick.set(1_000L)
        assertNull(trustedTime.now())
    }

    @Test
    fun finding6And11_readerAuthRequiresGenesisPinContiguousChainAndCrlSha256Match() {
        val rootKey = TestX509.p256()
        val rootName = TestX509.name("RP Access Root")
        val root = TestX509.issue(
            rootName, rootName, rootKey.public, rootKey.private, 1,
            now.minusSeconds(86_400), now.plusSeconds(86_400 * 365L), ca = true, pathLen = 0,
        )
        val leafKey = TestX509.p256()
        val leaf = TestX509.issue(
            TestX509.name("Age Reader", "Test RP"), rootName, leafKey.public, rootKey.private, 2,
            now.minusSeconds(3_600), now.plusSeconds(29L * 86_400), ca = false, ekus = listOf(TestX509.READER_EKU),
        )
        val crl1 = TestX509.crl(root, rootKey.private, now.minusSeconds(60), now.plusSeconds(3_600), crlNumber = 1)
        val crl2 = TestX509.crl(root, rootKey.private, now.minusSeconds(30), now.plusSeconds(3_600), crlNumber = 2)
        val projKey = TestX509.p256()

        // Finding #11: CRL DER digest mismatch vs signed RP record's crl_sha256 MUST be rejected!
        val policyForCrl1 = TestX509.readerAccessPolicy(leaf, crl1, now, projectionKey = projKey)
        val policyWithSwappedCrl = policyForCrl1.copy(accessCertificateCrlDer = crl2)
        assertThrows(IllegalArgumentException::class.java) {
            MdocDeviceRequestVerifier.verifyReaderAccessPolicy(
                policy = policyWithSwappedCrl, leaf = leaf, leafIssuer = root,
                requestedAttributes = setOf(DisclosureMinimizer.AGE_ATTRIBUTE), now = now,
            )
        }

        // Finding #6a: Missing or wrong genesis digest pin on first accepted head MUST be rejected!
        assertThrows(IllegalArgumentException::class.java) {
            MdocDeviceRequestVerifier.verifyReaderAccessPolicy(
                policy = policyForCrl1.copy(expectedGenesisDigest = null), leaf = leaf, leafIssuer = root,
                requestedAttributes = setOf(DisclosureMinimizer.AGE_ATTRIBUTE), now = now,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            MdocDeviceRequestVerifier.verifyReaderAccessPolicy(
                policy = policyForCrl1.copy(expectedGenesisDigest = "f".repeat(64)), leaf = leaf, leafIssuer = root,
                requestedAttributes = setOf(DisclosureMinimizer.AGE_ATTRIBUTE), now = now,
            )
        }

        // Finding #6b: First accepted head starting at sequence > 0 without contiguous chain from genesis MUST be rejected!
        val seq1Only = TestX509.readerAccessPolicy(
            leaf, crl1, now, sequence = 1L, previousDigest = "a".repeat(64),
            projectionKey = projKey, expectedGenesisDigest = "a".repeat(64),
        )
        assertThrows(IllegalArgumentException::class.java) {
            MdocDeviceRequestVerifier.verifyReaderAccessPolicy(
                policy = seq1Only, leaf = leaf, leafIssuer = root,
                requestedAttributes = setOf(DisclosureMinimizer.AGE_ATTRIBUTE), now = now,
            )
        }

        // Finding #6c: Valid contiguous chain [seq0, seq1] starting at pinned genesis PASSES!
        val seq0Jws = policyForCrl1.rpRegistryProjectionJws
        val seq0Digest = MessageDigest.getInstance("SHA-256").digest(seq0Jws.toByteArray(Charsets.US_ASCII))
            .joinToString("") { "%02x".format(it) }
        val (seq1Jws, _) = TestX509.rpRegistryProjectionJws(
            leaf = leaf, crlDer = crl1, now = now, sequence = 1L,
            previousDigest = seq0Digest, issuedAt = now.minusSeconds(120),
            expiresAt = now.minusSeconds(120).plusSeconds(86_400), projectionKey = projKey,
        )
        val checkpoints = InMemoryRpProjectionCheckpointStore()
        val chainedPolicy = policyForCrl1.copy(
            rpRegistryProjectionJws = seq1Jws,
            rpRegistryProjectionChain = listOf(seq0Jws, seq1Jws),
            expectedGenesisDigest = seq0Digest,
            projectionCheckpointStore = checkpoints,
            crlCheckpointStore = InMemoryReaderAccessCrlCheckpointStore(),
        )
        MdocDeviceRequestVerifier.verifyReaderAccessPolicy(
            policy = chainedPolicy, leaf = leaf, leafIssuer = root,
            requestedAttributes = setOf(DisclosureMinimizer.AGE_ATTRIBUTE), now = now,
        )
        assertEquals(1L, checkpoints.load(ProximityReaderAccessPolicy.DEFAULT_PROFILE_ID, TestX509.DEFAULT_TEST_RUN_ID)?.sequence)
    }

    @Test
    fun finding10_readerAuthFailsClosedWhenAcceptedTrustedTimeIsUnavailable() {
        val transcript = CborEncoding.array(CborEncoding.nullValue(), CborEncoding.nullValue(), CborEncoding.nullValue())
        val items = MdocReaderRequestBuilder.itemsRequestBytes(
            DisclosureMinimizer.AGE_DOCUMENT_TYPE,
            mapOf(DisclosureMinimizer.AGE_DOCUMENT_TYPE to listOf(DisclosureMinimizer.AGE_ATTRIBUTE)),
            false,
        )
        val leafKey = TestX509.p256()
        val leaf = TestX509.issue(
            TestX509.name("Reader"), TestX509.name("Reader"),
            leafKey.public, leafKey.private, 1, now.minusSeconds(60), now.plusSeconds(3_600),
            ca = false,
        )
        val req = MdocReaderRequestBuilder.signedDeviceRequest(transcript, items, listOf(leaf.encoded)) { data ->
            Signature.getInstance("SHA256withECDSA").run {
                initSign(leafKey.private)
                update(data)
                sign()
            }
        }
        val refused = assertThrows(MdocRequestRefused::class.java) {
            MdocDeviceRequestParser.parse(
                deviceRequestCbor = req,
                sessionTranscript = transcript,
                trustedReaderRoots = emptyList(),
                now = null,
                readerAccessPolicy = null,
            )
        }
        assertEquals(MdocRefusalReason.READER_TRUST_UNCONFIGURED, refused.reason)
    }

    @Test
    fun finding14And15And16And19_poaMissingTeardownDailyBudgetCrashRecoveryBlockAndCanonicalKeySetDigest() = runBlocking {
        // Finding #14a: PoaIssuerTrust.fromRelease refuses when plannedTeardown is absent!
        val docPki = MdocTestPki.create(now, dsExtensions = listOf(poaCrlDpExt(runId)))
        val statusPki = MdocTestPki.create(now, dsEku = false)
        val sha = { b: ByteArray -> MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) } }
        val docKid = "${PidSigningHistory.POA_MDOC}.${b64Url.encodeToString(MessageDigest.getInstance("SHA-256").digest(docPki.ds.publicKey.encoded))}"
        val noTeardownHistory = """{"run_id":"$runId","key_history":[{"logical_key_id":"poa-mdoc-document-signer","key_version_id":"$docKid","certificate_der_sha256":"${sha(docPki.ds.encoded)}","spki_sha256":"${sha(docPki.ds.publicKey.encoded)}","state":"CURRENT","signing_not_before":"${now.minusSeconds(600)}","signing_not_after":"${now.plusSeconds(86_400)}"}]}"""
        assertNull(
            PoaIssuerTrust.fromRelease(
                b64Std.encodeToString(docPki.iaca.encoded),
                b64Std.encodeToString(noTeardownHistory.toByteArray()),
                b64Std.encodeToString(buildPoaCrl(docPki, now, number = 1)),
                URI("https://trust.bg-open-wallet.test"),
                b64Std.encodeToString(statusPki.ds.publicKey.encoded),
                plannedTeardown = null,
            ),
        )

        // Setup OAuth journal + keys for PoA state machine checks
        val keys = MemoryCredentialKeys()
        val journal = PidOAuthJournal()
        val ordAlias = "bgow.wallet.credential.pid.ord"
        val repAlias = "bgow.wallet.credential.pid.rep"
        keys.generate(ordAlias)
        keys.generate(repAlias)
        val oauthKeys = PidOAuthKeys(ordAlias, repAlias, runId)
        journal.stage(oauthKeys)
        val grant = PidReplenishmentGrant(runId, "BBBBBBBBBBBBBBBBBBBBBB", "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", repAlias)
        journal.promote(oauthKeys, grant) {}
        val auth = LiveWalletCredentialAuthorization(
            keys = keys,
            extendedIssuerUri = null,
            redirectUri = URI("https://wallet.bg-open-wallet.test/oauth2/android/callback"),
            clock = Clock.fixed(now, ZoneOffset.UTC),
            pidOAuth = journal,
        )
        var retirementBlocked = false
        val spyVault = object : LiveIssuedCredentialVault {
            override suspend fun admitPidBatch(instances: List<SingleUsePidInstance>, issuer: String, batchId: String?, receiptDigest: String?) = 0
            override suspend fun storeExtended(credential: bg.openwallet.wallet.net.StoredLiveCredential) = emptyList<String>()
            override suspend fun credentials() = emptyList<bg.openwallet.wallet.gateway.WalletCredential>()
            override fun pidIssuerRoots() = emptyList<X509Certificate>()
            override fun eaaIssuerRoots() = emptyList<X509Certificate>()
            override suspend fun markPoaRetirementBlocked(blocked: Boolean) {
                retirementBlocked = blocked
            }
        }
        val dummyTrust = PoaIssuerTrust { _, _, _, _ -> error("unused") }
        val dummyLane = object : LiveProofOfAgeTransport {
            override val issuer = URI("https://attest.bg-open-wallet.test")
            override suspend fun exchange(destination: URI, headers: Map<String, String>, paddedBody: ByteArray, responseSize: Int): PoaCoverResponse {
                error("should not send")
            }
            override suspend fun attest(runId: String, nonce: String, holders: List<LiveHolderKey>) = error("unused")
        }

        // Finding #14b: issueLiveProofOfAge refuses fail-closed when plannedTeardown is null!
        val missingTeardownRefusal = assertThrows(LiveRefusal::class.java) {
            runBlocking {
                issueLiveProofOfAge(
                    lane = dummyLane, authorization = auth, keys = keys, vault = spyVault, persisted = grant,
                    pidIssuer = URI("https://pid.bg-open-wallet.test"), statusOrigin = URI("https://status.bg-open-wallet.test"),
                    clock = Clock.fixed(now, ZoneOffset.UTC), trust = dummyTrust, plannedTeardown = null,
                )
            }
        }
        assertEquals(LiveIssue.REQUEST_REFUSED, missingTeardownRefusal.issue)

        // Finding #15: Daily batch with only 60s remaining on nonce/grant (< 180s daily batch budget) MUST be rejected!
        val aliases = (0 until 30).map { index ->
            "bgow.wallet.credential.poa.attested.k$index".also { keys.generate(it) }
        }
        val unitKey = TestX509.p256()
        val dummyRefs = b64Std.encodeToString("[]".toByteArray())
        auth.savePoaFlow(
            grant,
            mapOf(
                PoaField.ACTIVE_GENERATION to "1",
                PoaField.ACTIVE_REFERENCES to dummyRefs,
                PoaField.DAILY_OFFSET_SECONDS to "0",
                PoaField.EPOCH to "epoch-daily-short",
                PoaField.NONCE to b64Url.encodeToString(ByteArray(32) { 1 }),
                PoaField.NONCE_EXP to now.plusSeconds(60).toString(),
                PoaField.ALIASES to aliases.joinToString(","),
                PoaField.KEYS_READY to "1",
                PoaField.WIA to "a.b.c",
                PoaField.CLIENT to "client-1",
                PoaField.WIA_EXP to now.plusSeconds(300).toString(),
                PoaField.UNIT to "unit-1",
                PoaField.UNIT_KEY to "unit-key-1",
                PoaField.UNIT_SPKI to b64Std.encodeToString(unitKey.public.encoded),
                PoaField.KA to "d.e.f",
                PoaField.KA_EXP to now.plusSeconds(300).toString(),
                PoaField.ACCESS to "acc.tok.val",
                PoaField.ACCESS_EXP to now.plusSeconds(300).toString(),
                PoaField.GRANT to "g.r.t",
                PoaField.GRANT_EXP to now.plusSeconds(60).toString(),
            ),
        )
        val dailyShortRefusal = assertThrows(LiveRefusal::class.java) {
            runBlocking {
                issueLiveProofOfAge(
                    lane = dummyLane, authorization = auth, keys = keys, vault = spyVault, persisted = grant,
                    pidIssuer = URI("https://pid.bg-open-wallet.test"), statusOrigin = URI("https://status.bg-open-wallet.test"),
                    clock = Clock.fixed(now, ZoneOffset.UTC), trust = dummyTrust,
                    plannedTeardown = now.plusSeconds(86_400),
                )
            }
        }
        assertEquals(LiveIssue.REQUEST_REFUSED, dailyShortRefusal.issue)

        // Finding #16: Startup reconciliation derives retirement-recovery block from unresolved retirement attempt in journal!
        retirementBlocked = false
        auth.savePoaFlow(
            grant,
            mapOf(
                PoaField.ACTIVE_GENERATION to "1",
                PoaField.ACTIVE_REFERENCES to dummyRefs,
                PoaField.DAILY_OFFSET_SECONDS to "0",
                "retirement_attempts" to "1",
                "retirement_next" to (now.epochSecond + 300).toString(),
            ),
        )
        enforcePoaRetirementBlockIfPending(auth, grant, spyVault)
        assertTrue(retirementBlocked)

        // Finding #13: nextPoaScheduledEpochSecond computes exact due slot from persisted schedule/recovery journal
        val nextRecovery = nextPoaScheduledEpochSecond(auth, grant, now, now.plusSeconds(86_400))
        assertEquals(now.epochSecond + 300L, nextRecovery)

        // Finding #19: ordered_target_key_set_sha256 matches PidIssuanceService.kt:830 / Poa.kt:210 byte-for-byte!
        val targetJwks = List(30) { LiveCredentialProofs.jwk(TestX509.p256().public as ECPublicKey) }
        val expectedRows = targetJwks.mapIndexed { ordinal, jwk ->
            val jkt = b64Url.encodeToString(
                MessageDigest.getInstance("SHA-256").digest(
                    json(mapOf("crv" to jwk["crv"]!!, "kty" to jwk["kty"]!!, "x" to jwk["x"]!!, "y" to jwk["y"]!!)),
                ),
            )
            mapOf("credential_ordinal" to ordinal.toLong(), "rfc7638_jkt" to jkt)
        }
        val expectedKeySetDigest = LivePidPairActivation.sha256Hex(
            json(mapOf("domain" to "BGOW_POA_TARGET_KEY_SET_V1", "keys" to expectedRows)),
        )
        assertEquals(expectedKeySetDigest, computePoaTargetKeySetDigest(targetJwks))
        val expectedBindingDigest = LivePidPairActivation.sha256Hex(
            json(
                mapOf(
                    "issuance_request_id" to "req-1",
                    "ka_sha256" to LivePidPairActivation.sha256Hex("d.e.f".toByteArray(Charsets.US_ASCII)),
                    "ordered_target_key_set_sha256" to expectedKeySetDigest,
                    "profile_id" to LivePidPairActivation.PROFILE_ID,
                    "run_id" to runId,
                    "wia_sha256" to LivePidPairActivation.sha256Hex("a.b.c".toByteArray(Charsets.US_ASCII)),
                ),
            ),
        )
        assertEquals(
            expectedBindingDigest,
            computeDerivationGrantBindingDigest(LivePidPairActivation.PROFILE_ID, "req-1", runId, "a.b.c", "d.e.f", targetJwks),
        )
    }

    @Test
    fun finding12_pidMdocDeterministicValidityEnforcesActivationAndCap() {
        val pki = MdocTestPki.create(now)
        val holder = TestX509.p256().public as ECPublicKey
        val activation = pki.ds.notBefore.toInstant()
        val teardown = activation.plusSeconds(10L * 86_400)
        val overCapMdoc = MdocTestIssuer.issuerSigned(
            pki,
            MdocIssuerSignedVerifier.PID_DOC_TYPE,
            MdocIssuerSignedVerifier.PID_DOC_TYPE,
            MdocTestIssuer.pidElements(),
            holder,
            validFrom = activation,
            validUntil = activation.plusSeconds(15L * 86_400),
        )
        assertThrows(IllegalArgumentException::class.java) {
            MdocIssuerSignedVerifier.verify(
                overCapMdoc,
                listOf(pki.iaca),
                holder,
                setOf(MdocIssuerSignedVerifier.PID_DOC_TYPE),
                now,
                expectedActivation = activation,
                plannedTeardown = teardown,
            )
        }
        val exactCapMdoc = MdocTestIssuer.issuerSigned(
            pki,
            MdocIssuerSignedVerifier.PID_DOC_TYPE,
            MdocIssuerSignedVerifier.PID_DOC_TYPE,
            MdocTestIssuer.pidElements(),
            holder,
            validFrom = activation,
            validUntil = teardown,
        )
        val verified = MdocIssuerSignedVerifier.verify(
            exactCapMdoc,
            listOf(pki.iaca),
            holder,
            setOf(MdocIssuerSignedVerifier.PID_DOC_TYPE),
            now,
            expectedActivation = activation,
            plannedTeardown = teardown,
        )
        assertEquals(activation, verified.validFrom)
        assertEquals(teardown, verified.validUntil)
    }

    private fun poaCrlDpExt(run: String): ByteArray {
        val point = "https://trust.bg-open-wallet.test/mdoc/eu.europa.ec.av.1/crl/$run.crl"
        val fullName = TestX509.tlv(0xa0, TestX509.tlv(0xa0, TestX509.tlv(0x86, point.toByteArray())))
        return TestX509.ext("2.5.29.31", false, TestX509.seq(TestX509.seq(fullName)))
    }

    private fun buildPoaCrl(issuer: MdocTestPki, at: Instant, number: Long?, revoked: Boolean = false): ByteArray {
        val point = "https://trust.bg-open-wallet.test/mdoc/eu.europa.ec.av.1/crl/$runId.crl"
        val fullName = TestX509.tlv(0xa0, TestX509.tlv(0xa0, TestX509.tlv(0x86, point.toByteArray())))
        val alg = TestX509.seq(TestX509.oid("1.2.840.10045.4.3.2"))
        val times = arrayOf(TestX509.utc(at.minusSeconds(120)), TestX509.utc(at.plusSeconds(600)))
        val revokedEntries = if (revoked) arrayOf(TestX509.seq(TestX509.seq(TestX509.int(issuer.ds.serialNumber), TestX509.utc(at.minusSeconds(60))))) else emptyArray()
        val exts = listOfNotNull(
            number?.let { TestX509.ext("2.5.29.20", false, TestX509.int(BigInteger.valueOf(it))) },
            TestX509.ext("2.5.29.28", true, TestX509.seq(fullName)),
        )
        val tbs = TestX509.seq(TestX509.int(BigInteger.ONE), alg, issuer.iaca.subjectX500Principal.encoded, *times, *revokedEntries, TestX509.tlv(0xa0, TestX509.seq(*exts.toTypedArray())))
        val sig = Signature.getInstance("SHA256withECDSA").run { initSign(issuer.iacaKey.private); update(tbs); sign() }
        return TestX509.seq(tbs, alg, TestX509.bits(sig))
    }

    private class MemoryCredentialKeys : LiveCredentialKeys {
        private val pairs = HashMap<String, KeyPair>()
        private val chains = HashMap<String, List<ByteArray>>()

        override fun generate(alias: String): PublicKey = pairs.getOrPut(alias) { TestX509.p256() }.public
        override fun generateHolder(alias: String, challenge: String): LiveHolderKey {
            val pair = pairs.getOrPut(alias) { TestX509.p256() }
            return LiveHolderKey(alias, pair.public, chains[alias].orEmpty())
        }
        override fun publicKey(alias: String): PublicKey? = pairs[alias]?.public
        override fun certificateChain(alias: String): List<ByteArray> = chains[alias].orEmpty()
        override fun signDer(alias: String, payload: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
            initSign(requireNotNull(pairs[alias]).private)
            update(payload)
            sign()
        }
        override fun destroy(alias: String) {
            pairs.remove(alias)
            chains.remove(alias)
        }
    }
}
