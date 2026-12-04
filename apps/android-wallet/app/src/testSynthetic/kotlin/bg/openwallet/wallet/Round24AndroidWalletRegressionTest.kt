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

    @Test
    fun zone3Finding2And7_trustedTimeCanonicalBootstrapAndSchedulerRecoveryAfterRestart() = runBlocking {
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
        val anchor1 = signJws(
            "anchor",
            """{"expires_at":"${now.plusSeconds(86_400 + 900)}","issued_at":"${now.plusSeconds(900)}","previous_digest":"$genesisDigest","profile_id":"onboarding-synthetic-v1","run_id":"$runId","sequence":1}""",
        )
        val digest1 = shaHex(anchor1)
        val activeHead = AtomicInteger(0)
        val seenPaths = mutableListOf<String>()
        val seenRefreshContentType = java.util.concurrent.atomic.AtomicReference<String?>(null)
        val seenRefreshAccept = java.util.concurrent.atomic.AtomicReference<String?>(null)

        val server = com.sun.net.httpserver.HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { ex ->
            val path = ex.requestURI.path
            synchronized(seenPaths) { seenPaths += path }
            when (path) {
                "/trusted-time/$runId/current.jws" -> {
                    assertEquals(WalletTrustedTime.SIGNED_CHAIN_OBJECT_MEDIA_TYPE, ex.requestHeaders.getFirst("Accept"))
                    val body = (if (activeHead.get() == 0) anchor0 else anchor1).toByteArray(Charsets.US_ASCII)
                    ex.responseHeaders.add("Content-Type", WalletTrustedTime.SIGNED_CHAIN_OBJECT_MEDIA_TYPE)
                    ex.sendResponseHeaders(200, body.size.toLong())
                    ex.responseBody.use { it.write(body) }
                }
                "/trusted-time/$runId/chain-page/0/through/0.json" -> {
                    assertEquals(WalletTrustedTime.SIGNED_CHAIN_MEDIA_TYPE, ex.requestHeaders.getFirst("Accept"))
                    val page = """{"artifact_id":"TRUSTED_TIME_SIGNED_ANCHOR","first_sequence":0,"has_more":false,"last_sequence":0,"objects":["$anchor0"],"profile_id":"onboarding-synthetic-v1","run_id":"$runId","schema_version":1,"target_head_digest":"$genesisDigest","target_head_sequence":0}"""
                        .toByteArray(Charsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", WalletTrustedTime.SIGNED_CHAIN_MEDIA_TYPE)
                    ex.sendResponseHeaders(200, page.size.toLong())
                    ex.responseBody.use { it.write(page) }
                }
                "/trusted-time/$runId/successors-after/0/through/1.json" -> {
                    assertEquals(WalletTrustedTime.SIGNED_CHAIN_MEDIA_TYPE, ex.requestHeaders.getFirst("Accept"))
                    val page = """{"artifact_id":"TRUSTED_TIME_SIGNED_ANCHOR","first_sequence":1,"has_more":false,"last_sequence":1,"objects":["$anchor1"],"profile_id":"onboarding-synthetic-v1","run_id":"$runId","schema_version":1,"target_head_digest":"$digest1","target_head_sequence":1}"""
                        .toByteArray(Charsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", WalletTrustedTime.SIGNED_CHAIN_MEDIA_TYPE)
                    ex.sendResponseHeaders(200, page.size.toLong())
                    ex.responseBody.use { it.write(page) }
                }
                "/trusted-time/$runId/refresh" -> {
                    seenRefreshContentType.set(ex.requestHeaders.getFirst("Content-Type"))
                    seenRefreshAccept.set(ex.requestHeaders.getFirst("Accept"))
                    val reqText = ex.requestBody.readBytes().toString(Charsets.UTF_8)
                    val challenge = Regex(""""client_challenge":"([^"]+)"""").find(reqText)!!.groupValues[1]
                    val headSeq = activeHead.get()
                    val headDigest = if (headSeq == 0) genesisDigest else digest1
                    val serverUtc = if (headSeq == 0) now else now.plusSeconds(900)
                    val proof = signJws(
                        "refresh-proof",
                        """{"anchor_digest":"$headDigest","anchor_sequence":$headSeq,"client_challenge":"$challenge","expires_at":"${serverUtc.plusSeconds(60)}","profile_id":"onboarding-synthetic-v1","run_id":"$runId","server_time":"$serverUtc"}""",
                    ).toByteArray(Charsets.US_ASCII)
                    ex.responseHeaders.add("Content-Type", WalletTrustedTime.REFRESH_PROOF_MEDIA_TYPE)
                    ex.sendResponseHeaders(200, proof.size.toLong())
                    ex.responseBody.use { it.write(proof) }
                }
                else -> ex.sendResponseHeaders(404, -1)
            }
        }
        server.start()
        try {
            val tick = AtomicLong(10_000L)
            val client = WalletTrustedTime(
                runId = runId,
                signers = listOf(
                    WalletTrustedTimeSigner(
                        publicKey = signer.public as ECPublicKey,
                        state = WalletTrustedTimeSigner.STATE_CURRENT,
                        signingNotBefore = now.minusSeconds(600),
                        signingNotAfter = teardown,
                    ),
                ),
                genesisDigest = genesisDigest,
                monotonicMillis = tick::get,
                plannedTeardown = teardown,
            )
            val origin = URI("http://127.0.0.1:${server.address.port}")
            val plainTransport = object : LiveTransportPolicy {
                override val userAgent: String = "bgow-test"
                override fun admits(uri: URI, host: String): Boolean = true
                override fun socketFactory(settings: LiveSettings): SSLSocketFactory = SSLContext.getDefault().socketFactory
                override fun openConnection(url: URL): HttpURLConnection = url.openConnection() as HttpURLConnection
            }

            // Setup PoA scheduler with an UNSEEDED trusted-time clock and a due armed slot!
            val keys = MemoryCredentialKeys()
            val journal = PidOAuthJournal()
            val ordAlias = "bgow.wallet.credential.pid.ord.sched"
            val repAlias = "bgow.wallet.credential.pid.rep.sched"
            keys.generate(ordAlias)
            keys.generate(repAlias)
            val oauthKeys = PidOAuthKeys(ordAlias, repAlias, runId)
            journal.stage(oauthKeys)
            val grant = PidReplenishmentGrant(runId, "BBBBBBBBBBBBBBBBBBBBBB", "rt-sched", repAlias)
            journal.promote(oauthKeys, grant) {}
            val auth = LiveWalletCredentialAuthorization(
                keys = keys,
                extendedIssuerUri = null,
                redirectUri = URI("https://wallet.bg-open-wallet.test/oauth2/android/callback"),
                clock = Clock.fixed(now, ZoneOffset.UTC),
                pidOAuth = journal,
            )
            auth.savePoaFlow(
                grant,
                mapOf(
                    PoaField.DAILY_OFFSET_SECONDS to "0",
                    PoaField.INITIAL_ARMED_SLOT to now.epochSecond.toString(),
                ),
            )
            val poaInvoked = AtomicInteger(0)
            val trackingLane = object : LiveProofOfAgeTransport {
                override val issuer = URI("https://attest.bg-open-wallet.test")
                override suspend fun exchange(destination: URI, headers: Map<String, String>, paddedBody: ByteArray, responseSize: Int): PoaCoverResponse {
                    poaInvoked.incrementAndGet()
                    throw LiveRefusal(LiveIssue.UNREACHABLE)
                }
                override suspend fun attest(runId: String, nonce: String, holders: List<LiveHolderKey>) = error("unused")
            }
            val spyVault = object : LiveIssuedCredentialVault {
                override suspend fun admitPidBatch(instances: List<SingleUsePidInstance>, issuer: String, batchId: String?, receiptDigest: String?) = 0
                override suspend fun storeExtended(credential: bg.openwallet.wallet.net.StoredLiveCredential) = emptyList<String>()
                override suspend fun credentials() = emptyList<bg.openwallet.wallet.gateway.WalletCredential>()
                override fun pidIssuerRoots() = emptyList<X509Certificate>()
                override fun eaaIssuerRoots() = emptyList<X509Certificate>()
                override fun predecessorPairReference(): String = "BBBBBBBBBBBBBBBBBBBBBB"
            }
            val emptyCheckpoints = object : bg.openwallet.androidwallet.CatalogueCheckpointStore {
                override fun read(): bg.openwallet.androidwallet.CatalogueCheckpoint? = null
                override fun commit(
                    expected: bg.openwallet.androidwallet.CatalogueCheckpoint?,
                    checkpoint: bg.openwallet.androidwallet.CatalogueCheckpoint,
                ): Boolean = true
            }
            val gateway = LiveWalletHttpGateway(
                settings = LiveSettings(
                    runId = runId,
                    bases = LiveService.entries.associateWith {
                        "https://${it.name.lowercase(java.util.Locale.ROOT).replace('_', '-')}.bg-open-wallet.test"
                    },
                    plannedTeardown = teardown,
                ),
                transport = plainTransport,
                checkpoints = emptyCheckpoints,
                clock = Clock.systemUTC(),
                credentialAuthorization = auth,
                credentialKeys = keys,
                credentialVault = spyVault,
                proofOfAge = trackingLane,
                poaIssuerTrust = PoaIssuerTrust { _, _, _, _ -> error("unused") },
                trustedTimeClient = client,
                trustedTimeOrigin = origin,
            )

            // Before scheduler runs, clock is unseeded (null).
            assertNull(client.now())
            val job = gateway.startPoaReplenishmentScheduler(this, pollIntervalMillis = 50L)
            try {
                val deadline = System.nanoTime() + 5_000_000_000L
                while (poaInvoked.get() == 0 && System.nanoTime() < deadline) {
                    kotlinx.coroutines.delay(25L)
                }
            } finally {
                job.cancel()
            }
            // Scheduler proactively bootstrapped trusted time using canonical routes/headers AND fired due PoA slot!
            assertEquals(now, client.now())
            assertEquals(WalletTrustedTime.REFRESH_REQUEST_MEDIA_TYPE, seenRefreshContentType.get())
            assertEquals(WalletTrustedTime.REFRESH_PROOF_MEDIA_TYPE, seenRefreshAccept.get())
            assertTrue(seenPaths.contains("/trusted-time/$runId/current.jws"))
            assertTrue(seenPaths.contains("/trusted-time/$runId/chain-page/0/through/0.json"))
            assertTrue(poaInvoked.get() >= 1)

            // Successor refresh after heartbeat seq=1 uses /successors-after/0/through/1.json.
            activeHead.set(1)
            tick.addAndGet(900_000L)
            assertEquals(now.plusSeconds(900), gateway.refreshTrustedTime())
            assertTrue(seenPaths.contains("/trusted-time/$runId/successors-after/0/through/1.json"))
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun zone3Finding4_androidRefreshesRpRegistryProjectionAcross24HourExpiry() = runBlocking {
        val after25h = now.plusSeconds(25L * 3600)
        val rootKey = TestX509.p256()
        val rootName = TestX509.name("RP Access Root")
        val root = TestX509.issue(
            rootName, rootName, rootKey.public, rootKey.private, 1,
            now.minusSeconds(86_400), now.plusSeconds(86_400 * 365L), ca = true, pathLen = 0,
        )
        val leafKey = TestX509.p256()
        val leaf = TestX509.issue(
            TestX509.name("Age Reader", "Test RP"), rootName, leafKey.public, leafKey.private, 2,
            now.minusSeconds(3_600), now.plusSeconds(29L * 86_400), ca = false, ekus = listOf(TestX509.READER_EKU),
        )
        val projKey = TestX509.p256()
        val crl0 = TestX509.crl(root, rootKey.private, now.minusSeconds(60), now.plusSeconds(3_600), crlNumber = 1)
        val (proj0, _) = TestX509.rpRegistryProjectionJws(
            leaf = leaf, crlDer = crl0, now = now, sequence = 0L, projectionKey = projKey,
            runId = runId, issuedAt = now.minusSeconds(60), expiresAt = now.minusSeconds(60).plusSeconds(86_400),
        )
        val d0 = MessageDigest.getInstance("SHA-256").digest(proj0.toByteArray(Charsets.US_ASCII))
            .joinToString("") { "%02x".format(it) }
        val crl1 = TestX509.crl(root, rootKey.private, after25h.minusSeconds(60), after25h.plusSeconds(3_600), crlNumber = 2)
        val (proj1, _) = TestX509.rpRegistryProjectionJws(
            leaf = leaf, crlDer = crl1, now = after25h, sequence = 1L, previousDigest = d0, projectionKey = projKey,
            runId = runId, issuedAt = after25h.minusSeconds(60), expiresAt = after25h.minusSeconds(60).plusSeconds(86_400),
        )
        val d1 = MessageDigest.getInstance("SHA-256").digest(proj1.toByteArray(Charsets.US_ASCII))
            .joinToString("") { "%02x".format(it) }

        val server = com.sun.net.httpserver.HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { ex ->
            when (ex.requestURI.path) {
                "/rp-registry/$runId/current.jws" -> {
                    val body = proj1.toByteArray(Charsets.US_ASCII)
                    ex.responseHeaders.add("Content-Type", WalletTrustedTime.SIGNED_CHAIN_OBJECT_MEDIA_TYPE)
                    ex.sendResponseHeaders(200, body.size.toLong())
                    ex.responseBody.use { it.write(body) }
                }
                "/rp-registry/$runId/chain-page/0/through/1.json" -> {
                    val page = """{"artifact_id":"PROJECTION_RP_REGISTRY","first_sequence":0,"has_more":false,"last_sequence":1,"objects":["$proj0","$proj1"],"profile_id":"onboarding-synthetic-v1","run_id":"$runId","schema_version":1,"target_head_digest":"$d1","target_head_sequence":1}"""
                        .toByteArray(Charsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", WalletTrustedTime.SIGNED_CHAIN_MEDIA_TYPE)
                    ex.sendResponseHeaders(200, page.size.toLong())
                    ex.responseBody.use { it.write(page) }
                }
                else -> ex.sendResponseHeaders(404, -1)
            }
        }
        server.start()
        try {
            val memoryVault = object : bg.openwallet.wallet.trust.TrustListVault {
                var stored: String? = null
                override fun read(): String? = stored
                override fun write(value: String) { stored = value }
            }
            val trustStore = bg.openwallet.wallet.trust.WalletTrustStore(
                vault = object : bg.openwallet.wallet.trust.TrustListVault {
                    override fun read(): String? = null
                    override fun write(value: String) {}
                },
                operatorAnchors = emptyList(),
                clock = { after25h },
                readerAccessVault = memoryVault,
                bundledReaderAccessCrl = { crl0 },
                bundledRpRegistryProjection = { proj0 },
                bundledRpProjectionSigners = { listOf(projKey.public) },
            )
            // At +25h, bundled sequence-0 projection is expired -> ReaderAuth refuses.
            val stalePolicy = trustStore.proximityReaderAccessPolicy(expectedRunId = runId, expectedGenesisDigest = d0)
            assertThrows(IllegalArgumentException::class.java) {
                MdocDeviceRequestVerifier.verifyReaderAccessPolicy(
                    policy = stalePolicy, leaf = leaf, leafIssuer = root,
                    requestedAttributes = setOf(DisclosureMinimizer.AGE_ATTRIBUTE), now = after25h,
                )
            }

            // Refresh via live gateway + updated CRL -> ReaderAuth succeeds at +25h!
            val origin = URI("http://127.0.0.1:${server.address.port}")
            val plainTransport = object : LiveTransportPolicy {
                override val userAgent: String = "bgow-test"
                override fun admits(uri: URI, host: String): Boolean = true
                override fun socketFactory(settings: LiveSettings): SSLSocketFactory = SSLContext.getDefault().socketFactory
                override fun openConnection(url: URL): HttpURLConnection = url.openConnection() as HttpURLConnection
            }
            val emptyCheckpoints = object : bg.openwallet.androidwallet.CatalogueCheckpointStore {
                override fun read(): bg.openwallet.androidwallet.CatalogueCheckpoint? = null
                override fun commit(
                    expected: bg.openwallet.androidwallet.CatalogueCheckpoint?,
                    checkpoint: bg.openwallet.androidwallet.CatalogueCheckpoint,
                ): Boolean = true
            }
            val gateway = LiveWalletHttpGateway(
                settings = LiveSettings(runId = runId),
                transport = plainTransport,
                checkpoints = emptyCheckpoints,
                trustedTime = { after25h },
                trustedTimeOrigin = origin,
            )
            trustStore.importReaderAccessState(crl1, proj0, listOf(projKey.public))
            val refreshedJws = gateway.refreshRpRegistryProjection(
                trustStore = trustStore,
                expectedRunId = runId,
                expectedGenesisDigest = d0,
            )
            assertEquals(proj1, refreshedJws)
            val freshPolicy = trustStore.proximityReaderAccessPolicy(expectedRunId = runId, expectedGenesisDigest = d0)
            MdocDeviceRequestVerifier.verifyReaderAccessPolicy(
                policy = freshPolicy, leaf = leaf, leafIssuer = root,
                requestedAttributes = setOf(DisclosureMinimizer.AGE_ATTRIBUTE), now = after25h,
            )
            assertEquals(1L, trustStore.currentRpProjectionCheckpoint(runId)?.sequence)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun zone3Finding9_proximityConsentApprovalFailsClosedWhenTrustedTimeExpires() {
        val pki = TestReaderPki()
        val controller = bg.openwallet.wallet.proximity.ProximityRadioController(android.app.Application())
        val engagement = bg.openwallet.androidwallet.WalletOwnedMdocEngagement.start()
        val policy = pki.accessPolicy()
        var acceptedNow: Instant? = Instant.now()
        controller.startPresentation(
            engagement = engagement,
            hasBlePermissions = false,
            trustedReaderRoots = listOf(pki.root),
            readerAccessPolicy = policy,
            trustedTime = { acceptedNow },
        )
        val reader = TestReaderSession(engagement)
        val sent = mutableListOf<ByteArray>()
        controller.receiveIncomingSessionEstablishment(
            sessionEstablishmentCbor = reader.establishment(reader.signedRequest(pki)),
            trustedReaderRoots = listOf(pki.root),
            readerAccessPolicy = policy,
            trustedTime = { acceptedNow },
            sendOverTransport = { sent += it.copyOf(); true },
        )
        val pool = PidBatchPool(lowWaterMark = 0)
        pool.addBatch(listOf(SingleUsePidInstance("age-1", "k1", 1, TestReaderSession.issuerSigned())))
        assertEquals(1, pool.remainingCount)

        // Trusted time expires between request receipt and user consent approval.
        acceptedNow = null
        val approved = controller.approvePreparedPresentation { _, request, encrypt ->
            val approvedAt = acceptedNow ?: throw MdocRequestRefused(
                MdocRefusalReason.READER_TRUST_UNCONFIGURED,
                "Accepted trusted time is unavailable",
            )
            ProximityRequestGate.requireSatisfiable(request, pool, approvedAt)
            pool.withNextForPresentation(approvedAt, request.docType) { encrypt(ByteArray(0)) }
        }
        assertFalse(approved)
        assertEquals(MdocRefusalReason.READER_TRUST_UNCONFIGURED, controller.state.value.refusalReason)
        assertEquals(1, sent.size)
        org.junit.Assert.assertArrayEquals(bg.openwallet.androidwallet.EstablishedMdocSession.encodeSessionTermination(), sent.single())
        assertEquals(1, pool.remainingCount)
        controller.stopAll()
    }

    @Test
    fun zone3Finding10_dailyPoaWiaKaAbortsFailClosedWhenKeyGenerationConsumes31Seconds() = runBlocking {
        val teardown = now.plusSeconds(10L * 86_400)
        var trustedNow = now
        val destroyedCount = AtomicInteger(0)
        val generatedPoaKeys = AtomicInteger(0)
        val slowKeys = object : LiveCredentialKeys {
            private val pairs = HashMap<String, KeyPair>()
            override fun generate(alias: String): PublicKey = pairs.getOrPut(alias) { TestX509.p256() }.public
            override fun generateHolder(alias: String, challenge: String): LiveHolderKey {
                val pair = pairs.getOrPut(alias) { TestX509.p256() }
                if (generatedPoaKeys.incrementAndGet() == 30) {
                    // Simulate 31s spent generating 30 hardware keys on a 300s nonce -> 269s remaining (< 270s daily budget).
                    trustedNow = trustedNow.plusSeconds(31)
                }
                return LiveHolderKey(alias, pair.public, emptyList())
            }
            override fun publicKey(alias: String): PublicKey? = pairs[alias]?.public
            override fun signDer(alias: String, payload: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
                initSign(requireNotNull(pairs[alias]).private)
                update(payload)
                sign()
            }
            override fun destroy(alias: String) {
                if (pairs.remove(alias) != null) destroyedCount.incrementAndGet()
            }
        }
        val journal = PidOAuthJournal()
        val ordAlias = "bgow.wallet.credential.pid.ord.slow"
        val repAlias = "bgow.wallet.credential.pid.rep.slow"
        slowKeys.generate(ordAlias)
        slowKeys.generate(repAlias)
        val oauthKeys = PidOAuthKeys(ordAlias, repAlias, runId)
        journal.stage(oauthKeys)
        val grant = PidReplenishmentGrant(runId, "DDDDDDDDDDDDDDDDDDDDDD", "rt-slow-daily", repAlias)
        journal.promote(oauthKeys, grant) {}
        val auth = LiveWalletCredentialAuthorization(
            keys = slowKeys,
            extendedIssuerUri = null,
            redirectUri = URI("https://wallet.bg-open-wallet.test/oauth2/android/callback"),
            clock = Clock.fixed(now, ZoneOffset.UTC),
            pidOAuth = journal,
        )
        val todayStart = Math.floorDiv(now.epochSecond, 86_400L) * 86_400L
        val offset = now.epochSecond - todayStart
        auth.savePoaFlow(
            grant,
            mapOf(
                PoaField.ACTIVE_GENERATION to "1",
                PoaField.ACTIVE_REFERENCES to b64Std.encodeToString("[]".toByteArray()),
                PoaField.DAILY_OFFSET_SECONDS to offset.toString(),
                PoaField.LAST_DUE_EPOCH_DAY to (todayStart - 86_400L).toString(),
            ),
        )
        val attestCalls = AtomicInteger(0)
        val lane = object : LiveProofOfAgeTransport {
            override val issuer = URI("https://attest.bg-open-wallet.test")
            override suspend fun exchange(destination: URI, headers: Map<String, String>, paddedBody: ByteArray, responseSize: Int): PoaCoverResponse {
                val nonce = b64Url.encodeToString(ByteArray(32) { 5 })
                val inner = """{"c_nonce":"$nonce"}""".toByteArray(Charsets.UTF_8)
                val padded = bg.openwallet.androidwallet.BgowPadV1.encode(inner, 16_384, ByteArray(16_384 - 12 - inner.size))
                return PoaCoverResponse(200, "application/json", "bgow-pad-v1", padded, mapOf("cache-control" to "no-store"))
            }
            override suspend fun attest(runId: String, nonce: String, holders: List<LiveHolderKey>): Pair<LiveClientAttestation, String> {
                attestCalls.incrementAndGet()
                error("WIA/KA must never be transmitted when <270s remain on daily epoch")
            }
        }
        val vault = object : LiveIssuedCredentialVault {
            override suspend fun admitPidBatch(instances: List<SingleUsePidInstance>, issuer: String, batchId: String?, receiptDigest: String?) = 0
            override suspend fun storeExtended(credential: bg.openwallet.wallet.net.StoredLiveCredential) = emptyList<String>()
            override suspend fun credentials() = emptyList<bg.openwallet.wallet.gateway.WalletCredential>()
            override fun pidIssuerRoots() = emptyList<X509Certificate>()
            override fun eaaIssuerRoots() = emptyList<X509Certificate>()
        }
        val trust = PoaIssuerTrust { _, _, _, _ -> error("unused") }

        val refused = assertThrows(LiveRefusal::class.java) {
            runBlocking {
                issueLiveProofOfAge(
                    lane = lane,
                    authorization = auth,
                    keys = slowKeys,
                    vault = vault,
                    persisted = grant,
                    pidIssuer = URI("https://pid.bg-open-wallet.test"),
                    statusOrigin = URI("https://status.bg-open-wallet.test"),
                    clock = Clock.fixed(now, ZoneOffset.UTC),
                    trust = trust,
                    plannedTeardown = teardown,
                    trustedTime = { trustedNow },
                )
            }
        }
        assertEquals(LiveIssue.REQUEST_REFUSED, refused.issue)
        assertEquals(0, attestCalls.get())
        assertEquals(30, destroyedCount.get())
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
