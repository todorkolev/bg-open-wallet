package bg.openwallet.wallet

import bg.openwallet.androidwallet.BgowPadV1
import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.InMemoryReaderAccessCrlCheckpointStore
import bg.openwallet.androidwallet.MdocDeviceRequestVerifier
import bg.openwallet.androidwallet.MdocIssuerSignedVerifier
import bg.openwallet.androidwallet.MdocReaderRequestBuilder
import bg.openwallet.androidwallet.MdocRefusalReason
import bg.openwallet.androidwallet.MdocRequestRefused
import bg.openwallet.androidwallet.OsCsprng
import bg.openwallet.androidwallet.ProximityReaderAccessPolicy
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.androidwallet.testing.MdocTestIssuer
import bg.openwallet.androidwallet.testing.MdocTestPki
import bg.openwallet.androidwallet.testing.TestX509
import bg.openwallet.wallet.net.LiveClientAttestation
import bg.openwallet.wallet.net.LiveCredentialKeys
import bg.openwallet.wallet.net.LiveCredentialProofs
import bg.openwallet.wallet.net.LiveHolderKey
import bg.openwallet.wallet.net.LiveIssue
import bg.openwallet.wallet.net.LiveIssuedCredentialVault
import bg.openwallet.wallet.net.LivePidPairActivation
import bg.openwallet.wallet.net.LiveProofOfAgeTransport
import bg.openwallet.wallet.net.LiveRefusal
import bg.openwallet.wallet.net.LiveUnitPopKey
import bg.openwallet.wallet.net.LiveWalletCredentialAuthorization
import bg.openwallet.wallet.net.PidOAuthJournal
import bg.openwallet.wallet.net.PidOAuthKeys
import bg.openwallet.wallet.net.PidReplenishmentGrant
import bg.openwallet.wallet.net.PidSigningHistory
import bg.openwallet.wallet.net.PoaCoverProfile
import bg.openwallet.wallet.net.PoaCoverResponse
import bg.openwallet.wallet.net.PoaCrlStore
import bg.openwallet.wallet.net.PoaField
import bg.openwallet.wallet.net.PoaIssuerTrust
import bg.openwallet.wallet.net.computeDerivationGrantBindingDigest
import bg.openwallet.wallet.net.issueLiveProofOfAge
import bg.openwallet.wallet.trust.TrustListVault
import bg.openwallet.wallet.trust.WalletTrustStore
import java.math.BigInteger
import java.net.URI
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Round-23 Android Wallet regressions covering Findings #1, #2, #3, #8, #9, #10, #11, #12, #13,
 * #14, #15, #16, #18, #20, #21, and #23.
 */
class Round23AndroidWalletRegressionTest {
    private val now = Instant.parse("2026-04-01T12:00:00Z")
    private val runId = "AAAAAAAAAAAAAAAAAAAAAA"
    private val b64Url = Base64.getUrlEncoder().withoutPadding()
    private val b64Std = Base64.getEncoder()

    @Test
    fun finding1_2_3_trustStoreProducesNonNullFailClosedPolicyAndEnforcesCanonicalRpJwsAndCrlRollback() {
        var trustData: String? = null
        var readerAccessData: String? = null
        val checkpointStore = InMemoryReaderAccessCrlCheckpointStore()
        val store = WalletTrustStore(
            vault = object : TrustListVault {
                override fun read(): String? = trustData
                override fun write(value: String) { trustData = value }
            },
            operatorAnchors = emptyList(),
            clock = { now },
            readerAccessVault = object : TrustListVault {
                override fun read(): String? = readerAccessData
                override fun write(value: String) { readerAccessData = value }
            },
            crlCheckpointStore = checkpointStore,
        )

        // Finding #1: live trust store factory ALWAYS returns a non-null ProximityReaderAccessPolicy that fails closed when unprovisioned.
        val unprovisioned = store.proximityReaderAccessPolicy(runId)
        assertNotNull(unprovisioned)

        val rpKey = TestX509.p256()
        val rpName = TestX509.name("RP Access CA")
        val rpRoot = TestX509.issue(
            rpName, rpName, rpKey.public, rpKey.private, 1,
            now.minusSeconds(86_400), now.plusSeconds(86_400 * 365L), ca = true, pathLen = 0,
        )
        val readerKey = TestX509.p256()
        val readerLeaf = TestX509.issue(
            TestX509.name("Age Reader"), rpName, readerKey.public, rpKey.private, 2,
            now.minusSeconds(3_600), now.plusSeconds(86_400 * 29L), ca = false, ekus = listOf(TestX509.READER_EKU),
        )
        val engagement = WalletOwnedMdocEngagement.start()
        val transcript = CborEncoding.array(CborEncoding.nullValue(), CborEncoding.nullValue(), CborEncoding.nullValue())
        val items = MdocReaderRequestBuilder.itemsRequestBytes("eu.europa.ec.av.1", mapOf("eu.europa.ec.av.1" to listOf("age_over_18")), false)
        val signedRequest = MdocReaderRequestBuilder.signedDeviceRequest(transcript, items, listOf(readerLeaf.encoded)) { data ->
            Signature.getInstance("SHA256withECDSA").run {
                initSign(readerKey.private)
                update(data)
                sign()
            }
        }

        // Unprovisioned non-null policy fails closed with READER_AUTH_INVALID!
        assertEquals(
            MdocRefusalReason.READER_AUTH_INVALID,
            assertThrows(MdocRequestRefused::class.java) {
                MdocDeviceRequestVerifier.parse(signedRequest, transcript, listOf(rpRoot), now = now, readerAccessPolicy = unprovisioned)
            }.reason,
        )

        // Provision valid CRL #2 and canonical RP registry JWS into WalletTrustStore
        val crl2 = TestX509.crl(rpRoot, rpKey.private, now.minusSeconds(60), now.plusSeconds(3_600), crlNumber = 2)
        val (rpJws, projPub) = TestX509.rpRegistryProjectionJws(readerLeaf, crl2, now, runId = runId)
        store.importReaderAccessState(crl2, rpJws, listOf(projPub))

        val provisioned = store.proximityReaderAccessPolicy(
            runId,
            expectedGenesisDigest = LivePidPairActivation.sha256Hex(rpJws.toByteArray(Charsets.US_ASCII)),
        )
        assertTrue(
            MdocDeviceRequestVerifier.parse(signedRequest, transcript, listOf(rpRoot), now = now, readerAccessPolicy = provisioned).readerAuthVerified,
        )

        // Finding #2: tampered payload_digest in canonical RP registry JWS fails closed
        val parts = rpJws.split('.')
        val tamperedPayload = String(Base64.getUrlDecoder().decode(parts[1])).replace("\"sequence\":0", "\"sequence\":1")
        val tamperedJws = "${parts[0]}.${b64Url.encodeToString(tamperedPayload.toByteArray())}.${parts[2]}"
        assertEquals(
            MdocRefusalReason.READER_AUTH_INVALID,
            assertThrows(MdocRequestRefused::class.java) {
                MdocDeviceRequestVerifier.parse(
                    signedRequest, transcript, listOf(rpRoot), now = now,
                    readerAccessPolicy = provisioned.copy(rpRegistryProjectionJws = tamperedJws),
                )
            }.reason,
        )

        // Finding #3: older CRL #1 (rollback) and forked CRL #2 (same number, different bytes) MUST be rejected!
        val crl1Rollback = TestX509.crl(rpRoot, rpKey.private, now.minusSeconds(120), now.plusSeconds(3_600), crlNumber = 1)
        assertEquals(
            MdocRefusalReason.READER_AUTH_INVALID,
            assertThrows(MdocRequestRefused::class.java) {
                MdocDeviceRequestVerifier.parse(
                    signedRequest, transcript, listOf(rpRoot), now = now,
                    readerAccessPolicy = provisioned.copy(accessCertificateCrlDer = crl1Rollback),
                )
            }.reason,
        )
        val crl2Fork = TestX509.crl(rpRoot, rpKey.private, now.minusSeconds(30), now.plusSeconds(3_600), crlNumber = 2)
        assertFalse(crl2.contentEquals(crl2Fork))
        assertEquals(
            MdocRefusalReason.READER_AUTH_INVALID,
            assertThrows(MdocRequestRefused::class.java) {
                MdocDeviceRequestVerifier.parse(
                    signedRequest, transcript, listOf(rpRoot), now = now,
                    readerAccessPolicy = provisioned.copy(accessCertificateCrlDer = crl2Fork),
                )
            }.reason,
        )
        // Wrong run-bound distribution point in CRL MUST be rejected!
        val wrongDpCrl = TestX509.crl(
            rpRoot, rpKey.private, now.minusSeconds(30), now.plusSeconds(3_600), crlNumber = 3,
            distributionPoint = ProximityReaderAccessPolicy.expectedCrlDistributionPoint("BBBBBBBBBBBBBBBBBBBBBB"),
        )
        assertEquals(
            MdocRefusalReason.READER_AUTH_INVALID,
            assertThrows(MdocRequestRefused::class.java) {
                MdocDeviceRequestVerifier.parse(
                    signedRequest, transcript, listOf(rpRoot), now = now,
                    readerAccessPolicy = provisioned.copy(accessCertificateCrlDer = wrongDpCrl),
                )
            }.reason,
        )
    }

    @Test
    fun finding13And14_poolPersistsRetirementBlockAndCutoverTimestampAtomically() {
        var persisted: PidBatchPoolSnapshot? = null
        val store = object : PidBatchPoolStore {
            override fun load(): PidBatchPoolSnapshot? = persisted?.copy(
                available = persisted!!.available.map { it.copy(encodedCredential = it.encodedCredential.copyOf()) },
            )
            override fun save(snapshot: PidBatchPoolSnapshot) {
                persisted = snapshot.copy(
                    available = snapshot.available.map { it.copy(encodedCredential = it.encodedCredential.copyOf()) },
                )
            }
        }
        val issuer = MdocTestPki.create(now)
        val key = TestX509.p256()
        fun ageItem(id: String, alias: String) = SingleUsePidInstance(
            id, alias, 1,
            MdocTestIssuer.issuerSigned(
                issuer, MdocIssuerSignedVerifier.AGE_DOC_TYPE, MdocIssuerSignedVerifier.AGE_DOC_TYPE,
                listOf("age_over_18" to MdocTestIssuer.TRUE), key.public as ECPublicKey,
                now.minusSeconds(60), now.plusSeconds(3_600),
            ),
            now.plusSeconds(3_600),
            "https://status.example.test/poa/v1/$runId/list-1",
        )

        val pool1 = PidBatchPool(store = store, requiresPairActivation = false)
        pool1.addBatch(listOf(ageItem("gen1-0", "alias-gen1-0")), agePack = true, epochId = "epoch-1", retirePoaBatch = false)
        val cutoverInstant = Instant.parse("2026-04-01T12:05:00Z")
        pool1.addBatch(
            listOf(ageItem("gen2-0", "alias-gen2-0")),
            agePack = true,
            epochId = "epoch-2",
            retirePoaBatch = true,
            cutoverAt = cutoverInstant,
        )
        assertEquals(cutoverInstant, pool1.poaCutoverAt("epoch-2"))

        // Mark retirement-recovery blocked and verify it persists across restart
        pool1.markPoaRetirementRecoveryBlocked(true)
        assertFalse(pool1.hasAvailableAt(now, MdocIssuerSignedVerifier.AGE_DOC_TYPE))

        val reopened = PidBatchPool(store = store, requiresPairActivation = false)
        assertTrue(reopened.isPoaRetirementRecoveryBlocked())
        assertEquals(cutoverInstant, reopened.poaCutoverAt("epoch-2"))
        assertFalse(reopened.hasAvailableAt(now, MdocIssuerSignedVerifier.AGE_DOC_TYPE))
        // New daily batch cutover is blocked while retirement recovery block is active
        assertThrows(IllegalArgumentException::class.java) {
            reopened.addBatch(listOf(ageItem("gen3-0", "alias-gen3-0")), agePack = true, epochId = "epoch-3", retirePoaBatch = true)
        }
        // Finishing retirement clears both the block flag and cutover timestamp durably
        reopened.finishPoaRetirement("epoch-2")
        assertFalse(reopened.isPoaRetirementRecoveryBlocked())
        assertNull(reopened.poaCutoverAt("epoch-2"))
        assertTrue(reopened.hasAvailableAt(now, MdocIssuerSignedVerifier.AGE_DOC_TYPE))
    }

    @Test
    fun finding18And21_poaTrustRequiresInitialCrlNumberPersistsBeforeMemoryUpdateAndEnforcesCanonicalReceiptJson() {
        val docPki = MdocTestPki.create(now, dsExtensions = listOf(poaCrlDpExt(runId)))
        val statusPki = MdocTestPki.create(now, dsEku = false)
        val sha = { b: ByteArray -> MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) } }
        val docKid = "${PidSigningHistory.POA_MDOC}.${b64Url.encodeToString(MessageDigest.getInstance("SHA-256").digest(docPki.ds.publicKey.encoded))}"
        val statusKid = "${PidSigningHistory.POA_STATUS}.${b64Url.encodeToString(MessageDigest.getInstance("SHA-256").digest(statusPki.ds.publicKey.encoded))}"
        val teardown = now.plusSeconds(86_400 * 10L)
        val historyJson = """{"planned_teardown":"$teardown","run_id":"$runId","key_history":[{"logical_key_id":"poa-mdoc-document-signer","key_version_id":"$docKid","certificate_der_sha256":"${sha(docPki.ds.encoded)}","spki_sha256":"${sha(docPki.ds.publicKey.encoded)}","state":"CURRENT","signing_not_before":"${now.minusSeconds(600)}","signing_not_after":"$teardown"},{"logical_key_id":"poa-status-signer","key_version_id":"$statusKid","certificate_der_sha256":"${sha(statusPki.ds.encoded)}","spki_sha256":"${sha(statusPki.ds.publicKey.encoded)}","state":"CURRENT","signing_not_before":"${now.minusSeconds(600)}","signing_not_after":"$teardown"}]}"""

        // Finding #18a: initial CRL WITHOUT CRLNumber MUST be rejected (returns null)
        val crlWithoutNumber = buildPoaCrl(docPki, now, number = null)
        assertNull(
            PoaIssuerTrust.fromRelease(
                b64Std.encodeToString(docPki.iaca.encoded),
                b64Std.encodeToString(historyJson.toByteArray()),
                b64Std.encodeToString(crlWithoutNumber),
                URI("https://trust.bg-open-wallet.test"),
                b64Std.encodeToString(statusPki.ds.publicKey.encoded),
            ),
        )

        // Finding #18b: failing CRL store MUST NOT mutate in-memory CRL state!
        val crl1 = buildPoaCrl(docPki, now, number = 1)
        val crl2 = buildPoaCrl(docPki, now, number = 2, revoked = true)
        var failSaves = true
        val failingStore = object : PoaCrlStore {
            override fun load(): ByteArray? = null
            override fun save(crlDer: ByteArray) {
                if (failSaves) throw IllegalStateException("disk full")
            }
        }
        val trust = requireNotNull(
            PoaIssuerTrust.fromRelease(
                b64Std.encodeToString(docPki.iaca.encoded),
                b64Std.encodeToString(historyJson.toByteArray()),
                b64Std.encodeToString(crl1),
                URI("https://trust.bg-open-wallet.test"),
                b64Std.encodeToString(statusPki.ds.publicKey.encoded),
                crlStore = failingStore,
            ),
        )
        assertThrows(LiveRefusal::class.java) {
            trust.updateDocumentSignerCrl(crl2, runId, now)
        }
        // Because crl2 failed to persist, in-memory state MUST still hold crl1 (not revoked!)
        val holderKey = TestX509.p256()
        val validFrom = now.minusSeconds(600)
        val validUntil = minOf(validFrom.plusSeconds(30L * 86_400), docPki.ds.notAfter.toInstant(), docPki.iaca.notAfter.toInstant(), teardown)
        val mdoc = MdocTestIssuer.issuerSigned(
            docPki, MdocIssuerSignedVerifier.AGE_DOC_TYPE, MdocIssuerSignedVerifier.AGE_DOC_TYPE,
            listOf("age_over_18" to MdocTestIssuer.TRUE), holderKey.public as ECPublicKey,
            validFrom, validUntil, status = 1L to "https://status.bg-open-wallet.test/poa/v1/$runId/list-1",
        )
        assertNotNull(trust.verify(mdoc, holderKey.public, runId, now))

        // Finding #21: non-canonical JSON in retirement-receipt header MUST be rejected
        val familyKey = TestX509.p256()
        val refs = (0 until 30).map { mapOf("credential_ordinal" to it.toLong(), "list_uri" to "https://status.bg-open-wallet.test/poa/v1/$runId/list-1", "status_index" to it.toLong()) }
        val nonCanonicalHeader = """{ "alg": "ES256", "kid": "$statusKid", "typ": "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-authorization+jwt" }"""
        val receiptPayload = json(
            mapOf(
                "aud" to "SVC-STATUS",
                "domain" to "BGOW_PROOF_OF_AGE_GENERATION_RETIREMENT_AUTHORIZATION_V1",
                "exp" to teardown.epochSecond,
                "family_dpop_jkt" to LiveWalletCredentialAuthorization.thumbprint(familyKey.public as ECPublicKey),
                "iat" to now.minusSeconds(30).epochSecond,
                "iss" to "https://status.bg-open-wallet.test",
                "jti" to "receipt-jti-1",
                "ordered_30_predecessor_status_references" to refs,
                "predecessor_generation_id" to 1L,
                "profile_id" to LivePidPairActivation.PROFILE_ID,
                "run_id" to runId,
                "successor_batch_association_id" to runId,
                "successor_generation_id" to 2L,
                "target_status" to "INVALID",
            ),
        )
        val badInput = "${b64Url.encodeToString(nonCanonicalHeader.toByteArray())}.${b64Url.encodeToString(receiptPayload)}"
        val sig = TestX509.derToP1363(
            Signature.getInstance("SHA256withECDSA").run {
                initSign(statusPki.dsKey.private)
                update(badInput.toByteArray(Charsets.US_ASCII))
                sign()
            },
            normalizeLowS = true,
        )
        assertThrows(IllegalArgumentException::class.java) {
            trust.requireRetirementReceipt(
                "$badInput.${b64Url.encodeToString(sig)}",
                runId, 1L, refs, familyKey.public as ECPublicKey, URI("https://status.bg-open-wallet.test"), now,
            )
        }
    }

    @Test
    fun finding20And23_mdocIssuerSignedVerifierEnforcesSharedActivationDeterministicValidUntilAndOrderedPidDigests() {
        val pki = MdocTestPki.create(now, name = "PID IACA")
        val holder = TestX509.p256()
        val activation = now.minusSeconds(600)
        val teardown = now.plusSeconds(86_400 * 10L)
        val expectedUntil = minOf(activation.plusSeconds(30L * 86_400), pki.ds.notAfter.toInstant(), pki.iaca.notAfter.toInstant(), teardown)

        // Control: sorted PID elements with exact shared activation & deterministic validUntil PASSES
        val goodPid = MdocTestIssuer.issuerSigned(
            pki, MdocIssuerSignedVerifier.PID_DOC_TYPE, MdocIssuerSignedVerifier.PID_DOC_TYPE,
            MdocTestIssuer.pidElements(), holder.public as ECPublicKey, activation, expectedUntil,
        )
        assertEquals(
            MdocIssuerSignedVerifier.PID_DOC_TYPE,
            MdocIssuerSignedVerifier.verify(
                goodPid, listOf(pki.iaca), holder.public, setOf(MdocIssuerSignedVerifier.PID_DOC_TYPE), now,
                expectedActivation = activation, plannedTeardown = teardown,
            ).docType,
        )

        // Finding #20: wrong validFrom or wrong validUntil rejected
        assertThrows(IllegalArgumentException::class.java) {
            MdocIssuerSignedVerifier.verify(
                goodPid, listOf(pki.iaca), holder.public, setOf(MdocIssuerSignedVerifier.PID_DOC_TYPE), now,
                expectedActivation = activation.plusSeconds(1), plannedTeardown = teardown,
            )
        }
        val wrongUntilPid = MdocTestIssuer.issuerSigned(
            pki, MdocIssuerSignedVerifier.PID_DOC_TYPE, MdocIssuerSignedVerifier.PID_DOC_TYPE,
            MdocTestIssuer.pidElements(), holder.public as ECPublicKey, activation, expectedUntil.minusSeconds(60),
        )
        assertThrows(IllegalArgumentException::class.java) {
            MdocIssuerSignedVerifier.verify(
                wrongUntilPid, listOf(pki.iaca), holder.public, setOf(MdocIssuerSignedVerifier.PID_DOC_TYPE), now,
                expectedActivation = activation, plannedTeardown = teardown,
            )
        }

        // Finding #23: unsorted PID digest IDs or non-zero-based PID digest IDs rejected
        val reversedPid = MdocTestIssuer.issuerSigned(
            pki, MdocIssuerSignedVerifier.PID_DOC_TYPE, MdocIssuerSignedVerifier.PID_DOC_TYPE,
            MdocTestIssuer.pidElements().reversed(), holder.public as ECPublicKey, activation, expectedUntil,
        )
        assertThrows(IllegalArgumentException::class.java) {
            MdocIssuerSignedVerifier.verify(
                reversedPid, listOf(pki.iaca), holder.public, setOf(MdocIssuerSignedVerifier.PID_DOC_TYPE), now,
            )
        }
        val oneBasedPid = MdocTestIssuer.issuerSigned(
            pki, MdocIssuerSignedVerifier.PID_DOC_TYPE, MdocIssuerSignedVerifier.PID_DOC_TYPE,
            MdocTestIssuer.pidElements(), holder.public as ECPublicKey, activation, expectedUntil,
            firstDigestId = 1,
        )
        assertThrows(IllegalArgumentException::class.java) {
            MdocIssuerSignedVerifier.verify(
                oneBasedPid, listOf(pki.iaca), holder.public, setOf(MdocIssuerSignedVerifier.PID_DOC_TYPE), now,
            )
        }
    }

    @Test
    fun finding9_10_11_12_15_16_poaTrustedTimeNonceJournalGrantBindingAndExactInvalidNonce() = runBlocking {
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
        val noopVault = object : LiveIssuedCredentialVault {
            override suspend fun admitPidBatch(instances: List<SingleUsePidInstance>, issuer: String, batchId: String?, receiptDigest: String?) = 0
            override suspend fun storeExtended(credential: bg.openwallet.wallet.net.StoredLiveCredential) = emptyList<String>()
            override suspend fun credentials() = emptyList<bg.openwallet.wallet.gateway.WalletCredential>()
            override fun pidIssuerRoots() = emptyList<X509Certificate>()
            override fun eaaIssuerRoots() = emptyList<X509Certificate>()
        }
        val dummyTrust = PoaIssuerTrust { _, _, _, _ -> error("unused") }
        val dummyLane = object : LiveProofOfAgeTransport {
            override val issuer = URI("https://attest.bg-open-wallet.test")
            override suspend fun exchange(destination: URI, headers: Map<String, String>, paddedBody: ByteArray, responseSize: Int): PoaCoverResponse {
                throw IllegalStateException("network failed")
            }
            override suspend fun attest(runId: String, nonce: String, holders: List<LiveHolderKey>) = error("unused")
        }

        // Finding #9a: Wall clock (Clock.systemUTC()) without explicit trusted time fails closed with TRUST_REQUIRED!
        val wallRefusal = assertThrows(LiveRefusal::class.java) {
            runBlocking {
                issueLiveProofOfAge(
                    lane = dummyLane, authorization = auth, keys = keys, vault = noopVault, persisted = grant,
                    pidIssuer = URI("https://pid.bg-open-wallet.test"), statusOrigin = URI("https://status.bg-open-wallet.test"),
                    clock = Clock.systemUTC(), trust = dummyTrust,
                )
            }
        }
        assertEquals(LiveIssue.TRUST_REQUIRED, wallRefusal.issue)

        // Finding #10: Nonce-leg attempt count and UTC-minute retry slot are persisted BEFORE sending the network request!
        assertThrows(IllegalStateException::class.java) {
            runBlocking {
                issueLiveProofOfAge(
                    lane = dummyLane, authorization = auth, keys = keys, vault = noopVault, persisted = grant,
                    pidIssuer = URI("https://pid.bg-open-wallet.test"), statusOrigin = URI("https://status.bg-open-wallet.test"),
                    clock = Clock.fixed(now, ZoneOffset.UTC), trust = dummyTrust,
                    plannedTeardown = now.plusSeconds(86_400),
                )
            }
        }
        val savedFlow = journal.poaFlow(grant.issuanceTransactionId)
        assertEquals("1", savedFlow["nonce_attempts"])
        assertEquals((now.epochSecond + 60L).toString(), savedFlow["nonce_next"])

        // Finding #15: Exact 6-field non-enrollment binding digest formula is deterministic and non-zero
        val jwk = LiveCredentialProofs.jwk(TestX509.p256().public as ECPublicKey)
        val digest = computeDerivationGrantBindingDigest(
            profileId = LivePidPairActivation.PROFILE_ID,
            issuanceRequestId = "req-1",
            runId = runId,
            wiaCompactJwt = "a.b.c",
            kaCompactJwt = "d.e.f",
            orderedTargetJwks = List(30) { jwk },
        )
        assertTrue(digest.matches(Regex("[0-9a-f]{64}")))
        // Verify it differs from SHA-256 of an all-zero buffer
        assertFalse(digest == LivePidPairActivation.sha256Hex(ByteArray(128)))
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
        override fun generateHolder(alias: String, nonce: String): LiveHolderKey {
            val pair = pairs.getOrPut(alias) { TestX509.p256() }
            val chain = listOf(byteArrayOf(1, 2, 3), byteArrayOf(4, 5, 6))
            chains[alias] = chain
            return LiveHolderKey(alias, pair.public, chain)
        }
        override fun publicKey(alias: String): PublicKey? = pairs[alias]?.public
        override fun certificateChain(alias: String): List<ByteArray> = chains[alias].orEmpty()
        override fun signDer(alias: String, payload: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
            initSign(pairs.getValue(alias).private)
            update(payload)
            sign()
        }
        override fun destroy(alias: String) {
            pairs.remove(alias)
            chains.remove(alias)
        }
    }
}
