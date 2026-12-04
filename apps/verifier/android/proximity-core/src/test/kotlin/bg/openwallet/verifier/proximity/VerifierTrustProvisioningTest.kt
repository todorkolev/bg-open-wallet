package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.testing.MdocTestPki
import bg.openwallet.androidwallet.testing.TestLote
import bg.openwallet.androidwallet.testing.TestX509
import java.io.ByteArrayOutputStream
import java.security.KeyPair
import java.security.PublicKey
import java.security.Signature
import java.time.Instant
import java.util.zip.Deflater
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class VerifierTrustProvisioningTest {
    private val now = Instant.now()

    @Test
    fun signedTrustListAdmitsOnlyGrantedIssuerCasFromThePinnedOperator() {
        val operator = TestLote.Operator(now)
        val iaca = MdocTestPki.create(now)
        val withdrawn = MdocTestPki.create(now, name = "Withdrawn IACA")
        val readerCa = MdocTestPki.create(now, name = "Reader CA")
        val entities = listOf(
            TestLote.Entity("iaca", TestLote.PID, listOf(iaca.iaca, iaca.ds)),
            TestLote.Entity("old", TestLote.EAA_PUB, listOf(withdrawn.iaca), status = TestLote.WITHDRAWN),
            TestLote.Entity("reader", TestLote.WRPAC, listOf(readerCa.iaca)),
        )
        val loader = VerifierTrustListLoader(listOf(operator.anchor), clock = { now })
        val jws = operator.sign(entities, now.minusSeconds(60), now.plusSeconds(86_400), sequence = 7)
        val loaded = loader.load(jws)
        // The DS end-entity certificate, the withdrawn CA and the non-issuer service type are excluded.
        assertEquals(listOf(iaca.iaca), loaded.roots)
        assertEquals(7L, loaded.sequenceNumber)
        assertEquals("BG", loaded.territory)

        assertThrows(TrustListRejected::class.java) { loader.load(jws, lastAcceptedSequence = 8) }
        assertThrows(TrustListRejected::class.java) {
            loader.load(operator.sign(entities, now.minusSeconds(7_200), now.minusSeconds(60), sequence = 9))
        }
        assertThrows(TrustListRejected::class.java) {
            loader.load(operator.sign(entities, now, now.plusSeconds(60), sequence = 9, typ = "JWT"))
        }
        assertThrows(TrustListRejected::class.java) {
            loader.load(operator.sign(entities, now, now.plusSeconds(60), sequence = 9, signingKey = TestX509.p256().private))
        }
        // A list from a different (unpinned) operator is refused, as is an unconfigured anchor set.
        assertThrows(TrustListRejected::class.java) {
            loader.load(TestLote.Operator(now).sign(entities, now, now.plusSeconds(60), sequence = 9))
        }
        assertThrows(TrustListRejected::class.java) { VerifierTrustListLoader(emptyList(), clock = { now }).load(jws) }
        val tampered = jws.split('.').let { (h, p, s) -> "$h.${p.dropLast(2)}AA.$s" }
        assertThrows(TrustListRejected::class.java) { loader.load(tampered) }
    }

    @Test
    fun tokenStatusListEvidenceFailsClosed() {
        val uri = "https://status.example.test/lists/1"
        val list = ByteArray(4).also { it[1] = (1 shl 3).toByte() } // index 11 (1-bit) is revoked
        val evidence = TokenStatusListEvidence(uri, 1, zlib(list), now.minusSeconds(60), now.plusSeconds(3_600))
        assertEquals(CredentialStatus.VALID, evidence.status(MsoStatusReference(5, uri), now))
        assertEquals(CredentialStatus.REVOKED, evidence.status(MsoStatusReference(11, uri), now))
        assertEquals(CredentialStatus.UNKNOWN, evidence.status(MsoStatusReference(5, "https://other.example.test/1"), now))
        assertEquals(CredentialStatus.UNKNOWN, evidence.status(MsoStatusReference(64, uri), now))
        assertEquals(CredentialStatus.UNKNOWN, evidence.status(MsoStatusReference(5, uri), now.plusSeconds(7_200)))
        val twoBit = TokenStatusListEvidence(uri, 2, zlib(byteArrayOf(0b0010_0000)), now.minusSeconds(60), now.plusSeconds(60))
        assertEquals(CredentialStatus.SUSPENDED, twoBit.status(MsoStatusReference(2, uri), now))
        assertEquals(CredentialStatus.VALID, twoBit.status(MsoStatusReference(1, uri), now))
        assertThrows(IllegalArgumentException::class.java) { TokenStatusListEvidence(uri, 3, zlib(list), now, now.plusSeconds(1)) }
        assertThrows(IllegalArgumentException::class.java) {
            TokenStatusListEvidence("ftp://status.example.test/1", 1, zlib(list), now, now.plusSeconds(1))
        }
        assertThrows(IllegalArgumentException::class.java) { TokenStatusListEvidence(uri, 1, byteArrayOf(1, 2, 3), now, now.plusSeconds(1)) }
    }

    @Test
    fun readerProvisioningIssuesCsrAndAdmitsOnlyTheMatchingReaderChain() {
        val keys = SoftwareProvisioningKeys()
        val store = MemoryTextStore()
        val rp = RpCa(now)
        var currentPolicy: bg.openwallet.androidwallet.ProximityReaderAccessPolicy? = null
        val provisioning = VerifierReaderProvisioning(
            keys = keys,
            store = store,
            approvedAccessRoots = { listOf(rp.root) },
            clock = { now },
            readerAccessPolicy = { currentPolicy },
        )
        assertNull(provisioning.signer())
        val csr = provisioning.certificationRequest("Age Check Reader", organization = "Test RP")
        val csrKey = TestX509.verifiedCsrPublicKey(csr)
        assertTrue(csrKey.encoded.contentEquals(requireNotNull(keys.open(VerifierReaderProvisioning.DEFAULT_ALIAS)).publicKey.encoded))
        assertTrue(provisioning.certificationRequestPem("Age Check Reader").startsWith("-----BEGIN CERTIFICATE REQUEST-----"))

        val leaf = rp.issue(csrKey)
        val validCrl = rp.crl(now)
        currentPolicy = TestX509.readerAccessPolicy(leaf, validCrl, now)

        fun reject(chain: List<ByteArray>) =
            assertThrows(ReaderProvisioningRejected::class.java) { provisioning.importIssuedChain(chain) }
        reject(listOf(rp.issue(TestX509.p256().public).encoded, rp.root.encoded)) // foreign key
        reject(listOf(rp.issue(csrKey, ekus = listOf("1.3.6.1.5.5.7.3.2")).encoded, rp.root.encoded)) // wrong EKU
        reject(listOf(rp.issue(csrKey, notAfter = now.minusSeconds(1)).encoded, rp.root.encoded)) // expired
        reject(listOf(rp.issue(csrKey).encoded)) // no issuing root
        reject(listOf(rp.issue(csrKey).encoded, RpCa(now).root.encoded)) // wrong issuer
        val unapprovedCa = RpCa(now)
        reject(listOf(unapprovedCa.issue(csrKey).encoded, unapprovedCa.root.encoded)) // arbitrary unapproved self-signed root
        assertNull(store.value)

        provisioning.importIssuedChainPem(
            VerifierReaderProvisioning.pem("CERTIFICATE", leaf.encoded) + VerifierReaderProvisioning.pem("CERTIFICATE", rp.root.encoded),
        )
        assertEquals(listOf(leaf, rp.root), provisioning.provisionedChain())
        assertNotNull(provisioning.signer())
        assertEquals(rp.root, provisioning.signer()?.trustedRoot)

        provisioning.reset()
        assertNull(provisioning.provisionedChain())
        assertNull(keys.open(VerifierReaderProvisioning.DEFAULT_ALIAS))
    }

    private fun zlib(data: ByteArray): ByteArray {
        val deflater = Deflater()
        deflater.setInput(data)
        deflater.finish()
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(1024)
        while (!deflater.finished()) out.write(buffer, 0, deflater.deflate(buffer))
        deflater.end()
        return out.toByteArray()
    }

    class RpCa(now: Instant) {
        private val key = TestX509.p256()
        private val start = now
        private val name = TestX509.name("Test RP Access CA")
        val root = TestX509.issue(name, name, key.public, key.private, 100, now.minusSeconds(86_400), now.plusSeconds(365L * 86_400), ca = true, pathLen = 0)
        private var serial = 200L

        fun issue(
            publicKey: PublicKey,
            ekus: List<String> = listOf(TestX509.READER_EKU),
            notAfter: Instant = start.plusSeconds(29L * 86_400),
        ) = TestX509.issue(
            TestX509.name("Age Check Reader", "Test RP"), name, publicKey, key.private, serial++,
            start.minusSeconds(3_600), notAfter, ca = false, ekus = ekus,
        )

        fun crl(at: Instant, crlNumber: Long = 1L, revokedSerials: List<java.math.BigInteger> = emptyList()) =
            TestX509.crl(root, key.private, at.minusSeconds(60), at.plusSeconds(3_600), crlNumber, revokedSerials)
    }

    class SoftwareProvisioningKeys : ReaderProvisioningKeyStore {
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

    class MemoryTextStore : ProvisioningTextStore {
        var value: String? = null
        override fun load(): String? = value
        override fun save(value: String) {
            this.value = value
        }
        override fun clear() {
            value = null
        }
    }
}
