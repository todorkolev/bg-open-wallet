package bg.openwallet.synthetic.wallet

import bg.openwallet.androidwallet.CatalogueCheckpoint
import bg.openwallet.androidwallet.CatalogueCheckpointStore
import bg.openwallet.synthetic.wallet.net.LiveIssue
import bg.openwallet.synthetic.wallet.net.LiveRefusal
import bg.openwallet.synthetic.wallet.net.LiveSettings
import bg.openwallet.synthetic.wallet.net.LiveSyntheticHttpGateway
import bg.openwallet.synthetic.wallet.net.ProductionTransport
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class PhysicalWalletKeysTest {
    @Test
    fun prefersStrongBoxAndKeepsTheFullLeafFirstChain() {
        val backend = TestBackend(hasStrongBox = true)
        val evidence = manager(backend).create("unit", WalletKeyPurpose.UNIT_POP, "pop", challenge())
        assertEquals(listOf(true), backend.strongBoxAttempts)
        assertEquals(HardwareSecurityLevel.STRONGBOX, evidence.securityLevel)
        assertEquals("NONE", evidence.assuranceClaim.name)
        assertArrayEquals(certificate("2-1").publicKey.encoded, evidence.publicKeySpkiDer)
        assertArrayEquals(challenge(), evidence.attestationChallenge)
        assertEquals(listOf(certificate("2-1").encoded, certificate("root").encoded)
            .map(Base64.getEncoder()::encodeToString), evidence.certificateChainBase64)
        assertTrue(backend.aliases().single().startsWith("bgow.physical.unit."))
    }

    @Test
    fun fallsBackToTeeAndUsesPerOperationBiometricsOnlyForHolderProofs() {
        val backend = TestBackend(hasStrongBox = true).apply { strongBoxUnavailable = true }
        val seen = mutableListOf<Signature>()
        val keys = manager(backend) { seen += it }
        val holder = keys.create("unit", WalletKeyPurpose.CREDENTIAL_HOLDER, "holder", challenge())
        assertEquals(HardwareSecurityLevel.TRUSTED_ENVIRONMENT, holder.securityLevel)
        assertEquals(listOf(true, false), backend.strongBoxAttempts)
        assertTrue(backend.aliases().single().startsWith("bgow.physical.holder."))
        keys.create("unit", WalletKeyPurpose.UNIT_POP, "pop", challenge(2))
        val payload = byteArrayOf(4, 5)
        assertTrue(backend.verifies(payload, keys.sign("unit", WalletKeyPurpose.UNIT_POP, "pop", payload)))
        assertTrue(seen.isEmpty())
        repeat(2) {
            assertTrue(backend.verifies(payload, keys.sign("unit", WalletKeyPurpose.CREDENTIAL_HOLDER, "holder", payload)))
        }
        assertEquals(2, seen.size)
        assertNotSame(seen[0], seen[1])
    }

    @Test
    fun rejectsSoftwareAndMissingHardwareBiometricEnforcement() {
        val software = TestBackend(hasStrongBox = true).apply { hardware = false }
        assertThrows(IllegalStateException::class.java) {
            manager(software).create("unit", WalletKeyPurpose.UNIT_POP, "pop", challenge())
        }
        assertTrue(software.aliases().isEmpty())
        assertEquals(listOf(true), software.strongBoxAttempts)
        val weakAuth = TestBackend().apply { hardwareBiometric = false }
        assertThrows(IllegalStateException::class.java) {
            manager(weakAuth).create("unit", WalletKeyPurpose.CREDENTIAL_HOLDER, "holder", challenge())
        }
        assertTrue(weakAuth.aliases().isEmpty())
    }

    @Test
    fun refusesInvalidOrSpentChallengesAndPreservesExistingKeys() {
        val backend = TestBackend()
        val spent = mutableSetOf<String>()
        val keys = manager(backend, spent)
        val purpose = WalletKeyPurpose.UNIT_POP
        for (size in listOf(0, 15, 129)) {
            assertThrows(IllegalArgumentException::class.java) { keys.create("unit", purpose, "key", ByteArray(size)) }
        }
        assertTrue(backend.strongBoxAttempts.isEmpty())
        keys.create("unit", purpose, "key", challenge())
        assertThrows(IllegalArgumentException::class.java) { keys.create("unit", purpose, "key", challenge(2)) }
        assertThrows(IllegalArgumentException::class.java) {
            keys.create("unit", WalletKeyPurpose.CREDENTIAL_HOLDER, "other", challenge())
        }
        assertEquals(1, backend.aliases().size)
        keys.destroy("unit", purpose, "key")
        assertThrows(IllegalArgumentException::class.java) {
            manager(backend, spent).create("unit", purpose, "other", challenge())
        }
        // Rejection of the duplicate alias did not consume its distinct challenge.
        keys.create("unit", purpose, "key", challenge(2))
    }

    @Test
    fun refusesMissingMalformedMismatchedOrUnboundCertificatesAndDestroysTheAlias() {
        val leaf = certificate("1-1")
        val root = certificate("root")
        val wrongChallenge = certificate("1-2")
        val wrongLevel = certificate("2-1")
        val chains = listOf(
            emptyList(),
            listOf(root.encoded, leaf.encoded),
            listOf(leaf.encoded, byteArrayOf(0)),
            listOf(wrongChallenge.encoded, root.encoded),
            listOf(wrongLevel.encoded, root.encoded),
            listOf(root.encoded), // Same key via the backend override, but no Android extension.
        )
        for (chain in chains) {
            val backend = TestBackend().apply {
                chainOverride = chain
                if (chain.size == 1) publicKeyOverride = root.publicKey.encoded
            }
            assertThrows(Exception::class.java) {
                manager(backend).create("unit", WalletKeyPurpose.UNIT_POP, "pop", challenge())
            }
            assertTrue(backend.aliases().isEmpty())
        }
    }

    @Test
    fun revocationInvalidatesPendingHolderProofAndResetPreservesUnrelatedAliases() {
        val backend = TestBackend().apply { entries["storage-key"] = null }
        lateinit var keys: AndroidHardwareKeyStore
        keys = manager(backend) { keys.destroyUnit("revoked") }
        keys.create("revoked", WalletKeyPurpose.UNIT_POP, "pop", challenge())
        keys.create("revoked", WalletKeyPurpose.CREDENTIAL_HOLDER, "holder", challenge(2))
        keys.create("other", WalletKeyPurpose.UNIT_POP, "pop", challenge(3))
        assertThrows(IllegalStateException::class.java) {
            keys.sign("revoked", WalletKeyPurpose.CREDENTIAL_HOLDER, "holder", byteArrayOf(1))
        }
        assertThrows(IllegalStateException::class.java) {
            keys.sign("revoked", WalletKeyPurpose.UNIT_POP, "pop", byteArrayOf(1))
        }
        assertEquals(2, backend.aliases().size)
        keys.reset()
        assertEquals(listOf("storage-key"), backend.aliases())
    }

    @Test
    fun gatewayPackagesOnlyPhysicalKeyEvidenceAndRefusesWithoutPhysicalCapability() {
        val backend = TestBackend()
        val gateway = gateway(manager(backend))
        val payload = runBlocking {
            gateway.createPhysicalDeviceEvidence("unit", WalletKeyPurpose.UNIT_POP, "pop", challenge())
        }
        val doc = objectOf(payload)
        assertEquals(setOf("key_attestation"), doc.keys)
        val evidence = doc["key_attestation"] as Map<*, *>
        assertEquals(mapOf(
            "key_id" to "pop",
            "key_purpose" to "UNIT_POP",
            "security_level" to "TRUSTED_ENVIRONMENT",
            "assurance_claim" to "NONE",
            "attestation_challenge" to Base64.getEncoder().encodeToString(challenge()),
            "public_key_spki_der" to Base64.getEncoder().encodeToString(certificate("1-1").publicKey.encoded),
            "certificate_chain" to listOf(certificate("1-1"), certificate("root")).map {
                Base64.getEncoder().encodeToString(it.encoded)
            },
        ), evidence)
        runBlocking { gateway.revokePhysicalUnitKeys("unit") }
        assertTrue(backend.aliases().isEmpty())
        val refusal = assertThrows(LiveRefusal::class.java) {
            runBlocking { gateway(null).createPhysicalDeviceEvidence("unit", WalletKeyPurpose.UNIT_POP, "pop", challenge()) }
        }
        assertEquals(LiveIssue.FLOW_UNAVAILABLE, refusal.issue)
    }

    private fun gateway(keys: AndroidHardwareKeyStore?) = LiveSyntheticHttpGateway(
        LiveSettings(), ProductionTransport, object : CatalogueCheckpointStore {
            override fun read(): CatalogueCheckpoint? = null
            override fun commit(expected: CatalogueCheckpoint?, checkpoint: CatalogueCheckpoint) = false
        }, physicalWalletKeys = keys,
    )

    private fun manager(
        backend: TestBackend,
        spent: MutableSet<String> = mutableSetOf(),
        authenticate: (Signature) -> Unit = { error("Unexpected biometric prompt") },
    ) = AndroidHardwareKeyStore(backend, spent::add, authenticate)

    private class TestBackend(override val hasStrongBox: Boolean = false) : HardwareKeyBackend {
        data class Entry(val level: HardwareSecurityLevel, val biometric: Boolean, val leaf: X509Certificate)
        val entries = mutableMapOf<String, Entry?>()
        val strongBoxAttempts = mutableListOf<Boolean>()
        var hardware = true
        var hardwareBiometric = true
        var strongBoxUnavailable = false
        var chainOverride: List<ByteArray>? = null
        var publicKeyOverride: ByteArray? = null
        private val signerKey = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()

        override fun aliases() = entries.keys.toList()
        override fun contains(alias: String) = entries.containsKey(alias)

        override fun generate(alias: String, biometric: Boolean, strongBox: Boolean, challenge: ByteArray?): ByteArray {
            strongBoxAttempts += strongBox
            if (strongBoxUnavailable && strongBox) {
                entries[alias] = null // A partial generation must be rolled back before retrying.
                throw StrongBoxUnavailable()
            }
            check(!contains(alias))
            val level = if (strongBox) HardwareSecurityLevel.STRONGBOX else HardwareSecurityLevel.TRUSTED_ENVIRONMENT
            entries[alias] = Entry(level, biometric, certificate("${level.attestationValue}-${requireNotNull(challenge).first()}"))
            return publicKey(alias)
        }

        override fun isHardware(alias: String, biometric: Boolean, expected: HardwareSecurityLevel?): Boolean {
            val stored = entries[alias] ?: return false
            return hardware && stored.biometric == biometric && (!biometric || hardwareBiometric) &&
                (expected == null || stored.level == expected)
        }

        override fun certificateChain(alias: String) = chainOverride
            ?: listOf(requireNotNull(entries[alias]).leaf.encoded, certificate("root").encoded)

        override fun publicKey(alias: String) = publicKeyOverride ?: requireNotNull(entries[alias]).leaf.publicKey.encoded

        override fun signer(alias: String) = Signature.getInstance("SHA256withECDSA").apply { initSign(signerKey.private) }

        fun verifies(payload: ByteArray, signature: ByteArray) = Signature.getInstance("SHA256withECDSA").run {
            initVerify(signerKey.public)
            update(payload)
            verify(signature)
        }

        override fun destroy(alias: String) {
            entries.remove(alias)
        }
    }

    private companion object {
        fun challenge(start: Int = 1) = ByteArray(16) { (start + it).toByte() }

        fun certificate(name: String): X509Certificate =
            requireNotNull(PhysicalWalletKeysTest::class.java.getResourceAsStream("/attestation/$name.pem")).use {
                CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
            }
    }
}
