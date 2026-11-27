package bg.openwallet.synthetic.wallet

import bg.openwallet.androidwallet.AdmissionProfile
import bg.openwallet.androidwallet.AssuranceClaim
import bg.openwallet.androidwallet.KeyAdapterSelector
import bg.openwallet.androidwallet.KeyLane
import bg.openwallet.androidwallet.KeyLaneManifest
import bg.openwallet.androidwallet.SyntheticOpaqueKeyAdapter
import bg.openwallet.androidwallet.TypedValidationResult
import bg.openwallet.synthetic.wallet.demo.DemoSigning
import bg.openwallet.synthetic.wallet.demo.EncryptedDemoStorage
import bg.openwallet.synthetic.wallet.demo.HistoryQuarantined
import bg.openwallet.synthetic.wallet.demo.SyntheticDemoGateway
import bg.openwallet.synthetic.wallet.demo.p256
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.storage.AesGcmWalletCipher
import bg.openwallet.synthetic.wallet.storage.EncryptedWalletStorage
import java.security.KeyPair
import java.security.Signature
import java.time.Clock
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.AEADBadTagException
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class WalletSecurityTest {
    private fun cipher() = AesGcmWalletCipher(SecretKeySpec(ByteArray(32) { it.toByte() }, "AES"))

    @Test
    fun walletWireBase64UrlKeepsPlatformDecodingSemantics() {
        val expected = byteArrayOf(-1)
        assertEquals("_w", b64(expected))
        assertArrayEquals(expected, unb64("_w=="))
        assertArrayEquals(expected, unb64("_x"))
        assertArrayEquals(byteArrayOf(), unb64(""))
        assertThrows(IllegalArgumentException::class.java) { unb64("/w") }
    }

    @Test
    fun aesGcmUsesFresh96BitIvAndAuthenticatesTheSectionAndVersion() {
        val cipher = cipher()
        val plaintext = "wallet contents".toByteArray()
        val aad = "BGOW-ANDROID-DEMO:v1:wallet".toByteArray()
        val sealed = cipher.seal(plaintext, aad)
        val second = cipher.seal(plaintext, aad)
        assertEquals(12 + plaintext.size + 16, sealed.size)
        assertFalse(sealed.copyOf(12).contentEquals(second.copyOf(12)))
        assertArrayEquals(plaintext, cipher.open(sealed, aad))
        for (wrongAad in listOf("BGOW-ANDROID-DEMO:v1:history", "BGOW-ANDROID-DEMO:v2:wallet")) {
            assertThrows(AEADBadTagException::class.java) { cipher.open(sealed, wrongAad.toByteArray()) }
        }
    }

    @Test
    fun alteredHistoryIsQuarantinedAndCredentialCiphertextStaysByteIdentical() = runBlocking {
        var file: ByteArray? = null
        fun storage() = EncryptedDemoStorage(EncryptedWalletStorage({ file }, { file = it }, cipher()))
        val wallet = SyntheticDemoGateway(storage())
        wallet.beginActivation()
        wallet.confirmRecovery()
        wallet.finishActivation()
        wallet.issueProofOfAge()
        val before = objectOf(requireNotNull(file))
        val originalWallet = before.getValue("wallet")
        val tampered = unb64(before.getValue("history") as String)
        tampered[tampered.lastIndex] = (tampered.last().toInt() xor 1).toByte()
        file = json(before + ("history" to b64(tampered)))

        val recovered = storage().load()
        val after = objectOf(requireNotNull(file))
        assertEquals(originalWallet, after["wallet"])
        assertEquals(b64(tampered), after["quarantine"])
        assertEquals(digest(tampered), recovered.quarantine?.ciphertextDigest)
        assertTrue(recovered.history.isEmpty())
        assertEquals(wallet.snapshot().credentials, SyntheticDemoGateway(storage()).snapshot().credentials)
        assertEquals(recovered.quarantine, storage().load().quarantine)
    }

    @Test
    fun pendingWriteCannotReplaceTamperedHistoryFromTheInMemorySnapshot() = runBlocking {
        var file: ByteArray? = null
        val storage = EncryptedDemoStorage(EncryptedWalletStorage({ file }, { file = it }, cipher()))
        val wallet = SyntheticDemoGateway(storage)
        wallet.beginActivation()
        wallet.confirmRecovery()
        wallet.finishActivation()
        wallet.issueProofOfAge()
        val before = objectOf(requireNotNull(file))
        file = json(before + ("history" to "invalid-ciphertext~"))
        val failure = runCatching { wallet.removeCredential(CredentialKind.AGE) }.exceptionOrNull()
        assertTrue(failure is HistoryQuarantined)
        assertEquals(before["wallet"], objectOf(requireNotNull(file))["wallet"])
        val snapshot = wallet.snapshot()
        assertTrue(snapshot.history.isEmpty())
        assertEquals(1, snapshot.credentials.size)
        assertNotNull(snapshot.quarantine)
    }

    private class TestSigningKeys : PhysicalSigningKeys {
        private val entries = mutableMapOf<String, KeyPair>()
        override fun create(alias: String) {
            require(alias !in entries)
            entries[alias] = p256()
        }
        override fun publicKey(alias: String) = entries.getValue(alias).public.encoded
        override fun signer(alias: String) = Signature.getInstance("SHA256withECDSA").apply {
            initSign(entries.getValue(alias).private)
        }
        override fun destroy(alias: String) { requireNotNull(entries.remove(alias)) }
    }

    @Test
    fun physicalLaneRequiresFreshPromptAndBindsTheAuthorizationToOneOperation() {
        val manifest = KeyLaneManifest(true, listOf(KeyLane.PHYSICAL_ANDROID), AdmissionProfile.SYNTHETIC)
        val synthetic = SyntheticOpaqueKeyAdapter(AdmissionProfile.SYNTHETIC)
        assertThrows(IllegalArgumentException::class.java) { KeyAdapterSelector.select(manifest, synthetic, null) }
        var promptAllows = false
        var prompts = 0
        val bridge = AndroidKeystorePhysicalBridge(TestSigningKeys()) {
            prompts++
            if (!promptAllows) throw SecurityException("cancelled")
        }
        assertSame(bridge, KeyAdapterSelector.select(manifest, synthetic, bridge))
        assertEquals(AssuranceClaim.NONE, bridge.assuranceClaim)
        val handle = bridge.createSigningKey("first")
        val second = bridge.createSigningKey("second")
        assertThrows(SecurityException::class.java) { bridge.freshAuthorization(handle, "SIGN", 1) }

        promptAllows = true
        val authorization = bridge.freshAuthorization(handle, "SIGN", 1)
        val data = "test document".toByteArray()
        assertThrows(IllegalArgumentException::class.java) { bridge.sign(second, authorization, data) }
        assertThrows(IllegalArgumentException::class.java) {
            bridge.sign(handle, authorization.copy(sequence = 2), data)
        }
        val signed = bridge.sign(handle, authorization, data)
        assertTrue(Signature.getInstance("SHA256withECDSA").run {
            initVerify(publicKey(bridge.publicKey(handle)))
            update(data)
            verify(signed)
        })
        assertThrows(IllegalArgumentException::class.java) { bridge.sign(handle, authorization, data) }
        assertThrows(IllegalArgumentException::class.java) { bridge.freshAuthorization(handle, "SIGN", 1) }
        val unused = bridge.freshAuthorization(handle, "SIGN", 2)
        bridge.destroy(handle)
        assertThrows(IllegalArgumentException::class.java) { bridge.sign(handle, unused, data) }
        bridge.destroy(second)
        assertEquals(3, prompts)
    }

    @Test
    fun destroyingAKeyDoesNotWaitForBiometricsAndInvalidatesThePrompt() {
        val prompted = CountDownLatch(1)
        val resume = CountDownLatch(1)
        val bridge = AndroidKeystorePhysicalBridge(TestSigningKeys()) {
            prompted.countDown()
            check(resume.await(10, TimeUnit.SECONDS))
        }
        val original = bridge.createSigningKey("key")
        val workers = Executors.newFixedThreadPool(2)
        try {
            val signing = workers.submit<Throwable?> {
                runCatching { bridge.freshAuthorization(original, "SIGN", 1) }.exceptionOrNull()
            }
            assertTrue(prompted.await(5, TimeUnit.SECONDS))
            val replacement = workers.submit {
                bridge.destroy(original)
                bridge.createSigningKey("key")
            }
            replacement.get(5, TimeUnit.SECONDS)
            resume.countDown()
            assertTrue(signing.get(5, TimeUnit.SECONDS) is IllegalStateException)
            val fresh = bridge.freshAuthorization(original, "SIGN", 1)
            assertTrue(bridge.sign(original, fresh, byteArrayOf(1)).isNotEmpty())
        } finally {
            resume.countDown()
            workers.shutdownNow()
        }
    }

    @Test
    fun demoSigningUsesTheSelectedPhysicalBridgeForAllThreeSignatures() {
        var prompts = 0
        val bridge = AndroidKeystorePhysicalBridge(TestSigningKeys()) { prompts++ }
        val manifest = KeyLaneManifest(true, listOf(KeyLane.PHYSICAL_ANDROID), AdmissionProfile.SYNTHETIC)
        val signing = DemoSigning(Clock.systemUTC(), manifest, bridge)
        assertEquals(TypedValidationResult.VALID, signing.sign(signing.review.id).first.validation)
        assertEquals(3, prompts)
    }
}
