package bg.openwallet.synthetic.wallet

import android.app.Application
import bg.openwallet.androidwallet.CatalogueCheckpoint
import bg.openwallet.synthetic.wallet.net.ConnectionMode
import bg.openwallet.synthetic.wallet.net.LiveIssue
import bg.openwallet.synthetic.wallet.net.LivePreferences
import bg.openwallet.synthetic.wallet.net.LiveRefusal
import bg.openwallet.synthetic.wallet.net.LiveService
import bg.openwallet.synthetic.wallet.net.LiveSettings
import bg.openwallet.synthetic.wallet.net.ProductionTransport
import bg.openwallet.synthetic.wallet.storage.AesGcmWalletCipher
import bg.openwallet.synthetic.wallet.storage.EncryptedCatalogueCheckpoints
import bg.openwallet.synthetic.wallet.storage.EncryptedWalletStorage
import java.io.IOException
import java.net.URI
import java.security.GeneralSecurityException
import java.time.Instant
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.*
import org.junit.Test

class ProductionBoundaryTest {
    @Test
    fun productionTransportAcceptsHttpsDnsAndRejectsAlternateTrust() {
        assertTrue(LiveSettings().bases.values.all(String::isEmpty))
        val settings = LiveSettings(bases = LiveService.entries.associateWith { "https://wallet.example.org" })
        assertTrue(settings.endpoints(ProductionTransport).values.all { it.scheme == "https" })
        assertNull(ProductionTransport.socketFactory(settings))
        val issuer = settings.endpoints(ProductionTransport).getValue(LiveService.MEMBERSHIP)
        val trust = ProductionTransport.catalogueMembershipTrust(issuer)
        assertTrue(trust.accepts(issuer.toASCIIString(), "generic-membership", "urn:example:membership"))
        assertFalse(trust.accepts("https://elsewhere.example.org", "generic-membership", "urn:example:membership"))
        assertFalse(ProductionTransport.catalogueMembershipTrust(null)
            .accepts(issuer.toASCIIString(), "generic-membership", "urn:example:membership"))

        val rejected = listOf(
            "http://catalogue.example.org",
            "http://10.0.2.2:8080",
            "http://127.0.0.1:8080",
            "https://127.0.0.1",
            "https://[::1]",
            "https://foo.localhost",
            "https://user@catalogue.example.org",
        )
        for (url in rejected) {
            val changed = settings.copy(bases = settings.bases + (LiveService.CATALOGUE to url))
            assertFalse(ProductionTransport.admitsIssuerDevelopmentProxy(URI(url)))
            assertThrows(url, IllegalArgumentException::class.java) { changed.endpoints(ProductionTransport) }
        }
        assertThrows(IllegalArgumentException::class.java) {
            ProductionTransport.socketFactory(settings.copy(tlsRoot = "alternate-trust-anchor"))
        }
    }

    @Test
    fun catalogueVaultPersistsScopedCheckpointsAndRejectsTampering() {
        val issued = Instant.parse("2026-11-27T00:00:00Z")
        val checkpoint = CatalogueCheckpoint(1, "a".repeat(64), issued, "b".repeat(64))
        val successor = CatalogueCheckpoint(2, "c".repeat(64), issued.plusSeconds(1), "d".repeat(64))
        val key = SecretKeySpec(ByteArray(32) { it.toByte() }, "AES")
        var ciphertext: ByteArray? = null
        fun open() = EncryptedCatalogueCheckpoints(EncryptedWalletStorage(
            { ciphertext?.copyOf() }, { ciphertext = it.copyOf() }, AesGcmWalletCipher(key),
        ))

        val releaseKey = byteArrayOf(1, 2, 3)
        val store = open().scope("wallet-run", releaseKey)
        assertNull(store.read())
        assertTrue(store.commit(null, checkpoint))
        assertFalse(store.commit(null, successor))
        val reopened = open().scope("wallet-run", releaseKey)
        assertEquals(checkpoint, reopened.read())
        assertTrue(reopened.commit(checkpoint, successor))
        assertEquals(successor, store.read())
        assertNull(open().scope("another-run", releaseKey).read())
        assertNull(open().scope("wallet-run", byteArrayOf(4, 5, 6)).read())

        val stored = requireNotNull(ciphertext)
        stored[stored.lastIndex] = (stored.last().toInt() xor 1).toByte()
        assertThrows(IOException::class.java) { reopened.read() }
        assertThrows(IOException::class.java) { reopened.commit(successor, successor) }
    }

    @Test
    fun livePreferencesEncryptsConnectionAnchorsAndDetectsTampering() {
        val key = SecretKeySpec(ByteArray(32) { (it + 7).toByte() }, "AES")
        var ciphertext: ByteArray? = null
        fun open() = LivePreferences(EncryptedWalletStorage(
            { ciphertext?.copyOf() }, { ciphertext = it.copyOf() }, AesGcmWalletCipher(key),
        ))

        val prefs = open()
        assertEquals(ConnectionMode.DEMO, prefs.mode())
        val settings = LiveSettings(
            bases = LiveService.entries.associateWith { "https://wallet.example.org/${it.name.lowercase()}" },
            runId = "run-encrypted-42",
            releaseSpki = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtestanchor",
            tlsRoot = "",
        )
        prefs.saveMode(ConnectionMode.LIVE)
        prefs.saveSettings(settings)

        val raw = String(requireNotNull(ciphertext))
        assertFalse(raw.contains("wallet.example.org"))
        assertFalse(raw.contains("run-encrypted-42"))
        assertFalse(raw.contains("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtestanchor"))

        val reopened = open()
        assertEquals(ConnectionMode.LIVE, reopened.mode())
        assertEquals(settings, reopened.settings())

        val stored = requireNotNull(ciphertext)
        stored[stored.lastIndex] = (stored.last().toInt() xor 1).toByte()
        assertThrows(GeneralSecurityException::class.java) { open().settings() }
    }

    @Test
    fun productionLiveGatewayWrapsMalformedSettingsAsInvalidConfigurationRefusal() {
        val application = Application()
        val factory = WalletGatewayFactory(application, PlatformSigningPrompt(application))

        val badPin = LiveSettings(releaseSpki = "not-valid-base64!!!")
        val pinRefusal = assertThrows(LiveRefusal::class.java) {
            factory.liveGateway(badPin)
        }
        assertEquals(LiveIssue.INVALID_CONFIGURATION, pinRefusal.issue)

        val badSpkiBytes = LiveSettings(runId = "run-valid-01", releaseSpki = "AAAA")
        val spkiRefusal = assertThrows(LiveRefusal::class.java) {
            factory.liveGateway(badSpkiBytes)
        }
        assertEquals(LiveIssue.INVALID_CONFIGURATION, spkiRefusal.issue)

        val badEndpoint = LiveSettings(
            bases = LiveService.entries.associateWith { "http://127.0.0.1:8080" },
        )
        val endpointRefusal = assertThrows(LiveRefusal::class.java) {
            factory.liveGateway(badEndpoint)
        }
        assertEquals(LiveIssue.INVALID_CONFIGURATION, endpointRefusal.issue)

        val badUriSyntax = LiveSettings(
            bases = LiveService.entries.associateWith { "https://bad host" },
        )
        val syntaxRefusal = assertThrows(LiveRefusal::class.java) {
            factory.liveGateway(badUriSyntax)
        }
        assertEquals(LiveIssue.INVALID_CONFIGURATION, syntaxRefusal.issue)
    }

    @Test
    fun productionEntrypointExposesCleanPackageAndLiveWalletHttpGateway() {
        val application = Application()
        val prompt = PlatformSigningPrompt(application)
        val entrypoint = bg.openwallet.wallet.ProductionWalletEntrypoint(application, prompt)
        assertEquals("bg.openwallet.wallet", entrypoint.applicationPackage)
        assertTrue(entrypoint.usesHardwareKeyLane)
        val checkpoints = object : bg.openwallet.androidwallet.CatalogueCheckpointStore {
            override fun read(): CatalogueCheckpoint? = null
            override fun commit(expected: CatalogueCheckpoint?, next: CatalogueCheckpoint): Boolean = true
        }
        val backend = object : HardwareKeyBackend {
            override val hasStrongBox = false
            override fun aliases() = emptyList<String>()
            override fun contains(alias: String) = false
            override fun generate(alias: String, biometric: Boolean, strongBox: Boolean, challenge: ByteArray?) = ByteArray(0)
            override fun isHardware(alias: String, biometric: Boolean, expected: HardwareSecurityLevel?) = false
            override fun certificateChain(alias: String) = emptyList<ByteArray>()
            override fun publicKey(alias: String) = ByteArray(0)
            override fun signer(alias: String): java.security.Signature = error("unused")
            override fun destroy(alias: String) {}
        }
        val gateway = entrypoint.createLiveHttpGateway(
            settings = LiveSettings(),
            checkpointStore = checkpoints,
            physicalWalletKeys = AndroidHardwareKeyStore(backend, { true }, {}),
            activationStore = bg.openwallet.synthetic.wallet.net.InMemoryLiveActivationStateStore(),
        )
        assertEquals("LiveWalletHttpGateway", gateway::class.java.simpleName)
    }
}
