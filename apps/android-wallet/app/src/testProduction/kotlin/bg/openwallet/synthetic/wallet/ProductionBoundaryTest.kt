package bg.openwallet.synthetic.wallet

import bg.openwallet.androidwallet.CatalogueCheckpoint
import bg.openwallet.synthetic.wallet.net.LiveService
import bg.openwallet.synthetic.wallet.net.LiveSettings
import bg.openwallet.synthetic.wallet.net.ProductionTransport
import bg.openwallet.synthetic.wallet.storage.AesGcmWalletCipher
import bg.openwallet.synthetic.wallet.storage.EncryptedCatalogueCheckpoints
import bg.openwallet.synthetic.wallet.storage.EncryptedWalletStorage
import java.io.IOException
import java.net.URI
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
}
