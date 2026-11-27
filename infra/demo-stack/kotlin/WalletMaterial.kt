package bg.openwallet.demostack

import bg.openwallet.pidprovider.CanonicalPidProfile
import java.nio.file.Files
import java.nio.file.Path

internal val wiaSigner = "wp-wia-signer"
internal val kaSigner = "wp-ka-signer"
internal val cleanupSigner = "wp-cleanup-signer"
internal val walletStatusSigners get() = listOf(CanonicalPidProfile.wiaStatusSigner, CanonicalPidProfile.kaStatusSigner)

internal fun walletMaterial(out: Path) {
    fun key(label: String) = p256().also {
        Files.write(out.resolve("$label.key"), it.private.encoded)
        Files.write(out.resolve("$label.pub"), it.public.encoded)
    }
    fun authority(label: String, leaves: List<String>, serial: Long) {
        val root = p256()
        val rootCert = certificate(label, label, root, root, serial, true)
        Files.write(out.resolve("$label.der"), rootCert.encoded)
        Files.write(out.resolve("$label.pub"), root.public.encoded)
        leaves.forEachIndexed { index, leaf ->
            Files.write(out.resolve("$leaf.der"), certificate(leaf, label, key(leaf), root, serial + index + 1, false).encoded)
        }
    }
    authority("demo-wallet-root", listOf(wiaSigner, kaSigner, cleanupSigner), 30)
    authority("demo-wallet-status-root", walletStatusSigners, 50)
    key("demo-device-evidence")
    key("demo-pid-consent")
    key("demo-pid-status")
}
