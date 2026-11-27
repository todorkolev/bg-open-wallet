package bg.openwallet.demostack

import bg.openwallet.pidprovider.CanonicalPidProfile
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyPair

internal val wiaSigner = "wp-wia-signer"
internal val kaSigner = "wp-ka-signer"
internal val cleanupSigner = "wp-cleanup-signer"
internal val walletStatusSigners get() = listOf(CanonicalPidProfile.wiaStatusSigner, CanonicalPidProfile.kaStatusSigner)

internal fun walletMaterial(out: Path) {
    fun key(label: String) = writeKey(out, label)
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

internal fun writeKey(out: Path, label: String): KeyPair {
    val key = p256()
    val privatePath = out.resolve("$label.key")
    val mode = PosixFilePermissions.fromString("rw-------")
    Files.newByteChannel(privatePath, setOf(StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE),
        PosixFilePermissions.asFileAttribute(mode)).use { channel ->
        val bytes = java.nio.ByteBuffer.wrap(key.private.encoded)
        while (bytes.hasRemaining()) channel.write(bytes)
    }
    Files.setPosixFilePermissions(privatePath, mode)
    Files.write(out.resolve("$label.pub"), key.public.encoded)
    return key
}
