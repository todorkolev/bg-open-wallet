package bg.openwallet.verifier

import bg.openwallet.verifier.proximity.ReaderRefused
import bg.openwallet.verifier.proximity.RefusalCode
import bg.openwallet.verifier.proximity.SyntheticProximityVerifier
import java.security.cert.X509Certificate

/** Release twin of the debug synthetic demo: disabled, with no fixture reader or IACA. */
internal object SyntheticDemo {
    val enabled: Boolean get() = false

    fun prepareVerifier(): SyntheticProximityVerifier = throw ReaderRefused(RefusalCode.READER_KEY_UNAVAILABLE)

    fun iacaRoots(): List<X509Certificate> = emptyList()
}
