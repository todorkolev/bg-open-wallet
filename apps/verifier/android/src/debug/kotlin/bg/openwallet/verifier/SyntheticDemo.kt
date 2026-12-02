package bg.openwallet.verifier

import bg.openwallet.verifier.proximity.SyntheticProximityVerifier
import java.security.cert.X509Certificate

/**
 * Debug-only synthetic demo: the fixture picker, the in-process exchange, a locally issued demo
 * reader registration, and the synthetic fixture IACA. The release source set provides a disabled
 * twin, so release code never loads `service-age-fixture.properties`.
 */
internal object SyntheticDemo {
    val enabled: Boolean get() = true

    fun prepareVerifier(): SyntheticProximityVerifier = SyntheticProximityVerifier.prepareDemo()

    fun iacaRoots(): List<X509Certificate> =
        runCatching { SyntheticProximityVerifier.fixtureIacaRoots() }.getOrDefault(emptyList())
}
