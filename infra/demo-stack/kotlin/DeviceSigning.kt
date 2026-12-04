package bg.openwallet.demostack

import bg.openwallet.integration.devicesigning.DeviceSigningBrokerHandle
import bg.openwallet.integration.devicesigning.DeviceSigningHttpHandler
import bg.openwallet.integration.devicesigning.DeviceSigningRootBinding
import bg.openwallet.integration.devicesigning.SyntheticSigningAuthority
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.cert.X509Certificate
import java.time.Instant

internal val demoDeviceSigningRootCertPath: Path = Path.of("/run/device-signing/device-root.der")

internal fun demoDeviceSigningRootCertificate(key: KeyPair, start: Instant, archive: Instant): X509Certificate =
    certificate("synthetic-signing-ca-v1", "synthetic-signing-ca-v1", key, key, 21L, true, start, archive)

internal fun deviceSigning() {
    val key = keyPair("device-root")
    val horizon = loadDemoRunHorizon(material, run)
    val end = horizon?.plannedTeardown ?: Instant.parse(env("BGOW_PLANNED_TEARDOWN"))
    val start = horizon?.runStart
        ?: System.getenv("BGOW_RUN_START")?.takeIf(String::isNotBlank)?.let(Instant::parse)
        ?: end.minusSeconds(2 * 86_400L)
    val archive = end.plusSeconds(31 * 86_400L)
    val state = Path.of("/run/device-signing/ca.state")
    val root = SyntheticSigningAuthority.persistedRoot(state, run)
        ?: demoDeviceSigningRootCertificate(key, start, archive).encoded
    val rootDigest = digest(root)
    val broker = object : DeviceSigningBrokerHandle {
        override fun publicKeySpki() = key.public.encoded
        override fun signCertificateOrCrl(tbsDer: ByteArray) = sign(key, tbsDer, der = true)
    }
    val authority = SyntheticSigningAuthority(
        DeviceSigningRootBinding(run, start, end, rootDigest, rootDigest), root, broker, statePath = state,
    )
    if (!Files.exists(demoDeviceSigningRootCertPath) || !Files.readAllBytes(demoDeviceSigningRootCertPath).contentEquals(root)) {
        replaceProjectionBytes(demoDeviceSigningRootCertPath, root, durable = true)
    }
    val effectiveClock = object : java.time.Clock() {
        override fun instant(): Instant = maxOf(clock.instant(), start)
        override fun getZone() = clock.zone
        override fun withZone(zone: java.time.ZoneId) = java.time.Clock.fixed(instant(), zone)
    }
    val server = server()
    server.health()
    server.createContext("/device-signing/", DeviceSigningHttpHandler(authority, effectiveClock))
    server.start()
    awaitShutdown { server.stop(0) }
}
