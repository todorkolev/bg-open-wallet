package bg.openwallet.demostack

import bg.openwallet.integration.devicesigning.DeviceSigningBrokerHandle
import bg.openwallet.integration.devicesigning.DeviceSigningHttpHandler
import bg.openwallet.integration.devicesigning.DeviceSigningRootBinding
import bg.openwallet.integration.devicesigning.SyntheticSigningAuthority
import java.nio.file.Path
import java.time.Instant

internal fun deviceSigning() {
    val key = keyPair("device-root")
    val end = Instant.parse(env("BGOW_PLANNED_TEARDOWN"))
    val start = end.minusSeconds(86_400)
    val state = Path.of("/run/device-signing/ca.state")
    val root = SyntheticSigningAuthority.persistedRoot(state, run)
        ?: certificate("synthetic-signing-ca-v1", "synthetic-signing-ca-v1", key, key, 21, true, start, end.plusSeconds(31 * 86_400L)).encoded
    val rootDigest = digest(root)
    val broker = object : DeviceSigningBrokerHandle {
        override fun publicKeySpki() = key.public.encoded
        override fun signCertificateOrCrl(tbsDer: ByteArray) = sign(key, tbsDer, der = true)
    }
    val authority = SyntheticSigningAuthority(
        DeviceSigningRootBinding(run, start, end, rootDigest, rootDigest), root, broker, statePath = state,
    )
    val server = server()
    server.health()
    server.createContext("/device-signing/", DeviceSigningHttpHandler(authority, clock))
    server.start()
    awaitShutdown { server.stop(0) }
}
