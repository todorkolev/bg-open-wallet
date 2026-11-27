package bg.openwallet.demostack

import bg.openwallet.integration.devicesigning.DeviceSigningBrokerHandle
import bg.openwallet.integration.devicesigning.DeviceSigningHttpHandler
import bg.openwallet.integration.devicesigning.DeviceSigningRootBinding
import bg.openwallet.integration.devicesigning.SyntheticSigningAuthority

internal fun deviceSigning() {
    val key = keyPair("device-root")
    val root = certificate("synthetic-signing-ca-v1", "synthetic-signing-ca-v1", key, key, 21, true, now, teardown.plusSeconds(31 * 86_400L)).encoded
    val rootDigest = digest(root)
    val broker = object : DeviceSigningBrokerHandle {
        override fun publicKeySpki() = key.public.encoded
        override fun signCertificateOrCrl(tbsDer: ByteArray) = sign(key, tbsDer, der = true)
    }
    val authority = SyntheticSigningAuthority(DeviceSigningRootBinding(run, now, teardown, rootDigest, rootDigest), root, broker)
    val server = server()
    server.health()
    server.createContext("/device-signing/", DeviceSigningHttpHandler(authority, clock))
    server.start()
    awaitShutdown { server.stop(0) }
}
