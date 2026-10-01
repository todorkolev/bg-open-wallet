package bg.openwallet.infra.keys

/** Parsed by the broker as an X.509 chain; no asserted owner or run crosses the request boundary. */
class WorkloadSvid(certificateChainDer: List<ByteArray>) {
    private val storedCertificateChainDer = certificateChainDer.map(ByteArray::clone)

    internal fun certificateChainDer(): List<ByteArray> = storedCertificateChainDer.map(ByteArray::clone)
}
