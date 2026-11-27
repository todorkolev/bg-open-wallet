package bg.openwallet.infra.iam.keycloakopskeys

import io.grpc.Metadata
import io.grpc.netty.NettyChannelBuilder
import io.grpc.stub.MetadataUtils
import io.netty.channel.epoll.EpollDomainSocketChannel
import io.netty.channel.epoll.EpollEventLoopGroup
import io.netty.channel.unix.DomainSocketAddress
import io.spiffe.bundle.x509bundle.X509Bundle
import io.spiffe.spiffeid.TrustDomain
import io.spiffe.svid.x509svid.X509Svid
import io.spiffe.workloadapi.grpc.SpiffeWorkloadAPIGrpc
import io.spiffe.workloadapi.grpc.Workload.X509SVIDRequest
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.URI
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedKeyManager

private const val WORKLOAD_ID = "spiffe://bg-open-wallet.test/ops-iam"
private const val BROKER_ID = "spiffe://bg-open-wallet.test/ops-keys"
private const val BROKER_TIMEOUT_MS = 2_000

/** Wire operation 1 of OPS-KEYS BrokerRpc over the SPIFFE workload identity. */
internal class BrokerHandle(private val host: String, private val port: Int) : WorkforceKeyHandle, AutoCloseable {
    private val eventLoop = lazy { EpollEventLoopGroup(1) }
    private var workloadChannel: io.grpc.ManagedChannel? = null

    @Synchronized
    override fun sign(input: ByteArray): BrokerSignature {
        require(input.size in 1..MAX_SIGNING_INPUT)
        val (svid, authorities) = workloadCredentials()
        val trustStore = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            authorities.forEachIndexed { index, authority -> setCertificateEntry(index.toString(), authority) }
        }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trustStore) }
        val tls = SSLContext.getInstance("TLSv1.3").apply {
            init(arrayOf(WorkloadTlsKey(svid.chainArray, svid.privateKey)), trust.trustManagers, null)
        }

        return (tls.socketFactory.createSocket() as SSLSocket).use { socket ->
            socket.enabledProtocols = arrayOf("TLSv1.3")
            socket.soTimeout = BROKER_TIMEOUT_MS
            socket.connect(InetSocketAddress(host, port), BROKER_TIMEOUT_MS)
            socket.startHandshake()
            val server = socket.session.peerCertificates.first() as X509Certificate
            val serverIds = server.subjectAlternativeNames.orEmpty().filter { it[0] == 6 }.map { it[1] }
            if (serverIds != listOf(BROKER_ID)) throw IOException("WORKFORCE_BROKER_IDENTITY_MISMATCH")
            val output = DataOutputStream(socket.outputStream)
            output.writeInt(0x42474b31)
            output.writeByte(1)
            output.writeUTF("workforce-realm-signer")
            output.writeUTF("WORKFORCE_OIDC_SIGNING")
            output.writeUTF("workforce-iam")
            output.writeInt(input.size)
            output.write(input)
            output.flush()

            val response = DataInputStream(socket.inputStream)
            if (response.readUnsignedByte() != 0) throw IOException("WORKFORCE_BROKER_REFUSED")
            BrokerSignature(response.readUTF(), response.readFrame(72), response.readFrame(128))
        }
    }

    private fun workloadCredentials(): Pair<X509Svid, Set<X509Certificate>> {
        val channel = workloadChannel ?: run {
            val endpoint = URI.create(requireNotNull(System.getenv("SPIFFE_ENDPOINT_SOCKET")))
            require(endpoint.scheme == "unix" && endpoint.authority == null && endpoint.path.startsWith("/") &&
                endpoint.query == null && endpoint.fragment == null)
            NettyChannelBuilder.forAddress(DomainSocketAddress(endpoint.path))
                .channelType(EpollDomainSocketChannel::class.java, DomainSocketAddress::class.java)
                .eventLoopGroup(eventLoop.value)
                .maxInboundMessageSize(64 * 1024)
                .usePlaintext()
                .build().also { workloadChannel = it }
        }
        val headers = Metadata().apply {
            put(Metadata.Key.of("workload.spiffe.io", Metadata.ASCII_STRING_MARSHALLER), "true")
        }
        return io.grpc.Context.current().withCancellation().use { context ->
            context.call {
                val response = SpiffeWorkloadAPIGrpc.newBlockingStub(channel)
                    .withInterceptors(MetadataUtils.newAttachHeadersInterceptor(headers))
                    .withDeadlineAfter(BROKER_TIMEOUT_MS.toLong(), TimeUnit.MILLISECONDS)
                    .fetchX509SVID(X509SVIDRequest.getDefaultInstance()).next()
                val entry = response.svidsList.singleOrNull { it.spiffeId == WORKLOAD_ID }
                    ?: throw IOException("WORKFORCE_SVID_MISMATCH")
                val svid = X509Svid.parseRaw(entry.x509Svid.toByteArray(), entry.x509SvidKey.toByteArray())
                if (svid.spiffeId.toString() != WORKLOAD_ID) throw IOException("WORKFORCE_SVID_MISMATCH")
                val bundle = X509Bundle.parse(TrustDomain.parse("bg-open-wallet.test"), entry.bundle.toByteArray())
                svid to bundle.x509Authorities
            }
        }
    }

    @Synchronized
    override fun close() {
        workloadChannel?.shutdownNow()
        if (eventLoop.isInitialized()) eventLoop.value.shutdownGracefully()
        workloadChannel = null
    }
}

private fun DataInputStream.readFrame(limit: Int): ByteArray {
    val size = readInt()
    if (size !in 1..limit) throw IOException("WORKFORCE_BROKER_FRAME_INVALID")
    return ByteArray(size).also(::readFully)
}

/** The workload TLS key is supplied by SPIFFE and is never used for token signing. */
private class WorkloadTlsKey(private val chain: Array<X509Certificate>, private val key: PrivateKey) : X509ExtendedKeyManager() {
    override fun getClientAliases(keyType: String, issuers: Array<out java.security.Principal>?): Array<String>? =
        if (keyType == key.algorithm) arrayOf("svid") else null
    override fun chooseClientAlias(keyTypes: Array<out String>, issuers: Array<out java.security.Principal>?, socket: java.net.Socket?) =
        keyTypes.firstNotNullOfOrNull { getClientAliases(it, issuers)?.single() }
    override fun getCertificateChain(alias: String) = if (alias == "svid") chain.clone() else null
    override fun getPrivateKey(alias: String) = if (alias == "svid") key else null
    override fun getServerAliases(keyType: String, issuers: Array<out java.security.Principal>?) = null
    override fun chooseServerAlias(keyType: String, issuers: Array<out java.security.Principal>?, socket: java.net.Socket?) = null
}
