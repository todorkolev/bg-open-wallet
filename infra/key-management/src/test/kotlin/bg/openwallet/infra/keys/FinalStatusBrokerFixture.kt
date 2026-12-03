package bg.openwallet.infra.keys

import java.net.InetSocketAddress
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger

/** Real broker, mTLS RPC and temporal state with a test-only in-memory PKCS#11 token. */
class FinalStatusBrokerFixture(
    private val catalogue: KeyCatalogue,
    private val directory: Path,
    private val failSigningAt: Int? = null,
) {
    private val fixture = temporalFixture()
    val horizon = fixture.binding.horizon
    private val world = World(fixture, horizon.generatedAt.minusSeconds(1))
    private val issuer = TypedKeyBroker("final-status-fixture", catalogue).provisionStaticCatalogue()
    private val root = CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as X509Certificate
    private val now = Instant.now()
    private fun identity(id: String) = issuer.issueTlsIdentity(
        WorkloadSvidLeafProfile(listOf("spiffe://bg-open-wallet.test/$id"), now.minusSeconds(60), now.plusSeconds(3_600)),
    )
    private val manager = identity("ops-platform")
    private val serverIdentity = identity("ops-keys")
    private val status = identity("svc-status")
    val svid: WorkloadSvid get() = status.svid
    val pidKey: KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
    val calls = AtomicInteger()

    private fun token() = object : SoftHsmToken() {
        override fun requireAbsent(keyId: String) {}
        override fun provisionP256(keyId: String): ByteArray = pidKey.public.encoded
        override fun loadExistingP256(keyId: String): ByteArray = pidKey.public.encoded
        override fun signP256(keyId: String, payload: ByteArray): ByteArray {
            check(calls.incrementAndGet() != failSigningAt) { "Injected token signing failure" }
            return Signature.getInstance("SHA256withECDSA").run {
                initSign(pidKey.private)
                update(payload)
                sign()
            }
        }
        override fun close() {}
    }

    fun <T> serve(restart: Boolean = false, action: (RemoteKeyBrokerClient) -> T): T {
        Files.createDirectories(directory)
        Pkcs11KeyBroker(catalogue, "pid-status", token(), root, clock = Instant::now,
            lifecycleClock = world.now::get, runId = horizon.runId, monotonicNanos = world.mono,
            tokenStateRoot = directory).use { broker ->
            if (restart) broker.resumeRun() else {
                val binding = fixture.binding
                check(broker.prepareProspective(manager.svid, horizon, binding.lockSha256))
                check(broker.bindBootstrapInputs(manager.svid, BootstrapInputs(binding.signerVersionId, binding.signerSpki,
                    binding.trustRootRowsSha256, binding.lockSha256, binding.sequenceZeroDigests)))
                val bootstrap = RunBootstrapJws.sign(fixture.payload, binding) { payload ->
                    Signature.getInstance("SHA256withECDSA").run {
                        initSign(fixture.key.private)
                        update(payload)
                        sign()
                    }
                }
                check(broker.acceptBootstrap(manager.svid, bootstrap))
                world.now.set(horizon.runStart.plusNanos(250_000_000))
                check(broker.acceptTimeAnchor(manager.svid, fixture.anchor0))
                val last = horizon.expiresAt.minusSeconds(60)
                val anchor = timeAnchor(fixture, 1, last, exactExpiry(last), fixture.anchor0)
                world.now.set(last.plusNanos(250_000_000))
                check(broker.acceptTimeAnchor(manager.svid, anchor))
                world.now.set(horizon.expiresAt.plusNanos(250_000_000))
            }
            val server = BrokerRpcServer(temporalTls(serverIdentity, root), InetSocketAddress("127.0.0.1", 0), broker)
            val thread = Thread(server::serve).apply { start() }
            return try {
                action(RemoteKeyBrokerClient(temporalTls(status, root), InetSocketAddress("127.0.0.1", server.localPort()),
                    "spiffe://bg-open-wallet.test/ops-keys"))
            } finally {
                server.close()
                thread.join(5_000)
                check(!thread.isAlive)
            }
        }
    }
}
