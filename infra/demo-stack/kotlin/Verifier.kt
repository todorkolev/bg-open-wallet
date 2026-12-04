package bg.openwallet.demostack

import bg.openwallet.validationservice.PidSdJwtIssuerTrust
import bg.openwallet.validationservice.ValidationService
import bg.openwallet.verifier.OnlineRequestBuilder
import bg.openwallet.verifier.OnlinePresentationValidation
import bg.openwallet.verifier.PresentationBackend
import bg.openwallet.verifier.ProjectionBinding
import bg.openwallet.verifier.RpRegistryProjection
import bg.openwallet.verifier.SignedRpRegistryProjection
import bg.openwallet.verifier.SystemEntropy
import bg.openwallet.verifier.ValidatedPidPresentation
import bg.openwallet.verifier.ValidationObservation
import bg.openwallet.verifier.VerifiedPresentation
import bg.openwallet.verifier.VerifierHttpServer
import bg.openwallet.verifier.loadSyntheticPidRpAccess
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Path
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit

private const val MAX_BRIDGE_CONNECTIONS = 64
private const val BRIDGE_SOCKET_TIMEOUT_MS = 30_000

internal fun verifier() {
    val credentials = loadSyntheticPidRpAccess(material.resolve("rp-access.p12"))
    val issuerRoot = Files.newInputStream(Path.of("/run/material/pid-iaca.der")).use {
        CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
    }
    val sdJwtIssuerRoot = Files.newInputStream(Path.of("/run/material/pid-sd-jwt-ca.der")).use {
        CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
    }
    val registry = LocalRpRegistryProjection()
    val builder = OnlineRequestBuilder(clock, SystemEntropy(), credentials, hash(issuerRoot.publicKey.encoded).copyOf(20))
    val issuerSigner = Files.readAllBytes(Path.of("/run/material/pid-sd-jwt.pub"))
    val validation = ValidationService(PidSdJwtIssuerTrust("https://pid.bg-open-wallet.test", listOf(issuerSigner)))
    val receiptKey = publicKey("pid-receipt")
    val runId = run
    val pid = ValidatedPidPresentation(clock, sdJwtIssuerRoot.encoded, LocalPidStatusProjection(runId, publicKey("demo-pid-status")), validation)
    val backend = PresentationBackend(runId, clock, builder, registry, OnlinePresentationValidation { envelope, context ->
        val parts = envelope.split('!', limit = 4)
        if (parts.size != 3 || !validPidActivation(parts[0].substringBefore('~'), parts[1], parts[2], receiptKey, runId, clock.instant())) {
            VerifiedPresentation(ValidationObservation.STATUS_INVALID, setOf("STATUS_INVALID"))
        } else {
            pid.verify(parts[0], context)
        }
    })
    val edge = InetAddress.ofLiteral(env("BGOW_VERIFIER_EDGE_ADDRESS"))
    val service = VerifierHttpServer(
        InetSocketAddress("127.0.0.1", 0), backend, env("BGOW_VERIFIER_BACKEND_TOKEN"),
        trustedProxyCidrs = listOf("127.0.0.1/32"),
    )
    service.start()
    val health = server(8082).apply { health(); start() }
    val ingress = ServerSocket(8080)
    Runtime.getRuntime().addShutdownHook(Thread {
        try {
            ingress.close()
            health.stop(0)
            service.close()
        } finally {
            backend.close()
            registry.close()
        }
    })
    // Only the edge may forward client identity through the loopback bridge.
    val bridgePermits = Semaphore(MAX_BRIDGE_CONNECTIONS)
    while (!ingress.isClosed) {
        val inbound = ingress.accept()
        if (inbound.inetAddress != edge || !bridgePermits.tryAcquire()) {
            runCatching { inbound.close() }
            continue
        }
        try {
            inbound.soTimeout = BRIDGE_SOCKET_TIMEOUT_MS
            Thread.startVirtualThread {
                try {
                    inbound.use { client ->
                        runCatching {
                            Socket("127.0.0.1", service.port).use { target ->
                                target.soTimeout = BRIDGE_SOCKET_TIMEOUT_MS
                                val upload = Thread.startVirtualThread {
                                    runCatching { client.getInputStream().transferTo(target.getOutputStream()); target.shutdownOutput() }
                                }
                                try { target.getInputStream().transferTo(client.getOutputStream()) }
                                finally { client.close(); upload.join() }
                            }
                        }
                    }
                } finally {
                    bridgePermits.release()
                }
            }
        } catch (_: Throwable) {
            bridgePermits.release()
            runCatching { inbound.close() }
        }
    }
}


/** Refresh the local read-only publication on a timer. Admissions stay offline. */
private class LocalRpRegistryProjection : RpRegistryProjection, AutoCloseable {
    private val delegate = SignedRpRegistryProjection(run, clock, publicKey(rpProjectionKey))
    private val executor = Executors.newSingleThreadScheduledExecutor()
    private var accepted = emptyList<String>()
    @Volatile private var available = false

    init {
        refresh()
        executor.scheduleWithFixedDelay(::refresh, 250, 250, TimeUnit.MILLISECONDS)
    }

    private fun refresh() {
        try {
            val bytes = Files.newInputStream(rpProjectionPath).use { it.readNBytes(9_000_001) }
            require(bytes.size <= 9_000_000)
            val node = json.readTree(bytes)
            require(node.isArray && node.size() in 1..1025)
            val chain = node.toList().map { it.takeIf { it.isString }?.asString() ?: error("Missing compact projection") }
            require(chain.size >= accepted.size && chain.take(accepted.size) == accepted)
            if (chain.size > accepted.size) {
                delegate.accept(chain.drop(accepted.size).map { it.toByteArray(Charsets.US_ASCII) })
                accepted = chain
            }
            available = true
        } catch (_: Exception) {
            available = false
        }
    }

    override fun registeredBinding(runId: String, rpId: String): ProjectionBinding? =
        if (available) delegate.registeredBinding(runId, rpId) else null

    override fun close() { executor.shutdownNow() }
}
