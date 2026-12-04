package bg.openwallet.infra.keys

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

/** After bootstrap, only the live SPIRE KeyManager workload SVID may use the existing CA object. */
class NormalCaServer(
    tls: SSLContext,
    address: InetSocketAddress,
    private val token: SoftHsmToken,
    private val broker: Pkcs11KeyBroker,
    stateDirectory: Path,
    trustRoot: X509Certificate,
    clock: () -> Instant = Instant::now,
) : AutoCloseable {
    private val keyIdFile = stateDirectory.resolve("spire-key-id")
    private val verifier = WorkloadIdentityVerifier(trustRoot, clock)
    private val socket = tls.serverSocketFactory.createServerSocket() as SSLServerSocket
    private val running = AtomicBoolean(true)
    private val admission = Semaphore(8)
    private val workers = Executors.newFixedThreadPool(8) { runnable ->
        Thread(runnable, "normal-ca-worker").apply { isDaemon = true }
    }
    private val publicSpki = token.loadExistingP256(CA_KEY)
    private val fingerprint = MessageDigest.getInstance("SHA-256").digest(publicSpki)
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }

    init {
        require(Files.isRegularFile(stateDirectory.resolve("bootstrap-retired")))
        require(Files.isRegularFile(keyIdFile)) { "bootstrap did not create the SPIRE CA key" }
        socket.needClientAuth = true
        socket.enabledProtocols = arrayOf("TLSv1.3")
        socket.bind(address)
    }

    fun serve() {
        while (running.get()) {
            val peer = try { socket.accept() as SSLSocket } catch (failure: IOException) {
                if (!running.get()) return
                throw failure
            }
            if (!admission.tryAcquire()) {
                runCatching { peer.close() }
                continue
            }
            try {
                workers.execute {
                    try {
                        peer.use(::handle)
                    } catch (_: IOException) {
                        /* malformed peers cannot stop the listener */
                    } catch (_: KeyBrokerRefusalException) {
                        /* unauthenticated or refused peers cannot stop the listener */
                    } catch (_: IllegalArgumentException) {
                        /* malformed peer input cannot stop the listener */
                    } finally {
                        admission.release()
                    }
                }
            } catch (_: Exception) {
                admission.release()
                runCatching { peer.close() }
            }
        }
    }

    private fun handle(peer: SSLSocket) {
        peer.enabledProtocols = arrayOf("TLSv1.3")
        peer.soTimeout = 10_000
        peer.startHandshake()
        val chain = peer.session.peerCertificates.map {
            (it as? X509Certificate)?.encoded ?: throw IOException("non-X509 SPIRE peer")
        }
        if (verifier.verifiedSpiffeId(WorkloadSvid(chain)) != SpiffeTrustDomain.id("ops-iam/spire-keymanager")) {
            throw IOException("wrong SPIRE CA workload")
        }
        val input = DataInputStream(peer.inputStream)
        val output = DataOutputStream(peer.outputStream)
        if (input.readInt() != CA_WIRE_MAGIC) throw IOException("CA protocol mismatch")
        if ((0 until 4).any { input.readUTF().isNotEmpty() }) throw IOException("bootstrap capability on normal CA endpoint")
        val keyId = Files.readString(keyIdFile)
        try {
            when (input.readUnsignedByte()) {
                2 -> {
                    if (input.readUTF() != keyId) throw IOException("unknown SPIRE CA key")
                    output.writeByte(0); output.writeFrame(publicSpki); output.writeUTF(fingerprint)
                }
                3 -> {
                    output.writeByte(0); output.writeByte(1)
                    output.writeUTF(keyId); output.writeFrame(publicSpki); output.writeUTF(fingerprint)
                }
                4 -> {
                    if (input.readUTF() != keyId || input.readUnsignedByte() != 5) {
                        throw IOException("wrong SPIRE CA key or hash")
                    }
                    val payload = input.readFrame()
                    val signature = broker.signCaDigestForVerifiedSpire(payload)
                    output.writeByte(0); output.writeFrame(signature); output.writeUTF(fingerprint)
                }
                else -> throw IOException("normal endpoint cannot create, rotate or retire the CA key")
            }
        } catch (_: Exception) {
            output.writeByte(1)
        }
        output.flush()
    }

    override fun close() { running.set(false); runCatching { socket.close() }; workers.shutdownNow() }
}
