package bg.openwallet.infra.keys

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermission
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Arrays
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

internal const val CA_WIRE_MAGIC = 0x42474341
internal const val CA_MAX_FRAME = 1024 * 1024
internal const val CA_MAX_CERT_CHAIN_COUNT = 8
internal const val CA_KEY = "spire-upstream-ca"
private const val CA_PROFILE = "SYNTHETIC_E2E_V1"
private const val CA_AUDIENCE = "spire-keymanager"

/** The file is a one-run capability, carried only in a 0600 tmpfs mount. */
private class BootstrapCredential(
    private val path: Path,
    runId: String,
    private val retired: Path,
) {
    private val scope: List<String>
    private val digest: ByteArray
    private val expiry: Instant
    private val active = AtomicBoolean(true)

    init {
        val initial = readFields()
        require(initial.size == 5 && initial.take(3) == listOf(runId, CA_PROFILE, CA_AUDIENCE))
        require(initial[4].matches(Regex("[0-9a-f]{64}")))
        scope = initial.take(3)
        digest = sha256(initial[4].toByteArray(Charsets.US_ASCII))
        expiry = Instant.ofEpochSecond(initial[3].toLong())
        require(!Files.exists(retired)) { "bootstrap credential was already used" }
        require(Instant.now().isBefore(expiry)) { "bootstrap credential expired" }
    }

    @Synchronized fun permits(run: String, profile: String, audience: String, supplied: String): Boolean {
        if (!active.get() || !Instant.now().isBefore(expiry) || Files.exists(retired)) return false
        if (listOf(run, profile, audience) != scope) return false
        return runCatching {
            val current = readFields()
            current.take(3) == scope && Instant.ofEpochSecond(current[3].toLong()) == expiry &&
                MessageDigest.isEqual(digest, sha256(current[4].toByteArray(Charsets.US_ASCII))) &&
                MessageDigest.isEqual(digest, sha256(supplied.toByteArray(Charsets.US_ASCII)))
        }.getOrDefault(false)
    }

    @Synchronized fun retire() {
        if (!active.compareAndSet(true, false)) error("bootstrap endpoint already retired")
        Files.writeString(retired, "retired\n", StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
        Files.deleteIfExists(path)
        Arrays.fill(digest, 0.toByte())
    }

    private fun readFields(): List<String> {
        require(Files.getFileStore(path).type() == "tmpfs") { "bootstrap credential must be on tmpfs" }
        require(Files.getPosixFilePermissions(path) == setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)) {
            "bootstrap credential must be 0600"
        }
        return Files.readString(path, Charsets.US_ASCII).trimEnd('\n').split('\n').also { require(it.size == 5) }
    }
}

/** Restricted SPIRE CA path. The same process never exposes general key operations here. */
class BootstrapCaServer(
    tls: SSLContext,
    address: InetSocketAddress,
    private val token: SoftHsmToken,
    credentialFile: Path,
    stateDirectory: Path,
    runId: String,
) : AutoCloseable {
    private val retired = stateDirectory.resolve("bootstrap-retired")
    private val keyIdFile = stateDirectory.resolve("spire-key-id")
    private val keyIdLock = Any()
    private val credential = BootstrapCredential(credentialFile, runId, retired)
    private val socket = tls.serverSocketFactory.createServerSocket() as SSLServerSocket
    private val running = AtomicBoolean(true)
    private val admission = Semaphore(8)
    private val workers = Executors.newFixedThreadPool(8) { runnable ->
        Thread(runnable, "bootstrap-ca-worker").apply { isDaemon = true }
    }
    private val publicSpki = bootstrapCaPublicSpki(token)
    private val fingerprint = sha256(publicSpki).joinToString("") { "%02x".format(it.toInt() and 0xff) }

    init {
        require(Files.isDirectory(stateDirectory))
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
                        /* refused peers cannot stop the listener */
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
        val input = DataInputStream(peer.inputStream)
        val output = DataOutputStream(peer.outputStream)
        if (input.readInt() != CA_WIRE_MAGIC) throw IOException("CA protocol mismatch")
        val run = input.readUTF()
        val profile = input.readUTF()
        val audience = input.readUTF()
        val secret = input.readUTF()
        if (!credential.permits(run, profile, audience, secret)) {
            output.writeByte(1); output.flush(); return
        }
        try {
            when (input.readUnsignedByte()) {
                1 -> { // SPIRE GenerateKey: the one synthetic CA object is never overwritten.
                    val requested = input.readUTF()
                    if (!requested.matches(Regex("[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"))) error("invalid SPIRE key ID")
                    synchronized(keyIdLock) {
                        if (Files.exists(keyIdFile)) {
                            if (Files.readString(keyIdFile) != requested) error("in-run CA rotation forbidden")
                        } else Files.writeString(keyIdFile, requested, StandardOpenOption.CREATE_NEW)
                    }
                    output.writeByte(0); output.writeFrame(publicSpki); output.writeUTF(fingerprint)
                }
                2 -> { // GetPublicKey
                    if (input.readUTF() != existingKeyId()) error("unknown SPIRE key ID")
                    output.writeByte(0); output.writeFrame(publicSpki); output.writeUTF(fingerprint)
                }
                3 -> { // GetPublicKeys
                    output.writeByte(0)
                    val id = existingKeyIdOrNull()
                    output.writeByte(if (id == null) 0 else 1)
                    if (id != null) { output.writeUTF(id); output.writeFrame(publicSpki); output.writeUTF(fingerprint) }
                }
                4 -> { // SignData: only SHA-256/P-256 with the exact CA key.
                    if (input.readUTF() != existingKeyId() || input.readUnsignedByte() != 5) error("wrong CA key or hash")
                    val data = input.readFrame()
                    val signature = token.signP256Digest(CA_KEY, data)
                    output.writeByte(0); output.writeFrame(signature); output.writeUTF(fingerprint)
                }
                5 -> { // Retire only after an authentic first broker SVID, under the token root.
                    val root = parseCertificate(input.readFrame())
                    if (!root.publicKey.encoded.contentEquals(publicSpki)) error("unbound SPIRE root")
                    root.verify(root.publicKey)
                    val chainCount = input.readUnsignedByte()
                    if (chainCount !in 1..CA_MAX_CERT_CHAIN_COUNT) error("invalid certificate chain count")
                    val chain = (0 until chainCount).map { input.readFrame() }
                    val identity = WorkloadIdentityVerifier(root, Instant::now).verifiedSpiffeId(WorkloadSvid(chain))
                    if (identity != "spiffe://bg-open-wallet.test/ops-keys") error("first SVID is not broker")
                    credential.retire()
                    output.writeByte(0)
                    output.flush()
                    runCatching { peer.close() }
                    running.set(false)
                    runCatching { socket.close() }
                    return
                }
                else -> error("unknown CA operation")
            }
        } catch (_: Exception) {
            output.writeByte(1)
        }
        output.flush()
    }

    private fun existingKeyId(): String = existingKeyIdOrNull() ?: error("SPIRE key not generated")
    private fun existingKeyIdOrNull(): String? = synchronized(keyIdLock) {
        keyIdFile.takeIf(Files::isRegularFile)?.let(Files::readString)
    }

    override fun close() { running.set(false); runCatching { socket.close() }; workers.shutdownNow(); token.close() }
}

internal fun DataInputStream.readFrame(): ByteArray {
    val count = readInt()
    if (count !in 0..CA_MAX_FRAME) throw IOException("CA frame limit")
    return ByteArray(count).also(::readFully)
}

internal fun DataOutputStream.writeFrame(bytes: ByteArray) {
    require(bytes.size <= CA_MAX_FRAME)
    writeInt(bytes.size); write(bytes)
}

private fun parseCertificate(bytes: ByteArray): X509Certificate = CertificateFactory.getInstance("X.509")
    .generateCertificate(bytes.inputStream()) as X509Certificate

private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
