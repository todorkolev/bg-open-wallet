package bg.openwallet.adapters.rpregca

import java.io.ByteArrayInputStream
import java.io.IOException
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** Persisted revocation record of one WRPRC serial. */
data class RpCaRevocationRecord(val reason: RevocationReason, val revokedAt: Instant)

/**
 * Complete persisted state of an [RpRegistrationCa]: issued certificates, current revocations and
 * the last issued CRL number (0 = no CRL issued yet).
 *
 * [caSpkiSha256Hex] binds the state to exactly one CA key (lower-case SHA-256 hex of the CA
 * certificate's SubjectPublicKeyInfo). A non-empty state without a binding, or bound to another
 * CA key, is refused by the CA. [version] is a monotonic commit counter maintained by the store:
 * every durable commit strictly increases it, so a stale writer cannot overwrite a newer state.
 */
data class RpCaState(
    val issued: Map<BigInteger, IssuedWrprc> = emptyMap(),
    val revocations: Map<BigInteger, RpCaRevocationRecord> = emptyMap(),
    val crlNumber: Long = 0L,
    val caSpkiSha256Hex: String? = null,
    val version: Long = 0L,
) {
    init {
        require(crlNumber >= 0L) { "crlNumber must not be negative" }
        require(version >= 0L) { "version must not be negative" }
        require(caSpkiSha256Hex == null || caSpkiSha256Hex.matches(SHA256_HEX)) {
            "caSpkiSha256Hex must be 64 lower-case hex characters"
        }
    }

    /** True when nothing has ever been issued, revoked or published under this state. */
    val isPristine: Boolean get() = issued.isEmpty() && revocations.isEmpty() && crlNumber == 0L

    override fun toString(): String =
        "RpCaState(version=$version, issued=${issued.size}, revocations=${revocations.size}, crlNumber=$crlNumber, " +
            "bound=${caSpkiSha256Hex != null})"

    companion object {
        val EMPTY: RpCaState = RpCaState()
        private val SHA256_HEX = Regex("^[0-9a-f]{64}$")
    }
}

/**
 * Persistence seam for WRPRC CA state.
 *
 * - [load] must throw when the persisted state is missing (unless the store was explicitly
 *   initialised), unreadable or corrupt. The CA fails closed on any load error and NEVER treats a
 *   failure as the empty state (that would reset `CRLNumber` to 1 and forget revocations).
 * - [update] atomically reads the current state, applies `transform` and durably commits the
 *   result (or leaves the previous state untouched when `transform` or the write throws). When
 *   `transform` returns the very same instance, nothing is written. Implementations shared between
 *   processes MUST serialise [update] with an inter-process lock and increase [RpCaState.version].
 * - [commit] is a compare-and-swap: it succeeds only when `state.version` equals the currently
 *   persisted version (i.e. `state` was derived from the latest durable state).
 */
interface RpCaStateStore {
    fun load(): RpCaState

    fun commit(state: RpCaState)

    fun update(transform: (RpCaState) -> RpCaState): RpCaState {
        val current = load()
        val next = transform(current)
        if (next === current) return current
        commit(next)
        return next
    }
}

/** Raised by a store when a compare-and-swap commit is attempted from a stale state version. */
class RpCaStateConflictException(message: String) : IOException(message)

/** Process-local state store (default). State is lost on restart. */
class InMemoryRpCaStateStore : RpCaStateStore {
    private val guard = ReentrantLock()

    @Volatile
    private var current: RpCaState = RpCaState.EMPTY

    override fun load(): RpCaState = current

    override fun commit(state: RpCaState): Unit = guard.withLock {
        if (state.version != current.version) {
            throw RpCaStateConflictException("stale WRPRC CA state version ${state.version} (current ${current.version})")
        }
        current = state.copy(version = Math.addExact(current.version, 1L))
    }

    override fun update(transform: (RpCaState) -> RpCaState): RpCaState = guard.withLock {
        val before = current
        val next = transform(before)
        if (next === before) return@withLock before
        current = next.copy(version = Math.addExact(before.version, 1L))
        current
    }
}

/**
 * Durable file-backed WRPRC CA state store.
 *
 * - Every read and write runs under an exclusive inter-process [FileChannel.lock] on a sibling
 *   `<name>.lock` file (plus an in-JVM lock, since one JVM cannot hold two overlapping channel
 *   locks), so several CA processes sharing one volume never interleave read-modify-write cycles.
 * - Each commit writes a temp file in the same directory, fsyncs it, atomically renames it over
 *   [path] (`ATOMIC_MOVE`, no non-atomic fallback) and fsyncs the directory.
 * - The persisted state carries a strictly monotonic `version`; [commit] is compare-and-swap on it.
 * - A MISSING state file is an error unless the operator explicitly opted in with
 *   [initializeIfMissing] (first deployment) or called [initializeNewStore]. A lost or mis-mounted
 *   volume therefore fails closed instead of silently restarting CRL numbering at 1.
 */
class FileRpCaStateStore internal constructor(
    private val path: Path,
    private val initializeIfMissing: Boolean,
    private val maxStateBytes: Long,
) : RpCaStateStore {
    constructor(path: Path, initializeIfMissing: Boolean = false) : this(path, initializeIfMissing, MAX_STATE_BYTES)

    private val lockPath: Path = path.resolveSibling("${path.fileName}.lock")

    init {
        require(path.fileName != null) { "state path must name a file" }
        require(maxStateBytes in 1..MAX_STATE_BYTES) { "invalid WRPRC CA state size limit" }
    }

    /**
     * Explicitly creates a brand-new, empty state file. Fails when any state already exists, so an
     * operator cannot accidentally wipe a CA's issuance and revocation history.
     */
    fun initializeNewStore(): Unit = locked {
        if (Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("WRPRC CA state already exists at $path; refusing to re-initialise")
        }
        writeUnlocked(RpCaState.EMPTY)
    }

    override fun load(): RpCaState = locked { readUnlocked() }

    override fun commit(state: RpCaState): Unit = locked {
        val current = readUnlocked()
        if (state.version != current.version) {
            throw RpCaStateConflictException("stale WRPRC CA state version ${state.version} (persisted ${current.version})")
        }
        writeUnlocked(state.copy(version = Math.addExact(current.version, 1L)))
    }

    override fun update(transform: (RpCaState) -> RpCaState): RpCaState = locked {
        val current = readUnlocked()
        val next = transform(current)
        if (next === current) return@locked current
        val committed = next.copy(version = Math.addExact(current.version, 1L))
        writeUnlocked(committed)
        committed
    }

    private fun writeUnlocked(state: RpCaState) {
        val bytes = encode(state)
        if (bytes.size > maxStateBytes) {
            throw IOException("Encoded WRPRC CA state exceeds the $maxStateBytes-byte limit")
        }
        atomicWriteRpCaState(path, bytes)
    }

    private fun readUnlocked(): RpCaState {
        if (Files.isSymbolicLink(path)) throw IOException("WRPRC CA state path must not be a symbolic link: $path")
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            if (initializeIfMissing) return RpCaState.EMPTY
            throw IOException(
                "WRPRC CA state file is missing at $path; refusing to start from an empty state " +
                    "(initialise explicitly for a new CA)",
            )
        }
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.size(path) > maxStateBytes) {
            throw IOException("WRPRC CA state at $path is not a bounded regular file")
        }
        return decode(Files.readAllBytes(path))
    }

    private fun decode(bytes: ByteArray): RpCaState {
        val text = try {
            StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString()
        } catch (failure: Exception) {
            throw IOException("WRPRC CA state at $path is not valid UTF-8", failure)
        }
        val lines = text.split('\n').filter(String::isNotEmpty)
        if (lines.firstOrNull() != HEADER) throw IOException("unrecognised WRPRC CA state header in $path")
        var version: Long? = null
        var crlNumber: Long? = null
        var caSpki: String? = null
        var caSeen = false
        val issued = linkedMapOf<BigInteger, IssuedWrprc>()
        val revocations = linkedMapOf<BigInteger, RpCaRevocationRecord>()
        try {
            for (line in lines.drop(1)) {
                val parts = line.split(' ')
                when {
                    parts.size == 2 && parts[0] == "version" && version == null -> version = parseNonNegative(parts[1])
                    parts.size == 2 && parts[0] == "ca" && !caSeen -> {
                        caSeen = true
                        caSpki = if (parts[1] == "-") null else parts[1]
                    }
                    parts.size == 2 && parts[0] == "crl" && crlNumber == null -> crlNumber = parseNonNegative(parts[1])
                    parts.size == 8 && parts[0] == "issued" -> {
                        val serial = parseSerial(parts[1])
                        if (serial in issued) throw IOException("duplicate issued serial in $path")
                        issued[serial] = decodeIssued(serial, parts)
                    }
                    parts.size == 4 && parts[0] == "revoked" -> {
                        val serial = parseSerial(parts[1])
                        if (serial in revocations) throw IOException("duplicate revoked serial in $path")
                        revocations[serial] = RpCaRevocationRecord(
                            RevocationReason.valueOf(parts[2]),
                            Instant.ofEpochSecond(parseNonNegative(parts[3])),
                        )
                    }
                    else -> throw IOException("malformed WRPRC CA state line in $path")
                }
            }
            if (!caSeen) throw IOException("missing CA key binding in $path")
            return RpCaState(
                issued = issued,
                revocations = revocations,
                crlNumber = crlNumber ?: throw IOException("missing CRL number in $path"),
                caSpkiSha256Hex = caSpki,
                version = version ?: throw IOException("missing state version in $path"),
            )
        } catch (failure: IOException) {
            throw failure
        } catch (failure: Exception) {
            throw IOException("corrupt WRPRC CA state in $path", failure)
        }
    }

    private fun encode(state: RpCaState): ByteArray = buildString {
        append(HEADER).append('\n')
        append("version ").append(state.version).append('\n')
        append("ca ").append(state.caSpkiSha256Hex ?: "-").append('\n')
        append("crl ").append(state.crlNumber).append('\n')
        for ((serial, entry) in state.issued.toSortedMap()) {
            append("issued ").append(serial.toString(16)).append(' ')
                .append(B64E.encodeToString(entry.certificate.encoded)).append(' ')
                .append(encodeText(entry.rpIdentifier)).append(' ')
                .append(encodeText(entry.legalName)).append(' ')
                .append(encodeText(entry.countryCode)).append(' ')
                .append(encodeList(entry.entitlements)).append(' ')
                .append(encodeList(entry.intendedUses)).append('\n')
        }
        for ((serial, record) in state.revocations.toSortedMap()) {
            append("revoked ").append(serial.toString(16)).append(' ')
                .append(record.reason.name).append(' ')
                .append(record.revokedAt.epochSecond).append('\n')
        }
    }.toByteArray(StandardCharsets.UTF_8)

    private fun decodeIssued(serial: BigInteger, parts: List<String>): IssuedWrprc {
        val der = B64D.decode(parts[2])
        val certificate = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        if (!certificate.encoded.contentEquals(der)) throw IOException("non-canonical certificate DER in $path")
        if (certificate.serialNumber != serial) throw IOException("issued serial mismatch in $path")
        return IssuedWrprc(
            certificate = certificate,
            serialNumber = serial,
            rpIdentifier = decodeText(parts[3]),
            legalName = decodeText(parts[4]),
            countryCode = decodeText(parts[5]),
            entitlements = decodeList(parts[6]),
            intendedUses = decodeList(parts[7]),
            notBefore = certificate.notBefore.toInstant(),
            notAfter = certificate.notAfter.toInstant(),
            certificateSha256Hex = MessageDigest.getInstance("SHA-256").digest(der)
                .joinToString("") { "%02x".format(it.toInt() and 0xff) },
        )
    }

    private fun <T> locked(action: () -> T): T {
        val guard = JVM_LOCKS.computeIfAbsent(lockPath.toAbsolutePath().normalize()) { ReentrantLock() }
        return guard.withLock {
            val directory = lockPath.toAbsolutePath().parent ?: throw IOException("state path has no parent: $path")
            if (!Files.isDirectory(directory)) {
                throw IOException("WRPRC CA state directory is missing: $directory (volume not mounted?)")
            }
            if (Files.isSymbolicLink(lockPath)) throw IOException("WRPRC CA lock path must not be a symbolic link")
            FileChannel.open(
                lockPath,
                StandardOpenOption.CREATE,
                StandardOpenOption.READ,
                StandardOpenOption.WRITE,
                LinkOption.NOFOLLOW_LINKS,
            ).use { channel -> channel.lock().use { action() } }
        }
    }

    private companion object {
        const val HEADER = "bgow-rp-ca-state v2"
        const val MAX_STATE_BYTES = 256L * 1024L * 1024L
        val JVM_LOCKS = ConcurrentHashMap<Path, ReentrantLock>()
        val B64E: Base64.Encoder = Base64.getUrlEncoder().withoutPadding()
        val B64D: Base64.Decoder = Base64.getUrlDecoder()
        val SERIAL_HEX = Regex("^[0-9a-f]{1,40}$")
        val DECIMAL = Regex("^(0|[1-9][0-9]{0,18})$")

        fun parseSerial(value: String): BigInteger {
            if (!value.matches(SERIAL_HEX)) throw IOException("malformed serial")
            return BigInteger(value, 16)
        }

        fun parseNonNegative(value: String): Long {
            if (!value.matches(DECIMAL)) throw IOException("malformed number")
            return value.toLong()
        }

        fun encodeText(value: String): String = "~" + B64E.encodeToString(value.toByteArray(StandardCharsets.UTF_8))

        fun decodeText(value: String): String {
            if (!value.startsWith("~")) throw IOException("malformed text field")
            return String(B64D.decode(value.substring(1)), StandardCharsets.UTF_8)
        }

        fun encodeList(values: List<String>): String =
            if (values.isEmpty()) "-" else values.joinToString(",") { encodeText(it) }

        fun decodeList(value: String): List<String> =
            if (value == "-") emptyList() else value.split(',').map(::decodeText)
    }
}

private fun atomicWriteRpCaState(target: Path, bytes: ByteArray) {
    val directory = target.toAbsolutePath().parent ?: throw IOException("target has no parent directory: $target")
    if (!Files.isDirectory(directory)) throw IOException("state directory is missing: $directory")
    val temp = Files.createTempFile(directory, ".${target.fileName}.", ".tmp")
    try {
        FileChannel.open(temp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING).use { channel ->
            val buffer = ByteBuffer.wrap(bytes)
            while (buffer.hasRemaining()) channel.write(buffer)
            channel.force(true)
        }
        // No non-atomic fallback: if the filesystem cannot rename atomically, commit fails closed.
        Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        runCatching { FileChannel.open(directory, StandardOpenOption.READ).use { it.force(true) } }
    } finally {
        Files.deleteIfExists(temp)
    }
}
