package bg.openwallet.trustpublication

import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** Highest accepted (sequence number, SHA-256 digest) for one LoTL / LoTE. */
data class LoteSequenceHighWaterMark(val sequenceNumber: Long, val sha256DigestHex: String) {
    init {
        require(sequenceNumber >= 1L) { "sequenceNumber must be >= 1" }
        require(sha256DigestHex.matches(SHA256_HEX_PATTERN)) { "sha256DigestHex must be 64 lowercase hex characters" }
    }
}

/**
 * Complete persisted anti-rollback state of a [CrossBorderTrustFramework]. [version] is a strictly
 * monotonic commit counter maintained by the store (compare-and-swap token).
 */
data class LoteSequenceSnapshot(
    val lotl: LoteSequenceHighWaterMark? = null,
    val territories: Map<String, LoteSequenceHighWaterMark> = emptyMap(),
    val version: Long = 0L,
) {
    init {
        require(version >= 0L) { "version must not be negative" }
        territories.keys.forEach { require(it.matches(STORE_TERRITORY_PATTERN)) { "invalid territory: $it" } }
    }
}

/** Raised when a compare-and-swap commit is attempted from a stale snapshot version. */
class LoteSequenceConflictException(message: String) : IOException(message)

/**
 * Persistence seam for LoTL / LoTE sequence-number high-water marks so anti-rollback protection
 * survives process restarts.
 *
 * - [load] throws when the state is missing (unless explicitly initialised), unreadable or corrupt.
 * - [commit] is atomic and compare-and-swap on [LoteSequenceSnapshot.version].
 * - [update] atomically reads, transforms and commits under the store's (inter-process) lock;
 *   exceptions thrown by `transform` propagate unchanged and leave the persisted state untouched.
 *
 * Implementations throw on any load/commit failure; the framework then fails closed.
 */
interface LoteSequenceStore {
    fun load(): LoteSequenceSnapshot

    fun commit(snapshot: LoteSequenceSnapshot)

    fun update(transform: (LoteSequenceSnapshot) -> LoteSequenceSnapshot): LoteSequenceSnapshot {
        val current = load()
        val next = transform(current)
        commit(next.copy(version = current.version))
        return load()
    }
}

/** Process-local store (default). State is lost on restart. */
class InMemoryLoteSequenceStore : LoteSequenceStore {
    private val guard = ReentrantLock()

    @Volatile
    private var current: LoteSequenceSnapshot = LoteSequenceSnapshot()

    override fun load(): LoteSequenceSnapshot = current

    override fun commit(snapshot: LoteSequenceSnapshot): Unit = guard.withLock {
        if (snapshot.version != current.version) {
            throw LoteSequenceConflictException("stale LoTE sequence snapshot version ${snapshot.version} (current ${current.version})")
        }
        current = snapshot.copy(version = Math.addExact(current.version, 1L))
    }

    override fun update(transform: (LoteSequenceSnapshot) -> LoteSequenceSnapshot): LoteSequenceSnapshot = guard.withLock {
        val before = current
        current = transform(before).copy(version = Math.addExact(before.version, 1L))
        current
    }
}

/**
 * Durable file-backed store.
 *
 * - All reads and writes run under an exclusive inter-process [FileChannel.lock] on a sibling
 *   `<name>.lock` file (plus an in-JVM lock), so several verifier processes sharing one volume can
 *   never interleave read-check-write cycles and regress a high-water mark.
 * - Writes go to a temp file in the same directory, are fsynced, atomically moved over the target
 *   (`ATOMIC_MOVE`) and the directory is fsynced.
 * - A strictly monotonic `version` makes [commit] compare-and-swap.
 * - A MISSING file fails closed unless [initializeIfMissing] is explicitly set (first deployment)
 *   or [initializeNewStore] was called, so a lost or mis-mounted volume never silently resets
 *   anti-rollback protection. A corrupt file always fails closed.
 */
class FileLoteSequenceStore(
    private val path: Path,
    private val initializeIfMissing: Boolean = false,
) : LoteSequenceStore {
    private val lockPath: Path = path.resolveSibling("${path.fileName}.lock")

    /** Creates a brand-new empty store; refuses when state already exists. */
    fun initializeNewStore(): Unit = locked {
        if (Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("LoTE sequence store already exists at $path; refusing to re-initialise")
        }
        atomicWrite(path, encode(LoteSequenceSnapshot()))
    }

    override fun load(): LoteSequenceSnapshot = locked { readUnlocked() }

    override fun commit(snapshot: LoteSequenceSnapshot): Unit = locked {
        val current = readUnlocked()
        if (snapshot.version != current.version) {
            throw LoteSequenceConflictException("stale LoTE sequence snapshot version ${snapshot.version} (persisted ${current.version})")
        }
        atomicWrite(path, encode(snapshot.copy(version = Math.addExact(current.version, 1L))))
    }

    override fun update(transform: (LoteSequenceSnapshot) -> LoteSequenceSnapshot): LoteSequenceSnapshot = locked {
        val current = readUnlocked()
        val committed = transform(current).copy(version = Math.addExact(current.version, 1L))
        atomicWrite(path, encode(committed))
        committed
    }

    private fun readUnlocked(): LoteSequenceSnapshot {
        if (Files.isSymbolicLink(path)) throw IOException("LoTE sequence store must not be a symbolic link: $path")
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            if (initializeIfMissing) return LoteSequenceSnapshot()
            throw IOException("LoTE sequence store is missing at $path; refusing to reset anti-rollback state")
        }
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.size(path) > MAX_STORE_BYTES) {
            throw IOException("LoTE sequence store at $path is not a bounded regular file")
        }
        val lines = String(Files.readAllBytes(path), StandardCharsets.UTF_8).split('\n').filter(String::isNotEmpty)
        if (lines.firstOrNull() != HEADER) throw IOException("unrecognised LoTE sequence store header in $path")
        var version: Long? = null
        var lotl: LoteSequenceHighWaterMark? = null
        val territories = linkedMapOf<String, LoteSequenceHighWaterMark>()
        for (line in lines.drop(1)) {
            val parts = line.split(' ')
            try {
                when {
                    parts.size == 2 && parts[0] == "version" && version == null -> version = parseDecimal(parts[1])
                    parts.size == 3 && parts[0] == "lotl" && lotl == null ->
                        lotl = LoteSequenceHighWaterMark(parseDecimal(parts[1]), parts[2])
                    parts.size == 4 && parts[0] == "territory" && parts[1] !in territories ->
                        territories[parts[1]] = LoteSequenceHighWaterMark(parseDecimal(parts[2]), parts[3])
                    else -> throw IOException("malformed LoTE sequence store line in $path")
                }
            } catch (failure: IllegalArgumentException) {
                throw IOException("malformed LoTE sequence store entry in $path", failure)
            }
        }
        return try {
            LoteSequenceSnapshot(lotl, territories, version ?: throw IOException("missing version in $path"))
        } catch (failure: IllegalArgumentException) {
            throw IOException("invalid LoTE sequence store content in $path", failure)
        }
    }

    private fun encode(snapshot: LoteSequenceSnapshot): ByteArray = buildString {
        append(HEADER).append('\n')
        append("version ").append(snapshot.version).append('\n')
        snapshot.lotl?.let { append("lotl ").append(it.sequenceNumber).append(' ').append(it.sha256DigestHex).append('\n') }
        for ((territory, mark) in snapshot.territories.toSortedMap()) {
            append("territory ").append(territory).append(' ')
                .append(mark.sequenceNumber).append(' ').append(mark.sha256DigestHex).append('\n')
        }
    }.toByteArray(StandardCharsets.UTF_8)

    private fun <T> locked(action: () -> T): T {
        val guard = JVM_LOCKS.computeIfAbsent(lockPath.toAbsolutePath().normalize()) { ReentrantLock() }
        return guard.withLock {
            val directory = lockPath.toAbsolutePath().parent ?: throw IOException("store path has no parent: $path")
            if (!Files.isDirectory(directory)) {
                throw IOException("LoTE sequence store directory is missing: $directory (volume not mounted?)")
            }
            if (Files.isSymbolicLink(lockPath)) throw IOException("LoTE sequence lock path must not be a symbolic link")
            FileChannel.open(
                lockPath, StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS,
            ).use { channel -> channel.lock().use { action() } }
        }
    }

    private companion object {
        const val HEADER = "bgow-lote-sequence-store v2"
        const val MAX_STORE_BYTES = 1L * 1024L * 1024L
        val JVM_LOCKS = ConcurrentHashMap<Path, ReentrantLock>()
        val DECIMAL = Regex("^(0|[1-9][0-9]{0,18})$")

        fun parseDecimal(value: String): Long {
            if (!value.matches(DECIMAL)) throw IOException("malformed number")
            return value.toLong()
        }
    }
}

internal fun atomicWrite(target: Path, bytes: ByteArray) {
    val directory = target.toAbsolutePath().parent ?: throw IOException("target has no parent directory: $target")
    Files.createDirectories(directory)
    val temp = Files.createTempFile(directory, ".${target.fileName}.", ".tmp")
    try {
        FileChannel.open(temp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING).use { channel ->
            val buffer = java.nio.ByteBuffer.wrap(bytes)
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

private val SHA256_HEX_PATTERN = Regex("^[0-9a-f]{64}$")
private val STORE_TERRITORY_PATTERN = Regex("^[A-Z]{2}$")
