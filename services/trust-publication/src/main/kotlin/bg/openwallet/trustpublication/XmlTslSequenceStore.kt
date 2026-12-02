package bg.openwallet.trustpublication

import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** Highest accepted (TSLSequenceNumber, SHA-256 digest) of one ETSI TS 119 612 XML list (EU LOTL or member-state TSL). */
data class XmlTslHighWaterMark(val sequenceNumber: Long, val sha256DigestHex: String) {
    init {
        require(sequenceNumber >= 1L) { "sequenceNumber must be >= 1" }
        require(sha256DigestHex.matches(XML_TSL_SHA256_HEX)) { "sha256DigestHex must be 64 lowercase hex characters" }
    }
}

/**
 * L3: anti-rollback high-water marks for XML LOTL / TSL lists, keyed by list ([EU_LOTL_KEY] or an ISO 3166-1
 * alpha-2 territory). Prevents an attacker (or a stale mirror) from substituting an older, still-unexpired signed
 * list once a newer one has been accepted.
 *
 * - [get] returns the last accepted mark (or `null`); it throws when the state cannot be read (fail closed).
 * - [advance] atomically re-checks [mark] against the persisted mark and records it; it throws
 *   [XmlTslVerificationException] with [XmlTslRefusalReason.SEQUENCE_NUMBER_ROLLBACK] when [mark] is older than,
 *   or conflicts at the same sequence number with, the recorded one.
 */
interface XmlTslSequenceStore {
    fun get(listKey: String): XmlTslHighWaterMark?

    fun advance(listKey: String, mark: XmlTslHighWaterMark)

    companion object {
        const val EU_LOTL_KEY: String = "EU"

        internal fun requireKey(listKey: String) {
            require(listKey.matches(XML_TSL_STORE_KEY)) { "invalid list key" }
        }

        /** Throws SEQUENCE_NUMBER_ROLLBACK when [candidate] is not acceptable after [previous]. */
        internal fun checkNotOlder(listKey: String, previous: XmlTslHighWaterMark?, candidate: XmlTslHighWaterMark) {
            if (previous == null) return
            if (candidate.sequenceNumber < previous.sequenceNumber) {
                throw XmlTslVerificationException(
                    XmlTslRefusalReason.SEQUENCE_NUMBER_ROLLBACK,
                    "$listKey XML TSL sequence number rollback: current=${candidate.sequenceNumber} < previous=${previous.sequenceNumber}",
                )
            }
            if (candidate.sequenceNumber == previous.sequenceNumber && candidate.sha256DigestHex != previous.sha256DigestHex) {
                throw XmlTslVerificationException(
                    XmlTslRefusalReason.SEQUENCE_NUMBER_ROLLBACK,
                    "$listKey XML TSL conflicting digest at equal sequence number ${candidate.sequenceNumber}",
                )
            }
        }
    }
}

/** Process-local XML TSL high-water marks (default). State is lost on restart. */
class InMemoryXmlTslSequenceStore : XmlTslSequenceStore {
    private val marks = ConcurrentHashMap<String, XmlTslHighWaterMark>()

    override fun get(listKey: String): XmlTslHighWaterMark? {
        XmlTslSequenceStore.requireKey(listKey)
        return marks[listKey]
    }

    override fun advance(listKey: String, mark: XmlTslHighWaterMark) {
        XmlTslSequenceStore.requireKey(listKey)
        marks.compute(listKey) { _, previous ->
            XmlTslSequenceStore.checkNotOlder(listKey, previous, mark)
            if (previous != null && previous.sequenceNumber > mark.sequenceNumber) previous else mark
        }
    }
}

/**
 * Durable XML TSL high-water marks: line-oriented file updated under an exclusive inter-process lock on a sibling
 * `<name>.lock` file with atomic replace. A MISSING file fails closed unless [initializeIfMissing] is set (first
 * deployment), so a lost volume never silently resets anti-rollback protection; a corrupt file always fails closed.
 */
class FileXmlTslSequenceStore(
    private val path: Path,
    private val initializeIfMissing: Boolean = false,
) : XmlTslSequenceStore {
    private val lockPath: Path = path.resolveSibling("${path.fileName}.lock")

    override fun get(listKey: String): XmlTslHighWaterMark? {
        XmlTslSequenceStore.requireKey(listKey)
        return locked { readUnlocked()[listKey] }
    }

    override fun advance(listKey: String, mark: XmlTslHighWaterMark) {
        XmlTslSequenceStore.requireKey(listKey)
        locked {
            val current = readUnlocked()
            val previous = current[listKey]
            XmlTslSequenceStore.checkNotOlder(listKey, previous, mark)
            if (previous != mark) {
                atomicWrite(path, encode(current + (listKey to mark)))
            }
        }
    }

    private fun readUnlocked(): Map<String, XmlTslHighWaterMark> {
        if (Files.isSymbolicLink(path)) throw IOException("XML TSL sequence store must not be a symbolic link")
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            if (initializeIfMissing) return emptyMap()
            throw IOException("XML TSL sequence store is missing; refusing to reset anti-rollback state")
        }
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.size(path) > MAX_STORE_BYTES) {
            throw IOException("XML TSL sequence store is not a bounded regular file")
        }
        val lines = String(Files.readAllBytes(path), StandardCharsets.UTF_8).split('\n').filter(String::isNotEmpty)
        if (lines.firstOrNull() != HEADER) throw IOException("unrecognised XML TSL sequence store header")
        val marks = linkedMapOf<String, XmlTslHighWaterMark>()
        for (line in lines.drop(1)) {
            val parts = line.split(' ')
            if (parts.size != 4 || parts[0] != "list" || !parts[1].matches(XML_TSL_STORE_KEY) || parts[1] in marks || !parts[2].matches(DECIMAL)) {
                throw IOException("malformed XML TSL sequence store line")
            }
            marks[parts[1]] = try {
                XmlTslHighWaterMark(parts[2].toLong(), parts[3])
            } catch (failure: IllegalArgumentException) {
                throw IOException("malformed XML TSL sequence store entry", failure)
            }
        }
        return marks
    }

    private fun encode(marks: Map<String, XmlTslHighWaterMark>): ByteArray = buildString {
        append(HEADER).append('\n')
        for ((key, mark) in marks.toSortedMap()) {
            append("list ").append(key).append(' ').append(mark.sequenceNumber).append(' ').append(mark.sha256DigestHex).append('\n')
        }
    }.toByteArray(StandardCharsets.UTF_8)

    private fun <T> locked(action: () -> T): T {
        val guard = JVM_LOCKS.computeIfAbsent(lockPath.toAbsolutePath().normalize()) { ReentrantLock() }
        return guard.withLock {
            val directory = lockPath.toAbsolutePath().parent ?: throw IOException("store path has no parent")
            if (!Files.isDirectory(directory)) throw IOException("XML TSL sequence store directory is missing (volume not mounted?)")
            if (Files.isSymbolicLink(lockPath)) throw IOException("XML TSL sequence lock path must not be a symbolic link")
            FileChannel.open(
                lockPath, StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS,
            ).use { channel -> channel.lock().use { action() } }
        }
    }

    private companion object {
        const val HEADER = "bgow-xml-tsl-sequence-store v1"
        const val MAX_STORE_BYTES = 64L * 1024L
        val JVM_LOCKS = ConcurrentHashMap<Path, ReentrantLock>()
        val DECIMAL = Regex("^[1-9][0-9]{0,18}$")
    }
}

private val XML_TSL_SHA256_HEX = Regex("^[0-9a-f]{64}$")
private val XML_TSL_STORE_KEY = Regex("^[A-Z]{2}$")
