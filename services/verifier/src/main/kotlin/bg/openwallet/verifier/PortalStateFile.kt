package bg.openwallet.verifier

import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.channels.OverlappingFileLockException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.nio.file.StandardOpenOption.CREATE
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyFactory
import java.security.KeyPair
import java.security.spec.PKCS8EncodedKeySpec
import java.time.Instant
import java.util.Base64
import java.util.concurrent.TimeUnit

private val PRIVATE_DIRECTORY = PosixFilePermissions.fromString("rwx------")
private val PRIVATE_FILE = PosixFilePermissions.fromString("rw-------")
private const val MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
private const val SNAPSHOT_VERSION = 2L
private val RUN_ID = Regex("[A-Za-z0-9_-]{21}[AQgw]")

/** One verifier owns the state. When it exits, the expiry worker can take the same lock. */
internal class PortalStateFile private constructor(
    private val directory: Path, private val runId: String, createDirectory: Boolean,
) : AutoCloseable {
    constructor(directory: Path, runId: String) : this(directory, runId, true)

    private class InUse : IllegalStateException("Verifier portal state already has an owner")

    private val prefix = "portal-$runId-"
    private val file = directory.resolve("portal-$runId.json")
    private val sourceKeyFile = directory.resolve("portal-$runId-source.key")
    private val lockPath: Path
    private val lockChannel: FileChannel

    init {
        require(RUN_ID.matches(runId))
        if (createDirectory && Files.notExists(directory, NOFOLLOW_LINKS)) {
            try {
                Files.createDirectory(directory, PosixFilePermissions.asFileAttribute(PRIVATE_DIRECTORY))
            } catch (_: FileAlreadyExistsException) {
                // Another process created the directory. Validate it before opening the lock.
            }
        }
        require(Files.isDirectory(directory, NOFOLLOW_LINKS) &&
            Files.getPosixFilePermissions(directory, NOFOLLOW_LINKS) == PRIVATE_DIRECTORY) {
            "Verifier state directory must have mode 0700"
        }
        lockPath = directory.toRealPath().resolve("portal-$runId.lock")
        // Closing a competing channel in the same JVM can release process-wide OS locks.
        synchronized(localLocks) { if (!localLocks.add(lockPath)) throw InUse() }
        try {
            lockChannel = FileChannel.open(lockPath, setOf(CREATE, WRITE, NOFOLLOW_LINKS),
                PosixFilePermissions.asFileAttribute(PRIVATE_FILE))
            try {
                // A restarting verifier can wait briefly for an in-progress expiry sweep.
                val waitNanos = if (createDirectory) TimeUnit.SECONDS.toNanos(3) else 0L
                val started = System.nanoTime()
                while (lockChannel.tryLock() == null) {
                    if (System.nanoTime() - started >= waitNanos) throw InUse()
                    Thread.sleep(25)
                }
                Files.newDirectoryStream(directory, "$prefix*.tmp").use { entries ->
                    entries.forEach { Files.delete(it) }
                }
            } catch (failure: Exception) {
                lockChannel.close()
                if (failure is OverlappingFileLockException) throw InUse()
                throw failure
            }
        } catch (failure: Exception) {
            synchronized(localLocks) { localLocks.remove(lockPath) }
            throw failure
        }
    }

    @Synchronized
    override fun close() {
        if (!lockChannel.isOpen) return
        try {
            lockChannel.close()
        } finally {
            synchronized(localLocks) { localLocks.remove(lockPath) }
        }
    }

    fun read(): Map<String, Any?>? {
        if (Files.notExists(file, NOFOLLOW_LINKS)) return null
        val bytes = readPrivateFile(file, MAX_SNAPSHOT_BYTES)
        return try {
            StrictJson.objectValue(bytes).also { require(it["version"] in setOf(1L, SNAPSHOT_VERSION) && it["runId"] == runId) }
        } finally {
            bytes.fill(0)
        }
    }

    fun sourceKey(snapshot: Map<String, Any?>?): ByteArray {
        if (Files.notExists(sourceKeyFile, NOFOLLOW_LINKS)) {
            check(snapshot?.get("version") != SNAPSHOT_VERSION) { "Verifier session source key is missing" }
            val key = SystemEntropy().bytes(32)
            try {
                writePrivateFile(sourceKeyFile, key)
            } finally {
                key.fill(0)
            }
        }
        return readPrivateFile(sourceKeyFile, 32).also { require(it.size == 32) }
    }

    fun write(state: Map<String, Any?>, version: Long = SNAPSHOT_VERSION) {
        if (state.obj("sessions").isEmpty()) {
            if (Files.deleteIfExists(file)) syncDirectory()
            return
        }
        val bytes = CanonicalJson.bytes(state + mapOf("version" to version, "runId" to runId))
        try {
            check(bytes.size <= MAX_SNAPSHOT_BYTES) { "Verifier state exceeds its size limit" }
            writePrivateFile(file, bytes)
        } finally {
            bytes.fill(0)
        }
    }

    fun purgeExpired(snapshot: Map<String, Any?>, now: Instant): Map<String, Any?> {
        val savedSessions = snapshot.obj("sessions")
        val sessions = savedSessions.filterKeys { now.isBefore(savedSessions.obj(it).instant("expiresAt")) }
        val owned = sessions.keys.flatMap { sessions.obj(it).obj("requests").keys }.toSet()
        val savedTerminal = snapshot.obj("terminal")
        val terminal = savedTerminal.filterKeys { key ->
            key in owned && now.isBefore(savedTerminal.obj(key).instant("expiresAt"))
        }.toMutableMap()
        val savedRequests = snapshot.obj("requests")
        val requests = savedRequests.filterKeys { id ->
            val key = sha256Hex(id.toByteArray(Charsets.UTF_8))
            if (key !in owned) return@filterKeys false
            val record = savedRequests.obj(id)
            val requestExpiry = record.instant("expiresAt")
            val hasResult = record["result"] != null
            val effectiveExpiry = if (hasResult) record.obj("result").instant("expiresAt") else requestExpiry
            val reason = when {
                hasResult && !now.isBefore(effectiveExpiry) -> RefusalCode.RESULT_EXPIRED
                !hasResult && !now.isBefore(requestExpiry) -> RefusalCode.REQUEST_EXPIRED
                else -> return@filterKeys true
            }
            val replayExpiry = maxOf(requestExpiry, effectiveExpiry).plusSeconds(REPLAY_TTL_SECONDS)
            if (now.isBefore(replayExpiry)) terminal[key] = mapOf("code" to reason.name, "expiresAt" to replayExpiry.toString())
            false
        }
        val pruned = snapshot + mapOf("sessions" to sessions, "requests" to requests, "terminal" to terminal)
        if (pruned != snapshot || sessions.isEmpty()) write(pruned, snapshot.getValue("version") as Long)
        return pruned
    }

    private fun readPrivateFile(path: Path, limit: Int): ByteArray {
        require(Files.isRegularFile(path, NOFOLLOW_LINKS) && Files.getPosixFilePermissions(path, NOFOLLOW_LINKS) == PRIVATE_FILE) {
            "Verifier state and source key files must have mode 0600"
        }
        val bytes = Files.newInputStream(path, NOFOLLOW_LINKS).use { it.readNBytes(limit + 1) }
        if (bytes.size > limit) {
            bytes.fill(0)
            throw IllegalArgumentException("Verifier state exceeds its size limit")
        }
        return bytes
    }

    private fun writePrivateFile(path: Path, bytes: ByteArray) {
        val temp = Files.createTempFile(directory, prefix, ".tmp", PosixFilePermissions.asFileAttribute(PRIVATE_FILE))
        try {
            FileChannel.open(temp, WRITE).use { channel ->
                val buffer = ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) channel.write(buffer)
                channel.force(true)
            }
            Files.move(temp, path, ATOMIC_MOVE, REPLACE_EXISTING)
            syncDirectory()
        } finally {
            Files.deleteIfExists(temp)
        }
    }

    private fun syncDirectory() = FileChannel.open(directory, READ).use { it.force(true) }

    companion object {
        private val localLocks = mutableSetOf<Path>()

        fun sweepExpired(directory: Path, runId: String, now: Instant) {
            if (Files.notExists(directory, NOFOLLOW_LINKS)) return
            try {
                PortalStateFile(directory, runId, false).use { state ->
                    state.read()?.let { state.purgeExpired(it, now) }
                }
            } catch (_: InUse) {
                // The verifier owns expiry while it holds the lock.
            }
        }
    }
}

internal fun RequestArtifact.portalSnapshot(): Map<String, Any?> {
    val key = checkNotNull(responseKeyPair).private.encoded
    return try {
        mapOf(
            "id" to requestId, "requestUri" to requestUri, "responseUri" to responseUri, "clientId" to clientId,
            "nonce" to nonce, "jar" to b64Url(jar), "keyId" to responseKeyId, "state" to state,
            "key" to b64Url(key), "createdAt" to createdAt.toString(), "expiresAt" to expiresAt.toString(),
            "responseEncryptionJwkThumbprint" to b64Url(responseEncryptionJwkThumbprint),
        )
    } finally {
        key.fill(0)
    }
}

internal fun restorePortalArtifact(data: Map<String, Any?>): RequestArtifact {
    val key = Base64.getUrlDecoder().decode(data.text("key"))
    val privateKey = try {
        KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(key))
    } finally {
        key.fill(0)
    }
    val thumbprint = (data["responseEncryptionJwkThumbprint"] as? String)
        ?.takeIf(String::isNotEmpty)
        ?.let { Base64.getUrlDecoder().decode(it) }
        ?: ByteArray(0)
    // The public key is already in the signed JAR. Only the private key is needed to decrypt the response.
    return RequestArtifact(
        data.text("id"), data.text("requestUri"), data.text("responseUri"), data.text("clientId"),
        data.text("nonce"), Base64.getUrlDecoder().decode(data.text("jar")), data.text("keyId"), data.text("state"),
        KeyPair(null, privateKey), data.instant("createdAt"), data.instant("expiresAt"),
        responseEncryptionJwkThumbprint = thumbprint,
    )
}

internal fun MinimizedResult.portalSnapshot(): Map<String, Any?> = mapOf(
    "outcome" to outcome.name, "findingCodes" to findingCodes.sorted(), "digest" to resultDigest,
    "createdAt" to createdAt.toString(), "expiresAt" to expiresAt.toString(), "claims" to claims,
)

internal fun restorePortalResult(id: String, data: Map<String, Any?>): MinimizedResult = MinimizedResult(
    id, ValidationOutcome.valueOf(data.text("outcome")),
    (data.getValue("findingCodes") as List<*>).map { it as String }.toSet(), data.text("digest"),
    data.instant("createdAt"), data.instant("expiresAt"), data.obj("claims").mapValues { it.value as String },
)

internal fun Map<String, Any?>.text(key: String): String = getValue(key) as String

internal fun Map<String, Any?>.instant(key: String): Instant = Instant.parse(text(key))

@Suppress("UNCHECKED_CAST")
internal fun Map<String, Any?>.obj(key: String): Map<String, Any?> = getValue(key) as Map<String, Any?>
