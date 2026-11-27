package bg.openwallet.verifier

import java.nio.ByteBuffer
import java.nio.channels.FileChannel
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

private val PRIVATE_DIRECTORY = PosixFilePermissions.fromString("rwx------")
private val PRIVATE_FILE = PosixFilePermissions.fromString("rw-------")
private const val MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024

/** One verifier process owns this run's disposable directory. It must be excluded from backups. */
internal class PortalStateFile(private val directory: Path, private val runId: String) : AutoCloseable {
    private val prefix = "portal-$runId-"
    private val file = directory.resolve("portal-$runId.json")
    private val lockChannel: FileChannel

    init {
        if (Files.notExists(directory, NOFOLLOW_LINKS)) {
            Files.createDirectory(directory, PosixFilePermissions.asFileAttribute(PRIVATE_DIRECTORY))
        }
        require(Files.isDirectory(directory, NOFOLLOW_LINKS) &&
            Files.getPosixFilePermissions(directory, NOFOLLOW_LINKS) == PRIVATE_DIRECTORY) {
            "Verifier state directory must have mode 0700"
        }
        lockChannel = FileChannel.open(directory.resolve("portal-$runId.lock"), setOf(CREATE, WRITE, NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PRIVATE_FILE))
        try {
            check(lockChannel.tryLock() != null) { "Verifier portal state already has an owner" }
            Files.newDirectoryStream(directory, "$prefix*.tmp").use { entries ->
                entries.forEach { Files.delete(it) }
            }
        } catch (failure: Exception) {
            lockChannel.close()
            throw failure
        }
    }

    override fun close() = lockChannel.close()

    fun read(): Map<String, Any?>? {
        if (Files.notExists(file, NOFOLLOW_LINKS)) return null
        require(Files.isRegularFile(file, NOFOLLOW_LINKS) &&
            Files.getPosixFilePermissions(file, NOFOLLOW_LINKS) == PRIVATE_FILE) {
            "Verifier state file must have mode 0600"
        }
        val bytes = Files.newInputStream(file, NOFOLLOW_LINKS).use { it.readNBytes(MAX_SNAPSHOT_BYTES + 1) }
        return try {
            require(bytes.size <= MAX_SNAPSHOT_BYTES)
            StrictJson.objectValue(bytes).also { require(it["version"] == 1L && it["runId"] == runId) }
        } finally {
            bytes.fill(0)
        }
    }

    fun write(state: Map<String, Any?>) {
        val bytes = CanonicalJson.bytes(state + mapOf("version" to 1, "runId" to runId))
        try {
            check(bytes.size <= MAX_SNAPSHOT_BYTES) { "Verifier state exceeds its size limit" }
            val temp = Files.createTempFile(directory, prefix, ".tmp", PosixFilePermissions.asFileAttribute(PRIVATE_FILE))
            try {
                FileChannel.open(temp, WRITE).use { channel ->
                    val buffer = ByteBuffer.wrap(bytes)
                    while (buffer.hasRemaining()) channel.write(buffer)
                    channel.force(true)
                }
                Files.move(temp, file, ATOMIC_MOVE, REPLACE_EXISTING)
                FileChannel.open(directory, READ).use { it.force(true) }
            } finally {
                Files.deleteIfExists(temp)
            }
        } finally {
            bytes.fill(0)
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
    // The public key is already in the signed JAR. Only the private key is needed to decrypt the response.
    return RequestArtifact(
        data.text("id"), data.text("requestUri"), data.text("responseUri"), data.text("clientId"),
        data.text("nonce"), Base64.getUrlDecoder().decode(data.text("jar")), data.text("keyId"), data.text("state"),
        KeyPair(null, privateKey), data.instant("createdAt"), data.instant("expiresAt"),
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
