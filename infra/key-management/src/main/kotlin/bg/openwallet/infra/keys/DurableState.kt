package bg.openwallet.infra.keys

import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermission
import java.security.MessageDigest
import java.util.Base64
import java.util.HexFormat

/** Owner read/write: the only mode a token-volume state file may have. */
internal val OWNER_FILE_MODE: Set<PosixFilePermission> =
    setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)

/** Owner read/write/search: the only mode a token-volume state directory may have. */
internal val OWNER_DIRECTORY_MODE: Set<PosixFilePermission> = OWNER_FILE_MODE + PosixFilePermission.OWNER_EXECUTE

internal fun sha256Hex(bytes: ByteArray): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

/** The state-file stem of a logical key: SHA-256 of its UTF-8 id, so no id reaches the file system. */
internal fun keyIdDigestHex(keyId: String): String = sha256Hex(keyId.toByteArray(Charsets.UTF_8))

/** A public-key version id: `<logical id>.<base64url(SHA-256(SPKI))>`, the same rule on every path. */
internal fun spkiVersionId(keyId: String, spki: ByteArray): String =
    keyId + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(spki))

/** Creates [directory] (owner-only) and refuses a directory that is a link. */
internal fun ensureOwnerDirectory(directory: Path) {
    Files.createDirectories(directory)
    if (Files.isSymbolicLink(directory)) error("state directory is a link")
    Files.setPosixFilePermissions(directory, OWNER_DIRECTORY_MODE)
}

/**
 * The one durable replacement of a state file: the directory is owner-only and no link, the bytes are written
 * to an owner-only temporary file in the same directory and forced, renamed atomically over [target], and the
 * directory entry is forced. A crash leaves either the old or the new file, never a torn one.
 */
internal fun replaceDurably(target: Path, bytes: ByteArray, temporaryPrefix: String) {
    val directory = requireNotNull(target.parent)
    ensureOwnerDirectory(directory)
    if (Files.isSymbolicLink(target)) error("state file is a link")
    val temporary = Files.createTempFile(directory, temporaryPrefix, ".tmp")
    try {
        Files.setPosixFilePermissions(temporary, OWNER_FILE_MODE)
        FileChannel.open(temporary, StandardOpenOption.WRITE).use { channel ->
            val buffer = ByteBuffer.wrap(bytes)
            while (buffer.hasRemaining()) channel.write(buffer)
            channel.force(true)
        }
        Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        FileChannel.open(directory, StandardOpenOption.READ).use { it.force(true) }
    } finally {
        Files.deleteIfExists(temporary)
    }
}

internal fun lineRecord(lines: List<String>): ByteArray = (lines.joinToString("\n") + "\n").toByteArray(Charsets.UTF_8)
