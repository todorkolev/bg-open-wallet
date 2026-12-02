package bg.openwallet.services.walletunit

import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.channels.OverlappingFileLockException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.Base64

/**
 * Durable [WalletUnitStateStore] backed by one versioned, checksummed state file.
 *
 * Every mutating operation is applied to a copy of the state, written to a temporary sibling file,
 * fsynced, atomically renamed over the state file (`ATOMIC_MOVE`) and the directory is fsynced before the
 * new state becomes visible; a failed write leaves both the file and the in-memory state at the previous
 * committed version. On construction the file is reloaded and verified; a corrupt, truncated, oversized,
 * internally inconsistent or unknown-version file fails closed with [WalletUnitStateCorruptedException]
 * and is never overwritten. An exclusive lock file prevents two writers from sharing one state file.
 * Bounds and expiry pruning are identical to [InMemoryWalletUnitStateStore] (same engine). Below the hard size
 * limit the store keeps headroom for revoking every unit that is not revoked yet: any other mutation that would grow
 * the file into it fails closed with [WalletUnitStateCapacityException].
 */
class FileWalletUnitStateStore private constructor(
    private val handle: Handle,
) : WalletUnitStateStore by handle.engine, AutoCloseable {

    constructor(stateFile: Path) : this(stateFile, MAX_STATE_FILE_BYTES, REVOCATION_HEADROOM_BYTES)

    internal constructor(stateFile: Path, maxBytes: Long, minimumHeadroomBytes: Long) :
        this(open(stateFile.toAbsolutePath().normalize(), maxBytes, minimumHeadroomBytes))

    val stateFile: Path get() = handle.stateFile

    override fun close() {
        handle.close()
    }

    private class Handle(
        val stateFile: Path,
        private val lockChannel: FileChannel,
        private val fileLock: FileLock,
        private val maxBytes: Long,
        private val minimumHeadroomBytes: Long,
        private var committedBytes: Long,
    ) : AutoCloseable {
        @Volatile
        private var closed = false
        lateinit var engine: WalletUnitStateEngine

        /** Called under the engine lock only. */
        fun persist(state: WalletUnitStateData, revocation: Boolean) {
            check(!closed) { "FileWalletUnitStateStore for $stateFile is closed" }
            val bytes = WalletUnitStateCodec.encode(state)
            check(bytes.size <= maxBytes) {
                "Wallet unit state would exceed $maxBytes bytes; refusing to persist an unloadable state"
            }
            // Shrinking writes (pruning, redeemed challenges) stay possible so a full store can recover.
            if (!revocation && bytes.size > committedBytes) {
                val revocable = state.units.values.count { it.state != WalletUnitState.REVOKED && it.state != WalletUnitState.WIPED }
                val headroom = maxOf(minimumHeadroomBytes, revocable * REVOCATION_BYTES_PER_UNIT)
                if (bytes.size > maxBytes - headroom) {
                    throw WalletUnitStateCapacityException(
                        "Wallet unit state is full ($headroom of $maxBytes bytes are kept for revocations)",
                    )
                }
            }
            writeAtomically(stateFile, bytes)
            committedBytes = bytes.size.toLong()
        }

        override fun close() {
            if (closed) return
            closed = true
            try {
                fileLock.release()
            } finally {
                lockChannel.close()
            }
        }
    }

    companion object {
        /** Upper bound for the state file; larger files are refused on load and never written. */
        const val MAX_STATE_FILE_BYTES: Long = 64L * 1024 * 1024

        /** Smallest headroom kept below [MAX_STATE_FILE_BYTES] for revocations. */
        const val REVOCATION_HEADROOM_BYTES: Long = 1024L * 1024

        /** Headroom per unit that is not revoked yet: its revocation record, wipe directive, audit entry and actor nonce. */
        private const val REVOCATION_BYTES_PER_UNIT = 3_072L

        private fun open(stateFile: Path, maxBytes: Long, minimumHeadroomBytes: Long): Handle {
            require(maxBytes in 1..MAX_STATE_FILE_BYTES && minimumHeadroomBytes in 0..maxBytes) { "state size limits are invalid" }
            val directory = requireNotNull(stateFile.parent) { "State file must have a parent directory" }
            require(Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) { "State directory $directory does not exist" }
            val lockPath = directory.resolve("${stateFile.fileName}.lock")
            val lockChannel = FileChannel.open(lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE)
            val fileLock = try {
                lockChannel.tryLock()
            } catch (ex: OverlappingFileLockException) {
                lockChannel.close()
                throw IllegalStateException("Wallet unit state file $stateFile is already open in this process", ex)
            } catch (ex: IOException) {
                lockChannel.close()
                throw ex
            }
            if (fileLock == null) {
                lockChannel.close()
                throw IllegalStateException("Wallet unit state file $stateFile is locked by another process")
            }
            val existing = if (Files.isRegularFile(stateFile, LinkOption.NOFOLLOW_LINKS)) Files.size(stateFile) else 0L
            val handle = Handle(stateFile, lockChannel, fileLock, maxBytes, minimumHeadroomBytes, existing)
            try {
                deleteStaleTemporaryFiles(stateFile)
                val initial = if (Files.exists(stateFile, LinkOption.NOFOLLOW_LINKS)) load(stateFile) else WalletUnitStateData()
                handle.engine = WalletUnitStateEngine(initial, handle::persist)
            } catch (ex: Throwable) {
                handle.close()
                throw ex
            }
            return handle
        }

        private fun load(stateFile: Path): WalletUnitStateData {
            if (!Files.isRegularFile(stateFile, LinkOption.NOFOLLOW_LINKS)) {
                throw WalletUnitStateCorruptedException("Wallet unit state $stateFile is not a regular file")
            }
            val size = Files.size(stateFile)
            if (size > MAX_STATE_FILE_BYTES) {
                throw WalletUnitStateCorruptedException("Wallet unit state $stateFile exceeds $MAX_STATE_FILE_BYTES bytes")
            }
            return WalletUnitStateCodec.decode(Files.readAllBytes(stateFile))
        }

        private fun temporaryPrefix(stateFile: Path): String = ".${stateFile.fileName}."

        private fun deleteStaleTemporaryFiles(stateFile: Path) {
            val prefix = temporaryPrefix(stateFile)
            Files.newDirectoryStream(stateFile.parent).use { entries ->
                for (entry in entries) {
                    val name = entry.fileName.toString()
                    if (name.startsWith(prefix) && name.endsWith(".tmp") && Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS)) {
                        Files.deleteIfExists(entry)
                    }
                }
            }
        }

        private fun writeAtomically(stateFile: Path, bytes: ByteArray) {
            val directory = stateFile.parent
            val temp = Files.createTempFile(directory, temporaryPrefix(stateFile), ".tmp")
            try {
                FileChannel.open(temp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING).use { channel ->
                    val buffer = ByteBuffer.wrap(bytes)
                    while (buffer.hasRemaining()) channel.write(buffer)
                    channel.force(true)
                }
                Files.move(temp, stateFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (ex: Throwable) {
                Files.deleteIfExists(temp)
                throw ex
            }
            fsyncDirectory(directory)
        }

        private fun fsyncDirectory(directory: Path) {
            try {
                FileChannel.open(directory, StandardOpenOption.READ).use { it.force(true) }
            } catch (_: IOException) {
                // Some platforms cannot open directories for fsync; the rename itself is still atomic.
            }
        }
    }
}

/**
 * Line-oriented, versioned encoding of [WalletUnitStateData]. Each line is a tag followed by TAB-separated
 * base64url(UTF-8) tokens (`~` encodes null); the final `END` line carries the SHA-256 of all preceding bytes.
 */
internal object WalletUnitStateCodec {
    private const val MAGIC = "BGOW-WUS-STATE"
    private const val VERSION = "1"
    private const val NULL_TOKEN = "~"
    private val HEX_64 = Regex("^[0-9a-f]{64}$")
    private val urlEncoder = Base64.getUrlEncoder().withoutPadding()
    private val urlDecoder = Base64.getUrlDecoder()

    fun encode(state: WalletUnitStateData): ByteArray {
        val body = StringBuilder()
        fun line(tag: String, fields: List<String?>) {
            body.append(tag)
            for (field in fields) {
                body.append('\t').append(if (field == null) NULL_TOKEN else urlEncoder.encodeToString(field.toByteArray(StandardCharsets.UTF_8)))
            }
            body.append('\n')
        }
        body.append(MAGIC).append('\t').append(VERSION).append('\n')
        line("META", listOf(state.nextAuditSequence.toString()))
        state.units.values.forEach { line("UNIT", encodeUnit(it)) }
        state.seenKeyFingerprints.forEach { line("KEYFP", listOf(it)) }
        state.seenAttestationLeafFingerprints.forEach { line("LEAFFP", listOf(it)) }
        state.allocatedStatusIndices.forEach { line("IDX", listOf(it.toString())) }
        state.registrationChallenges.values.forEach { pending ->
            val c = pending.challenge
            line("REGCH", listOf(c.challengeId, b64(c.challenge), c.issuedAt.toString(), c.expiresAt.toString(), pending.requesterBinding))
        }
        state.rotationChallenges.values.forEach { c ->
            line("ROTCH", listOf(c.challengeId, c.walletUnitId, b64(c.challenge), c.issuedAt.toString(), c.expiresAt.toString()))
        }
        state.seenActorNonces.forEach { (key, issuedAt) -> line("NONCE", listOf(key, issuedAt.toString())) }
        state.auditEntries.forEach { e ->
            line(
                "AUDIT",
                listOf(
                    e.sequence.toString(), e.walletUnitId, e.fromState?.name, e.toState.name,
                    e.action, e.actorId, e.reason, e.timestamp.toString(),
                ),
            )
        }
        val bodyBytes = body.toString().toByteArray(StandardCharsets.US_ASCII)
        val digest = WalletUnitLifecycleService.sha256Hex(bodyBytes)
        return bodyBytes + "END\t$digest\n".toByteArray(StandardCharsets.US_ASCII)
    }

    fun decode(bytes: ByteArray): WalletUnitStateData {
        try {
            return decodeUnchecked(bytes)
        } catch (ex: WalletUnitStateCorruptedException) {
            throw ex
        } catch (ex: RuntimeException) {
            throw WalletUnitStateCorruptedException("Wallet unit state is malformed: ${ex.message}", ex)
        }
    }

    private fun decodeUnchecked(bytes: ByteArray): WalletUnitStateData {
        if (bytes.any { b -> b != '\t'.code.toByte() && b != '\n'.code.toByte() && (b < 0x20 || b > 0x7e) }) {
            corrupt("contains bytes outside the printable ASCII encoding")
        }
        val text = String(bytes, StandardCharsets.US_ASCII)
        if (!text.endsWith('\n')) corrupt("is truncated (no final newline)")
        val headerEnd = text.indexOf('\n')
        val header = text.substring(0, headerEnd).split('\t')
        if (header.size != 2 || header[0] != MAGIC) corrupt("has an unknown header")
        if (header[1] != VERSION) corrupt("has unsupported version '${header[1]}'")
        val endStart = text.lastIndexOf("\nEND\t") + 1
        if (endStart <= headerEnd) corrupt("is truncated (missing END checksum)")
        val endLine = text.substring(endStart, text.length - 1).split('\t')
        if (endLine.size != 2 || !HEX_64.matches(endLine[1])) corrupt("has a malformed END checksum")
        val body = bytes.copyOfRange(0, endStart)
        val expected = WalletUnitLifecycleService.sha256Hex(body).toByteArray(StandardCharsets.US_ASCII)
        if (!MessageDigest.isEqual(expected, endLine[1].toByteArray(StandardCharsets.US_ASCII))) {
            corrupt("checksum does not match its content")
        }

        val state = WalletUnitStateData()
        var sawMeta = false
        val lines = text.substring(headerEnd + 1, endStart).split('\n').dropLast(1)
        for (raw in lines) {
            val parts = raw.split('\t')
            val fields = Fields(parts.drop(1).map(::decodeToken))
            when (parts[0]) {
                "META" -> {
                    if (sawMeta) corrupt("has duplicate META")
                    sawMeta = true
                    state.nextAuditSequence = fields.long()
                }
                "UNIT" -> {
                    val unit = decodeUnit(fields)
                    if (state.units.put(unit.walletUnitId, unit) != null) corrupt("has duplicate unit ${unit.walletUnitId}")
                }
                "KEYFP" -> if (!state.seenKeyFingerprints.add(fields.hex64())) corrupt("has a duplicate key fingerprint")
                "LEAFFP" -> if (!state.seenAttestationLeafFingerprints.add(fields.hex64())) corrupt("has a duplicate leaf fingerprint")
                "IDX" -> {
                    val idx = fields.int()
                    if (idx < 0 || !state.allocatedStatusIndices.add(idx)) corrupt("has an invalid or duplicate status index")
                }
                "REGCH" -> {
                    val challenge = RegistrationChallenge(fields.str(), fields.bytes(), fields.instant(), fields.instant())
                    val binding = fields.str()
                    if (!REQUESTER_BINDING_PATTERN.matches(binding)) corrupt("has an invalid requester binding")
                    checkChallenge(challenge.challengeId, challenge.challenge, challenge.issuedAt, challenge.expiresAt)
                    if (state.registrationChallenges.put(challenge.challengeId, PendingRegistrationChallenge(challenge, binding)) != null) {
                        corrupt("has a duplicate registration challenge")
                    }
                }
                "ROTCH" -> {
                    val challenge = KeyRotationChallenge(fields.str(), fields.str(), fields.bytes(), fields.instant(), fields.instant())
                    checkChallenge(challenge.challengeId, challenge.challenge, challenge.issuedAt, challenge.expiresAt)
                    if (state.rotationChallenges.put(challenge.challengeId, challenge) != null) corrupt("has a duplicate rotation challenge")
                }
                "NONCE" -> {
                    val key = fields.str()
                    if (state.seenActorNonces.put(key, fields.instant()) != null) corrupt("has a duplicate actor nonce")
                }
                "AUDIT" -> state.auditEntries.addLast(
                    LifecycleAuditEntry(
                        sequence = fields.long(),
                        walletUnitId = fields.str(),
                        fromState = fields.optStr()?.let { WalletUnitState.valueOf(it) },
                        toState = WalletUnitState.valueOf(fields.str()),
                        action = fields.str(),
                        actorId = fields.str(),
                        reason = fields.optStr(),
                        timestamp = fields.instant(),
                    ),
                )
                else -> corrupt("has unknown record type '${parts[0]}'")
            }
            fields.end()
        }
        if (!sawMeta) corrupt("is missing META")
        validateConsistency(state)
        state.units.replaceAll { _, unit ->
            if (unit.retiredKeys.size <= WalletUnitLifecycleService.MAX_RETAINED_RETIRED_KEYS) unit
            else unit.copy(retiredKeys = unit.retiredKeys.takeLast(WalletUnitLifecycleService.MAX_RETAINED_RETIRED_KEYS))
        }
        return state
    }

    private fun validateConsistency(state: WalletUnitStateData) {
        if (state.nextAuditSequence < 1) corrupt("has a non-positive audit sequence")
        val unitIndices = state.units.values.map { it.statusListIndex }
        if (unitIndices.toSet().size != unitIndices.size || unitIndices.toSet() != state.allocatedStatusIndices) {
            corrupt("status index allocations do not match registered units")
        }
        for (unit in state.units.values) {
            val keys = unit.retiredKeys + unit.activeKey
            if (keys.any { !HEX_64.matches(it.publicKeySha256Hex) || it.publicKeySha256Hex !in state.seenKeyFingerprints }) {
                corrupt("unit ${unit.walletUnitId} references an unclaimed key fingerprint")
            }
            if (unit.attestationLeafSha256Hex !in state.seenAttestationLeafFingerprints) {
                corrupt("unit ${unit.walletUnitId} references an unclaimed attestation leaf")
            }
            if (unit.pendingWipeDirective != null && unit.pendingWipeDirective.walletUnitId != unit.walletUnitId) {
                corrupt("unit ${unit.walletUnitId} carries another unit's wipe directive")
            }
        }
        if (state.rotationChallenges.values.any { it.walletUnitId !in state.units }) {
            corrupt("a rotation challenge references an unknown unit")
        }
        var previous = 0L
        for (entry in state.auditEntries) {
            if (entry.sequence <= previous || entry.sequence >= state.nextAuditSequence) corrupt("audit sequence is not monotonic")
            previous = entry.sequence
        }
    }

    private fun checkChallenge(id: String, bytes: ByteArray, issuedAt: Instant, expiresAt: Instant) {
        if (id.isBlank() || bytes.size != 32 || !expiresAt.isAfter(issuedAt)) corrupt("has an invalid challenge '$id'")
    }

    private fun encodeUnit(unit: WalletUnitRecord): List<String?> = buildList {
        add(unit.walletUnitId)
        add(unit.platform.name)
        add(unit.walletVersion)
        add(unit.state.name)
        add(unit.statusListIndex.toString())
        add(unit.attestationLeafSha256Hex)
        add(unit.registeredAt.toString())
        add(unit.updatedAt.toString())
        add(unit.suspensionReason)
        add(unit.revocationReason)
        add(unit.wipedAt?.toString())
        addAll(encodeKey(unit.activeKey))
        val wipe = unit.pendingWipeDirective
        if (wipe == null) {
            add("0")
        } else {
            add("1")
            add(wipe.directiveId)
            add(wipe.walletUnitId)
            add(wipe.nonceHex)
            add(wipe.reason)
            add(wipe.issuedAt.toString())
            add(b64(wipe.canonicalPayload))
            add(b64(wipe.serviceSignature))
        }
        add(unit.retiredKeys.size.toString())
        unit.retiredKeys.forEach { addAll(encodeKey(it)) }
    }

    private fun encodeKey(key: WalletUnitKeyRecord): List<String?> =
        listOf(key.keyId, b64(key.publicKeyDer), key.publicKeySha256Hex, key.registeredAt.toString(), key.retiredAt?.toString())

    private fun decodeUnit(f: Fields): WalletUnitRecord {
        val walletUnitId = f.str()
        val platform = WalletPlatform.valueOf(f.str())
        val walletVersion = f.str()
        val state = WalletUnitState.valueOf(f.str())
        val statusListIndex = f.int()
        val leaf = f.hex64()
        val registeredAt = f.instant()
        val updatedAt = f.instant()
        val suspensionReason = f.optStr()
        val revocationReason = f.optStr()
        val wipedAt = f.optInstant()
        val activeKey = decodeKey(f)
        val wipe = when (f.str()) {
            "0" -> null
            "1" -> RemoteWipeDirective(
                directiveId = f.str(),
                walletUnitId = f.str(),
                nonceHex = f.hex64(),
                reason = f.str(),
                issuedAt = f.instant(),
                canonicalPayload = f.bytes(),
                serviceSignature = f.bytes(),
            )
            else -> corrupt("has an invalid wipe directive marker")
        }
        val retiredCount = f.int()
        if (retiredCount !in 0..MAX_RETIRED_KEYS) corrupt("has an invalid retired key count")
        val retiredKeys = (0 until retiredCount).map { decodeKey(f) }
        if (walletUnitId.isBlank() || walletVersion.isBlank() || statusListIndex < 0) corrupt("has an invalid unit record")
        return WalletUnitRecord(
            walletUnitId = walletUnitId,
            platform = platform,
            walletVersion = walletVersion,
            state = state,
            statusListIndex = statusListIndex,
            activeKey = activeKey,
            retiredKeys = retiredKeys,
            attestationLeafSha256Hex = leaf,
            registeredAt = registeredAt,
            updatedAt = updatedAt,
            suspensionReason = suspensionReason,
            revocationReason = revocationReason,
            pendingWipeDirective = wipe,
            wipedAt = wipedAt,
        )
    }

    private fun decodeKey(f: Fields): WalletUnitKeyRecord {
        val keyId = f.str()
        val der = f.bytes()
        val sha = f.hex64()
        if (keyId.isBlank() || WalletUnitLifecycleService.sha256Hex(der) != sha) corrupt("has a key record whose digest does not match")
        return WalletUnitKeyRecord(keyId, der, sha, f.instant(), f.optInstant())
    }

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    private fun decodeToken(token: String): String? =
        if (token == NULL_TOKEN) null else String(urlDecoder.decode(token), StandardCharsets.UTF_8)

    private fun corrupt(reason: String): Nothing = throw WalletUnitStateCorruptedException("Wallet unit state $reason")

    private const val MAX_RETIRED_KEYS = 100_000

    private class Fields(private val tokens: List<String?>) {
        private var cursor = 0

        fun optStr(): String? {
            if (cursor >= tokens.size) corrupt("record is truncated")
            return tokens[cursor++]
        }

        fun str(): String = optStr() ?: corrupt("record has an unexpected null field")

        fun int(): Int = str().toIntOrNull() ?: corrupt("record has an invalid integer")

        fun long(): Long = str().toLongOrNull() ?: corrupt("record has an invalid integer")

        fun hex64(): String = str().also { if (!HEX_64.matches(it)) corrupt("record has an invalid SHA-256 hex value") }

        fun bytes(): ByteArray = Base64.getDecoder().decode(str())

        fun instant(): Instant = parseInstant(str())

        fun optInstant(): Instant? = optStr()?.let(::parseInstant)

        fun end() {
            if (cursor != tokens.size) corrupt("record has unexpected trailing fields")
        }

        private fun parseInstant(value: String): Instant = try {
            Instant.parse(value)
        } catch (ex: DateTimeParseException) {
            throw WalletUnitStateCorruptedException("Wallet unit state record has an invalid timestamp", ex)
        }
    }
}
