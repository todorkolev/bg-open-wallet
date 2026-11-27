package bg.openwallet.adapters.providernotifications

import bg.openwallet.services.catalogue.catalogueSha256
import bg.openwallet.services.providerregistry.ProviderEvent
import bg.openwallet.services.providerregistry.RegistryAction
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.nio.file.StandardOpenOption.CREATE
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE
import java.time.Instant

internal data class NotificationRow(
    val providerId: String,
    val action: RegistryAction,
    val metadataExpiry: Instant,
    val payloadExpiry: Instant,
    val etag: String,
    var payload: Ts2Package?,
    var delivery: Delivery,
    var event: ProviderEvent? = null,
    var inFlight: Boolean = false,
)

/** One writer owns the snapshot and its recovery for the lifetime of the adapter. */
internal class NotificationStateFile(statePath: Path) : AutoCloseable {
    private val path = statePath.toAbsolutePath().normalize()
    private val directory = Files.createDirectories(path.parent)
    private val stagingPrefix = ".${path.fileName}.stage-"
    private val lockChannel = FileChannel.open(directory.resolve(".${path.fileName}.lock"), CREATE, WRITE, NOFOLLOW_LINKS)

    init {
        try {
            check(lockChannel.tryLock() != null) { "notification store already open" }
            Files.newDirectoryStream(directory) { it.fileName.toString().startsWith(stagingPrefix) }.use { staged ->
                staged.forEach(Files::deleteIfExists)
            }
        } catch (failure: Throwable) {
            lockChannel.close()
            throw failure
        }
    }

    override fun close() = lockChannel.close()

    fun load(maxEntries: Int): List<NotificationRow> {
        if (Files.notExists(path)) return emptyList()
        return DataInputStream(BufferedInputStream(Files.newInputStream(path, NOFOLLOW_LINKS))).use { input ->
            check(input.readUTF() == MAGIC) { "invalid notification snapshot" }
            val size = input.readInt()
            check(size in 0..maxEntries) { "invalid notification snapshot size" }
            List(size) { input.readRow() }.also { check(input.read() == -1) { "trailing notification data" } }
        }
    }

    fun save(rows: Collection<NotificationRow>) {
        val staged = Files.createTempFile(directory, stagingPrefix, ".new")
        try {
            DataOutputStream(BufferedOutputStream(Files.newOutputStream(staged))).use { output ->
                output.writeUTF(MAGIC)
                output.writeInt(rows.size)
                rows.forEach { output.writeRow(it) }
            }
            FileChannel.open(staged, WRITE).use { it.force(true) }
            FileChannel.open(directory, READ).use {
                Files.move(staged, path, ATOMIC_MOVE, REPLACE_EXISTING)
                it.force(true)
            }
        } finally {
            Files.deleteIfExists(staged)
        }
    }

    private fun DataInputStream.readRow(): NotificationRow {
        val providerId = readUTF()
        val version = readLong()
        val digest = readUTF()
        val action = RegistryAction.valueOf(readUTF())
        val metadataExpiry = Instant.parse(readUTF())
        val payloadExpiry = Instant.parse(readUTF())
        val etag = readUTF()
        val state = DeliveryState.valueOf(readUTF())
        val attempts = readInt()
        val receipt = if (readBoolean()) Ts2Receipt(readUTF(), providerId, version, digest, readUTF(), readBoolean()) else null
        val payload = if (readBoolean()) {
            val category = readUTF()
            val key = readUTF()
            val length = readInt()
            require(length in 1..MAX_PACKAGE_BYTES)
            val bytes = ByteArray(length).also(::readFully)
            check(catalogueSha256(bytes) == digest) { "notification payload digest mismatch" }
            Ts2Package(providerId, version, category, digest, key, bytes)
        } else null
        return NotificationRow(providerId, action, metadataExpiry, payloadExpiry, etag, payload,
            Delivery(version, digest, state, attempts, receipt))
    }

    private fun DataOutputStream.writeRow(row: NotificationRow) {
        val delivery = row.delivery
        writeUTF(row.providerId)
        writeLong(delivery.version)
        writeUTF(delivery.digest)
        writeUTF(row.action.name)
        writeUTF(row.metadataExpiry.toString())
        writeUTF(row.payloadExpiry.toString())
        writeUTF(row.etag)
        writeUTF(delivery.state.name)
        writeInt(delivery.attempts)
        writeBoolean(delivery.receipt != null)
        delivery.receipt?.let { receipt ->
            writeUTF(receipt.id)
            writeUTF(receipt.etag)
            writeBoolean(receipt.published)
        }
        writeBoolean(row.payload != null)
        row.payload?.let { payload ->
            writeUTF(payload.category)
            writeUTF(payload.idempotencyKey)
            val bytes = payload.bytes()
            require(bytes.size in 1..MAX_PACKAGE_BYTES)
            writeInt(bytes.size)
            write(bytes)
        }
    }

    private companion object {
        const val MAGIC = "BGOW_PROVIDER_NOTIFICATIONS_V1"
        const val MAX_PACKAGE_BYTES = 65_536
    }
}
