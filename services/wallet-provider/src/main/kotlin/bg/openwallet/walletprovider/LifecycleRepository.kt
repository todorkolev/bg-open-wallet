package bg.openwallet.walletprovider

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.ObjectInputFilter
import java.io.ObjectInputStream
import java.io.ObjectOutputStream
import java.sql.Connection
import java.sql.DriverManager
import java.util.Properties

internal class JdbcLifecycleStore(
    private val jdbcUrl: String,
    private val user: String,
    private val password: String,
) : LifecycleStore {
    init { Class.forName("org.postgresql.Driver") }

    override fun load(): LifecycleSnapshot = connection().use { connection ->
        connection.prepareStatement("SELECT payload FROM wp_lifecycle_state WHERE singleton_id=1").use { statement ->
            statement.executeQuery().use { result ->
                if (!result.next()) LifecycleSnapshot() else result.getBytes(1)?.let(::deserialize) ?: LifecycleSnapshot()
            }
        }
    }

    override fun save(snapshot: LifecycleSnapshot) {
        connection().use { connection ->
            connection.autoCommit = false
            try {
                save(connection, snapshot)
                connection.commit()
            } catch (error: Exception) {
                connection.rollback()
                throw error
            }
        }
    }

    internal fun registerActivated(connection: Connection, unit: UnitRecord) = mutate(connection) { it.registerActivated(unit) }

    internal fun lock(connection: Connection) {
        connection.prepareStatement("SELECT 1 FROM wp_lifecycle_state WHERE singleton_id=1 FOR UPDATE").use {
            it.executeQuery().use { result -> check(result.next()) }
        }
    }

    internal fun registerIssued(connection: Connection, unitHandle: String, wia: IssuedWia, ka: IssuedKa) =
        mutate(connection) { it.registerIssued(unitHandle, wia, ka) }

    private fun mutate(connection: Connection, operation: (LifecycleSnapshot) -> LifecycleSnapshot) {
        val current = loadForUpdate(connection)
        val updated = operation(current)
        if (updated !== current) saveLocked(connection, current, updated)
    }

    private fun save(connection: Connection, snapshot: LifecycleSnapshot) {
        val current = loadForUpdate(connection)
        if (current.revision != snapshot.revision) throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
        saveLocked(connection, current, snapshot)
    }

    private fun loadForUpdate(connection: Connection): LifecycleSnapshot =
        connection.prepareStatement("SELECT payload FROM wp_lifecycle_state WHERE singleton_id=1 FOR UPDATE").use {
            it.executeQuery().use { result ->
                check(result.next())
                result.getBytes(1)?.let(::deserialize) ?: LifecycleSnapshot()
            }
        }

    private fun saveLocked(connection: Connection, current: LifecycleSnapshot, updated: LifecycleSnapshot) {
        if (current.revision != updated.revision) throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
        val committed = updated.copy(revision = updated.revision + 1)
        val payload = serialize(committed)
        try {
            connection.prepareStatement("UPDATE wp_lifecycle_state SET payload=? WHERE singleton_id=1").use {
                it.setBytes(1, payload.copyOf())
                check(it.executeUpdate() == 1)
            }
            synchronizeWalletUnitStates(connection, committed)
            materializeOutbox(connection, committed)
        } finally {
            payload.fill(0)
        }
    }

    private fun synchronizeWalletUnitStates(connection: Connection, snapshot: LifecycleSnapshot) {
        connection.prepareStatement("UPDATE wp_unit SET state=? WHERE account_handle=? AND unit_handle=?").use { statement ->
            snapshot.units.values.sortedBy(LifecycleUnit::unitHandle).forEach { unit ->
                statement.setString(1, unit.state.name)
                statement.setString(2, unit.accountHandle)
                statement.setString(3, unit.unitHandle)
                statement.addBatch()
            }
            statement.executeBatch()
        }
    }

    private fun materializeOutbox(connection: Connection, snapshot: LifecycleSnapshot) {
        connection.prepareStatement("DELETE FROM wp_lifecycle_outbox WHERE row_kind <> 'WIA_KA_CLEANUP'").use { it.executeUpdate() }
        connection.prepareStatement(
            """INSERT INTO wp_lifecycle_outbox(command_id,row_kind,subject,status,committed_at,next_attempt_at,attempt_count)
                VALUES (?,?,?,?,?,?,?)""",
        ).use { statement ->
            snapshot.terminal.values.sortedBy(TerminalOperation::commandId).forEach { operation ->
                operation.outbox.forEach { row ->
                    statement.setString(1, operation.commandId)
                    statement.setString(2, "STATUS_SOURCE")
                    statement.setString(3, row.reference.identity())
                    statement.setString(4, if (row.reference in operation.acknowledgedSources) "OBSERVED" else "PENDING")
                    statement.setString(5, row.committedAt.toString())
                    statement.setString(6, row.signedPublicationDueAt.toString())
                    statement.setInt(7, 0)
                    statement.addBatch()
                }
                operation.expectedPoa.sortedWith(statusComparator).forEach { row ->
                    statement.setString(1, operation.commandId)
                    statement.setString(2, "POA_CASCADE")
                    statement.setString(3, row.identity())
                    statement.setString(4, if (row in operation.acknowledgedPoa) "OBSERVED" else "PENDING")
                    statement.setString(5, operation.outbox.firstOrNull()?.committedAt?.toString() ?: operation.notificationNextAttemptAt.toString())
                    statement.setString(6, operation.outbox.firstOrNull()?.signedPublicationDueAt?.toString() ?: operation.notificationNextAttemptAt.toString())
                    statement.setInt(7, 0)
                    statement.addBatch()
                }
                operation.certificateOutbox.forEach { row ->
                    statement.setString(1, operation.commandId)
                    statement.setString(2, "CERTIFICATE")
                    statement.setString(3, row.opaqueCertificateHandle)
                    statement.setString(4, if (row.opaqueCertificateHandle in operation.acknowledgedCertificateHandles) "OBSERVED" else "PENDING")
                    statement.setString(5, row.committedAt.toString())
                    statement.setString(6, operation.notificationNextAttemptAt.toString())
                    statement.setInt(7, 0)
                    statement.addBatch()
                }
                if (operation.notificationDeletedAt == null) {
                    statement.setString(1, operation.commandId)
                    statement.setString(2, "NOTIFICATION")
                    statement.setString(3, "https://mailbox.bg-open-wallet.test")
                    statement.setString(4, operation.notification.name)
                    statement.setString(5, operation.outbox.firstOrNull()?.committedAt?.toString() ?: operation.notificationNextAttemptAt.toString())
                    statement.setString(6, operation.notificationNextAttemptAt.toString())
                    statement.setInt(7, operation.notificationAttempts)
                    statement.addBatch()
                }
            }
            statement.executeBatch()
        }
    }

    private fun connection(): Connection {
        val properties = Properties().apply {
            setProperty("user", user)
            setProperty("password", password)
            setProperty("connectTimeout", "2")
            setProperty("socketTimeout", "2")
            setProperty("tcpKeepAlive", "true")
        }
        return DriverManager.getConnection(jdbcUrl, properties)
    }

    private fun serialize(snapshot: LifecycleSnapshot): ByteArray = ByteArrayOutputStream().use { output ->
        ObjectOutputStream(output).use { it.writeObject(snapshot) }
        output.toByteArray()
    }

    private fun deserialize(payload: ByteArray): LifecycleSnapshot = ByteArrayInputStream(payload.copyOf()).use { input ->
        ObjectInputStream(input).use { stream ->
            stream.setObjectInputFilter { info ->
                if (info.depth() > 64 || info.references() > 100_000 || info.arrayLength() > 100_000) {
                    ObjectInputFilter.Status.REJECTED
                } else {
                    val type = info.serialClass()
                    when {
                        type == null -> ObjectInputFilter.Status.UNDECIDED
                        type.isArray || type.name.startsWith("java.") || type.name.startsWith("kotlin.") ||
                            type.name.startsWith("bg.openwallet.walletprovider.") -> ObjectInputFilter.Status.ALLOWED
                        else -> ObjectInputFilter.Status.REJECTED
                    }
                }
            }
            stream.readObject() as? LifecycleSnapshot ?: error("invalid lifecycle state")
        }
    }
}

internal fun jdbcLifecycleService(
    jdbcUrl: String,
    user: String,
    password: String,
    clock: java.time.Clock,
    receiptSecret: ByteArray,
    workloadAuthorizations: Set<LifecycleWorkloadAuthorization> = emptySet(),
): WalletLifecycleService = WalletLifecycleService(
    clock,
    JdbcLifecycleStore(jdbcUrl, user, password),
    LifecycleReceiptAuthenticator(receiptSecret),
    workloadAuthorizations = workloadAuthorizations,
)
