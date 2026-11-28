package bg.openwallet.walletprovider

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InvalidClassException
import java.io.ObjectInputFilter
import java.io.ObjectInputStream
import java.io.ObjectOutputStream
import java.io.ObjectStreamClass
import java.sql.Connection
import java.sql.DriverManager
import java.sql.ResultSet
import java.time.Clock
import java.time.Instant
import java.util.Properties

internal class JdbcLifecycleStore(
    private val jdbcUrl: String,
    private val user: String,
    private val password: String,
    private val clock: Clock = Clock.systemUTC(),
) : LifecycleStore {
    init { Class.forName("org.postgresql.Driver") }

    override fun load(pruneAt: Instant?): LifecycleSnapshot = connection().use { connection ->
        connection.prepareStatement(SELECT_SNAPSHOT).use { statement ->
            statement.executeQuery().use { result ->
                if (!result.next()) LifecycleSnapshot() else loadSnapshot(result, pruneAt ?: clock.instant())
            }
        }
    }

    override fun save(snapshot: LifecycleSnapshot, pruneAt: Instant?) {
        connection().use { connection ->
            connection.autoCommit = false
            try {
                save(connection, snapshot, pruneAt ?: clock.instant())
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
        val now = clock.instant()
        val current = loadForUpdate(connection, now)
        val updated = operation(current)
        if (updated !== current) saveLocked(connection, current, updated, now)
    }

    private fun save(connection: Connection, snapshot: LifecycleSnapshot, now: Instant) {
        val current = loadForUpdate(connection, now)
        saveLocked(connection, current, snapshot, now)
    }

    private fun loadForUpdate(connection: Connection, now: Instant): LifecycleSnapshot =
        connection.prepareStatement("$SELECT_SNAPSHOT FOR UPDATE").use {
            it.executeQuery().use { result ->
                check(result.next())
                loadSnapshot(result, now)
            }
        }

    private fun saveLocked(connection: Connection, current: LifecycleSnapshot, updated: LifecycleSnapshot, now: Instant) {
        if (current.revision != updated.revision) throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
        val committed = updated.pruneTransientState(now).copy(revision = updated.revision + 1)
        val payload = serialize(committed)
        try {
            requireReadable(payload)
            connection.prepareStatement("UPDATE wp_lifecycle_state SET payload=? WHERE singleton_id=1").use {
                it.setBytes(1, payload)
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

    private fun loadSnapshot(result: ResultSet, now: Instant): LifecycleSnapshot {
        if (result.getInt(2) > MAX_SNAPSHOT_BYTES) throw LifecycleRejected(LifecycleRejection.RATE_LIMITED)
        val payload = result.getBytes(1) ?: return LifecycleSnapshot()
        try {
            return try {
                deserialize(payload, SNAPSHOT_REFERENCES).pruneTransientState(now)
            } catch (failure: InvalidClassException) {
                if (failure.message != "filter status: REJECTED") throw failure
                // Older snapshots could retain one entry per unknown account. Keep durable state
                // intact and accept the recovery only when pruning restores the normal read budget.
                val recovered = deserialize(payload, LEGACY_SNAPSHOT_REFERENCES).pruneTransientState(now)
                val compacted = serialize(recovered)
                try {
                    requireReadable(compacted)
                } finally {
                    compacted.fill(0)
                }
                recovered
            }
        } finally {
            payload.fill(0)
        }
    }

    private fun requireReadable(payload: ByteArray) {
        if (payload.size > MAX_SNAPSHOT_BYTES) throw LifecycleRejected(LifecycleRejection.RATE_LIMITED)
        try {
            deserialize(payload, SNAPSHOT_REFERENCES)
        } catch (_: InvalidClassException) {
            throw LifecycleRejected(LifecycleRejection.RATE_LIMITED)
        }
    }

    private fun deserialize(payload: ByteArray, limit: Long): LifecycleSnapshot =
        deserializeLifecycleSnapshot(payload, limit)

    private companion object {
        const val SNAPSHOT_REFERENCES = 100_000L
        const val LEGACY_SNAPSHOT_REFERENCES = 2_000_000L
        const val MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024
        const val SELECT_SNAPSHOT = "SELECT CASE WHEN octet_length(payload) <= $MAX_SNAPSHOT_BYTES THEN payload END," +
            " octet_length(payload) FROM wp_lifecycle_state WHERE singleton_id=1"
    }
}

private const val PARENT_WEBAUTHN_CREDENTIAL_UID = 2006805292913767092L
private val PARENT_WEBAUTHN_CREDENTIAL_FIELDS = setOf(
    "credentialId" to "Ljava/lang/String;",
    "origin" to "Ljava/lang/String;",
    "publicKey" to "Lbg/openwallet/walletprovider/P256PublicJwk;",
    "signCount" to "J",
)

internal fun deserializeLifecycleSnapshot(payload: ByteArray, limit: Long = 100_000L): LifecycleSnapshot =
    ByteArrayInputStream(payload).use { input ->
        object : ObjectInputStream(input) {
            override fun readClassDescriptor(): ObjectStreamClass {
                val descriptor = super.readClassDescriptor()
                if (descriptor.name == WebAuthnCredential::class.java.name &&
                    descriptor.serialVersionUID == PARENT_WEBAUTHN_CREDENTIAL_UID &&
                    descriptor.fields.map { it.name to (it.typeString ?: it.typeCode.toString()) }.toSet() == PARENT_WEBAUTHN_CREDENTIAL_FIELDS
                ) {
                    return ObjectStreamClass.lookup(WebAuthnCredential::class.java)
                }
                return descriptor
            }
        }.use { stream ->
            stream.setObjectInputFilter { info ->
                if (info.depth() > 64 || info.references() > limit || info.arrayLength() > limit) {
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

internal fun jdbcLifecycleService(
    jdbcUrl: String,
    user: String,
    password: String,
    clock: java.time.Clock,
    receiptSecret: ByteArray,
    workloadAuthorizations: Set<LifecycleWorkloadAuthorization> = emptySet(),
): WalletLifecycleService = WalletLifecycleService(
    clock,
    JdbcLifecycleStore(jdbcUrl, user, password, clock),
    LifecycleReceiptAuthenticator(receiptSecret),
    workloadAuthorizations = workloadAuthorizations,
)
