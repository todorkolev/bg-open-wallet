package bg.openwallet.integration.devicesigning

import bg.openwallet.androidwallet.OpaqueKeyHandle
import bg.openwallet.androidwallet.SyntheticOpaqueKeyAdapter
import java.math.BigInteger
import java.sql.Connection
import java.sql.DriverManager
import java.time.Duration
import java.time.Instant

internal enum class RotationCrashPoint { NONE, BEFORE_ATOMIC_COMMIT, AFTER_ATOMIC_COMMIT }
internal class RotationCrash(point: RotationCrashPoint) : RuntimeException("CRASH_${point.name}")
internal data class DrainOperation(val operationId: String, val terminal: Boolean, val ambiguous: Boolean = false)
internal data class RotationResult(val committed: Boolean, val reason: String, val activeHandle: OpaqueKeyHandle)

internal class DeviceSigningRotationJournal(
    private val jdbcUrl: String,
    private val user: String,
    private val password: String,
    private val runId: String,
    private val adapter: SyntheticOpaqueKeyAdapter,
    private val authority: SyntheticSigningAuthority,
) {
    init { connection().use(::installSchema) }

    fun initialize(unit: StagedSigningUnit) {
        transaction { connection ->
            insertHandle(connection, unit.handle, unit.issued.serial, "ACTIVE_READY")
            connection.prepareStatement(
                "INSERT INTO device_signing_rotation(run_id,phase,predecessor_handle,successor_handle) VALUES (?,?,?,NULL)",
            ).use { statement ->
                statement.setString(1, runId); statement.setString(2, "STABLE")
                statement.setString(3, unit.handle.value); statement.executeUpdate()
            }
        }
    }

    fun stageSuccessor(unit: StagedSigningUnit) {
        transaction { insertHandle(it, unit.handle, unit.issued.serial, "STAGED") }
    }

    fun renewalDue(notAfter: Instant, now: Instant): Boolean = !notAfter.isAfter(now.plus(Duration.ofDays(7)))

    fun cutover(
        predecessor: StagedSigningUnit,
        successor: StagedSigningUnit,
        drainStartedAt: Instant,
        now: Instant,
        operations: List<DrainOperation>,
        crashPoint: RotationCrashPoint = RotationCrashPoint.NONE,
    ): RotationResult {
        val drainTimedOut = Duration.between(drainStartedAt, now) > Duration.ofSeconds(120)
        val unsafe = operations.any { !it.terminal || it.ambiguous }
        if (drainTimedOut || unsafe) {
            transaction { connection ->
                require(state(connection, predecessor.handle) == "ACTIVE_READY") { "PREDECESSOR_NOT_ACTIVE" }
                require(state(connection, successor.handle) == "STAGED") { "SUCCESSOR_NOT_STAGED" }
                updateState(connection, successor.handle, "DESTROY_PENDING")
                enqueue(connection, successor.issued.serial, "ORPHAN_REVOKE")
                updateRotation(connection, "DRAIN_ABORTED", predecessor.handle, successor.handle)
            }
            adapter.destroy(successor.handle)
            transaction { updateState(it, successor.handle, "DESTROYED") }
            replayRevocationOutbox(now)
            require(selectableHandle() == predecessor.handle) { "DRAIN_ABORT_PREDECESSOR_LOST" }
            return RotationResult(false, "DRAIN_TIMEOUT_ABORTED", predecessor.handle)
        }

        connection().use { connection ->
            connection.autoCommit = false
            try {
                require(state(connection, predecessor.handle) == "ACTIVE_READY") { "PREDECESSOR_NOT_ACTIVE" }
                require(state(connection, successor.handle) == "STAGED") { "SUCCESSOR_NOT_STAGED" }
                updateState(connection, predecessor.handle, "TERMINAL_DELETE_PENDING")
                updateState(connection, successor.handle, "ACTIVE_BLOCKED")
                enqueue(connection, predecessor.issued.serial, "PREDECESSOR_REVOKE")
                updateRotation(connection, "COMMITTED_CLEANUP_PENDING", predecessor.handle, successor.handle)
                if (crashPoint == RotationCrashPoint.BEFORE_ATOMIC_COMMIT) throw RotationCrash(crashPoint)
                connection.commit()
                if (crashPoint == RotationCrashPoint.AFTER_ATOMIC_COMMIT) throw RotationCrash(crashPoint)
            } catch (failure: Throwable) {
                if (!connection.autoCommit && crashPoint != RotationCrashPoint.AFTER_ATOMIC_COMMIT) connection.rollback()
                throw failure
            }
        }
        completeCommittedCleanup(predecessor.handle, successor.handle, now)
        return RotationResult(true, "ROTATED", requireNotNull(selectableHandle()))
    }

    fun recover(now: Instant) {
        val handles = rows()
        val blocked = handles.singleOrNull { it.second == "ACTIVE_BLOCKED" }
        if (blocked != null) {
            val predecessor = handles.singleOrNull { it.second == "TERMINAL_DELETE_PENDING" }
                ?: error("RECOVERY_PREDECESSOR_MISSING")
            completeCommittedCleanup(OpaqueKeyHandle(predecessor.first), OpaqueKeyHandle(blocked.first), now)
        } else {
            handles.filter { it.second == "STAGED" || it.second == "DESTROY_PENDING" }.forEach { row ->
                val handle = OpaqueKeyHandle(row.first)
                transaction { connection ->
                    updateState(connection, handle, "DESTROY_PENDING")
                    enqueue(connection, BigInteger(row.third), "ORPHAN_REVOKE")
                }
                runCatching { adapter.destroy(handle) }
                transaction { updateState(it, handle, "DESTROYED") }
            }
            replayRevocationOutbox(now)
        }
        require(activeHandleCount() == 1L && selectableHandle() != null) { "RECOVERY_EXACTLY_ONE_ACTIVE_HANDLE_REJECTED" }
    }

    fun replayRevocationOutbox(now: Instant): ByteArray {
        val serials = connection().use { connection ->
            connection.prepareStatement(
                "SELECT serial FROM device_signing_revoke_outbox WHERE run_id=? AND delivered=false ORDER BY serial",
            ).use { statement ->
                statement.setString(1, runId)
                statement.executeQuery().use { result -> buildList { while (result.next()) add(BigInteger(result.getString(1))) } }
            }
        }
        if (serials.isEmpty()) return authority.publishCrl(now, revokedSerials())
        val crl = authority.publishCrl(now, revokedSerials() + serials)
        transaction { connection ->
            connection.prepareStatement(
                "UPDATE device_signing_revoke_outbox SET delivered=true,delivered_at=? WHERE run_id=? AND delivered=false",
            ).use { statement -> statement.setObject(1, java.sql.Timestamp.from(now)); statement.setString(2, runId); statement.executeUpdate() }
        }
        return crl
    }

    fun selectableHandle(): OpaqueKeyHandle? = connection().use { connection ->
        connection.prepareStatement(
            "SELECT handle FROM device_signing_handle WHERE run_id=? AND state='ACTIVE_READY'",
        ).use { statement ->
            statement.setString(1, runId)
            statement.executeQuery().use { result -> if (result.next()) OpaqueKeyHandle(result.getString(1)) else null }
        }
    }

    fun activeHandleCount(): Long = connection().use { connection ->
        connection.prepareStatement(
            "SELECT count(*) FROM device_signing_handle WHERE run_id=? AND state IN ('ACTIVE_READY','ACTIVE_BLOCKED')",
        ).use { statement -> statement.setString(1, runId); statement.executeQuery().use { it.next(); it.getLong(1) } }
    }

    fun pendingOutboxCount(): Long = connection().use { connection ->
        connection.prepareStatement("SELECT count(*) FROM device_signing_revoke_outbox WHERE run_id=? AND delivered=false").use {
            it.setString(1, runId); it.executeQuery().use { result -> result.next(); result.getLong(1) }
        }
    }

    private fun completeCommittedCleanup(predecessor: OpaqueKeyHandle, successor: OpaqueKeyHandle, now: Instant) {
        require(selectableHandle() == null) { "SUCCESSOR_SELECTABLE_BEFORE_PREDECESSOR_DELETION" }
        runCatching { adapter.destroy(predecessor) }.getOrElse { failure ->
            if (state(predecessor) != "DESTROYED") throw failure
        }
        transaction { connection ->
            updateState(connection, predecessor, "DESTROYED")
            updateState(connection, successor, "ACTIVE_READY")
            updateRotation(connection, "STABLE", successor, null)
        }
        replayRevocationOutbox(now)
        require(selectableHandle() == successor && activeHandleCount() == 1L) { "CUTOVER_SINGLE_ACTIVE_REJECTED" }
    }

    private fun revokedSerials(): List<BigInteger> = connection().use { connection ->
        connection.prepareStatement("SELECT serial FROM device_signing_revoke_outbox WHERE run_id=? AND delivered=true ORDER BY serial").use {
            it.setString(1, runId)
            it.executeQuery().use { result -> buildList { while (result.next()) add(BigInteger(result.getString(1))) } }
        }
    }

    private fun rows(): List<Triple<String, String, String>> = connection().use { connection ->
        connection.prepareStatement("SELECT handle,state,serial FROM device_signing_handle WHERE run_id=? ORDER BY handle").use {
            it.setString(1, runId)
            it.executeQuery().use { result -> buildList { while (result.next()) add(Triple(result.getString(1), result.getString(2), result.getString(3))) } }
        }
    }

    private fun state(handle: OpaqueKeyHandle): String? = connection().use { state(it, handle) }
    private fun state(connection: Connection, handle: OpaqueKeyHandle): String? = connection.prepareStatement(
        "SELECT state FROM device_signing_handle WHERE run_id=? AND handle=?",
    ).use { it.setString(1, runId); it.setString(2, handle.value); it.executeQuery().use { result -> if (result.next()) result.getString(1) else null } }

    private fun insertHandle(connection: Connection, handle: OpaqueKeyHandle, serial: BigInteger, state: String) {
        connection.prepareStatement("INSERT INTO device_signing_handle(run_id,handle,serial,state) VALUES (?,?,?,?)").use {
            it.setString(1, runId); it.setString(2, handle.value); it.setString(3, serial.toString()); it.setString(4, state); it.executeUpdate()
        }
    }

    private fun updateState(connection: Connection, handle: OpaqueKeyHandle, state: String) {
        connection.prepareStatement("UPDATE device_signing_handle SET state=? WHERE run_id=? AND handle=?").use {
            it.setString(1, state); it.setString(2, runId); it.setString(3, handle.value)
            require(it.executeUpdate() == 1) { "HANDLE_STATE_UPDATE_REJECTED" }
        }
    }

    private fun enqueue(connection: Connection, serial: BigInteger, reason: String) {
        connection.prepareStatement(
            "INSERT INTO device_signing_revoke_outbox(run_id,serial,reason,delivered) VALUES (?,?,?,false) ON CONFLICT(run_id,serial) DO NOTHING",
        ).use { it.setString(1, runId); it.setString(2, serial.toString()); it.setString(3, reason); it.executeUpdate() }
    }

    private fun updateRotation(connection: Connection, phase: String, predecessor: OpaqueKeyHandle, successor: OpaqueKeyHandle?) {
        connection.prepareStatement(
            "UPDATE device_signing_rotation SET phase=?,predecessor_handle=?,successor_handle=? WHERE run_id=?",
        ).use {
            it.setString(1, phase); it.setString(2, predecessor.value); it.setString(3, successor?.value); it.setString(4, runId)
            require(it.executeUpdate() == 1) { "ROTATION_JOURNAL_UPDATE_REJECTED" }
        }
    }

    private fun installSchema(connection: Connection) {
        connection.createStatement().use { statement ->
            statement.executeUpdate(
                """CREATE TABLE IF NOT EXISTS device_signing_handle(
                   run_id text NOT NULL,handle text NOT NULL,serial text NOT NULL,state text NOT NULL,
                   PRIMARY KEY(run_id,handle))""",
            )
            statement.executeUpdate(
                """CREATE UNIQUE INDEX IF NOT EXISTS device_signing_one_active
                   ON device_signing_handle(run_id) WHERE state IN ('ACTIVE_READY','ACTIVE_BLOCKED')""",
            )
            statement.executeUpdate(
                """CREATE TABLE IF NOT EXISTS device_signing_revoke_outbox(
                   run_id text NOT NULL,serial text NOT NULL,reason text NOT NULL,delivered boolean NOT NULL,
                   delivered_at timestamptz,PRIMARY KEY(run_id,serial))""",
            )
            statement.executeUpdate(
                """CREATE TABLE IF NOT EXISTS device_signing_rotation(
                   run_id text PRIMARY KEY,phase text NOT NULL,predecessor_handle text NOT NULL,successor_handle text)""",
            )
        }
    }

    private fun connection(): Connection = DriverManager.getConnection(jdbcUrl, user, password)
    private inline fun <T> transaction(block: (Connection) -> T): T = connection().use { connection ->
        connection.autoCommit = false
        try { block(connection).also { connection.commit() } } catch (failure: Throwable) {
            connection.rollback(); throw failure
        }
    }
}
