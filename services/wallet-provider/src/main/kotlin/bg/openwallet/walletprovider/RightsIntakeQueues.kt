package bg.openwallet.walletprovider

import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationStopping
import java.sql.Connection
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

private const val RIGHTS_INBOX_LIMIT = 4096

/** The signed-out request contains only the selected controller. */
data class RightsIntake(
    val controller: String,
    val receipt: String,
    val receivedAt: Instant,
    val expiresAt: Instant,
)

/** Synthetic controller inboxes, with no public HTTP read route. */
class RightsIntakeQueues internal constructor(
    private val clock: Clock,
    openConnection: (() -> Connection)? = null,
    private val sweepInterval: Duration = Duration.ofMinutes(1),
) {
    private val queues = listOf("wallet-provider", "pid-issuer", "egov-service")
        .associateWith { linkedMapOf<String, RightsIntake>() }
    private val jdbc = openConnection?.let(::JdbcRightsIntakeInbox)

    internal fun accepts(controller: String) = controller in queues

    @Synchronized
    internal fun enqueue(controller: String, receipt: String, now: Instant) {
        require(accepts(controller))
        val intake = RightsIntake(controller, receipt, now, now.plus(Duration.ofHours(24)))
        if (jdbc != null) {
            jdbc.enqueue(intake)
            return
        }
        val queue = current(controller, now)
        if (queue.size >= RIGHTS_INBOX_LIMIT) throw SelfCareRejected("SOURCE_RATE_LIMITED")
        check(queue.putIfAbsent(receipt, intake) == null)
    }

    @Synchronized
    fun pending(controller: String): List<RightsIntake> {
        require(accepts(controller))
        val now = clock.instant()
        return jdbc?.pending(controller, now) ?: current(controller, now).values.toList()
    }

    internal fun install(application: Application) {
        val inbox = jdbc ?: return
        val executor = Executors.newSingleThreadScheduledExecutor { operation ->
            Thread(operation, "wallet-provider-rights-expiry").apply { isDaemon = true }
        }
        executor.scheduleWithFixedDelay({
            // Keep running after a transient database interruption. Never log receipt data.
            runCatching { inbox.sweep(queues.keys, clock.instant()) }
        }, 0, sweepInterval.toMillis(), TimeUnit.MILLISECONDS)
        application.monitor.subscribe(ApplicationStopping) { executor.shutdownNow() }
    }

    private fun current(controller: String, now: Instant) = queues.getValue(controller).apply {
        values.removeIf { !now.isBefore(it.expiresAt) }
    }
}

private class JdbcRightsIntakeInbox(private val openConnection: () -> Connection) {
    fun enqueue(intake: RightsIntake) = withCurrentInbox(intake.controller, intake.receivedAt) { connection ->
        connection.prepareStatement(
            """INSERT INTO wp_rights_intake_inbox (receipt_id, controller, created_at, expires_at)
                SELECT ?, ?, ?, ? WHERE (SELECT count(*) FROM wp_rights_intake_inbox WHERE controller = ?) < ?""",
        ).use { statement ->
            statement.setString(1, intake.receipt)
            statement.setString(2, intake.controller)
            statement.setObject(3, intake.receivedAt.atOffset(ZoneOffset.UTC))
            statement.setObject(4, intake.expiresAt.atOffset(ZoneOffset.UTC))
            statement.setString(5, intake.controller)
            statement.setInt(6, RIGHTS_INBOX_LIMIT)
            if (statement.executeUpdate() == 0) throw SelfCareRejected("SOURCE_RATE_LIMITED")
        }
    }

    fun pending(controller: String, now: Instant): List<RightsIntake> = withCurrentInbox(controller, now) { connection ->
        connection.prepareStatement(
            """SELECT receipt_id, created_at, expires_at FROM wp_rights_intake_inbox
                WHERE controller = ? ORDER BY created_at, receipt_id""",
        ).use { statement ->
            statement.setString(1, controller)
            statement.executeQuery().use { rows ->
                buildList {
                    while (rows.next()) {
                        add(RightsIntake(
                            controller, rows.getString("receipt_id"),
                            rows.getObject("created_at", OffsetDateTime::class.java).toInstant(),
                            rows.getObject("expires_at", OffsetDateTime::class.java).toInstant(),
                        ))
                    }
                }
            }
        }
    }

    fun sweep(controllers: Set<String>, now: Instant) {
        openConnection().use { connection ->
            // Match the leading column of the (controller, expires_at) index for each inbox.
            for (controller in controllers) deleteExpired(connection, controller, now)
        }
    }

    private fun deleteExpired(connection: Connection, controller: String, now: Instant) {
        connection.prepareStatement(
            "DELETE FROM wp_rights_intake_inbox WHERE controller = ? AND expires_at <= ?",
        ).use { statement ->
            statement.setString(1, controller)
            statement.setObject(2, now.atOffset(ZoneOffset.UTC))
            statement.executeUpdate()
        }
    }

    private fun <T> withCurrentInbox(controller: String, now: Instant, operation: (Connection) -> T): T =
        openConnection().use { connection ->
            connection.autoCommit = false
            // Serialize cleanup and quota checks for the same controller across provider instances.
            connection.prepareStatement(
                "SELECT pg_advisory_xact_lock(hashtextextended('wp_rights_intake:' || ?, 0))",
            ).use { statement ->
                statement.setString(1, controller)
                statement.execute()
            }
            deleteExpired(connection, controller, now)
            val result = operation(connection)
            connection.commit()
            result
        }
}
