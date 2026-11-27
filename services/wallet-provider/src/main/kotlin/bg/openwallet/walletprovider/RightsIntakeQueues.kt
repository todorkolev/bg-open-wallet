package bg.openwallet.walletprovider

import java.time.Clock
import java.time.Duration
import java.time.Instant

/** The signed-out request contains only the selected controller. */
data class RightsIntake(
    val controller: String,
    val receipt: String,
    val receivedAt: Instant,
    val expiresAt: Instant,
)

/** Local synthetic controller inboxes, with no public HTTP read route. */
class RightsIntakeQueues internal constructor(private val clock: Clock) {
    private val queues = listOf("wallet-provider", "pid-issuer", "egov-service")
        .associateWith { linkedMapOf<String, RightsIntake>() }

    internal fun accepts(controller: String) = controller in queues

    @Synchronized
    internal fun enqueue(controller: String, receipt: String, now: Instant) {
        val queue = current(controller, now)
        if (queue.size >= 4096) throw SelfCareRejected("SOURCE_RATE_LIMITED")
        check(queue.putIfAbsent(receipt, RightsIntake(controller, receipt, now, now.plus(Duration.ofHours(24)))) == null)
    }

    @Synchronized
    fun pending(controller: String): List<RightsIntake> = current(controller, clock.instant()).values.toList()

    private fun current(controller: String, now: Instant) = queues.getValue(controller).apply {
        values.removeIf { !now.isBefore(it.expiresAt) }
    }
}
