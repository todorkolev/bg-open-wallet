package bg.openwallet.adapters.paymentsca

import java.time.Clock
import java.time.Instant

enum class ScaAuthentication { PENDING, AUTHENTICATED, REFUSED }
enum class PspAcknowledgement { PENDING, ACKNOWLEDGED, REFUSED }
enum class PaymentDecision { PENDING, ACCEPTED, DECLINED, SETTLED }

data class PaymentStates(
    val authentication: ScaAuthentication = ScaAuthentication.PENDING,
    val acknowledgement: PspAcknowledgement = PspAcknowledgement.PENDING,
    val decision: PaymentDecision = PaymentDecision.PENDING,
)

/** Run-local projection of separate, idempotent events. Call PSP operations only from its authenticated boundary. */
class PaymentStateStore(private val clock: Clock) {
    private data class Entry(val expiresAt: Instant, var states: PaymentStates)
    private val entries = mutableMapOf<String, Entry>()

    @Synchronized
    fun open(binding: ScaRequestBinding) {
        purgeExpired()
        require(binding.expiresAt > clock.instant() && binding.expiresAt <= clock.instant().plusSeconds(300))
        require(entries.size < 4096)
        check(entries.putIfAbsent(binding.requestId, Entry(binding.expiresAt, PaymentStates())) == null)
    }

    @Synchronized
    fun authenticate(requestId: String, result: ScaAuthentication): PaymentStates = update(requestId) {
        require(result != ScaAuthentication.PENDING)
        check(it.authentication == ScaAuthentication.PENDING || it.authentication == result)
        it.copy(authentication = result)
    }

    @Synchronized
    fun acknowledge(requestId: String, acknowledgement: PspAcknowledgement): PaymentStates = update(requestId) {
        require(acknowledgement != PspAcknowledgement.PENDING)
        check(it.acknowledgement == PspAcknowledgement.PENDING || it.acknowledgement == acknowledgement)
        it.copy(acknowledgement = acknowledgement)
    }

    @Synchronized
    fun decide(requestId: String, decision: PaymentDecision): PaymentStates = update(requestId) {
        require(decision != PaymentDecision.PENDING)
        check(when (decision) {
            PaymentDecision.ACCEPTED -> it.decision in setOf(PaymentDecision.PENDING, decision, PaymentDecision.SETTLED)
            PaymentDecision.DECLINED -> it.decision == PaymentDecision.PENDING || it.decision == decision
            PaymentDecision.SETTLED -> it.decision == PaymentDecision.ACCEPTED || it.decision == decision
            PaymentDecision.PENDING -> false
        })
        if (it.decision == PaymentDecision.SETTLED) it else it.copy(decision = decision)
    }

    @Synchronized
    fun purgeExpired() { entries.entries.removeIf { !clock.instant().isBefore(it.value.expiresAt) } }

    private fun update(requestId: String, transition: (PaymentStates) -> PaymentStates): PaymentStates {
        purgeExpired()
        val entry = entries[requestId] ?: throw ScaRefusal(ScaRefusalCode.EXPIRED_CONSENT)
        return transition(entry.states).also { entry.states = it }
    }
}
