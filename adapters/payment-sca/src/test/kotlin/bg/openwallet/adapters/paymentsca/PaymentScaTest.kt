package bg.openwallet.adapters.paymentsca

import java.nio.file.Files
import java.nio.file.Path
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset

private val payloads = mapOf(
    Ts12TransactionType.PAYMENT to """{"transaction_id":"1","payee":{"id":"demo","name":"Demo"},"currency":"EUR","amount":10.23}""",
    Ts12TransactionType.LOGIN_RISK to """{"transaction_id":"2","action":"Sign in"}""",
    Ts12TransactionType.ACCOUNT_ACCESS to """{"transaction_id":"3"}""",
    Ts12TransactionType.E_MANDATE to """{"transaction_id":"4","payment_payload":{"transaction_id":"1","payee":{"id":"demo","name":"Demo"},"currency":"EUR","amount":10.23}}""",
)

internal fun paymentScaTests() {
    val directory = Path.of(System.getProperty("bgow.repository.root", "."), "upstream", "eu-digital-identity-wallet",
        "eudi-doc-standards-and-technical-specifications", "docs", "technical-specifications", "api")
    val schemas = Ts12TransactionType.entries.associateWith { Files.readAllBytes(directory.resolve(it.fileName)) }
    val catalogue = Ts12Catalogue(schemas)
    var count = 0
    fun test(name: String, action: () -> Unit) {
        action()
        count++
        println("PASS $name")
    }
    payloads.forEach { (type, payload) ->
        test("ts12-schema-${type.wireId}") { check(catalogue.validates(type, scaJson.readTree(payload))) }
    }
    test("ts12-schema-tampering") {
        check(runCatching { Ts12Catalogue(schemas + (Ts12TransactionType.PAYMENT to byteArrayOf(1))) }.isFailure)
        check(!catalogue.validates(Ts12TransactionType.PAYMENT, scaJson.readTree("""{"transaction_id":"1"}""")))
        check(!catalogue.validates(Ts12TransactionType.E_MANDATE,
            scaJson.readTree("""{"transaction_id":"1","payment_payload":{"transaction_id":"2"}}""")))
    }
    test("payment-connector-has-no-issuer-entry-point") {
        val methods = ScaConnector::class.java.declaredMethods
            .filter { java.lang.reflect.Modifier.isPublic(it.modifiers) }.map { it.name }.toSet()
        check(methods == setOf("forward", "assertPeerAvailable"))
    }
    test("separate-idempotent-payment-states") {
        val clock = TestClock(Instant.parse("2026-08-29T12:00:00Z"))
        val store = PaymentStateStore(clock)
        val binding = ScaRequestBinding("request", "audience", "nonce", "direct_post.jwt", "hash", clock.now.plusSeconds(300))
        store.open(binding)
        val authenticated = store.authenticate(binding.requestId, ScaAuthentication.AUTHENTICATED)
        check(authenticated == PaymentStates(authentication = ScaAuthentication.AUTHENTICATED))
        check(store.authenticate(binding.requestId, ScaAuthentication.AUTHENTICATED) == authenticated)
        val acknowledged = store.acknowledge(binding.requestId, PspAcknowledgement.ACKNOWLEDGED)
        check(acknowledged.decision == PaymentDecision.PENDING)
        check(store.acknowledge(binding.requestId, PspAcknowledgement.ACKNOWLEDGED) == acknowledged)
        check(runCatching { store.decide(binding.requestId, PaymentDecision.SETTLED) }.isFailure)
        val accepted = store.decide(binding.requestId, PaymentDecision.ACCEPTED)
        check(store.decide(binding.requestId, PaymentDecision.ACCEPTED) == accepted)
        val settled = store.decide(binding.requestId, PaymentDecision.SETTLED)
        check(settled.decision == PaymentDecision.SETTLED && store.decide(binding.requestId, PaymentDecision.SETTLED) == settled)
        check(store.decide(binding.requestId, PaymentDecision.ACCEPTED) == settled)
        clock.now = binding.expiresAt
        store.purgeExpired()
        check((runCatching { store.acknowledge(binding.requestId, PspAcknowledgement.ACKNOWLEDGED) }
            .exceptionOrNull() as? ScaRefusal)?.code == ScaRefusalCode.EXPIRED_CONSENT)
    }
    println("ADP-SCA FULL tests passed: $count")
}

private class TestClock(var now: Instant) : Clock() {
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = fixed(now, zone)
    override fun instant(): Instant = now
}
