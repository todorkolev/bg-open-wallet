package bg.openwallet.demostack

import bg.openwallet.apps.operatorportal.JsonObject
import bg.openwallet.apps.operatorportal.OperatorActor
import bg.openwallet.apps.operatorportal.OperatorIdentity
import bg.openwallet.apps.operatorportal.OperatorModule
import bg.openwallet.apps.operatorportal.OperatorRefusal
import bg.openwallet.apps.operatorportal.OperatorRole
import bg.openwallet.apps.operatorportal.jsonObject
import bg.openwallet.apps.operatorportal.parseJson
import java.nio.file.Files
import java.security.KeyPair
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.UUID

fun main() {
    val directory = Files.createTempDirectory("demo-operator-test-")
    try {
        val time = object : Clock() {
            var current: Instant = Instant.parse("2026-01-01T00:00:00Z")
            override fun instant() = current
            override fun getZone(): ZoneId = ZoneOffset.UTC
            override fun withZone(zone: ZoneId): Clock = Clock.fixed(current, zone)
        }
        val module = OperatorModule.INCIDENT
        fun actor(subject: String, role: OperatorRole) =
            OperatorActor(subject, OperatorIdentity(module, setOf(role), Long.MAX_VALUE, "", ""))
        val maker = actor("fixture-maker", OperatorRole.MAKER)
        val checker = actor("fixture-checker", OperatorRole.CHECKER)
        val makerKey = p256()
        val checkerKey = p256()
        val pinFile = directory.resolve("pins.json")
        Files.write(pinFile, canonical(mapOf("keys" to mapOf(maker.subject to b64(makerKey.public.encoded),
            checker.subject to b64(checkerKey.public.encoded)), "registrars" to emptyMap<String, String>())))
        val pins = OperatorApprovalPins(pinFile)
        Files.createDirectory(directory.resolve("containment"))
        fun openAuthority() = DemoOperatorAuthority(module, directory, time, pins)
        fun approval(actor: OperatorActor, key: KeyPair, details: JsonObject, change: String): JsonObject {
            val proof = jws(mapOf("alg" to "ES256", "kid" to kid("operator-approval", key.public),
                "typ" to "application/vnd.bg-open-wallet.demo-operator-approval.v1+jws"),
                mapOf("run_id" to run, "sub" to actor.subject, "aud" to "app-operator-incident",
                    "iat" to time.current.epochSecond, "exp" to time.current.epochSecond + 300,
                    "jti" to b64(hash(UUID.randomUUID().toString().toByteArray()).copyOf(16)),
                    "command" to digest(canonical(details)), "change" to change), key)
            return details + ("approval" to proof)
        }
        fun proposal(action: String, target: String, version: Int) = mapOf("action" to action, "reference" to target, "version" to version)
            .let { details -> approval(maker, makerKey, details, digest(canonical(details))) }
        fun DemoOperatorAuthority.propose(action: String, target: String, version: Int): JsonObject =
            write(maker, proposal(action, target, version)).also { check(it.first == 202) }.second
        fun decision(pending: JsonObject, action: String, target: String, version: Int): JsonObject =
            approval(checker, checkerKey, mapOf("action" to "APPROVE_CHANGE", "reference" to pending.getValue("reference"), "version" to 1),
                digest(canonical(mapOf("action" to action, "reference" to target, "version" to version))))
        fun refused(code: String, perform: () -> Unit) {
            check((runCatching(perform).exceptionOrNull() as? OperatorRefusal)?.code == code)
        }
        val target = "INCIDENT-DEADLINE"
        val audit = directory.resolve("incident-audit.ndjson")
        val index = directory.resolve("incident-index.json")
        val (notice, retry) = openAuthority().use { authority ->
            for ((version, action) in listOf("TRIAGE", "CONTAIN").withIndex()) {
                check(authority.write(checker, decision(authority.propose(action, target, version), action, target, version)).first == 200)
            }
            val pending = authority.propose("REQUEST_REVOCATION_NOTICE", target, 2)
            val approve = decision(pending, "REQUEST_REVOCATION_NOTICE", target, 2)
            check(authority.write(checker, approve).second["reason"] == "RECEIVER_OUTCOME_UNKNOWN")
            pending.getValue("reference") as String to approve
        }
        Files.createDirectory(directory.resolve("notifications"))
        time.current = time.current.plusSeconds(86_400)
        lateinit var beforeTerminal: ByteArray
        openAuthority().use { authority ->
            repeat(7) { authority.propose("TRIAGE", "INCIDENT-QUOTA-$it", 0) }
            refused("BACKEND_UNAVAILABLE") { authority.write(maker, proposal("TRIAGE", "INCIDENT-NEXT", 0)) }
            beforeTerminal = Files.readAllBytes(index)
            refused("PACKAGE_REJECTED") { authority.write(checker, retry) }
            authority.propose("TRIAGE", "INCIDENT-NEXT", 0)
        }
        val afterTerminal = Files.readAllBytes(audit)
        val persisted = parseJson(Files.readAllBytes(index))
        check(notice !in jsonObject(persisted["active"]) &&
            jsonObject(jsonObject(persisted["completed"])[notice])["refusalCode"] == "PACKAGE_REJECTED")
        println("PASS terminal dispatch refusal releases the maker's pending slot")

        // Model a crash after a durable append but before the next index checkpoint.
        Files.write(index, beforeTerminal)
        openAuthority().use { authority ->
            refused("PACKAGE_REJECTED") { authority.write(checker, retry) }
        }
        check(Files.readAllBytes(audit).contentEquals(afterTerminal))
        val events = mutableListOf<JsonObject>()
        OperatorJournal(directory, module.id, run).events(events::add)
        check(events.count { it["outcome"] == "REFUSED" && it["event"] == "OPERATION_EXECUTED" } == 1)
        println("PASS terminal outcome and admission index recover from the audit suffix exactly once")

        time.current = time.current.plusSeconds(300)
        openAuthority().close()
        check(jsonObject(parseJson(Files.readAllBytes(index))["active"]).isEmpty() &&
            Files.readAllBytes(audit).contentEquals(afterTerminal))
        println("PASS startup prunes expired pending proposals while retaining audit history")
    } finally {
        directory.toFile().deleteRecursively()
    }
}
