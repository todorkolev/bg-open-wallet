package bg.openwallet.demostack

import bg.openwallet.apps.operatorportal.JsonObject
import bg.openwallet.apps.operatorportal.OperatorActor
import bg.openwallet.apps.operatorportal.OperatorModule
import bg.openwallet.apps.operatorportal.OperatorRefusal
import bg.openwallet.apps.operatorportal.changePurposes
import bg.openwallet.apps.operatorportal.decodeBase64Url
import bg.openwallet.apps.operatorportal.jsonInteger
import bg.openwallet.apps.operatorportal.jsonObject
import bg.openwallet.apps.operatorportal.parseJson
import bg.openwallet.apps.operatorportal.providerCategories
import java.net.URLDecoder
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption.CREATE
import java.nio.file.StandardOpenOption.WRITE
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.UUID

private const val proofType = "application/vnd.bg-open-wallet.demo-operator-approval.v1+jws"
private val referencePattern = Regex("[A-Za-z0-9][A-Za-z0-9_-]{2,95}")
private val hexDigest = Regex("[a-f0-9]{64}")

/** Run-local authority for the FULL Operator lanes. Only this workload can commit its module journal. */
internal class DemoOperatorAuthority(private val module: OperatorModule, private val stateDirectory: Path) {
    private val state = stateDirectory.resolve("${module.id}.json")
    private val pins = parseJson(Files.readAllBytes(material.resolve("operator-approval-keys.json")))
    private val runId = run

    @Synchronized
    fun read(query: String?): Map<String, Any> {
        if (module == OperatorModule.AUDIT) {
            val filters = query?.split('&')?.map { term ->
                val fields = term.split('=', limit = 2)
                require(fields.size == 2 && fields[0] in setOf("event", "outcome"))
                fields[0] to URLDecoder.decode(fields[1], Charsets.UTF_8)
            }.orEmpty().toMap()
            val events = OperatorModule.entries.filter { it != OperatorModule.AUDIT }.flatMap { other ->
                journal(stateDirectory.resolve(other.id).resolve("${other.id}.json")).flatMap { change ->
                    listOfNotNull(change["requested"], change["committed"]).map(::jsonObject)
                }
            }
            return mapOf("events" to events.filter { row -> filters.all { (field, value) -> row[field] == value } }
                .sortedByDescending { it["occurredAt"] as String }.take(200))
        }
        require(query == null)
        val changes = journal(state)
        val models = changes.filter { it["committed"] != null }.mapNotNull { it["result"]?.let(::jsonObject) }
        val projections = changes.takeLast(200).map { change ->
            val details = jsonObject(change["details"])
            mapOf("reference" to change.getValue("reference"), "version" to 1, "action" to details.getValue("action"),
                "purpose" to change.getValue("purpose"), "changeDigest" to change.getValue("digest"),
                "expiresAt" to change.getValue("expires"), "state" to if (change["committed"] == null) "PENDING" else "COMMITTED")
        }
        val rows = models.associateBy { it["reference"] }.values.toList().takeLast(200)
        return when (module) {
            OperatorModule.RP -> mapOf("relyingParties" to rows, "changes" to projections)
            OperatorModule.PROVIDER -> mapOf("providers" to rows.filter { "category" in it },
                "catalogue" to rows.filter { "releaseDigest" in it }, "changes" to projections)
            OperatorModule.INCIDENT -> mapOf("incidents" to rows, "changes" to projections)
            OperatorModule.APPROVAL -> mapOf("changes" to projections)
            OperatorModule.AUDIT -> error("audit is handled separately")
        }
    }

    @Synchronized
    fun write(actor: OperatorActor, command: JsonObject): Pair<Int, JsonObject> =
        FileChannel.open(stateDirectory.resolve(".write.lock"), CREATE, WRITE).use { channel ->
            channel.lock().use { commit(actor, command) }
        }

    private fun commit(actor: OperatorActor, command: JsonObject): Pair<Int, JsonObject> {
        val action = command["action"] as? String ?: throw OperatorRefusal("ACTION_REFUSED")
        if (!module.allowsAction(action, actor.identity.roles)) throw OperatorRefusal("ACTION_REFUSED")
        val reference = (command["reference"] as? String)?.takeIf(referencePattern::matches)
            ?: throw OperatorRefusal("INVALID_INPUT", 400)
        val version = jsonInteger(command["version"])?.takeIf { it >= 0 } ?: throw OperatorRefusal("INVALID_INPUT", 400)
        val extra = module.extraFields(action)
        require(command.keys == setOf("action", "reference", "version", "approval") + extra)
        val details = mapOf("action" to action, "reference" to reference, "version" to version) +
            extra.associateWith { field -> command[field] as? String ?: throw OperatorRefusal("INVALID_INPUT", 400) }
        val changes = journal(state)
        val checker = action == "APPROVE_CHANGE"
        val prior = if (checker) changes.singleOrNull { it["reference"] == reference }
            ?: throw OperatorRefusal("MISSING_APPROVAL") else null
        val changeDigest = if (prior == null) digest(canonical(details)) else prior.getValue("digest") as String
        val time = clock.instant().truncatedTo(ChronoUnit.SECONDS)
        val proof = verifyApproval(actor, command["approval"], digest(canonical(details)), changeDigest, time)
        val proofId = digest(canonical(listOf(actor.subject, proof.id)))
        val repeated = changes.firstOrNull { it["makerProof"] == proofId || it["checkerProof"] == proofId }
        if (repeated != null) throw OperatorRefusal("APPROVAL_REPLAYED")
        if (prior == null) {
            if (changes.size >= 512) throw OperatorRefusal("BACKEND_UNAVAILABLE", 503)
            val until = if ("expiresAt" in details) Instant.parse(details.getValue("expiresAt") as String) else proof.expiry
            val expires = minOf(until, proof.expiry)
            val purpose = details["purpose"] as? String ?: if (module == OperatorModule.INCIDENT) "INCIDENT_RESPONSE" else "CATALOGUE_UPDATE"
            require(purpose in changePurposes && expires > time)
            if ("category" in details) require(details["category"] in providerCategories)
            if ("digest" in details) require(hexDigest.matches(details["digest"] as String))
            val pending = mapOf("reference" to "CHG-${UUID.randomUUID()}", "details" to details,
                "maker" to actor.subject, "makerProof" to proofId, "makerKey" to proof.keyId, "digest" to changeDigest,
                "purpose" to purpose, "expires" to expires.toString(),
                "requested" to event("OPERATION_REQUESTED", "PENDING", time))
            save(changes + pending)
            return 202 to mapOf("state" to "PENDING", "reference" to pending.getValue("reference"), "reason" to "APPROVAL_REQUIRED")
        }
        if (prior["maker"] == actor.subject) throw OperatorRefusal("SAME_PRINCIPAL")
        if (prior["makerKey"] == proof.keyId) throw OperatorRefusal("SAME_KEY")
        if (version != 1L || prior["committed"] != null) throw OperatorRefusal("STALE_VERSION")
        if (!time.isBefore(Instant.parse(prior["expires"] as String))) throw OperatorRefusal("APPROVAL_EXPIRED")
        val approved = jsonObject(prior["details"])
        val previous = changes.asReversed().firstNotNullOfOrNull { change ->
            change["result"]?.let(::jsonObject)?.takeIf { it["reference"] == approved["reference"] }
        }
        val result = execute(approved, previous, time)
        val committed = event(if (module == OperatorModule.APPROVAL) "OPERATION_DECIDED" else "OPERATION_EXECUTED", "COMMITTED", time)
        val updated = prior + mapOf("checker" to actor.subject, "checkerProof" to proofId, "committed" to committed, "result" to result)
        save(changes.map { if (it === prior) updated else it })
        return 200 to mapOf("state" to "COMMITTED", "reference" to reference, "auditReference" to committed.getValue("hopId"))
    }

    private fun execute(details: JsonObject, previous: JsonObject?, now: Instant): JsonObject? {
        val version = jsonInteger(details["version"])!!
        if (version != (jsonInteger(previous?.get("version")) ?: 0L)) throw OperatorRefusal("STALE_VERSION")
        val reference = details.getValue("reference")
        val base = mapOf("reference" to reference, "version" to version + 1)
        return when (details["action"]) {
            "REGISTER_RP" -> {
                if (previous != null) throw OperatorRefusal("STALE_VERSION")
                base + mapOf("status" to "REGISTERED", "admission" to "ADMITTED")
            }
            "SUSPEND_RP", "REINSTATE_RP" -> {
                val suspend = details["action"] == "SUSPEND_RP"
                if (previous?.get("status") != if (suspend) "REGISTERED" else "SUSPENDED") throw OperatorRefusal("RP_REVOKED")
                base + if (suspend) mapOf("status" to "SUSPENDED", "admission" to "RP_REVOKED")
                    else mapOf("status" to "REGISTERED", "admission" to "ADMITTED")
            }
            "REGISTER_PROVIDER" -> {
                if (previous != null) throw OperatorRefusal("STALE_VERSION")
                base + mapOf("category" to details.getValue("category"), "status" to "REGISTERED",
                    "transport" to "NOT_SENT", "publication" to "NOT_PUBLISHED")
            }
            // A digest by itself cannot prove a signed catalogue artifact was admitted by SVC-CATALOG.
            "PUBLISH_SNAPSHOT" -> throw OperatorRefusal("PACKAGE_REJECTED")
            "TRIAGE" -> {
                if (previous != null) throw OperatorRefusal("STALE_VERSION")
                base + mapOf("finding" to "REPORTED", "assessment" to "AFFECTED", "decision" to "DECISION_PENDING",
                    "approval" to "COMMITTED", "execution" to "PENDING", "dispatch" to "NOT_SENT",
                    "deadline" to now.plusSeconds(86_400).toString())
            }
            "CONTAIN", "REQUEST_REVOCATION_NOTICE" -> {
                if (previous == null) throw OperatorRefusal("AUTHORITY_REQUIRED")
                if (details["action"] == "CONTAIN") {
                    previous + base + mapOf("finding" to "CONFIRMED", "decision" to "CONTAIN", "execution" to "COMMITTED")
                } else {
                    if (previous["execution"] != "COMMITTED") throw OperatorRefusal("AUTHORITY_REQUIRED")
                    previous + base + mapOf("decision" to "REVOKE", "dispatch" to "QUEUED")
                }
            }
            "REQUEST_RELEASE", "REQUEST_CATALOGUE_CHANGE", "REQUEST_KEY_ACTION" -> null
            else -> throw OperatorRefusal("ACTION_REFUSED")
        }
    }

    private data class Proof(val id: String, val keyId: String, val expiry: Instant)

    private fun verifyApproval(actor: OperatorActor, value: Any?, commandDigest: String, changeDigest: String, now: Instant): Proof =
        runCatching {
            val compact = value as String
            require(compact.length <= 8_192)
            val parts = compact.split('.')
            require(parts.size == 3)
            val spki = decodeBase64Url(pins[actor.subject] as String)
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
            val keyId = kid("operator-approval", key)
            require(parseJson(decodeBase64Url(parts[0])) == mapOf("alg" to "ES256", "kid" to keyId, "typ" to proofType))
            require(Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(key)
                update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
                verify(decodeBase64Url(parts[2]).also { require(it.size == 64) })
            })
            val claims = parseJson(decodeBase64Url(parts[1]))
            require(claims.keys == setOf("run_id", "sub", "aud", "iat", "exp", "jti", "command", "change"))
            require(claims["run_id"] == runId && claims["sub"] == actor.subject && claims["aud"] == "app-operator-${module.id}")
            require(claims["command"] == commandDigest && claims["change"] == changeDigest)
            val issued = checkNotNull(jsonInteger(claims["iat"]))
            val expiry = checkNotNull(jsonInteger(claims["exp"]))
            require(issued <= now.epochSecond && expiry > now.epochSecond && expiry - issued in 1..300)
            val id = claims["jti"] as String
            require(decodeBase64Url(id).size == 16)
            Proof(id, keyId, Instant.ofEpochSecond(expiry))
        }.getOrElse { throw OperatorRefusal("INVALID_APPROVAL") }

    private fun event(event: String, outcome: String, instant: Instant): JsonObject =
        mapOf("hopId" to "hop_" + UUID.randomUUID().toString().replace("-", ""),
            "event" to event, "outcome" to outcome, "occurredAt" to instant.toString())

    private fun journal(path: Path): List<JsonObject> {
        if (!Files.exists(path)) return emptyList()
        val document = parseJson(Files.readAllBytes(path))
        require(document["run"] == runId)
        return (document["changes"] as List<*>).map(::jsonObject)
    }

    private fun save(changes: List<JsonObject>) = replaceProjection(state, json.writeValueAsString(mapOf("run" to runId, "changes" to changes)))
}
