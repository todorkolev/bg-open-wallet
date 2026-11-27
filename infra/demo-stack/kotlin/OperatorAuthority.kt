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

internal data class CheckedApproval(
    val maker: String, val makerKey: String, val makerProof: String,
    val checker: String, val checkerKey: String, val checkerProof: String, val expiry: Instant,
)

/** Validates the workforce proofs and hands each checked command to its owning module. */
internal class DemoOperatorAuthority(private val module: OperatorModule, private val stateDirectory: Path) : AutoCloseable {
    private val state = stateDirectory.resolve("${module.id}.json")
    private val pins = parseJson(Files.readAllBytes(material.resolve("operator-approval-keys.json")))
    private val runId = run
    private val rp = if (module == OperatorModule.RP) DemoRpAuthority(stateDirectory).also { it.publish() } else null
    private val provider = if (module == OperatorModule.PROVIDER) DemoProviderAuthority(stateDirectory) else null
    private val incident = if (module == OperatorModule.INCIDENT) DemoIncidentAuthority(stateDirectory) else null

    override fun close() { incident?.close() }

    @Synchronized
    fun refreshRegistry() { rp?.refresh() }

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
            val command = mapOf("targetRef" to details.getValue("reference"), "targetVersion" to details.getValue("version")) +
                details["category"]?.let { mapOf("targetCategory" to it) }.orEmpty() +
                details["digest"]?.let { mapOf("artifactDigest" to it, "targetExpiresAt" to details.getValue("expiresAt")) }.orEmpty()
            command + mapOf("reference" to change.getValue("reference"), "version" to 1, "action" to details.getValue("action"),
                "purpose" to change.getValue("purpose"), "changeDigest" to change.getValue("digest"),
                "expiresAt" to change.getValue("expires"), "state" to if (change["committed"] == null) "PENDING" else "COMMITTED")
        }
        val rows = models.associateBy { it["reference"] }.values.toList().takeLast(200)
        return when (module) {
            OperatorModule.RP -> mapOf("relyingParties" to checkNotNull(rp).rows(), "changes" to projections)
            OperatorModule.PROVIDER -> mapOf("providers" to checkNotNull(provider).rows().takeLast(200),
                "catalogue" to rows.filter { "releaseDigest" in it }, "changes" to projections)
            OperatorModule.INCIDENT -> mapOf("incidents" to checkNotNull(incident).rows().takeLast(200), "changes" to projections)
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
        if (prior["checker"] != null && (prior["checker"] != actor.subject || prior["checkerKey"] != proof.keyId)) {
            throw OperatorRefusal("INVALID_APPROVAL")
        }
        if (!time.isBefore(Instant.parse(prior["expires"] as String))) throw OperatorRefusal("APPROVAL_EXPIRED")
        val approved = jsonObject(prior["details"])
        val previous = changes.asReversed().firstNotNullOfOrNull { change ->
            change["result"]?.let(::jsonObject)?.takeIf { it["reference"] == approved["reference"] }
        }
        val checked = CheckedApproval(
            prior.getValue("maker") as String, prior.getValue("makerKey") as String, prior.getValue("makerProof") as String,
            actor.subject, proof.keyId, proofId, minOf(proof.expiry, Instant.parse(prior["expires"] as String)),
        )
        val checkedChange = prior + mapOf("checker" to actor.subject, "checkerKey" to proof.keyId, "checkerProof" to proofId)
        save(changes.map { if (it === prior) checkedChange else it })
        val result = try {
            execute(approved, previous, reference, checked)
        } catch (refusal: OperatorRefusal) {
            if (refusal.status != 503) throw refusal
            return 202 to mapOf("state" to "PENDING", "reference" to reference, "reason" to refusal.code)
        } catch (_: java.io.IOException) {
            return 202 to mapOf("state" to "PENDING", "reference" to reference, "reason" to "BACKEND_UNAVAILABLE")
        }
        val committed = event(if (module == OperatorModule.APPROVAL) "OPERATION_DECIDED" else "OPERATION_EXECUTED", "COMMITTED", time)
        val updated = checkedChange + mapOf("committed" to committed, "result" to result)
        save(changes.map { if (it === prior) updated else it })
        return 200 to mapOf("state" to "COMMITTED", "reference" to reference, "auditReference" to committed.getValue("hopId"))
    }

    private fun execute(details: JsonObject, previous: JsonObject?, changeRef: String, approval: CheckedApproval): JsonObject? {
        val action = details.getValue("action") as String
        val version = checkNotNull(jsonInteger(details["version"]))
        val reference = details.getValue("reference") as String
        return when (action) {
            "REGISTER_RP", "SUSPEND_RP", "REINSTATE_RP" ->
                checkNotNull(rp).execute(reference, version, action, changeRef, approval)
            "REGISTER_PROVIDER" -> checkNotNull(provider)
                .register(reference, details.getValue("category") as String, version, changeRef, approval)
            "PUBLISH_SNAPSHOT" -> throw OperatorRefusal("PACKAGE_REJECTED")
            "TRIAGE", "CONTAIN", "REQUEST_REVOCATION_NOTICE" -> {
                if (version != (jsonInteger(previous?.get("version")) ?: 0L)) throw OperatorRefusal("STALE_VERSION")
                checkNotNull(incident).execute(action, reference, changeRef, previous, approval)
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

    private fun save(changes: List<JsonObject>) =
        replaceProjection(state, json.writeValueAsString(mapOf("run" to runId, "changes" to changes)), durable = true)
}
