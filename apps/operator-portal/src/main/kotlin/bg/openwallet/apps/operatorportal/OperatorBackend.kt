package bg.openwallet.apps.operatorportal

import java.net.URI
import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest
import java.util.HexFormat
import java.time.Instant

internal val auditFilters = mapOf(
    "event" to listOf("ACCESS_CHECKED", "OPERATION_REQUESTED", "OPERATION_DECIDED", "OPERATION_EXECUTED"),
    "outcome" to listOf("ALLOWED", "REFUSED", "PENDING", "FAILED", "COMMITTED"),
)
internal val providerCategories = listOf("WRP_REGISTRAR", "WALLET_PROVIDER", "PID_PROVIDER", "RP_ACCESS_CA", "DEMO_ISSUER", "QTSP", "QEAA")
internal val changePurposes = listOf("INCIDENT_RESPONSE", "KEY_LIFECYCLE", "SYNTHETIC_RELEASE", "CATALOGUE_UPDATE")

private val identifier = Regex("[A-Za-z0-9][A-Za-z0-9_-]{2,95}")
private val digest = Regex("[a-f0-9]{64}")
private val hopId = Regex("hop_[a-f0-9]{32}")
private val utcTime = Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{3})?Z")
private val compactJws = Regex("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+")
private val rawVersion = Regex("0|[1-9][0-9]{0,15}")
private val refusals = setOf(
    "APPROVAL_REQUIRED", "MISSING_APPROVAL", "INVALID_APPROVAL", "APPROVAL_ROLE_CONFLATION",
    "SAME_PRINCIPAL", "SAME_KEY", "APPROVAL_REPLAYED", "APPROVAL_EXPIRED", "STALE_VERSION",
    "IDEMPOTENCY_CONFLICT", "AUTHORITY_REQUIRED", "BREAK_GLASS_EXPIRED", "ROLE_CONFLICT",
    "PACKAGE_REJECTED", "RECEIVER_OUTCOME_UNKNOWN", "LOCAL_DISCOVERY_ONLY", "CATEGORY_NOT_ELIGIBLE",
    "CATALOGUE_SNAPSHOT_UNAVAILABLE", "CATALOGUE_SNAPSHOT_STALE", "CATALOGUE_SNAPSHOT_ROLLBACK",
    "MODULE_BINDING_REJECTED", "MFA_MISSING", "MFA_FAILED", "MFA_EXPIRED", "MFA_STALE", "MFA_BINDING_REJECTED",
    "RP_REVOKED", "BACKEND_UNAVAILABLE",
)

private typealias Field = (Any?) -> Any?
private typealias Schema = Map<String, Field>

private fun pattern(regex: Regex): Field = { value -> (value as? String)?.takeIf(regex::matches) }
private fun choices(values: Collection<String>): Field = { value -> (value as? String)?.takeIf { it in values } }
private fun choices(vararg values: String): Field = choices(values.toList())
private val version: Field = { value -> jsonInteger(value)?.takeIf { it >= 0 } }
private val time: Field = { value ->
    (value as? String)?.takeIf {
        utcTime.matches(it) && runCatching { Instant.parse(it) }.isSuccess
    }
}
private val phase = choices("PENDING", "FAILED", "COMMITTED")

private val audit = mapOf(
    "hopId" to pattern(hopId), "occurredAt" to time,
    "event" to choices(auditFilters.getValue("event")), "outcome" to choices(auditFilters.getValue("outcome")),
)
private val rp = mapOf(
    "reference" to pattern(identifier), "version" to version, "status" to choices("REGISTERED", "SUSPENDED", "CANCELLED", "UNREGISTERED", "PENDING_ACTIVATION"),
    "admission" to choices("ADMITTED", "RP_REVOKED", "PENDING"),
)
private val provider = mapOf(
    "reference" to pattern(identifier), "version" to version, "category" to choices(providerCategories),
    "status" to choices("APPLICATION_PENDING", "REGISTERED", "SUSPENDED", "WITHDRAWN", "REFUSED"),
    "transport" to choices("NOT_ELIGIBLE", "NOT_SENT", "PENDING", "RECEIVED", "REJECTED", "UNKNOWN"),
    "publication" to choices("NOT_PUBLISHED", "PENDING", "PUBLISHED", "WITHDRAWN"),
)
private val catalogue = mapOf(
    "reference" to pattern(identifier), "version" to version,
    "releaseDigest" to pattern(digest), "snapshotDigest" to pattern(digest),
    "provenance" to choices("RELEASE_BOUND_PINNED_SYNTHETIC_FIXTURE", "SYNTHETIC_PROVIDER_PROJECTION"),
    "trust" to choices("SYNTHETIC_ALLOWLISTED", "EXPERIMENTAL", "WITHDRAWN"),
    "qualification" to choices("NOT_APPLICABLE_SYNTHETIC", "NOT_QUALIFIED"),
)
private val incident = mapOf(
    "reference" to pattern(identifier), "version" to version, "finding" to choices("REPORTED", "CONFIRMED", "DISMISSED", "POSSIBLE_COMPROMISE", "CONTROL_DEGRADATION"),
    "assessment" to choices("UNDETERMINED", "AFFECTED", "NOT_AFFECTED"),
    "decision" to choices("DECISION_PENDING", "CONTAIN", "REVOKE", "NO_ACTION", "ISOLATE_SYNTHETIC_CONTROL", "KEEP_MONITORING"),
    "approval" to phase, "execution" to phase, "dispatch" to choices("NOT_SENT", "QUEUED", "HANDED_OFF", "RECEIVED", "FAILED"),
    "deadline" to time,
)

internal data class OperatorReceipt(val status: Int, val data: JsonObject)

internal class OperatorBackend(
    private val module: OperatorModule,
    endpoint: String,
    private val peer: OperatorPeer = OperatorPeer(),
    val writesEnabled: Boolean = true,
) {
    private val origin = httpsEndpoint(endpoint).also { require(it.rawPath.isEmpty() || it.rawPath == "/") }
    private val route = "/v1/operator/${module.id}"
    private val change = mapOf(
        "reference" to pattern(identifier), "version" to version, "action" to choices(module.actions.asList()),
        "purpose" to choices(changePurposes), "changeDigest" to pattern(digest), "expiresAt" to time, "state" to phase,
    )
    private val target = mapOf("targetRef" to pattern(identifier), "targetVersion" to version)
    private val artifact = mapOf("artifactDigest" to pattern(digest), "targetExpiresAt" to time)
    private val targetCategory = mapOf("targetCategory" to choices(providerCategories))
    private val views: Map<String, Schema> = when (module) {
        OperatorModule.AUDIT -> mapOf("events" to audit)
        OperatorModule.RP -> mapOf("relyingParties" to rp, "changes" to change)
        OperatorModule.PROVIDER -> mapOf("providers" to provider, "catalogue" to catalogue, "changes" to change)
        OperatorModule.INCIDENT -> mapOf("incidents" to incident, "changes" to change)
        OperatorModule.APPROVAL -> mapOf("changes" to change)
    }

    fun read(identity: OperatorIdentity, parameters: Map<String, String>, requests: OperatorRequests): List<JsonObject> {
        authorize(identity)
        val filter = parameters.filterKeys { it != "lang" }.filterValues { it.isNotEmpty() }
        if (parameters.keys.any { it != "lang" && it !in auditFilters } ||
            filter.any { (key, value) -> module != OperatorModule.AUDIT || value !in auditFilters.getValue(key) }
        ) throw OperatorRefusal("INVALID_INPUT", 400)
        val path = if (filter.isEmpty()) route else "$route?${formEncoding(filter)}"
        try {
            val response = request(path, identity, requests)
            if (response.status != 200) throw OperatorRefusal("READ_REFUSED")
            return views.map { (kind, schema) ->
                val records = response.json[kind] as? List<*> ?: error("Missing read model")
                require(records.size <= 200)
                val rows = records.map {
                    val record = jsonObject(it)
                    if (kind == "changes") changeRow(record) else project(record, schema)
                }
                mapOf("kind" to kind, "fields" to schema.keys.toList(), "rows" to rows)
            }
        } catch (refusal: OperatorRefusal) {
            throw refusal
        } catch (_: Exception) {
            throw OperatorRefusal("BACKEND_UNAVAILABLE", 503)
        }
    }

    private fun project(record: JsonObject, schema: Schema): JsonObject =
        schema.mapValues { (field, validate) -> validate(record[field]) ?: error("Invalid read model field") }

    private fun changeRow(record: JsonObject): JsonObject {
        if (!writesEnabled && target.keys.none(record::containsKey)) return project(record, change)
        val action = record["action"] as? String ?: error("Missing maker action")
        require(action in module.actions && action != "APPROVE_CHANGE")
        val extras = module.extraFields(action)
        val fields = target + when {
            "digest" in extras -> artifact
            "category" in extras -> targetCategory
            else -> emptyMap()
        }
        val registry: Schema = if ("registryDigest" in record &&
            action in setOf("REGISTER_RP", "SUSPEND_RP", "REINSTATE_RP", "REGISTER_PROVIDER")
        ) {
            val command = (record["registryCommand"] as? String)?.takeIf { it.length in 2..1_200 }
                ?: error("Missing registry command")
            require(record["registryDigest"] == sha256(command))
            mapOf("registryDigest" to pattern(digest), "registryCommand" to { _: Any? -> command })
        } else emptyMap()
        val row = project(record, change + fields + registry)
        val maker = sortedMapOf(
            "action" to action, "reference" to row.getValue("targetRef"), "version" to row.getValue("targetVersion"),
        )
        if ("digest" in extras) {
            maker["digest"] = row.getValue("artifactDigest")
            maker["expiresAt"] = row.getValue("targetExpiresAt")
            maker["purpose"] = row.getValue("purpose")
        }
        if ("category" in extras) maker["category"] = row.getValue("targetCategory")
        if ("registryDigest" in row) maker["registryDigest"] = row.getValue("registryDigest")
        require(row["changeDigest"] == sha256(encodeJson(maker)))
        return row
    }

    fun submit(identity: OperatorIdentity, fields: Map<String, String>, requests: OperatorRequests): OperatorReceipt {
        authorize(identity)
        if (OperatorRole.AUDITOR in identity.roles) throw OperatorRefusal("AUDITOR_WRITE_DENIED")
        if (!writesEnabled) throw OperatorRefusal("BACKEND_READ_ONLY")
        val action = fields["action"] ?: throw OperatorRefusal("ACTION_REFUSED")
        if (!module.allowsAction(action, identity.roles)) throw OperatorRefusal("ACTION_REFUSED")
        val command = command(action, fields)
        val response = try {
            request("$route/changes", identity, requests, encodeJson(command))
        } catch (_: Exception) {
            return receipt(202, "PENDING", reason = "BACKEND_UNAVAILABLE")
        }
        val result = response.json
        val reference = (result["reference"] as? String)?.takeIf(identifier::matches)
        val auditReference = (result["auditReference"] as? String)?.takeIf(hopId::matches)
        val rawReason = result["reason"]
        val reason = (rawReason as? String)?.takeIf { it in refusals }
        val submittedReference = fields.getValue("reference")
        return when {
            action == "APPROVE_CHANGE" && response.status == 200 && result["state"] == "COMMITTED" &&
                reference == submittedReference && auditReference != null && ("reason" !in result || reason == "LOCAL_DISCOVERY_ONLY") ->
                receipt(200, "COMMITTED", reference, auditReference, reason)
            response.status == 202 && result["state"] == "PENDING" && reference != null &&
                ("reason" !in result || reason != null && reason != "LOCAL_DISCOVERY_ONLY") ->
                receipt(202, "PENDING", reference, reason = reason)
            response.status in 400..499 -> receipt(409, "FAILED", reason = reason ?: "ACTION_REFUSED")
            else -> receipt(202, "PENDING", reason = "RECEIVER_OUTCOME_UNKNOWN")
        }
    }

    private fun sha256(input: String): String =
        HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(input.toByteArray(UTF_8)))

    private fun command(action: String, fields: Map<String, String>): JsonObject {
        val extra = module.extraFields(action)
        if (fields.keys != (listOf("csrf", "action", "reference", "version", "approval") + extra).toSet()) {
            throw OperatorRefusal("INVALID_INPUT", 400)
        }
        val reference = fields.getValue("reference")
        val raw = fields.getValue("version")
        val approval = fields.getValue("approval")
        val version = raw.toLongOrNull()
        if (!identifier.matches(reference) || !rawVersion.matches(raw) || version == null || version > MAX_SAFE_INTEGER ||
            approval.length > 8_192 || !compactJws.matches(approval) ||
            "category" in extra && fields["category"] !in providerCategories ||
            "digest" in extra && (pattern(digest)(fields["digest"]) == null ||
                fields["purpose"] !in changePurposes || time(fields["expiresAt"]) == null)
        ) throw OperatorRefusal("INVALID_INPUT", 400)
        val command = linkedMapOf<String, Any?>("action" to action, "reference" to reference, "version" to version, "approval" to approval)
        extra.forEach { command[it] = fields.getValue(it) }
        return command
    }

    private fun authorize(identity: OperatorIdentity) {
        if (identity.module != module) throw OperatorRefusal("MODULE_BINDING_REJECTED")
        if (!module.allows(identity.roles)) throw OperatorRefusal("ROLE_REFUSED")
    }

    private fun request(path: String, identity: OperatorIdentity, requests: OperatorRequests, body: String? = null) =
        peer.request(resolve(path), mapOf("Authorization" to "Bearer ${identity.token}"), body, requests = requests)

    private fun resolve(path: String): URI = origin.resolve(path)

    private fun receipt(status: Int, state: String, reference: String? = null, auditReference: String? = null, reason: String? = null) =
        OperatorReceipt(status, mapOf("state" to state, "reference" to reference, "auditReference" to auditReference, "reason" to reason)
            .filterValues { it != null })
}
