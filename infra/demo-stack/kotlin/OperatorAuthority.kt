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
import bg.openwallet.rpreg.CanonicalRpProfile
import bg.openwallet.services.catalogue.MEMBERSHIP_ISSUER
import bg.openwallet.services.providerregistry.RegistryAction
import java.net.URLDecoder
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption.CREATE
import java.nio.file.StandardOpenOption.WRITE
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.security.interfaces.ECPublicKey
import java.time.Instant
import java.time.Clock
import java.time.temporal.ChronoUnit
import java.util.UUID

private const val proofType = "application/vnd.bg-open-wallet.demo-operator-approval.v1+jws"
private val referencePattern = Regex("[A-Za-z0-9][A-Za-z0-9_-]{2,95}")
private val hexDigest = Regex("[a-f0-9]{64}")

internal data class CheckedApproval(
    val maker: String, val makerKey: String, val makerProof: String,
    val checker: String, val checkerKey: String, val checkerProof: String, val expiry: Instant,
    val registryCommands: List<JsonObject>, val registryMaker: List<String>, val registryChecker: List<String>,
    val makerExpiry: Instant, val checkerExpiry: Instant,
)

internal class OperatorApprovalPins(path: Path = material.resolve("operator-approval-keys.json")) {
    private val document = parseJson(Files.readAllBytes(path))
    private val pins = jsonObject(document["keys"])
    private val registrars = jsonObject(document["registrars"])

    fun registrar(side: String): String = registrars.getValue(side) as String

    fun key(subject: String): ECPublicKey = KeyFactory.getInstance("EC").generatePublic(
        X509EncodedKeySpec(decodeBase64Url(pins.getValue(subject) as String)),
    ) as ECPublicKey
}

private val registryActions = setOf("REGISTER_RP", "SUSPEND_RP", "REINSTATE_RP", "REGISTER_PROVIDER")
private const val maxPendingPerMaker = 8

/** Validates the workforce proofs and hands each checked command to its owning module. */
internal class DemoOperatorAuthority(
    private val module: OperatorModule,
    private val stateDirectory: Path,
    private val timeSource: Clock = clock,
    private val pins: OperatorApprovalPins = OperatorApprovalPins(),
) : AutoCloseable {
    private val runId = run
    private val journal = OperatorJournal(stateDirectory, module.id, runId)
    private val rp = if (module == OperatorModule.RP) DemoRpAuthority(stateDirectory, pins).also { it.publish() } else null
    private val rpProfilesByReference by lazy {
        rpProfiles.map { CanonicalRpProfile.load(it) }.flatMap { profile ->
            profile.records.map { it.rpId to (profile.profileId to it.useCaseId) }
        }.toMap()
    }
    private val provider = if (module == OperatorModule.PROVIDER) DemoProviderAuthority(stateDirectory, pins) else null
    private val incident = if (module == OperatorModule.INCIDENT) DemoIncidentAuthority(stateDirectory, timeSource) else null

    init {
        if (module != OperatorModule.AUDIT) locked { journal.load(timeSource.instant()) }
    }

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
            val order = compareBy<JsonObject> { it["occurredAt"] as String }
            val events = java.util.PriorityQueue(order)
            for (other in OperatorModule.entries.filter { it != OperatorModule.AUDIT }) {
                OperatorJournal(stateDirectory.resolve(other.id), other.id, runId).events { row ->
                    if (filters.all { (field, value) -> row[field] == value }) {
                        events.add(row)
                        if (events.size > 200) events.poll()
                    }
                }
            }
            return mapOf("events" to events.sortedWith(order.reversed()))
        }
        require(query == null)
        val time = timeSource.instant()
        val changes = locked { journal.load(time).changes() }
        val models = changes.filter { it["committed"] != null }.mapNotNull { it["result"]?.let(::jsonObject) }
        val projections = changes.filter { it["committed"] != null || it.isPending(time) }
            .sortedBy { jsonObject(it["requested"])["occurredAt"] as String }.takeLast(200).map { change ->
            val details = jsonObject(change["details"])
            val command = details["registryDigest"]?.let {
                mapOf("registryDigest" to it, "registryCommand" to canonical(change.getValue("registryCommands")!!).toString(Charsets.UTF_8))
            }.orEmpty() +
                mapOf("targetRef" to details.getValue("reference"), "targetVersion" to details.getValue("version")) +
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
    fun write(actor: OperatorActor, command: JsonObject): Pair<Int, JsonObject> = locked { commit(actor, command) }

    private fun <T> locked(action: () -> T): T =
        FileChannel.open(stateDirectory.resolve(".write.lock"), CREATE, WRITE).use { channel ->
            channel.lock().use { action() }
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
        val time = timeSource.instant().truncatedTo(ChronoUnit.SECONDS)
        val state = journal.load(time)
        val checker = action == "APPROVE_CHANGE"
        val prior = if (checker) (state.active[reference] ?: state.completed[reference])
            ?: throw OperatorRefusal("MISSING_APPROVAL") else null
        val approved = prior?.get("details")?.let(::jsonObject)
        val registry = (approved?.get("action") ?: action) in registryActions
        val dispatch = approved?.get("action") == "REQUEST_REVOCATION_NOTICE"
        val reconcile = dispatch && prior["dispatchAuthorizedAt"] != null
        val submittedProofDigest = (command["approval"] as? String)?.let { digest(it.toByteArray(Charsets.US_ASCII)) }
        // Only the exact, already-authorized dispatch can reuse an expired proof.
        val originalDispatchProof = reconcile && prior["checker"] == actor.subject &&
            submittedProofDigest != null && submittedProofDigest == prior["dispatchProofDigest"]
        val proof = verifyApproval(actor, command["approval"], digest(canonical(details)), prior?.get("digest") as String?,
            time, registry, checker, originalDispatchProof)
        val makerDetails = if (registry && !checker) {
            val commands = checkNotNull(proof.registryCommands)
            validateRegistryProposal(action, reference, version, details["category"] as? String, commands, proof.registryProofs)
            val canonicalCommands = canonical(commands)
            if (canonicalCommands.size > 1_200) throw OperatorRefusal("INVALID_APPROVAL")
            details + ("registryDigest" to digest(canonicalCommands))
        } else details
        val changeDigest = if (checker) prior!!.getValue("digest") as String else digest(canonical(makerDetails))
        if (proof.change != changeDigest) throw OperatorRefusal("INVALID_APPROVAL")
        val proofId = digest(canonical(listOf(actor.subject, proof.id)))
        if (originalDispatchProof && version == 1L && prior["refused"] != null) {
            throw OperatorRefusal(prior.getValue("refusalCode") as String)
        }
        if (proofId in state.proofs && !originalDispatchProof) {
            throw OperatorRefusal("APPROVAL_REPLAYED")
        }
        if (prior == null) {
            requireDispatchAvailable(state.changes(), details)
            val pendingChanges = state.active.values
            if (pendingChanges.count { it["maker"] == actor.subject } >= maxPendingPerMaker) {
                throw OperatorRefusal("BACKEND_UNAVAILABLE", 429)
            }
            if (pendingChanges.size >= maxPendingChanges) throw OperatorRefusal("BACKEND_UNAVAILABLE", 503)
            val until = if ("expiresAt" in details) Instant.parse(details.getValue("expiresAt") as String) else proof.expiry
            val expires = minOf(until, proof.expiry)
            val purpose = details["purpose"] as? String ?: if (module == OperatorModule.INCIDENT) "INCIDENT_RESPONSE" else "CATALOGUE_UPDATE"
            require(purpose in changePurposes && expires > time)
            if ("category" in details) require(details["category"] in providerCategories)
            if ("digest" in details) require(hexDigest.matches(details["digest"] as String))
            val pending = mapOf("reference" to "CHG-${UUID.randomUUID()}", "details" to makerDetails,
                "maker" to actor.subject, "makerProof" to proofId, "makerKey" to proof.keyId, "digest" to changeDigest,
                "purpose" to purpose, "expires" to expires.toString(), "makerExpires" to proof.expiry.toString(),
                "requested" to (event("OPERATION_REQUESTED", "PENDING", time) + ("maker" to actor.subject))) +
                if (registry) mapOf("registryCommands" to proof.registryCommands, "registryMaker" to proof.registryProofs) else emptyMap()
            journal.record(state, pending, time, jsonObject(pending["requested"]))
            return 202 to mapOf("state" to "PENDING", "reference" to pending.getValue("reference"), "reason" to "APPROVAL_REQUIRED")
        }
        if (prior["maker"] == actor.subject) throw OperatorRefusal("SAME_PRINCIPAL")
        if (prior["makerKey"] == proof.keyId) throw OperatorRefusal("SAME_KEY")
        if (version != 1L || prior["committed"] != null || prior["refused"] != null) throw OperatorRefusal("STALE_VERSION")
        if (prior["checker"] != null && (prior["checker"] != actor.subject || prior["checkerKey"] != proof.keyId)) {
            throw OperatorRefusal("INVALID_APPROVAL")
        }
        checkNotNull(approved)
        if (!reconcile && !time.isBefore(Instant.parse(prior["expires"] as String))) {
            throw OperatorRefusal("APPROVAL_EXPIRED")
        }
        if (dispatch) requireDispatchAvailable(state.changes().filter { it !== prior }, approved)
        val target = approved.getValue("reference") as String
        val previous = if (incident == null) null else state.completed.values.toList().asReversed().firstNotNullOfOrNull {
            it["result"]?.let(::jsonObject)?.takeIf { result -> result["reference"] == target }
        } ?: if ("incidentPredecessor" in prior) prior["incidentPredecessor"]?.let(::jsonObject) else incident.find(target)
        if (dispatch && !reconcile) {
            if (jsonInteger(approved["version"]) != jsonInteger(previous?.get("version"))) throw OperatorRefusal("STALE_VERSION")
            if (previous?.get("execution") != "COMMITTED") throw OperatorRefusal("AUTHORITY_REQUIRED")
            if (previous?.get("dispatch") == "RECEIVED") throw OperatorRefusal("IDEMPOTENCY_CONFLICT")
        }
        val checked = CheckedApproval(
            prior.getValue("maker") as String, prior.getValue("makerKey") as String, prior.getValue("makerProof") as String,
            actor.subject, proof.keyId, proofId, minOf(proof.expiry, Instant.parse(prior["expires"] as String)),
            if (registry) (prior.getValue("registryCommands") as List<*>).map(::jsonObject) else emptyList(),
            if (registry) registryProofs(prior["registryMaker"]) else emptyList(),
            proof.registryProofs,
            Instant.parse((prior["makerExpires"] ?: prior["expires"]) as String), proof.expiry,
        )
        val checkedChange = if (reconcile) prior else prior +
            mapOf("checker" to actor.subject, "checkerKey" to proof.keyId, "checkerProof" to proofId,
                "checkerExpires" to proof.expiry.toString()) +
            (if (incident != null) mapOf("incidentPredecessor" to previous) else emptyMap()) +
            (if (dispatch) mapOf("dispatchAuthorizedAt" to time.toString(), "dispatchProofDigest" to submittedProofDigest)
            else emptyMap())
        if (!reconcile) journal.record(state, checkedChange, time)
        val result = try {
            execute(approved, previous, reference, checked)
        } catch (_: TerminalIncidentDispatch) {
            val refused = event("OPERATION_EXECUTED", "REFUSED", time) +
                mapOf("maker" to checked.maker, "checker" to checked.checker, "changeDigest" to changeDigest)
            journal.record(state, checkedChange + mapOf("refused" to refused, "refusalCode" to "PACKAGE_REJECTED"), time, refused)
            throw OperatorRefusal("PACKAGE_REJECTED")
        } catch (refusal: OperatorRefusal) {
            if (refusal.status != 503) {
                if (dispatch) {
                    val refused = event("OPERATION_EXECUTED", "REFUSED", time) +
                        mapOf("maker" to checked.maker, "checker" to checked.checker, "changeDigest" to changeDigest)
                    journal.record(state, checkedChange + mapOf("refused" to refused, "refusalCode" to refusal.code), time, refused)
                }
                throw refusal
            }
            return 202 to mapOf("state" to "PENDING", "reference" to reference, "reason" to refusal.code)
        } catch (_: java.io.IOException) {
            return 202 to mapOf("state" to "PENDING", "reference" to reference, "reason" to "BACKEND_UNAVAILABLE")
        }
        val committed = event(if (module == OperatorModule.APPROVAL) "OPERATION_DECIDED" else "OPERATION_EXECUTED", "COMMITTED", time) +
            mapOf("maker" to checked.maker, "checker" to checked.checker, "changeDigest" to changeDigest)
        val updated = checkedChange + mapOf("committed" to committed, "result" to result)
        journal.record(state, updated, time, committed)
        return 200 to mapOf("state" to "COMMITTED", "reference" to reference, "auditReference" to committed.getValue("hopId"))
    }

    private fun validateRegistryProposal(
        action: String, reference: String, version: Long, category: String?, commands: List<JsonObject>, proofs: List<String>,
    ) {
        try {
            require(commands.size == proofs.size)
            if (action == "REGISTER_PROVIDER") {
                // The checker decides eligibility after the maker submits a well-formed proposal.
                require(category in providerCategories && commands.size == 2)
                val role = if (category == "DEMO_ISSUER") "DEMO_MEMBERSHIP" else category
                val providerId = b64(hash(canonical(listOf(runId, "provider", reference))).copyOf(16))
                val endpoint = if (role == "DEMO_MEMBERSHIP") MEMBERSHIP_ISSUER
                    else "https://synthetic-provider.bg-open-wallet.test/registry/${digest(reference.toByteArray())}"
                val parsed = commands.mapIndexed { index, command ->
                    require(command.keys == setOf("command_id", "action", "expected_version", "provider_id", "role", "endpoint", "public_key_sha256"))
                    val nativeAction = if (index == 0) RegistryAction.APPLY else RegistryAction.APPROVE
                    val commandId = command["command_id"] as String
                    val keyDigest = command["public_key_sha256"] as String
                    require(command["action"] == nativeAction.name && jsonInteger(command["expected_version"]) == index.toLong() &&
                        command["provider_id"] == providerId && command["role"] == role && command["endpoint"] == endpoint &&
                        commandId.matches(Regex("[A-Za-z0-9_-]{22}")) && hexDigest.matches(keyDigest) &&
                        decodeBase64Url(proofs[index]).size == 64)
                    if (role == "DEMO_MEMBERSHIP") require(keyDigest == digest(publicKey("membership-credential-signer").encoded))
                    commandId to keyDigest
                }
                require(parsed[0].first != parsed[1].first && parsed[0].second == parsed[1].second)
            } else {
                val (profile, useCaseId) = rpProfilesByReference[reference] ?: throw OperatorRefusal("AUTHORITY_REQUIRED")
                val targets = when (action) {
                    "REGISTER_RP" -> if (version == 0L) listOf("PENDING_ACTIVATION", "REGISTERED") else listOf("REGISTERED")
                    "SUSPEND_RP" -> listOf("SUSPENDED")
                    "REINSTATE_RP" -> listOf("REGISTERED")
                    else -> error("Unknown registry action")
                }
                require(commands.size == targets.size)
                val full = profile == "synthetic-full-v1"
                val fields = setOf("use_case_id", "target_status", "effective_at")
                val ids = commands.zip(targets).map { (command, target) ->
                    require(command.keys == setOf("id", "body"))
                    val id = command["id"] as String
                    val body = jsonObject(command["body"])
                    val effective = body["effective_at"] as String
                    require(id.matches(Regex("[A-Za-z0-9_-]{16,128}")) &&
                        body.keys == (if (full) fields + "expected_sequence" else fields) &&
                        body["use_case_id"] == useCaseId && body["target_status"] == target &&
                        Instant.parse(effective).truncatedTo(ChronoUnit.SECONDS).toString() == effective &&
                        (!full || (jsonInteger(body["expected_sequence"]) ?: -1) >= 0))
                    id
                }
                require(ids.distinct().size == ids.size)
            }
        } catch (refusal: OperatorRefusal) {
            throw refusal
        } catch (_: RuntimeException) {
            throw OperatorRefusal("INVALID_APPROVAL")
        }
    }

    private fun requireDispatchAvailable(changes: List<JsonObject>, details: JsonObject) {
        if (details["action"] != "REQUEST_REVOCATION_NOTICE") return
        if (changes.any { change ->
                change["dispatchAuthorizedAt"] != null && jsonObject(change["details"]).let {
                    it["reference"] == details["reference"] &&
                        jsonInteger(it["version"]) == jsonInteger(details["version"])
                }
            }) throw OperatorRefusal("IDEMPOTENCY_CONFLICT")
    }

    private fun execute(details: JsonObject, previous: JsonObject?, changeRef: String, approval: CheckedApproval): JsonObject? {
        val action = details.getValue("action") as String
        val version = checkNotNull(jsonInteger(details["version"]))
        val reference = details.getValue("reference") as String
        return when (action) {
            "REGISTER_RP", "SUSPEND_RP", "REINSTATE_RP" ->
                checkNotNull(rp).execute(reference, version, action, approval)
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

    private data class Proof(
        val id: String, val keyId: String, val expiry: Instant, val change: String,
        val registryCommands: List<JsonObject>?, val registryProofs: List<String>,
    )

    private fun registryProofs(value: Any?): List<String> =
        (value as List<*>).also { require(it.size in 1..2) }.map { it as String }

    private fun verifyApproval(
        actor: OperatorActor, value: Any?, commandDigest: String, changeDigest: String?, now: Instant,
        registry: Boolean, checker: Boolean, alreadyAuthorizedDispatch: Boolean,
    ): Proof =
        runCatching {
            val compact = value as String
            require(compact.length <= 8_192)
            val parts = compact.split('.')
            require(parts.size == 3)
            val key = pins.key(actor.subject)
            val keyId = kid("operator-approval", key)
            require(parseJson(decodeBase64Url(parts[0])) == mapOf("alg" to "ES256", "kid" to keyId, "typ" to proofType))
            require(Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(key)
                update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
                verify(decodeBase64Url(parts[2]).also { require(it.size == 64) })
            })
            val claims = parseJson(decodeBase64Url(parts[1]))
            val base = setOf("run_id", "sub", "aud", "iat", "exp", "jti", "command", "change")
            val registryFields = when {
                !registry -> emptySet()
                checker -> setOf("registryProofs")
                else -> setOf("registryCommands", "registryProofs")
            }
            require(claims.keys == base + registryFields)
            if (registry) require(actor.subject == pins.registrar(if (checker) "CHECKER" else "MAKER"))
            require(claims["run_id"] == runId && claims["sub"] == actor.subject && claims["aud"] == "app-operator-${module.id}")
            val boundChange = claims["change"] as String
            require(claims["command"] == commandDigest && (changeDigest == null || boundChange == changeDigest))
            val issued = checkNotNull(jsonInteger(claims["iat"]))
            val expiry = checkNotNull(jsonInteger(claims["exp"]))
            require(issued <= now.epochSecond && (alreadyAuthorizedDispatch || expiry > now.epochSecond) &&
                expiry - issued in 1..300)
            val id = claims["jti"] as String
            require(decodeBase64Url(id).size == 16)
            val registryCommands = if (registry && !checker) {
                (claims["registryCommands"] as List<*>).also { require(it.size in 1..2) }.map(::jsonObject)
            } else null
            Proof(id, keyId, Instant.ofEpochSecond(expiry), boundChange, registryCommands,
                if (registry) registryProofs(claims["registryProofs"]) else emptyList())
        }.getOrElse { throw OperatorRefusal("INVALID_APPROVAL") }

    private fun event(event: String, outcome: String, instant: Instant): JsonObject =
        mapOf("hopId" to "hop_" + UUID.randomUUID().toString().replace("-", ""),
            "event" to event, "outcome" to outcome, "occurredAt" to instant.toString())

}
