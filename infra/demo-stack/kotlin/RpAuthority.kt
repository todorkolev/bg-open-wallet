package bg.openwallet.demostack

import bg.openwallet.apps.operatorportal.JsonObject
import bg.openwallet.apps.operatorportal.OperatorRefusal
import bg.openwallet.apps.operatorportal.jsonInteger
import bg.openwallet.apps.operatorportal.jsonObject
import bg.openwallet.rpreg.AUDIT_DSSE_PAYLOAD_TYPE
import bg.openwallet.rpreg.AUDIT_EVENT_MEDIA_TYPE
import bg.openwallet.rpreg.AuthorityKey
import bg.openwallet.rpreg.CanonicalAuditCounterpart
import bg.openwallet.rpreg.CanonicalAuditRoute
import bg.openwallet.rpreg.CanonicalRpProfile
import bg.openwallet.rpreg.ExactBytes
import bg.openwallet.rpreg.LifecycleChangeRecord
import bg.openwallet.rpreg.PersistedRegistry
import bg.openwallet.rpreg.PersistedSecurityAudit
import bg.openwallet.rpreg.ProjectionNamespace
import bg.openwallet.rpreg.ProjectionSigner
import bg.openwallet.rpreg.ProofVerifier
import bg.openwallet.rpreg.ProtectedSecurityAuditStore
import bg.openwallet.rpreg.PublicLifecycle
import bg.openwallet.rpreg.RefusalCode
import bg.openwallet.rpreg.RegistrarPrincipal
import bg.openwallet.rpreg.RegistryAuthorities
import bg.openwallet.rpreg.RegistryPersistence
import bg.openwallet.rpreg.RegistryRefusal
import bg.openwallet.rpreg.RpRegistryService
import bg.openwallet.rpreg.dssePae
import java.nio.file.Files
import java.nio.file.Path
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.temporal.ChronoUnit

internal val rpProjectionPath = Path.of("/run/rp-projection/chain.json")
internal val rpProjectionGenesisPath = Path.of("/run/rp-projection/genesis.jws")

/** The Docker Operator hosts the two canonical SVC-RPREG profiles in separate namespaces. */
internal class DemoRpAuthority(directory: Path, pins: OperatorApprovalPins) {
    private val lanes = rpProfiles.map { RpLane(directory, CanonicalRpProfile.load(it), pins) }

    fun publish() = lanes.first().publish()

    fun refresh() {
        lanes.forEach(RpLane::heartbeat)
        publish()
    }

    fun rows(): List<JsonObject> = lanes.flatMap(RpLane::rows)

    fun execute(reference: String, version: Long, action: String, approval: CheckedApproval): JsonObject {
        val lane = lanes.singleOrNull { it.contains(reference) } ?: throw OperatorRefusal("AUTHORITY_REQUIRED")
        return lane.execute(reference, version, action, approval)
    }
}

private class RpLane(directory: Path, private val profile: CanonicalRpProfile, pins: OperatorApprovalPins) {
    private val inputs = rpArtifacts(profile)
    private val signingKey = keyPair(rpProjectionKey)
    private fun registrar(side: String, pins: OperatorApprovalPins): AuthorityKey {
        val subject = pins.registrar(side)
        val key = pins.key(subject)
        return AuthorityKey(kid("operator-approval", key), key, RegistrarPrincipal(env("OPERATOR_ISSUER"), subject))
    }

    private val authorities = RegistryAuthorities(
        registrar("MAKER", pins), registrar("CHECKER", pins),
        AuthorityKey("unused-contact-lookup", publicKey("rp-lookup")),
    )
    private val namespace = ProjectionNamespace(profile.projectionArtifactId, profile.profileId, run)
    private val store = RpReceiptStore(directory.resolve("rp-${profile.profileId}.json"), namespace, authorities)
    private val counterpart = DemoRpAuditCounterpart()
    private val audit = CanonicalAuditRoute(namespace, counterpart, counterpart.keyId, counterpart.publicKey)
    private val signer = object : ProjectionSigner {
        override val keyVersionId = kid(rpProjectionKey, signingKey.public)
        override fun publicKeySpki() = signingKey.public.encoded
        override fun signP1363(signingInput: ByteArray) = sign(signingKey, signingInput)
    }
    // Hold the actual admission second across the two transitions in a registration,
    // and align pre-runStart startup genesis staging to runStart so svc-trust can bind
    // the genesis digest before runStart arrives.
    private val requestClock = object : Clock() {
        var admission: Instant? = null
        override fun instant() = admission ?: maxOf(clock.instant(), inputs.first.runStart)
        override fun getZone() = clock.zone
        override fun withZone(zone: ZoneId) = Clock.fixed(instant(), zone)
    }
    private val proofVerifier = ProofVerifier(authorities, requestClock)
    private val service = RpRegistryService(profile, inputs.first, signer, authorities, inputs.second, store, store, audit, requestClock)

    fun heartbeat() { service.heartbeatIfDue() }

    fun contains(reference: String) = profile.records.any { it.rpId == reference }

    fun rows(): List<JsonObject> {
        val head = service.current()
        return json.readTree(head.decisionPayload.bytes())["records"].toList().map(::row)
    }

    fun execute(reference: String, version: Long, action: String, approval: CheckedApproval): JsonObject {
        val record = profile.records.single { it.rpId == reference }
        val before = rows().single { it["reference"] == reference }
        val targets = when (action) {
            "REGISTER_RP" -> if (version == 0L) listOf("PENDING_ACTIVATION", "REGISTERED") else listOf("REGISTERED")
            "SUSPEND_RP" -> listOf("SUSPENDED")
            "REINSTATE_RP" -> listOf("REGISTERED")
            else -> throw OperatorRefusal("ACTION_REFUSED")
        }
        if (approval.registryCommands.size != targets.size || approval.registryMaker.size != targets.size ||
            approval.registryChecker.size != targets.size) throw OperatorRefusal("INVALID_APPROVAL")
        val commands = approval.registryCommands.zip(targets).map { (input, target) ->
            val id = input["id"] as? String ?: throw OperatorRefusal("INVALID_APPROVAL")
            val body = jsonObject(input["body"])
            val fields = setOf("use_case_id", "target_status", "effective_at")
            if (input.keys != setOf("id", "body") || !id.matches(Regex("[A-Za-z0-9_-]{16,128}")) ||
                body.keys != (if (profile.profileId == "synthetic-full-v1") fields + "expected_sequence" else fields) ||
                body["use_case_id"] != record.useCaseId || body["target_status"] != target) {
                throw OperatorRefusal("INVALID_APPROVAL")
            }
            Triple(id, body, canonical(body))
        }
        if (commands.map { it.first }.distinct().size != commands.size) throw OperatorRefusal("INVALID_APPROVAL")
        val completed = commands.takeWhile { (id) ->
            store.auditRecords.any { it.idempotencyKeyDigest == audit.idempotencyKey(id) }
        }.size
        if (before["version"] != version + completed) throw OperatorRefusal("STALE_VERSION")
        if (completed < commands.size) {
            val effective = Instant.parse(commands[completed].second["effective_at"] as String)
            val delay = Duration.between(clock.instant(), effective).toMillis()
            // The registry requires its signed effective time to match the admission second.
            // The caller may submit just before that second without racing the boundary.
            if (delay in 1..2_000) Thread.sleep(delay + 1)
        }
        requestClock.admission = clock.instant().truncatedTo(ChronoUnit.SECONDS)
        try {
            commands.forEachIndexed { index, (id, body, encoded) ->
                val maker = proofVerifier.lifecycleAuthenticated(approval.registryMaker[index], "MAKER", digest(encoded), id, id)
                val checker = proofVerifier.lifecycleAuthenticated(approval.registryChecker[index], "CHECKER", digest(encoded), id, id)
                if (maker.jti == checker.jti) throw OperatorRefusal("INVALID_APPROVAL")
                if (index >= completed) {
                    proofVerifier.requireCurrent(maker)
                    proofVerifier.requireCurrent(checker)
                    if (body["effective_at"] != requestClock.instant().toString()) throw OperatorRefusal("STALE_VERSION")
                    if ("expected_sequence" in body &&
                        jsonInteger(body["expected_sequence"]) != service.current().sequence + index - completed) {
                        throw OperatorRefusal("STALE_VERSION")
                    }
                }
            }
            commands.forEachIndexed { index, (id, _, encoded) ->
                service.lifecycle(record.useCaseId, encoded, id, id, approval.registryMaker[index], approval.registryChecker[index])
            }
        } catch (refusal: RegistryRefusal) {
            when (refusal.code) {
                RefusalCode.INVALID_TRANSITION -> throw OperatorRefusal("RP_REVOKED")
                RefusalCode.RECOVERY_CHAIN_INVALID -> throw OperatorRefusal("BACKEND_UNAVAILABLE", 503)
                else -> throw OperatorRefusal("INVALID_APPROVAL")
            }
        } finally {
            requestClock.admission = null
        }
        if (profile.profileId == rpProfiles.first()) publish()
        return rows().single { it["reference"] == reference }
    }

    fun publish() {
        val chain = store.loadRegistry(namespace)!!.projections.map { it.bytes().toString(Charsets.US_ASCII) }
        val genesis = chain.first()
        if (!Files.exists(rpProjectionGenesisPath)) {
            replaceProjection(rpProjectionGenesisPath, genesis, durable = true)
        } else {
            check(Files.readString(rpProjectionGenesisPath) == genesis) {
                "RP projection sequence-0 genesis drifted from durable staged genesis"
            }
        }
        val encoded = json.writeValueAsString(chain)
        if (!Files.exists(rpProjectionPath) || Files.readString(rpProjectionPath) != encoded) {
            replaceProjection(rpProjectionPath, encoded, durable = true)
        }
    }

    private fun row(node: tools.jackson.databind.JsonNode): JsonObject {
        val id = node.field("use_case_id")
        val status = node.field("status")
        val admitted = status == "REGISTERED"
        val version = store.auditRecords.count { it.useCaseId == id }.toLong() +
            if (profile.recordByUseCase.getValue(id).status == PublicLifecycle.UNREGISTERED) 0L else 1L
        return mapOf("reference" to node.field("rp_id"), "version" to version, "status" to status,
            "admission" to if (admitted) "ADMITTED" else "RP_REVOKED")
    }
}

/** Commits the registry and protected audit CAS as one atomic run-local snapshot. */
private class RpReceiptStore(
    private val file: Path, private val namespace: ProjectionNamespace, private val authorities: RegistryAuthorities,
) :
    RegistryPersistence, ProtectedSecurityAuditStore {
    private var stagedAudit: PersistedSecurityAudit? = null
    private var registry: PersistedRegistry? = null
    private var audit: PersistedSecurityAudit? = null
    val auditRecords get() = audit?.lifecycleChanges.orEmpty()

    init {
        if (Files.exists(file)) {
            val doc = json.readTree(Files.readAllBytes(file))
            check(doc.field("run") == namespace.runId && doc.field("profile") == namespace.profileId)
            val heads = doc["projection"].toList().map { ExactBytes(it.asString().toByteArray(Charsets.US_ASCII)) }
            registry = PersistedRegistry(doc["statuses"].propertyNames().associateWith {
                PublicLifecycle.valueOf(doc["statuses"].field(it))
            }, heads)
            audit = PersistedSecurityAudit(doc["audit"].toList().map { row ->
                LifecycleChangeRecord(row.field("requestIdDigest"), row.field("idempotencyKeyDigest"), row.field("requestBodyDigest"),
                    row.field("useCaseId"), PublicLifecycle.valueOf(row.field("priorStatus")), PublicLifecycle.valueOf(row.field("targetStatus")),
                    row.instant("effectiveAt"), row.field("makerKeyId"), row.field("makerApprovalDigest"), row.field("checkerKeyId"),
                    row.field("checkerApprovalDigest"), row["projectionSequence"].asLong(), row.field("compactJwsSha256"),
                    row.field("recordAuthenticationDigest"), row.field("auditEvidenceDigest"), ExactBytes(row.bytes("envelope")))
            })
        }
    }

    override fun loadRegistry(namespace: ProjectionNamespace) = registry.also { check(namespace == this.namespace) }
    override fun loadAudit(namespace: ProjectionNamespace) = audit.also { check(namespace == this.namespace) }

    override fun compareAndSwapAudit(namespace: ProjectionNamespace, expectedAudit: PersistedSecurityAudit?,
        nextAudit: PersistedSecurityAudit): Boolean {
        if (namespace != this.namespace || audit != expectedAudit || stagedAudit != null) return false
        check(nextAudit.lifecycleChanges.take(auditRecords.size) == auditRecords)
        stagedAudit = nextAudit
        return true
    }

    override fun compareAndSwapRegistry(namespace: ProjectionNamespace, expectedPriorDigest: String?,
        expectedRegistry: PersistedRegistry?, nextRegistry: PersistedRegistry): Boolean {
        if (namespace != this.namespace || registry != expectedRegistry ||
            registry?.projections?.last()?.bytes()?.let(::digest) != expectedPriorDigest) return false
        val nextAudit = checkNotNull(stagedAudit ?: audit)
        val auditRows = nextAudit.lifecycleChanges.map {
            mapOf("requestIdDigest" to it.requestIdDigest, "idempotencyKeyDigest" to it.idempotencyKeyDigest,
                "requestBodyDigest" to it.requestBodyDigest, "useCaseId" to it.useCaseId, "priorStatus" to it.priorStatus.name,
                "targetStatus" to it.targetStatus.name, "effectiveAt" to it.effectiveAt.toString(), "makerKeyId" to it.makerKeyId,
                "makerApprovalDigest" to it.makerApprovalDigest, "checkerKeyId" to it.checkerKeyId,
                "maker" to authorities.maker.principal!!.subject, "checker" to authorities.checker.principal!!.subject,
                "checkerApprovalDigest" to it.checkerApprovalDigest, "projectionSequence" to it.projectionSequence,
                "compactJwsSha256" to it.compactJwsSha256, "recordAuthenticationDigest" to it.recordAuthenticationDigest,
                "auditEvidenceDigest" to it.auditEvidenceDigest, "envelope" to b64(it.auditClosureEnvelope.bytes()))
        }
        replaceProjection(file, json.writeValueAsString(mapOf("run" to namespace.runId, "profile" to namespace.profileId,
            "statuses" to nextRegistry.statuses, "projection" to nextRegistry.projections.map { it.bytes().toString(Charsets.US_ASCII) },
            "audit" to auditRows)), durable = true)
        registry = nextRegistry
        audit = nextAudit
        stagedAudit = null
        return true
    }
}

private class DemoRpAuditCounterpart : CanonicalAuditCounterpart {
    private val key = keyPair("audit-dsse-signer")
    val publicKey = key.public
    val keyId = kid("audit-dsse-signer", publicKey)
    override fun requireAvailable() = Unit

    override fun close(event: ByteArray, previousEventDigest: String): ExactBytes {
        val row = json.readTree(event)
        val time = row.instant("effective_at")
        val payload = canonical(mapOf("schema_version" to 1, "profile_id" to row.field("profile_id"),
            "evidence_id" to b64(hash(event)), "run_id" to run, "created_at" to time.toString(), "producer" to "OPS-OBS",
            "evidence_type" to "OPERATIONAL_AUDIT", "subject_media_type" to AUDIT_EVENT_MEDIA_TYPE,
            "subject_digest_input" to "EXACT_RAW_SUBJECT_OCTETS", "subject_digest" to digest(event), "outcome" to "RECORDED",
            "source_commit" to env("BGOW_DEMO_SOURCE_COMMIT"), "supersedes_digest" to previousEventDigest,
            "retention_until" to time.plusSeconds(180 * 86_400L).toString(), "privacy_classification" to "D2_PROTECTED_SECURITY_AUDIT"))
        return ExactBytes(canonical(mapOf("payloadType" to AUDIT_DSSE_PAYLOAD_TYPE, "payload" to b64Std(payload),
            "signatures" to listOf(mapOf("keyid" to keyId, "sig" to b64Std(sign(key, dssePae(AUDIT_DSSE_PAYLOAD_TYPE, payload))))))))
    }
}
