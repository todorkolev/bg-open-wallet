package bg.openwallet.rpreg

import bg.openwallet.adapters.rpaccessca.AccessPurpose
import bg.openwallet.adapters.rpaccessca.AccessSelection
import bg.openwallet.adapters.rpaccessca.RpAccessValidator
import bg.openwallet.adapters.rpaccessca.RpBinding
import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.nio.charset.StandardCharsets
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit

private val RECORD_ACCESS_REFERENCE_FIELDS = setOf(
    "leaf_der_sha256", "leaf_spki_sha256", "leaf_key_id", "issuer_key_id", "serial_hex", "subject_cn",
    "not_before", "not_after", "crl_distribution_point", "crl_sha256", "crl_this_update", "crl_next_update",
    "status", "binding",
)
private val ACCESS_BINDING_FIELDS = setOf(
    "rp_id", "service_id", "service_instance_id", "intended_use", "policy_version", "allowed_attributes_sha256",
)
private const val RECOVERY_RETRY_INTERVAL_NANOS = 1_000_000_000L

data class RegistryReadiness(val ready: Boolean, val reason: String?)

class RpRegistryService(
    private val profile: CanonicalRpProfile,
    private val context: RunContext,
    private val signer: ProjectionSigner,
    private val authorities: RegistryAuthorities,
    artifacts: List<AccessArtifact>,
    private val registryPersistence: RegistryPersistence,
    private val auditStore: ProtectedSecurityAuditStore,
    private val auditRoute: CanonicalAuditRoute,
    private val clock: Clock,
    private val commitJournal: RegistryCommitJournal = InMemoryRegistryCommitJournal(),
) {
    private val proofVerifier = ProofVerifier(authorities, clock)
    private val projectionCodec = ProjectionCodec(profile, signer)
    private val namespace = ProjectionNamespace(profile.projectionArtifactId, context.profileId, context.runId)
    private val accessByUseCase: Map<String, AccessArtifact>
    private var statuses: Map<String, PublicLifecycle>
    private var projections: List<ProjectionHead>
    private var lifecycleChanges: List<LifecycleChangeRecord>
    private var persistedRegistry: PersistedRegistry? = null
    private var persistedAudit: PersistedSecurityAudit? = null
    /** Set on any persistence failure; cleared once state is reloaded and re-verified from durable storage. */
    @Volatile private var persistenceConflict: Boolean = false
    @Volatile private var lastRecoveryFailure: Throwable? = null
    private var lastRecoveryAttemptNanos: Long = 0L

    init {
        require(context.profileId == profile.profileId)
        if (profile.profileId == FULL_PROFILE_ID) {
            val maker = requireNotNull(authorities.maker.principal)
            val checker = requireNotNull(authorities.checker.principal)
            require(maker.issuer == checker.issuer && maker.subject != checker.subject) { "two named registrar principals are required" }
        }
        val runIdBytes = runCatching { B64D.decode(context.runId) }.getOrNull()
        require(runIdBytes?.size == profile.runIdOctets && B64.encodeToString(runIdBytes) == context.runId)
        val horizon = Duration.between(context.runStart, context.teardown)
        require(
            horizon > Duration.ofHours(profile.runDurationMinimumExclusiveHours) &&
                horizon <= Duration.ofDays(profile.runDurationMaximumDays),
        )
        require(profile.registrationCertificate == "DISABLED" && profile.projectionMode == "SIGNED_VERSIONED_CACHEABLE" &&
            profile.perPresentationCall == "PROHIBITED")
        accessByUseCase = artifacts.associateBy(AccessArtifact::useCaseId)
        require(artifacts.size == profile.records.size && accessByUseCase.keys == profile.recordByUseCase.keys) {
            "one access artifact is required for each exact RP"
        }
        if (profile.profileId == FULL_PROFILE_ID) {
            require(artifacts.map { it.reference.leafSpkiSha256 }.toSet().size == artifacts.size &&
                artifacts.map { sha256Hex(it.rootDer()) }.toSet().size == 1) { "FULL actor keys and access root do not match admission" }
        }
        artifacts.forEach(::validateAccessArtifact)
        // A genesis write-ahead intent captured before roll-forward is the only evidence that an
        // empty protected audit without registry state belongs to an interrupted genesis commit.
        val pendingGenesisIntent = commitJournal.loadIntent(namespace)?.takeIf { it.priorProjectionCount == 0 }
        // Deterministically complete (or discard) a commit interrupted between the two stores.
        rollForwardPendingCommit()
        val stored = registryPersistence.loadRegistry(namespace)
        val audit = auditStore.loadAudit(namespace)
        if (stored == null && audit != null && audit.lifecycleChanges.isEmpty() && pendingGenesisIntent == null) {
            // A completed genesis leaves an empty protected audit behind. Registry state lost after that
            // point must never be silently re-signed as a second, different genesis: that forks the
            // chain already served to verifiers. Only a matching pending genesis intent permits it.
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        if (stored == null && (audit == null || audit.lifecycleChanges.isEmpty())) {
            // Either nothing was ever committed (no audit), or the genesis commit was interrupted
            // under a matching write-ahead intent: (re-)publish genesis from the same empty audit.
            persistedAudit = audit
            statuses = profile.records.associate { it.useCaseId to it.status }
            projections = emptyList()
            lifecycleChanges = emptyList()
            publish(context.runStart, statuses, shouldPersist = true)
        } else if (stored != null && audit != null) {
            persistedRegistry = stored
            persistedAudit = audit
            statuses = stored.statuses.toMap()
            projections = recover(stored, audit)
            lifecycleChanges = audit.lifecycleChanges.toList()
        } else {
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
    }

    @Synchronized fun current(): ProjectionHead {
        requireNoPersistenceConflict()
        val head = projections.last()
        if (clock.instant() >= head.expiresAt || head.compact.bytes().size > profile.currentResponseMaximumBytes) {
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        return head.copied()
    }

    @Synchronized fun chainPage(firstSequence: Long, targetSequence: Long): ObjectNode {
        requireNoPersistenceConflict()
        if (firstSequence < 0 || targetSequence < firstSequence || targetSequence >= projections.size) {
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        val target = projections[targetSequence.toInt()]
        val page = JSON.createObjectNode()
            .put("schema_version", 1)
            .put("artifact_id", profile.projectionArtifactId)
            .put("profile_id", context.profileId)
            .put("run_id", context.runId)
            .put("first_sequence", firstSequence)
            .put("last_sequence", firstSequence)
            .put("target_head_sequence", targetSequence)
            .put("target_head_digest", sha256Hex(target.compact.bytes()))
            .put("has_more", firstSequence < targetSequence)
            .set("objects", JSON.createArrayNode())
        val objects = page["objects"] as ArrayNode
        val maximumLast = minOf(targetSequence, firstSequence + profile.chainObjectCardinalityMaximum - 1)
        for (sequence in firstSequence..maximumLast) {
            val compact = projections[sequence.toInt()].compact.bytes()
            if (compact.size > profile.chainObjectMaximumBytes) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            objects.add(compact.toString(StandardCharsets.US_ASCII))
            page.put("last_sequence", sequence).put("has_more", sequence < targetSequence)
            if (Jcs.encode(page).size > profile.chainResponseMaximumBytesPerPage) {
                objects.remove(objects.size() - 1)
                if (objects.isEmpty) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
                val last = sequence - 1
                page.put("last_sequence", last).put("has_more", true)
                break
            }
        }
        if (page.propertyNames().toList() != profile.chainResponseExactFields) {
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        return page
    }

    @Synchronized fun lifecycle(
        pathUseCaseId: String,
        rawBody: ByteArray,
        requestId: String?,
        idempotencyKey: String?,
        makerApproval: String?,
        checkerApproval: String?,
    ): ProjectionHead {
        requireNoPersistenceConflict()
        val input = rawBody.copyOf()
        val full = profile.profileId == FULL_PROFILE_ID
        val fields = setOf("use_case_id", "target_status", "effective_at")
        val body = parseExactObject(input, if (full) fields + "expected_sequence" else fields)
        val useCaseId = body["use_case_id"]?.takeIf { it.isString }?.asString()
            ?: throw RegistryRefusal(RefusalCode.WRONG_BODY)
        val key = idempotencyKey?.takeIf { it.matches(Regex("^[A-Za-z0-9_-]{16,128}$")) }
            ?: throw RegistryRefusal(RefusalCode.MISSING_APPROVAL)
        val request = requestId?.takeIf { it.matches(Regex("^[A-Za-z0-9_-]{16,128}$")) }
            ?: throw RegistryRefusal(RefusalCode.MISSING_APPROVAL)
        val bodySha256 = sha256Hex(input)
        val makerCompact = makerApproval ?: throw RegistryRefusal(RefusalCode.MISSING_APPROVAL)
        val checkerCompact = checkerApproval ?: throw RegistryRefusal(RefusalCode.MISSING_APPROVAL)
        // Authentication is a premise for every question about prior state.
        // Verify both approvals before deriving or looking up any durable marker.
        val maker = proofVerifier.lifecycleAuthenticated(makerCompact, "MAKER", bodySha256, request, key)
        val checker = proofVerifier.lifecycleAuthenticated(checkerCompact, "CHECKER", bodySha256, request, key)
        if (maker.jti == checker.jti) throw RegistryRefusal(RefusalCode.APPROVAL_ROLE_CONFLATION)
        if (useCaseId != pathUseCaseId || useCaseId !in profile.recordByUseCase) throw RegistryRefusal(RefusalCode.WRONG_RP)
        val requestDigest = auditRoute.requestId(request)
        val idempotencyDigest = auditRoute.idempotencyKey(key)
        val bodyDigest = auditRoute.requestBody(input)
        val makerDigest = auditRoute.approval("MAKER", makerCompact)
        val checkerDigest = auditRoute.approval("CHECKER", checkerCompact)
        lifecycleChanges.singleOrNull { it.idempotencyKeyDigest == idempotencyDigest }?.let { committed ->
            if (committed.requestIdDigest != requestDigest || committed.requestBodyDigest != bodyDigest || committed.useCaseId != useCaseId ||
                committed.makerApprovalDigest != makerDigest || committed.checkerApprovalDigest != checkerDigest
            ) throw RegistryRefusal(RefusalCode.IDEMPOTENCY_CONFLICT)
            val head = projections.getOrNull(committed.projectionSequence.toInt())
                ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            if (sha256Hex(head.compact.bytes()) != committed.compactJwsSha256) {
                throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            }
            return head.copied()
        }
        if (lifecycleChanges.any { it.requestIdDigest == requestDigest }) {
            throw RegistryRefusal(RefusalCode.IDEMPOTENCY_CONFLICT)
        }
        proofVerifier.requireCurrent(maker)
        proofVerifier.requireCurrent(checker)
        if (full && (body["expected_sequence"]?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong() != projections.last().sequence)) {
            throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        }
        val effectiveAt = instant(body, "effective_at")
        val now = clock.instant()
        val earliestPermitted = now.minusSeconds(PROOF_MAX_LIFETIME_SECONDS)
        val latestPermitted = now.plus(Duration.ofMinutes(profile.issuedAtFutureSkewMinutes))
        if (effectiveAt != effectiveAt.truncatedTo(ChronoUnit.SECONDS) ||
            effectiveAt < earliestPermitted || effectiveAt > latestPermitted ||
            effectiveAt < projections.last().issuedAt ||
            effectiveAt < context.runStart || effectiveAt >= context.teardown
        ) {
            throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        }
        val target = try { PublicLifecycle.valueOf(body["target_status"].asString()) } catch (failure: Exception) {
            throw RegistryRefusal(RefusalCode.WRONG_BODY, failure)
        }
        val current = statuses.getValue(useCaseId)
        if (!allowedTransition(current, target)) throw RegistryRefusal(RefusalCode.INVALID_TRANSITION)

        // All request, authority, time and transition premises hold before
        // the fallible successor construction. No negative decision reserves state.
        val nextStatuses = statuses.toMutableMap().also { it[useCaseId] = target }.toMap()
        val next = createProjection(effectiveAt, nextStatuses)
        val nextHeads = projections + next
        val unauthenticatedChange = LifecycleChangeRecord(
            requestDigest, idempotencyDigest, bodyDigest, useCaseId, current, target, effectiveAt,
            authorities.maker.keyId, makerDigest, authorities.checker.keyId, checkerDigest,
            next.sequence, sha256Hex(next.compact.bytes()),
            "", "", ExactBytes(byteArrayOf()),
        )
        val previousAuditDigest = lifecycleChanges.lastOrNull()?.auditEvidenceDigest ?: profile.emptyChainValue
        val change = try {
            auditRoute.close(unauthenticatedChange, previousAuditDigest)
        } catch (failure: RegistryRefusal) {
            throw failure
        } catch (failure: Exception) {
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, failure)
        }
        val nextChanges = lifecycleChanges + change
        persist(nextStatuses, nextHeads, nextChanges)
        statuses = nextStatuses
        projections = nextHeads
        lifecycleChanges = nextChanges
        return next.copied()
    }

    @Synchronized fun heartbeatIfDue(): Boolean {
        requireNoPersistenceConflict()
        val now = clock.instant().truncatedTo(ChronoUnit.SECONDS)
        if (now < context.runStart || now >= context.teardown) return false
        val current = projections.last()
        if (now < current.issuedAt.plus(Duration.ofMinutes(profile.heartbeatMinutes))) return false
        publish(now, statuses, shouldPersist = true)
        return true
    }

    @Synchronized fun admit(rawBody: ByteArray): ObjectNode {
        requireNoPersistenceConflict()
        val input = rawBody.copyOf()
        val parsed = try { JSON.readTree(input) as? ObjectNode } catch (failure: Exception) { null }
            ?: throw RegistryRefusal(RefusalCode.WRONG_BODY)
        val supplied = parsed.propertyNames().toSet()
        if ("lawful_basis" in supplied || "lawful_basis_source" in supplied) {
            throw RegistryRefusal(RefusalCode.REQUEST_LAWFUL_BASIS_PROHIBITED)
        }
        val expectedFields = setOf(
            "use_case_id", "channel", "audience", "intended_use", "credential_format", "access_leaf_spki_sha256",
            "requested_attributes", "requested_predicates", "identity_requested", "pseudonym_requested",
        )
        val scope = if (profile.profileId == FULL_PROFILE_ID) when (parsed["use_case_id"]?.takeIf { it.isString }?.asString()) {
            FullRegistration.PAYMENT -> "transaction_type"
            FullRegistration.INTERMEDIARY -> "downstream_rp"
            else -> null
        } else null
        if (supplied != if (scope == null) expectedFields else expectedFields + scope) {
            throw RegistryRefusal(RefusalCode.WRONG_BODY)
        }
        val useCaseId = parsed.string("use_case_id")
        val record = profile.recordByUseCase[useCaseId] ?: throw RegistryRefusal(RefusalCode.WRONG_RP)
        if (statuses.getValue(useCaseId) != PublicLifecycle.REGISTERED) throw RegistryRefusal(RefusalCode.RP_REVOKED)
        if (parsed.string("channel") != record.channel || parsed.string("audience") != record.audience ||
            parsed.string("intended_use") != record.intendedUse || parsed.string("credential_format") != record.credentialFormat
        ) throw RegistryRefusal(RefusalCode.WRONG_POLICY)
        if (parsed.string("access_leaf_spki_sha256") != accessByUseCase.getValue(useCaseId).reference.leafSpkiSha256) {
            throw RegistryRefusal(RefusalCode.WRONG_CERTIFICATE_BINDING)
        }
        val identity = parsed.boolean("identity_requested")
        if (identity != record.identityRequired) throw RegistryRefusal(RefusalCode.IDENTITY_POLICY_MISMATCH)
        if (parsed.boolean("pseudonym_requested")) throw RegistryRefusal(RefusalCode.PSEUDONYM_NOT_REGISTERED)
        val attributes = parsed.strings("requested_attributes")
        val predicates = parsed.strings("requested_predicates")
        val registeredRaw = if (record.derivedClaimOnly) emptySet() else record.allowedAttributes.toSet()
        val registeredPredicates = if (record.derivedClaimOnly) record.allowedAttributes.toSet()
            else (record.fields["allowed_predicates"] as? List<*>)?.filterIsInstance<String>()?.toSet().orEmpty()
        if (record.derivedClaimOnly && attributes.any { it in record.allowedAttributes }) {
            throw RegistryRefusal(RefusalCode.RAW_FOR_DERIVED_PROHIBITED)
        }
        if (!registeredRaw.containsAll(attributes)) throw RegistryRefusal(RefusalCode.REQUESTED_ATTRIBUTE_NOT_ALLOWED)
        if (!registeredPredicates.containsAll(predicates)) throw RegistryRefusal(RefusalCode.REQUESTED_PREDICATE_NOT_ALLOWED)
        when (scope) {
            "transaction_type" -> {
                val allowed = record.fields.getValue("allowed_transaction_types") as List<*>
                if (parsed.string(scope) !in allowed) throw RegistryRefusal(RefusalCode.WRONG_POLICY)
            }
            "downstream_rp" -> {
                val downstream = profile.records.singleOrNull { it.rpId == parsed.string(scope) }
                if (downstream == null || record.fields["allowed_downstream_rp"] != downstream.rpId) {
                    throw RegistryRefusal(RefusalCode.WRONG_POLICY)
                }
                if (statuses.getValue(downstream.useCaseId) != PublicLifecycle.REGISTERED) throw RegistryRefusal(RefusalCode.RP_REVOKED)
            }
            else -> if (attributes.isEmpty() && predicates.isEmpty()) throw RegistryRefusal(RefusalCode.WRONG_POLICY)
        }

        return JSON.createObjectNode().put("decision", "ADMITTED")
            .put("use_case_id", useCaseId)
            .put("identity_required", record.identityRequired)
            .set("registered_attributes", stringArray(registeredRaw.sorted()))
            .set("registered_predicates", stringArray(registeredPredicates.sorted()))
            .set("admitted_attributes", stringArray(attributes))
            .set("admitted_predicates", stringArray(predicates))
            .put("lawful_basis", record.lawfulBasis)
            .put("lawful_basis_source", record.lawfulBasisSource)
            .put("policy_version", record.policyVersion)
    }

    @Synchronized fun lookup(rawBody: ByteArray, authorization: String?): ObjectNode {
        requireNoPersistenceConflict()
        val input = rawBody.copyOf()
        val body = parseExactObject(input, setOf("use_case_id", "lookup_kind"))
        try {
            proofVerifier.lookup(authorization ?: throw RegistryRefusal(RefusalCode.LOOKUP_NOT_AUTHORIZED), sha256Hex(input))
        } catch (refusal: RegistryRefusal) {
            if (refusal.code == RefusalCode.INVALID_APPROVAL) throw RegistryRefusal(RefusalCode.LOOKUP_NOT_AUTHORIZED, refusal)
            throw refusal
        }
        val useCaseId = body.string("use_case_id")
        val record = profile.recordByUseCase[useCaseId] ?: throw RegistryRefusal(RefusalCode.WRONG_RP)
        if (statuses.getValue(useCaseId) != PublicLifecycle.REGISTERED) throw RegistryRefusal(RefusalCode.RP_REVOKED)
        val kind = try { LookupKind.valueOf(body.string("lookup_kind")) } catch (failure: Exception) {
            throw RegistryRefusal(RefusalCode.WRONG_BODY, failure)
        }
        if (profile.profileId == FULL_PROFILE_ID) throw RegistryRefusal(RefusalCode.LOOKUP_NOT_AUTHORIZED)
        val uri = when (kind) {
            LookupKind.RIGHTS_TS7 -> record.rightsUri
            LookupKind.DPA_REPORT_TS8 -> record.dpaReportUri
        }
        return JSON.createObjectNode().put("outcome", "CONTACT_RESOLVED_NOT_DELIVERED")
            .put("use_case_id", useCaseId).put("lookup_kind", kind.name).put("uri", uri)
    }

    @Synchronized internal fun diagnosticState(): PersistedRegistry = PersistedRegistry(
        statuses.toMap(), projections.map { ExactBytes(it.compact.bytes()) },
    )

    @Synchronized internal fun diagnosticAudit(): PersistedSecurityAudit = PersistedSecurityAudit(lifecycleChanges.toList())

    private fun recover(stored: PersistedRegistry, audit: PersistedSecurityAudit): List<ProjectionHead> {
        if (stored.statuses.keys != profile.recordByUseCase.keys || stored.projections.isEmpty()) {
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        var previous: ByteArray? = null
        var previousIssuedAt: Instant? = null
        val latestPermittedIssueTime = clock.instant().plus(Duration.ofMinutes(profile.issuedAtFutureSkewMinutes))
        val heads = stored.projections.mapIndexed { index, exact ->
            val compact = exact.bytes()
            val envelope = projectionCodec.verify(compact)
            if (envelope["profile_id"].asString() != context.profileId || envelope["run_id"].asString() != context.runId ||
                envelope["sequence"].asLong() != index.toLong()
            ) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            val issued = instant(envelope, "issued_at")
            val expires = instant(envelope, "expires_at")
            if (expires != issued.plus(Duration.ofHours(profile.signedValidityHours)) ||
                previousIssuedAt?.let { issued < it } == true || issued > latestPermittedIssueTime
            ) {
                throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            }
            val expectedPrevious = previous?.let(::sha256Hex) ?: profile.emptyChainValue
            if (envelope["previous_digest"].asString() != expectedPrevious) {
                throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            }
            val decision = Jcs.encode(envelope["payload"])
            if (envelope["payload_digest"].asString() != sha256Hex(decision)) {
                throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            }
            previous = compact.copyOf()
            previousIssuedAt = issued
            ProjectionHead(index.toLong(), issued, expires, ExactBytes(compact), ExactBytes(decision))
        }
        val projectionStatuses = heads.map(::statusesFromDecision)
        val initialStatuses = profile.records.associate { it.useCaseId to it.status }
        if (projectionStatuses.first() != initialStatuses || projectionStatuses.last() != stored.statuses) {
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        validateLifecycleChanges(audit, heads, projectionStatuses)
        return heads
    }

    private fun publish(at: Instant, nextStatuses: Map<String, PublicLifecycle>, shouldPersist: Boolean): ProjectionHead {
        val next = createProjection(at, nextStatuses)
        val nextHeads = projections + next
        if (shouldPersist) persist(nextStatuses, nextHeads, lifecycleChanges)
        projections = nextHeads
        return next
    }

    private fun createProjection(at: Instant, nextStatuses: Map<String, PublicLifecycle>): ProjectionHead {
        val issuedAt = at.truncatedTo(ChronoUnit.SECONDS)
        if (projections.lastOrNull()?.issuedAt?.let { issuedAt < it } == true ||
            issuedAt > clock.instant().plus(Duration.ofMinutes(profile.issuedAtFutureSkewMinutes))
        ) {
            throw RegistryRefusal(RefusalCode.INVALID_APPROVAL)
        }
        val decision = decisionPayload(nextStatuses)
        val decisionBytes = Jcs.encode(decision)
        val sequence = projections.size.toLong()
        val previousDigest = projections.lastOrNull()?.compact?.bytes()?.let(::sha256Hex) ?: profile.emptyChainValue
        val envelope = JSON.createObjectNode()
            .put("profile_id", context.profileId)
            .put("run_id", context.runId)
            .put("sequence", sequence)
            .put("issued_at", issuedAt.toString())
            .put("expires_at", issuedAt.plus(Duration.ofHours(profile.signedValidityHours)).toString())
            .put("previous_digest", previousDigest)
            .put("payload_digest", sha256Hex(decisionBytes))
            .set("payload", decision)
        val compact = projectionCodec.sign(envelope)
        return ProjectionHead(sequence, issuedAt, issuedAt.plus(Duration.ofHours(profile.signedValidityHours)), compact, ExactBytes(decisionBytes))
    }

    private fun persist(
        nextStatuses: Map<String, PublicLifecycle>,
        nextProjections: List<ProjectionHead>,
        nextLifecycleChanges: List<LifecycleChangeRecord>,
    ) {
        val nextState = PersistedRegistry(
            nextStatuses,
            nextProjections.map { ExactBytes(it.compact.bytes()) },
        )
        val nextAudit = PersistedSecurityAudit(nextLifecycleChanges.toList())
        val expected = persistedRegistry
        val expectedPriorDigest = expected?.projections?.lastOrNull()?.bytes()?.let(::sha256Hex)
        val priorProjectionCount = expected?.projections?.size ?: 0
        val priorAudit = persistedAudit
        val auditChanges = nextAudit != priorAudit
        check(nextState.projections.size == priorProjectionCount + 1)
        val appendedChange = if (auditChanges && priorAudit != null) {
            check(nextLifecycleChanges.size == priorAudit.lifecycleChanges.size + 1)
            nextLifecycleChanges.last()
        } else {
            check(!auditChanges || nextLifecycleChanges.isEmpty())
            null
        }
        val intent = PendingRegistryCommit(
            priorProjectionCount, expectedPriorDigest, nextStatuses.toMap(), nextState.projections.last(),
            priorAudit?.lifecycleChanges?.size, appendedChange,
        )
        try {
            // Write-ahead: the intent is durable before either store changes, and only one
            // commit may be in flight per namespace.
            if (!commitJournal.beginIntent(namespace, intent)) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            if (auditChanges && !auditStore.compareAndSwapAudit(namespace, priorAudit, nextAudit)) {
                throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            }
            if (!registryPersistence.compareAndSwapRegistry(namespace, expectedPriorDigest, expected, nextState)) {
                throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            }
        } catch (failure: Throwable) {
            // A concurrent recovery may already have rolled this exact intent forward.
            val committedElsewhere = try {
                registryPersistence.loadRegistry(namespace) == nextState && auditStore.loadAudit(namespace) == nextAudit
            } catch (_: Exception) {
                false
            }
            if (!committedElsewhere) {
                // Not a permanent latch: the next access reloads, rolls the intent forward or back,
                // and re-verifies from durable state.
                persistenceConflict = true
                throw failure
            }
        }
        try {
            commitJournal.clearIntent(namespace, intent)
        } catch (_: Exception) {
            // Both stores already hold the commit; recovery clears an applied intent.
        }
        persistedRegistry = nextState
        persistedAudit = nextAudit
    }

    private enum class StoreState { PENDING, APPLIED, FOREIGN }

    /**
     * Completes or discards the single pending cross-store intent. Only a genuine split, where
     * exactly one store holds the intent and the other moved on without it, fails closed.
     */
    private fun rollForwardPendingCommit() {
        val intent = commitJournal.loadIntent(namespace) ?: return
        val audit = auditStore.loadAudit(namespace)
        val stored = registryPersistence.loadRegistry(namespace)
        val auditState = if (!intent.hasAuditDelta) null else {
            val appliedSize = (intent.priorAuditCount ?: 0) + if (intent.appendedChange != null) 1 else 0
            when {
                intent.priorAuditCount == null && audit == null -> StoreState.PENDING
                intent.priorAuditCount != null && audit?.lifecycleChanges?.size == intent.priorAuditCount -> StoreState.PENDING
                audit != null && audit.lifecycleChanges.size == appliedSize &&
                    (intent.appendedChange == null || audit.lifecycleChanges.last() == intent.appendedChange) -> StoreState.APPLIED
                else -> StoreState.FOREIGN
            }
        }
        val projectionsNow = stored?.projections.orEmpty()
        val registryState = when {
            projectionsNow.size == intent.priorProjectionCount &&
                projectionsNow.lastOrNull()?.bytes()?.let(::sha256Hex) == intent.priorProjectionDigest -> StoreState.PENDING
            stored != null && projectionsNow.size == intent.priorProjectionCount + 1 &&
                projectionsNow.last() == intent.appendedProjection && stored.statuses == intent.nextStatuses &&
                projectionsNow.getOrNull(intent.priorProjectionCount - 1)?.bytes()?.let(::sha256Hex) == intent.priorProjectionDigest ->
                StoreState.APPLIED
            else -> StoreState.FOREIGN
        }
        when {
            auditState == StoreState.APPLIED && registryState == StoreState.FOREIGN ||
                auditState == StoreState.FOREIGN && registryState == StoreState.APPLIED ->
                throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            // Never applied to either store (another writer won the race): discard.
            auditState == StoreState.FOREIGN || registryState == StoreState.FOREIGN -> Unit
            else -> {
                if (auditState == StoreState.PENDING) {
                    val next = PersistedSecurityAudit(audit?.lifecycleChanges.orEmpty() + listOfNotNull(intent.appendedChange))
                    if (!auditStore.compareAndSwapAudit(namespace, audit, next)) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
                }
                if (registryState == StoreState.PENDING) {
                    val next = PersistedRegistry(intent.nextStatuses, projectionsNow + intent.appendedProjection)
                    if (!registryPersistence.compareAndSwapRegistry(namespace, intent.priorProjectionDigest, stored, next)) {
                        throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
                    }
                }
            }
        }
        commitJournal.clearIntent(namespace, intent)
    }

    /** Reloads and fully re-verifies the registry and protected audit from durable state. */
    private fun reloadFromDurable() {
        rollForwardPendingCommit()
        val stored = registryPersistence.loadRegistry(namespace) ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val audit = auditStore.loadAudit(namespace) ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val heads = recover(stored, audit)
        persistedRegistry = stored
        persistedAudit = audit
        statuses = stored.statuses.toMap()
        projections = heads
        lifecycleChanges = audit.lifecycleChanges.toList()
    }

    /**
     * Readiness: not ready while a persistence failure could not yet be reconciled with
     * verified durable state. Probing also attempts that reconciliation.
     */
    @Synchronized fun readiness(): RegistryReadiness = try {
        requireNoPersistenceConflict()
        RegistryReadiness(true, null)
    } catch (_: RegistryRefusal) {
        RegistryReadiness(false, RefusalCode.RECOVERY_CHAIN_INVALID.name)
    }

    private fun validateLifecycleChanges(
        audit: PersistedSecurityAudit,
        heads: List<ProjectionHead>,
        projectionStatuses: List<Map<String, PublicLifecycle>>,
    ) {
        if (audit.lifecycleChanges.map(LifecycleChangeRecord::idempotencyKeyDigest).toSet().size != audit.lifecycleChanges.size ||
            audit.lifecycleChanges.map(LifecycleChangeRecord::requestIdDigest).toSet().size != audit.lifecycleChanges.size
        ) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)

        var changeIndex = 0
        for (sequence in 1 until heads.size) {
            val priorStatuses = projectionStatuses[sequence - 1]
            val currentStatuses = projectionStatuses[sequence]
            val changedUseCases = profile.records.map(CanonicalRpRecord::useCaseId)
                .filter { useCaseId -> priorStatuses.getValue(useCaseId) != currentStatuses.getValue(useCaseId) }
            if (changedUseCases.isEmpty()) continue
            if (changedUseCases.size != 1 || changeIndex >= audit.lifecycleChanges.size) {
                throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            }
            val changedUseCase = changedUseCases.single()
            val change = audit.lifecycleChanges[changeIndex]
            if (change.projectionSequence != sequence.toLong() || change.useCaseId != changedUseCase ||
                priorStatuses.getValue(changedUseCase) != change.priorStatus ||
                currentStatuses.getValue(changedUseCase) != change.targetStatus ||
                !allowedTransition(change.priorStatus, change.targetStatus) ||
                change.makerKeyId != authorities.maker.keyId || change.checkerKeyId != authorities.checker.keyId ||
                listOf(
                    change.requestIdDigest, change.idempotencyKeyDigest, change.requestBodyDigest,
                    change.makerApprovalDigest, change.checkerApprovalDigest, change.compactJwsSha256,
                    change.recordAuthenticationDigest, change.auditEvidenceDigest,
                )
                    .any { digest -> !digest.matches(Regex("^[0-9a-f]{64}$")) }
            ) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            val head = heads[change.projectionSequence.toInt()]
            if (head.issuedAt != change.effectiveAt || sha256Hex(head.compact.bytes()) != change.compactJwsSha256 ||
                statusFromDecision(head, change.useCaseId) != change.targetStatus
            ) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            val previousAuditDigest = audit.lifecycleChanges.getOrNull(changeIndex - 1)?.auditEvidenceDigest
                ?: profile.emptyChainValue
            auditRoute.verify(change, previousAuditDigest)
            changeIndex += 1
        }
        if (changeIndex != audit.lifecycleChanges.size) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
    }

    private fun statusesFromDecision(head: ProjectionHead): Map<String, PublicLifecycle> {
        val decision = JSON.readTree(head.decisionPayload.bytes()) as? ObjectNode
            ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val records = decision["records"] as? ArrayNode ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val statuses = records.associate { node ->
            val record = node as? ObjectNode ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            val useCaseId = record["use_case_id"]?.takeIf { it.isString }?.asString()
                ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            val status = try {
                PublicLifecycle.valueOf(record["status"]?.takeIf { it.isString }?.asString()
                    ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
            } catch (failure: IllegalArgumentException) {
                throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, failure)
            }
            useCaseId to status
        }
        if (statuses.size != records.size() || statuses.keys != profile.recordByUseCase.keys) {
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        requireDecisionMatches(decision, statuses)
        return statuses
    }

    private fun statusFromDecision(head: ProjectionHead, useCaseId: String): PublicLifecycle {
        val decision = JSON.readTree(head.decisionPayload.bytes()) as? ObjectNode
            ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val records = decision["records"] as? ArrayNode ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val status = records.singleOrNull { it["use_case_id"]?.asString() == useCaseId }?.get("status")?.asString()
            ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        return runCatching { PublicLifecycle.valueOf(status) }
            .getOrElse { throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, it) }
    }

    private fun requireNoPersistenceConflict() {
        if (!persistenceConflict) return
        val now = System.nanoTime()
        lastRecoveryFailure?.let { previous ->
            if (now - lastRecoveryAttemptNanos < RECOVERY_RETRY_INTERVAL_NANOS) {
                throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, previous)
            }
        }
        lastRecoveryAttemptNanos = now
        try {
            reloadFromDurable()
        } catch (failure: Exception) {
            lastRecoveryFailure = failure
            throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, failure)
        }
        lastRecoveryFailure = null
        persistenceConflict = false
    }

    private fun decisionPayload(nextStatuses: Map<String, PublicLifecycle>): ObjectNode = JSON.createObjectNode()
        .put("registry_profile", profile.registryProfile)
        .put("registration_certificate", profile.registrationCertificate)
        .put("alternative_access_profile", profile.alternativeAccessProfile)
        .put("alternative_access_result", profile.alternativeAccessResult)
        .set("records", JSON.createArrayNode().also { records ->
            profile.records.forEach { record ->
                val fields = record.fields.toMutableMap().also { it["status"] = nextStatuses.getValue(record.useCaseId).name }
                records.add(mapToNode(fields).set("access_certificate_reference", accessReference(accessByUseCase.getValue(record.useCaseId))))
            }
        })

    private fun accessReference(artifact: AccessArtifact): ObjectNode {
        val reference = artifact.reference
        val binding = reference.binding
        val node = JSON.createObjectNode()
            .put("leaf_der_sha256", reference.leafDerSha256)
            .put("leaf_spki_sha256", reference.leafSpkiSha256)
            .put("leaf_key_id", reference.leafKeyId)
            .put("issuer_key_id", reference.issuerKeyId)
            .put("serial_hex", reference.serialHex)
            .put("subject_cn", reference.subjectCn)
            .put("not_before", reference.notBefore.toString())
            .put("not_after", reference.notAfter.toString())
            .put("crl_distribution_point", reference.crlDistributionPoint)
            .put("crl_sha256", artifact.crlSha256)
            .put("crl_this_update", artifact.crlThisUpdate.toString())
            .put("crl_next_update", artifact.crlNextUpdate.toString())
            .put("status", artifact.status)
            .set("binding", JSON.createObjectNode()
                .put("rp_id", binding.rpId).put("service_id", binding.serviceId)
                .put("service_instance_id", binding.serviceInstanceId).put("intended_use", binding.intendedUse)
                .put("policy_version", binding.policyVersion).put("allowed_attributes_sha256", binding.allowedAttributesSha256))
        require(node.propertyNames().toSet() == RECORD_ACCESS_REFERENCE_FIELDS)
        require((node["binding"] as ObjectNode).propertyNames().toSet() == ACCESS_BINDING_FIELDS)
        return node
    }

    private fun validateAccessArtifact(artifact: AccessArtifact) {
        val record = profile.recordByUseCase.getValue(artifact.useCaseId)
        val allowedDigest = allowedAttributesDigest(record.allowedAttributes)
        val expectedBinding = RpBinding(record.rpId, record.serviceId, record.serviceInstanceId, record.intendedUse, record.policyVersion, allowedDigest)
        val expectedPurpose = when (record.channel) {
            "ONLINE_OPENID4VP" -> AccessPurpose.ONLINE_OPENID4VP
            "PROXIMITY_ISO_18013_5" -> AccessPurpose.PROXIMITY_READER_AUTH
            else -> error("unsupported canonical channel")
        }
        val certificate = CertificateFactory.getInstance("X.509").generateCertificate(artifact.leafDer().inputStream()) as X509Certificate
        val crl = CertificateFactory.getInstance("X.509").generateCRL(artifact.crlDer().inputStream()) as X509CRL
        if (artifact.crlSha256 != sha256Hex(artifact.crlDer()) || artifact.crlThisUpdate != crl.thisUpdate.toInstant() ||
            artifact.crlNextUpdate != crl.nextUpdate.toInstant() || artifact.status != "VALID"
        ) throw RegistryRefusal(RefusalCode.WRONG_CERTIFICATE_BINDING)
        val expectedActor = if (profile.profileId == FULL_PROFILE_ID) {
            checkNotNull(AccessSelection.SYNTHETIC_FULL_V1.actor(record.useCaseId))
        } else null
        val result = RpAccessValidator(artifact.rootDer()).validate(
            artifact.leafDer(), artifact.rootDer(), artifact.crlDer(), artifact.reference, context.profileId, context.runId,
            expectedBinding, expectedPurpose, artifact.reference.leafKeyId, certificate.publicKey.encoded.copyOf(), clock.instant(),
            expectedActor,
        )
        if (!result.valid) throw RegistryRefusal(RefusalCode.WRONG_CERTIFICATE_BINDING)
    }

    private fun allowedAttributesDigest(attributes: List<String>): String {
        if (attributes.size != attributes.toSet().size) throw RegistryRefusal(RefusalCode.WRONG_POLICY)
        val node = JSON.createObjectNode().put("domain", profile.allowedAttributesDigestDomain)
            .set("allowed_attributes", stringArray(attributes.sorted()))
        return sha256Hex(Jcs.encode(node))
    }

    private fun requireDecisionMatches(decision: ObjectNode, expectedStatuses: Map<String, PublicLifecycle>) {
        if (decision.propertyNames().toSet() != setOf(
                "registry_profile", "registration_certificate", "alternative_access_profile", "alternative_access_result", "records",
            ) || decision["registry_profile"].asString() != profile.registryProfile ||
            decision["registration_certificate"].asString() != profile.registrationCertificate ||
            decision["alternative_access_profile"].asString() != profile.alternativeAccessProfile ||
            decision["alternative_access_result"].asString() != profile.alternativeAccessResult
        ) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val records = decision["records"] as? ArrayNode ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        if (records.size() != profile.records.size) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        profile.records.zip(records.toList()).forEach { (canonical, node) ->
            val objectNode = node as? ObjectNode ?: throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            if (objectNode["use_case_id"].asString() != canonical.useCaseId ||
                objectNode["status"].asString() != expectedStatuses.getValue(canonical.useCaseId).name ||
                objectNode["access_certificate_reference"] != accessReference(accessByUseCase.getValue(canonical.useCaseId))
            ) throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            val withoutAccess = objectNode.deepCopy().also { it.remove("access_certificate_reference"); it.put("status", canonical.status.name) }
            if (!Jcs.encode(withoutAccess).contentEquals(Jcs.encode(mapToNode(canonical.fields)))) {
                throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            }
        }
    }

    private fun allowedTransition(from: PublicLifecycle, to: PublicLifecycle): Boolean = when (from) {
        PublicLifecycle.REGISTERED -> to == PublicLifecycle.SUSPENDED || to == PublicLifecycle.CANCELLED
        PublicLifecycle.SUSPENDED -> to == PublicLifecycle.REGISTERED || to == PublicLifecycle.CANCELLED
        PublicLifecycle.UNREGISTERED -> to == PublicLifecycle.PENDING_ACTIVATION
        PublicLifecycle.PENDING_ACTIVATION -> to == PublicLifecycle.REGISTERED || to == PublicLifecycle.CANCELLED
        PublicLifecycle.CANCELLED -> false
    }

    private fun ProjectionHead.copied() = ProjectionHead(sequence, issuedAt, expiresAt, ExactBytes(compact.bytes()), ExactBytes(decisionPayload.bytes()))
}

private fun ObjectNode.string(name: String): String = this[name]?.takeIf { it.isString }?.asString()
    ?: throw RegistryRefusal(RefusalCode.WRONG_BODY)

private fun ObjectNode.boolean(name: String): Boolean = this[name]?.takeIf { it.isBoolean }?.asBoolean()
    ?: throw RegistryRefusal(RefusalCode.WRONG_BODY)

private fun ObjectNode.strings(name: String): List<String> {
    val array = this[name] as? ArrayNode ?: throw RegistryRefusal(RefusalCode.WRONG_BODY)
    val result = mutableListOf<String>()
    array.forEach { node -> result += node.takeIf { it.isString }?.asString() ?: throw RegistryRefusal(RefusalCode.WRONG_BODY) }
    if (result.size != result.toSet().size) throw RegistryRefusal(RefusalCode.WRONG_BODY)
    return result
}

private fun stringArray(values: List<String>): ArrayNode = JSON.createArrayNode().also { array -> values.forEach(array::add) }
