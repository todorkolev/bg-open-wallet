package bg.openwallet.rpreg

import bg.openwallet.adapters.rpaccessca.AccessPurpose
import bg.openwallet.adapters.rpaccessca.AccessSelection
import bg.openwallet.adapters.rpaccessca.IssueRequest
import bg.openwallet.adapters.rpaccessca.OnlineLeafKeyBinding
import bg.openwallet.adapters.rpaccessca.RpBinding
import bg.openwallet.adapters.rpaccessca.RunHorizon
import bg.openwallet.adapters.rpaccessca.SyntheticRpAccessCa
import java.security.KeyPair

internal fun fullRegistrarLifecycle() {
    val fixture = FullRegistryFixture()
    val service = fixture.service()
    val useCase = FullRegistration.PAYMENT
    check(fixture.status(service, useCase) == "UNREGISTERED")
    fixture.expect(RefusalCode.RP_REVOKED) { fixture.admit(service, useCase) }
    for ((index, state) in listOf("PENDING_ACTIVATION", "REGISTERED", "SUSPENDED", "REGISTERED", "CANCELLED").withIndex()) {
        val action = fixture.action(useCase, state, index.toLong(), index.toString())
        check(fixture.apply(service, action).sequence == index + 1L)
        check(fixture.status(service, useCase) == state)
        if (state == "REGISTERED") check(fixture.admit(service, useCase) == "ADMITTED")
        else fixture.expect(RefusalCode.RP_REVOKED) { fixture.admit(service, useCase) }
        check(fixture.apply(service, action).sequence == index + 1L)
    }
    fixture.expect(RefusalCode.INVALID_TRANSITION) {
        fixture.apply(service, fixture.action(useCase, "REGISTERED", 5, "revoked"))
    }
    check(fixture.status(fixture.service(), useCase) == "CANCELLED")
    check(CanonicalRpProfile.load().records.map { it.useCaseId } == listOf("RP-SYN-EGOV-LOGIN", "RP-SYN-AGE-CHECK"))
}

internal fun fullRegistrarRefusals() {
    val fixture = FullRegistryFixture()
    val service = fixture.service()
    val action = fixture.action(FullRegistration.PAYMENT, "PENDING_ACTIVATION", 0, "first")
    fixture.expect(RefusalCode.MISSING_APPROVAL) { fixture.apply(service, action.copy(maker = null)) }
    fixture.expect(RefusalCode.INVALID_APPROVAL) { fixture.apply(service, action.copy(checker = checkNotNull(action.maker))) }
    fixture.expect(RefusalCode.INVALID_APPROVAL) {
        fixture.apply(service, fixture.action(FullRegistration.PAYMENT, "PENDING_ACTIVATION", 0, "scope", makerScope = "PROVIDER_REGISTRAR"))
    }
    fixture.expect(RefusalCode.INVALID_APPROVAL) {
        fixture.apply(service, fixture.action(FullRegistration.PAYMENT, "PENDING_ACTIVATION", 0, "subject", checkerSub = "maker-user"))
    }
    fixture.expect(RefusalCode.WRONG_RP) { fixture.apply(service, action.copy(path = FullRegistration.MEMBERSHIP_A)) }
    check(service.current().sequence == 0L)
    fixture.apply(service, action)
    fixture.expect(RefusalCode.INVALID_APPROVAL) {
        fixture.apply(service, fixture.action(FullRegistration.PAYMENT, "REGISTERED", 0, "stale"))
    }
    val replay = fixture.action(FullRegistration.PAYMENT, "REGISTERED", 1, "replay")
    fixture.expect(RefusalCode.INVALID_APPROVAL) { fixture.apply(service, replay.copy(maker = action.maker)) }
    // Non-string use_case_id in FULL admit and out-of-range expected_sequence in FULL lifecycle must refuse cleanly, not throw JsonNodeException.
    fixture.expect(RefusalCode.WRONG_BODY) { service.admit("""{"use_case_id":123}""".toByteArray(Charsets.UTF_8)) }
    fixture.expect(RefusalCode.WRONG_BODY) { service.admit("""{"use_case_id":null}""".toByteArray(Charsets.UTF_8)) }
    fixture.expect(RefusalCode.INVALID_APPROVAL) {
        fixture.apply(service, fixture.actionWithRawSequence(FullRegistration.PAYMENT, "REGISTERED", "100000000000000000000", "huge-seq"))
    }
    check(service.current().sequence == 1L)
}

internal fun fullRegistryActorIsolation() {
    val fixture = FullRegistryFixture()
    val service = fixture.service()
    var seq = 0L
    for (useCase in listOf(FullRegistration.MEMBERSHIP_A, FullRegistration.INTERMEDIARY, FullRegistration.PAYMENT)) {
        for (state in listOf("PENDING_ACTIVATION", "REGISTERED")) {
            fixture.apply(service, fixture.action(useCase, state, seq, "isolation-$seq"))
            seq++
        }
    }
    fixture.expect(RefusalCode.REQUESTED_ATTRIBUTE_NOT_ALLOWED) {
        fixture.admit(service, FullRegistration.PAYMENT, listOf("member"))
    }
    fixture.expect(RefusalCode.REQUESTED_ATTRIBUTE_NOT_ALLOWED) {
        fixture.admit(service, FullRegistration.INTERMEDIARY, listOf("given_name"))
    }
    fixture.expect(RefusalCode.WRONG_POLICY) {
        fixture.admit(service, FullRegistration.INTERMEDIARY, downstream = "rp-syn-demo-membership-b")
    }
    check(fixture.admit(service, FullRegistration.INTERMEDIARY) == "ADMITTED")
    check(fixture.admit(service, FullRegistration.MEMBERSHIP_A, listOf("member")) == "ADMITTED")
    check(fixture.status(service, FullRegistration.MEMBERSHIP_B) == "UNREGISTERED")
}

private class FullRegistryFixture {
    private val profile = CanonicalRpProfile.load(FULL_PROFILE_ID)
    private val clock = MutableClock(RUN_START)
    private val maker = p256()
    private val checker = p256()
    private val issuer = "https://identity.bg-open-wallet.test/realms/operators"
    private val authorities = RegistryAuthorities(AuthorityKey("maker-key", maker.public, RegistrarPrincipal(issuer, "maker-user")),
        AuthorityKey("checker-key", checker.public, RegistrarPrincipal(issuer, "checker-user")),
        AuthorityKey("lookup-key", p256().public))
    private val signer = TestProjectionSigner()
    private val persistence = InMemoryRegistryPersistence()
    private val audit = InMemoryProtectedSecurityAuditStore()
    private val counterpart = TestAuditCounterpart()
    private val namespace = ProjectionNamespace(profile.projectionArtifactId, profile.profileId, RUN_ID)
    private val artifacts = access()

    fun service() = RpRegistryService(profile, RunContext(profile.profileId, RUN_ID, RUN_START, TEARDOWN), signer,
        authorities, artifacts, persistence, audit, counterpart.route(namespace), clock)

    private fun access(): List<AccessArtifact> {
        val selection = AccessSelection.SYNTHETIC_FULL_V1
        val ca = SyntheticRpAccessCa(RunHorizon(profile.profileId, RUN_ID, RUN_START, TEARDOWN, selection),
            FixtureCaBroker(), clock::instant)
        val leaves = profile.records.map { record ->
            val actor = checkNotNull(selection.actor(record.useCaseId))
            val key = p256()
            val attr = JSON.createArrayNode().also { array -> record.allowedAttributes.sorted().forEach(array::add) }
            val digest = sha256Hex(Jcs.encode(JSON.createObjectNode()
                .put("domain", profile.allowedAttributesDigestDomain).set("allowed_attributes", attr)))
            val binding = RpBinding(record.rpId, record.serviceId, record.serviceInstanceId,
                record.intendedUse, record.policyVersion, digest)
            val issued = ca.issue(IssueRequest(
                "full-registry-${actor.actorId}", profile.profileId, RUN_ID, binding, AccessPurpose.ONLINE_OPENID4VP,
                OnlineLeafKeyBinding("${actor.keyId}.${B64.encodeToString(sha256(key.public.encoded))}", key.public.encoded, actor),
                RUN_START, TEARDOWN, actor.domain,
            ))
            record.useCaseId to issued
        }
        val crl = ca.publishedCrl()
        return leaves.map { (id, leaf) -> AccessArtifact(id, leaf.der(), ca.rootCertificate.der(), crl.der(), leaf.reference,
            sha256Hex(crl.der()), crl.thisUpdate, crl.nextUpdate, "VALID") }
    }

    data class Action(val path: String, val body: ByteArray, val request: String, val idem: String, val maker: String?, val checker: String)

    fun action(useCase: String, target: String, seq: Long, tag: String, makerScope: String = "RP_REGISTRAR",
        checkerSub: String = "checker-user"): Action {
        val body = Jcs.encode(JSON.createObjectNode().put("use_case_id", useCase).put("target_status", target)
            .put("effective_at", clock.now.toString()).put("expected_sequence", seq))
        val request = "request-full-registrar-$tag"
        val idem = "idempotency-full-registrar-$tag"
        fun approval(pair: KeyPair, kid: String, role: String, subject: String, scope: String): String {
            val payload = JSON.createObjectNode().put("role", role).put("body_sha256", sha256Hex(body))
                .put("request_id", request).put("idempotency_key", idem).put("iat", clock.now.epochSecond)
                .put("exp", clock.now.plusSeconds(300).epochSecond).put("jti", "full-registry-$role-$tag")
                .put("iss", issuer).put("sub", subject).put("scope", scope)
            return proof(pair, kid, "application/vnd.bg-open-wallet.rp-lifecycle-approval.v1+jws", payload)
        }
        return Action(useCase, body, request, idem, approval(maker, "maker-key", "MAKER", "maker-user", makerScope),
            approval(checker, "checker-key", "CHECKER", checkerSub, "RP_REGISTRAR"))
    }

    fun actionWithRawSequence(useCase: String, target: String, rawSeq: String, tag: String): Action {
        val body = """{"effective_at":"${clock.now}","expected_sequence":$rawSeq,"target_status":"$target","use_case_id":"$useCase"}"""
            .toByteArray(Charsets.UTF_8)
        val request = "request-full-registrar-$tag"
        val idem = "idempotency-full-registrar-$tag"
        fun approval(pair: KeyPair, kid: String, role: String, subject: String): String {
            val payload = JSON.createObjectNode().put("role", role).put("body_sha256", sha256Hex(body))
                .put("request_id", request).put("idempotency_key", idem).put("iat", clock.now.epochSecond)
                .put("exp", clock.now.plusSeconds(300).epochSecond).put("jti", "full-registry-$role-$tag")
                .put("iss", issuer).put("sub", subject).put("scope", "RP_REGISTRAR")
            return proof(pair, kid, "application/vnd.bg-open-wallet.rp-lifecycle-approval.v1+jws", payload)
        }
        return Action(useCase, body, request, idem, approval(maker, "maker-key", "MAKER", "maker-user"),
            approval(checker, "checker-key", "CHECKER", "checker-user"))
    }

    fun apply(service: RpRegistryService, action: Action): ProjectionHead =
        service.lifecycle(action.path, action.body, action.request, action.idem, action.maker, action.checker)

    fun status(service: RpRegistryService, useCase: String): String {
        val (_, envelope) = decodeCompact(service.current().compact.bytes())
        return envelope["payload"]["records"].single { it["use_case_id"].asString() == useCase }["status"].asString()
    }

    fun admit(service: RpRegistryService, useCase: String, claims: List<String> = emptyList(),
        downstream: String = "rp-syn-demo-membership-a"): String {
        val record = profile.recordByUseCase.getValue(useCase)
        val leaf = artifacts.single { it.useCaseId == useCase }.reference.leafSpkiSha256
        val body = JSON.createObjectNode().put("use_case_id", useCase).put("channel", record.channel)
            .put("audience", record.audience).put("intended_use", record.intendedUse)
            .put("credential_format", record.credentialFormat).put("access_leaf_spki_sha256", leaf)
            .put("identity_requested", false).put("pseudonym_requested", false)
        body.set("requested_attributes", JSON.createArrayNode().also { a -> claims.forEach(a::add) })
        body.set("requested_predicates", JSON.createArrayNode())
        when (useCase) {
            FullRegistration.PAYMENT -> body.put("transaction_type", "urn:eudi:sca:payment:1")
            FullRegistration.INTERMEDIARY -> body.put("downstream_rp", downstream)
        }
        return service.admit(Jcs.encode(body))["decision"].asString()
    }

    fun expect(code: RefusalCode, action: () -> Any) {
        val failure = runCatching(action).exceptionOrNull()
        check(failure is RegistryRefusal && failure.code == code) { "expected $code, received $failure" }
    }
}
