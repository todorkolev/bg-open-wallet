package bg.openwallet.infra.iam

import java.time.Duration
import java.time.Instant

private val time = Instant.parse("2026-11-27T00:00:00Z")
private val registrar = OperatorModule.PROVIDER_REGISTRAR
private val verified = ModuleAuthentication.VerifiedWebAuthn("maker", registrar, time.minusSeconds(10), time.plusSeconds(900))
private val proposer = WorkforceGrant("maker", registrar, "REGISTRAR", "first-key", setOf(ApprovalSide.MAKER))
private val reviewer = WorkforceGrant("checker", registrar, "REGISTRAR", "second-key", setOf(ApprovalSide.CHECKER))

private fun policy(vararg grants: WorkforceGrant) = WorkforcePolicy(WorkforceProfile.SYNTHETIC_FULL_V1, grants.toList()) { time }

private fun WorkforcePolicy.session(
    id: String = proposer.principal,
    module: OperatorModule = registrar,
    audience: String = module.audience,
    scope: String = module.scope,
    ttl: Duration = Duration.ofMinutes(15),
    mfa: ModuleAuthentication? = verified.copy(principal = id, module = module),
) = issue(id, module, audience, scope, ttl, mfa)

private fun ModuleSessionResult.accepted() = (this as ModuleSessionResult.Issued).session
private fun ModuleSessionResult.expect(reason: WorkforceRefusal) = check(this == ModuleSessionResult.Refused(reason))

internal fun workforceCatalogueAndScope() {
    check(WorkforceProfile.SYNTHETIC_E2E_V1.roles.map { it.name }.toSet() == setOf("MAKER", "CHECKER", "KEY_CUSTODIAN", "AUDITOR"))
    check(WorkforceProfile.SYNTHETIC_FULL_V1.roles == WorkforceProfile.SYNTHETIC_E2E_V1.roles + HumanRole.REGISTRAR)
    val e2e = WorkforcePolicy(WorkforceProfile.SYNTHETIC_E2E_V1, listOf(proposer)) { time }
    e2e.session().expect(WorkforceRefusal.PROFILE)
    policy(proposer.copy(role = "SUPERADMIN")).session().expect(WorkforceRefusal.UNKNOWN_ROLE)
    policy(proposer.copy(module = OperatorModule.APPROVAL)).session(module = OperatorModule.APPROVAL).expect(WorkforceRefusal.MODULE_ROLE)
    policy(proposer.copy(role = "MAKER")).session().expect(WorkforceRefusal.MODULE_ROLE)
    policy(proposer).session(audience = OperatorModule.RP_REGISTRAR.audience).expect(WorkforceRefusal.AUDIENCE)
    policy(proposer).session(scope = OperatorModule.RP_REGISTRAR.scope).expect(WorkforceRefusal.SCOPE)
    policy(proposer).session(module = OperatorModule.RP_REGISTRAR).expect(WorkforceRefusal.ENTITLEMENT)
    policy(proposer, proposer.copy(module = OperatorModule.RP_REGISTRAR)).session().expect(WorkforceRefusal.KEY_REUSE)
    policy(proposer).session(ttl = Duration.ofSeconds(901)).expect(WorkforceRefusal.TTL)
    policy(proposer).session(ttl = Duration.ZERO).expect(WorkforceRefusal.TTL)
}

internal fun workforceFourEyes() {
    policy(proposer.copy(approvalSides = emptySet())).session().expect(WorkforceRefusal.APPROVAL_SIDE)
    policy(proposer.copy(approvalSides = ApprovalSide.entries.toSet())).session().expect(WorkforceRefusal.APPROVAL_SIDE)
    policy(proposer, reviewer.copy(keyThumbprint = proposer.keyThumbprint)).session().expect(WorkforceRefusal.KEY_REUSE)
    val policy = policy(proposer, reviewer, reviewer.copy(module = OperatorModule.RP_REGISTRAR, keyThumbprint = "third-key"))
    val maker = policy.session().accepted()
    val checker = policy.session(id = "checker").accepted()
    check(policy.authorizeRegistrarMutation(registrar, maker, null) == WorkforceRefusal.APPROVAL_MISSING)
    check(policy.authorizeRegistrarMutation(registrar, maker, maker) == WorkforceRefusal.SAME_PERSON)
    check(policy.authorizeRegistrarMutation(registrar, checker, maker) == WorkforceRefusal.APPROVAL_SIDE)
    val foreignChecker = policy.session(id = "checker", module = OperatorModule.RP_REGISTRAR).accepted()
    check(policy.authorizeRegistrarMutation(registrar, maker, foreignChecker) == WorkforceRefusal.AUDIENCE)
    check(policy.authorizeRegistrarMutation(registrar, maker, checker) == null)
}

internal fun workforceMfa() {
    val policy = policy(proposer)
    policy.session(mfa = verified.copy(principal = "other-principal")).expect(WorkforceRefusal.MFA_BINDING)
    policy.session(mfa = verified.copy(module = OperatorModule.RP_REGISTRAR)).expect(WorkforceRefusal.MFA_BINDING)
    policy.session(mfa = null).expect(WorkforceRefusal.MFA_MISSING)
    policy.session(mfa = ModuleAuthentication.PasswordOnly).expect(WorkforceRefusal.MFA_PASSWORD_ONLY)
    policy.session(mfa = ModuleAuthentication.Failed).expect(WorkforceRefusal.MFA_FAILED)
    policy.session(mfa = verified.copy(verifiedAt = time.plusSeconds(1))).expect(WorkforceRefusal.MFA_FAILED)
    policy.session(mfa = verified.copy(validUntil = time)).expect(WorkforceRefusal.MFA_EXPIRED)
    policy.session(mfa = verified.copy(verifiedAt = time.minusSeconds(300))).expect(WorkforceRefusal.MFA_STALE)
    val session = policy.session().accepted()
    check(session.audience == registrar.audience && session.scope == registrar.scope)
    check(session.expiresAt == verified.verifiedAt.plusSeconds(300))
}
