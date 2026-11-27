package bg.openwallet.infra.iam

import java.time.Duration
import java.time.Instant

private val moduleSessionTtl = Duration.ofMinutes(15)
private val mfaMaxAge = Duration.ofMinutes(5)

internal enum class WorkforceProfile {
    SYNTHETIC_E2E_V1, SYNTHETIC_FULL_V1;

    val roles: Set<HumanRole>
        get() = HumanRole.entries.filter { this == SYNTHETIC_FULL_V1 || it != HumanRole.REGISTRAR }.toSet()
}

internal enum class ApprovalSide { MAKER, CHECKER }

internal enum class OperatorModule(val id: String, val roles: Set<HumanRole>) {
    INCIDENT_REVIEW("incident", setOf(HumanRole.MAKER, HumanRole.CHECKER)),
    APPROVAL("approval", setOf(HumanRole.MAKER, HumanRole.CHECKER, HumanRole.KEY_CUSTODIAN)),
    AUDIT("audit", setOf(HumanRole.AUDITOR)),
    PROVIDER_REGISTRAR("provider-registrar", setOf(HumanRole.REGISTRAR)),
    RP_REGISTRAR("rp-registrar", setOf(HumanRole.REGISTRAR));

    val audience: String get() = "app-operator-$id"
    val scope: String get() = "operator:$id"
}

/** Entitlements and MFA evidence are supplied by the trusted IAM boundary. */
internal data class WorkforceGrant(
    val principal: String,
    val module: OperatorModule,
    val role: String,
    val keyThumbprint: String,
    val approvalSides: Set<ApprovalSide> = emptySet(),
)

internal sealed interface ModuleAuthentication {
    data object PasswordOnly : ModuleAuthentication
    data object Failed : ModuleAuthentication
    data class VerifiedWebAuthn(
        val principal: String,
        val module: OperatorModule,
        val verifiedAt: Instant,
        val validUntil: Instant,
    ) : ModuleAuthentication
}

internal enum class WorkforceRefusal {
    PROFILE, UNKNOWN_ROLE, MODULE_ROLE, APPROVAL_SIDE, ENTITLEMENT, KEY_REUSE, AUDIENCE, SCOPE, TTL,
    MFA_PASSWORD_ONLY, MFA_MISSING, MFA_FAILED, MFA_EXPIRED, MFA_STALE, MFA_BINDING,
    SESSION_EXPIRED, APPROVAL_MISSING, SAME_PERSON, SAME_KEY,
}

internal sealed interface ModuleSessionResult {
    data class Issued(val session: ModuleSession) : ModuleSessionResult
    data class Refused(val reason: WorkforceRefusal) : ModuleSessionResult
}

internal class ModuleSession internal constructor(
    val principal: String,
    val module: OperatorModule,
    val role: HumanRole,
    val keyThumbprint: String,
    val approvalSide: ApprovalSide?,
    val expiresAt: Instant,
    internal val issuer: WorkforcePolicy,
) {
    val audience: String get() = module.audience
    val scope: String get() = module.scope
}

internal class WorkforcePolicy(
    private val profile: WorkforceProfile,
    grants: Collection<WorkforceGrant>,
    private val clock: () -> Instant,
) {
    private val grants = grants.map { it.copy(approvalSides = it.approvalSides.toSet()) }

    fun issue(
        principal: String,
        module: OperatorModule,
        audience: String,
        scope: String,
        ttl: Duration,
        authentication: ModuleAuthentication?,
    ): ModuleSessionResult {
        fun refused(reason: WorkforceRefusal) = ModuleSessionResult.Refused(reason)

        if (profile != WorkforceProfile.SYNTHETIC_FULL_V1) return refused(WorkforceRefusal.PROFILE)
        if (audience != module.audience) return refused(WorkforceRefusal.AUDIENCE)
        if (scope != module.scope) return refused(WorkforceRefusal.SCOPE)
        if (ttl.isNegative || ttl.isZero || ttl > moduleSessionTtl) return refused(WorkforceRefusal.TTL)
        val grant = grants.singleOrNull { it.principal == principal && it.module == module && principal.isNotBlank() }
            ?: return refused(WorkforceRefusal.ENTITLEMENT)
        val role = profile.roles.singleOrNull { it.name == grant.role } ?: return refused(WorkforceRefusal.UNKNOWN_ROLE)
        if (role !in module.roles) return refused(WorkforceRefusal.MODULE_ROLE)
        if (grant.keyThumbprint.isBlank() || grants.count { it.keyThumbprint == grant.keyThumbprint } != 1) {
            return refused(WorkforceRefusal.KEY_REUSE)
        }
        val side = when (role) {
            HumanRole.REGISTRAR -> grant.approvalSides.singleOrNull() ?: return refused(WorkforceRefusal.APPROVAL_SIDE)
            HumanRole.MAKER -> ApprovalSide.MAKER
            HumanRole.CHECKER -> ApprovalSide.CHECKER
            else -> null
        }
        if (role != HumanRole.REGISTRAR && grant.approvalSides.isNotEmpty()) return refused(WorkforceRefusal.APPROVAL_SIDE)

        val now = clock()
        when (authentication) {
            null -> return refused(WorkforceRefusal.MFA_MISSING)
            ModuleAuthentication.PasswordOnly -> return refused(WorkforceRefusal.MFA_PASSWORD_ONLY)
            ModuleAuthentication.Failed -> return refused(WorkforceRefusal.MFA_FAILED)
            is ModuleAuthentication.VerifiedWebAuthn -> {
                if (authentication.principal != principal || authentication.module != module) {
                    return refused(WorkforceRefusal.MFA_BINDING)
                }
                if (authentication.verifiedAt.isAfter(now) || !authentication.validUntil.isAfter(authentication.verifiedAt)) {
                    return refused(WorkforceRefusal.MFA_FAILED)
                }
                if (!now.isBefore(authentication.validUntil)) return refused(WorkforceRefusal.MFA_EXPIRED)
                if (Duration.between(authentication.verifiedAt, now) >= mfaMaxAge) {
                    return refused(WorkforceRefusal.MFA_STALE)
                }
                val expiry = minOf(now.plus(ttl), authentication.validUntil, authentication.verifiedAt.plus(mfaMaxAge))
                return ModuleSessionResult.Issued(ModuleSession(principal, module, role, grant.keyThumbprint, side, expiry, this))
            }
        }
    }

    /** A scope grant supplies one side of a registrar command, with a distinct counterparty required. */
    fun authorizeRegistrarMutation(module: OperatorModule, maker: ModuleSession?, checker: ModuleSession?): WorkforceRefusal? {
        if (module !in setOf(OperatorModule.PROVIDER_REGISTRAR, OperatorModule.RP_REGISTRAR)) return WorkforceRefusal.SCOPE
        if (maker == null || checker == null) return WorkforceRefusal.APPROVAL_MISSING
        if (maker.issuer !== this || checker.issuer !== this) return WorkforceRefusal.ENTITLEMENT
        if (maker.module != module || checker.module != module) return WorkforceRefusal.AUDIENCE
        val now = clock()
        if (!now.isBefore(maker.expiresAt) || !now.isBefore(checker.expiresAt)) return WorkforceRefusal.SESSION_EXPIRED
        if (maker.principal == checker.principal) return WorkforceRefusal.SAME_PERSON
        if (maker.keyThumbprint == checker.keyThumbprint) return WorkforceRefusal.SAME_KEY
        if (maker.approvalSide != ApprovalSide.MAKER || checker.approvalSide != ApprovalSide.CHECKER) {
            return WorkforceRefusal.APPROVAL_SIDE
        }
        return null
    }
}
