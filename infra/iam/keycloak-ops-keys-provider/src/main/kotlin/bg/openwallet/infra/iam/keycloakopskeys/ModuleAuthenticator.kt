package bg.openwallet.infra.iam.keycloakopskeys

import org.keycloak.authentication.AuthenticationFlowContext
import org.keycloak.authentication.AuthenticationFlowError
import org.keycloak.authentication.Authenticator
import org.keycloak.authentication.AuthenticatorFactory
import org.keycloak.models.AuthenticationExecutionModel.Requirement
import org.keycloak.models.KeycloakSession
import org.keycloak.models.RealmModel
import org.keycloak.models.UserModel
import org.keycloak.sessions.CommonClientSessionModel.ExecutionStatus
import org.keycloak.common.util.Time

internal const val MFA_ACR = "urn:bg-open-wallet:synthetic:phishing-resistant"
internal const val MFA_VERIFIED_AT = "bgow-workforce-mfa-verified-at"
internal const val MFA_SCOPE = "bgow-workforce-mfa-module"
internal const val MFA_FRESH_SECONDS = 300L

internal data class ModuleAccess(val id: String, val permission: String, val roles: Set<String>) {
    val audience get() = "app-operator-$id"
    val scope get() = "operator:$id"
}

private val modules = listOf(
    ModuleAccess("incident", "incident.review", setOf("MAKER", "CHECKER")),
    ModuleAccess("approval", "privileged.approval", setOf("MAKER", "CHECKER", "KEY_CUSTODIAN")),
    ModuleAccess("audit", "audit.read", setOf("AUDITOR")),
    ModuleAccess("provider-registrar", "provider.lifecycle", setOf("REGISTRAR")),
    ModuleAccess("rp-registrar", "rp.lifecycle", setOf("REGISTRAR")),
).associateBy(ModuleAccess::audience)

internal fun moduleAccess(clientId: String): ModuleAccess? = modules[clientId]

internal fun workforceRoles(user: UserModel, access: ModuleAccess): List<String>? {
    val roles = user.roleMappingsStream.filter { it.name != "default-roles-$FULL_REALM" }.toList()
    val role = roles.singleOrNull()?.takeIf { !it.isComposite && !it.isClientRole }?.name ?: return null
    if (role !in access.roles || user.groupsCount != 0L) return null
    val registrarSides = user.getAttributeStream("bgow-registrar-side").toList()
    if (role == "REGISTRAR") {
        val side = registrarSides.singleOrNull()?.takeIf { it in setOf("MAKER", "CHECKER") } ?: return null
        return listOf(role, side)
    }
    return listOf(role).takeIf { registrarSides.isEmpty() }
}

class ModuleAuthenticatorFactory : AuthenticatorFactory {
    override fun getId() = "bgow-workforce-module-gate"
    override fun getDisplayType() = "BGOW workforce module gate"
    override fun getReferenceCategory() = "bgow-workforce"
    override fun getHelpText() = "Validates workforce module grants following required WebAuthn verification."
    override fun isConfigurable() = false
    override fun isUserSetupAllowed() = false
    override fun getRequirementChoices() = arrayOf(Requirement.REQUIRED)
    override fun getConfigProperties() = emptyList<org.keycloak.provider.ProviderConfigProperty>()
    override fun init(config: org.keycloak.Config.Scope) = Unit
    override fun postInit(factory: org.keycloak.models.KeycloakSessionFactory) = Unit
    override fun close() = Unit
    override fun create(session: KeycloakSession): Authenticator = ModuleAuthenticator
}

private object ModuleAuthenticator : Authenticator {
    override fun authenticate(context: AuthenticationFlowContext) {
        val realm = context.realm
        val auth = context.authenticationSession
        val access = moduleAccess(auth.client.clientId)
        if (realm.name != FULL_REALM || access == null || workforceRoles(context.user, access) == null) {
            return context.failure(AuthenticationFlowError.ACCESS_DENIED)
        }

        val executions = realm.getAuthenticationExecutionsStream(context.topLevelFlow.id).toList()
        fun completed(provider: String): Boolean = executions.singleOrNull {
            it.authenticator == provider && it.requirement == Requirement.REQUIRED
        }?.let { auth.executionStatus[it.id] == ExecutionStatus.SUCCESS } == true

        if (!completed("auth-username-password-form") || !completed("webauthn-authenticator")) {
            return context.failure(AuthenticationFlowError.INVALID_CREDENTIALS)
        }
        val age = Time.currentTime().toLong() - auth.parentSession.timestamp
        if (age !in 0L until realm.accessCodeLifespanLogin.toLong()) {
            return context.failure(AuthenticationFlowError.EXPIRED_CODE)
        }
        auth.setClientNote(MFA_VERIFIED_AT, Time.currentTime().toString())
        auth.setClientNote(MFA_SCOPE, access.scope)
        auth.setClientNote(org.keycloak.models.Constants.LEVEL_OF_AUTHENTICATION, "2")
        context.success()
    }

    override fun action(context: AuthenticationFlowContext) = authenticate(context)
    override fun requiresUser() = true
    override fun configuredFor(session: KeycloakSession, realm: RealmModel, user: UserModel) = true
    override fun setRequiredActions(session: KeycloakSession, realm: RealmModel, user: UserModel) = Unit
    override fun close() = Unit
}
