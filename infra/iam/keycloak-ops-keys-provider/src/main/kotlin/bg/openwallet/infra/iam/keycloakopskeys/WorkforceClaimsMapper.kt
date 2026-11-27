package bg.openwallet.infra.iam.keycloakopskeys

import org.keycloak.common.util.Time
import org.keycloak.models.ClientSessionContext
import org.keycloak.models.KeycloakSession
import org.keycloak.models.ProtocolMapperModel
import org.keycloak.models.UserSessionModel
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper
import org.keycloak.protocol.oidc.mappers.OIDCIDTokenMapper
import org.keycloak.representations.IDToken

/** Emits only claims derived from a completed workforce browser authentication. */
class WorkforceClaimsMapper : AbstractOIDCProtocolMapper(), OIDCAccessTokenMapper, OIDCIDTokenMapper {
    override fun getId() = "bgow-workforce-session-claims"
    override fun getDisplayType() = "BGOW verified workforce session"
    override fun getDisplayCategory() = "Token mapper"
    override fun getHelpText() = "Binds the verified workforce session to its module and scope."
    override fun getConfigProperties() = emptyList<org.keycloak.provider.ProviderConfigProperty>()

    override fun setClaim(
        token: IDToken,
        mappingModel: ProtocolMapperModel,
        userSession: UserSessionModel,
        session: KeycloakSession,
        clientSessionCtx: ClientSessionContext,
    ) {
        val client = clientSessionCtx.clientSession
        check(session.context.realm.name == FULL_REALM) { "WORKFORCE_PROFILE_REFUSED" }
        val access = checkNotNull(moduleAccess(client.client.clientId)) { "WORKFORCE_MODULE_REFUSED" }
        val roles = checkNotNull(workforceRoles(userSession.user, access)) { "WORKFORCE_ROLE_REFUSED" }
        val verifiedAt = checkNotNull(client.getNote(MFA_VERIFIED_AT)?.toLongOrNull()) { "MFA_MISSING" }
        val now = Time.currentTime().toLong()
        check(client.getNote(MFA_SCOPE) == access.scope && verifiedAt <= now) { "MFA_BINDING_REFUSED" }
        check(now - verifiedAt < MFA_FRESH_SECONDS) { "MFA_STALE" }
        token.audience(access.audience)
        token.auth_time = verifiedAt
        token.acr = MFA_ACR
        token.setOtherClaims("operator_roles", roles)
        token.setOtherClaims("operator_permission", access.permission)
        token.setOtherClaims("operator_mfa", mapOf(
            "audience" to access.audience,
            "scope" to access.scope,
            "result" to "VERIFIED",
            "verified_at" to verifiedAt,
            "expires_at" to verifiedAt + 900,
        ))
    }
}
