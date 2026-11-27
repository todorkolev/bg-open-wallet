package bg.openwallet.demostack.keycloak

import org.keycloak.models.ClientSessionContext
import org.keycloak.models.KeycloakSession
import org.keycloak.models.ProtocolMapperModel
import org.keycloak.models.UserSessionModel
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper
import org.keycloak.representations.IDToken
import java.util.Base64

/** Preserve the Operator Portal token profile on the demo's Keycloak 26.6 server. */
class PortalTokenProfile : AbstractOIDCProtocolMapper(), OIDCAccessTokenMapper {
    override fun getId() = "bgow-demo-portal-token-profile"
    override fun getDisplayType() = "BGOW demo portal token profile"
    override fun getDisplayCategory() = "Token mapper"
    override fun getHelpText() = "Adds the session subject and encodes the replay ID for demo operator access tokens."
    override fun getConfigProperties() = emptyList<org.keycloak.provider.ProviderConfigProperty>()

    override fun setClaim(
        token: IDToken,
        mappingModel: ProtocolMapperModel,
        userSession: UserSessionModel,
        session: KeycloakSession,
        clientSessionCtx: ClientSessionContext,
    ) {
        val subject = userSession.user.id
        check(token.subject == null || token.subject == subject)
        token.subject(subject)
        // Keycloak prefixes the raw token ID with context and a colon. Retain every byte before signing.
        val id = checkNotNull(token.id)
        val replayId = Base64.getUrlEncoder().withoutPadding().encodeToString(id.toByteArray(Charsets.UTF_8))
        check(replayId.length in 16..128)
        token.id(replayId)
    }
}
