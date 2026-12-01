/*
 * Adapted from the EUDI Keycloak client-attestation authenticator and mapper.
 * Copyright (c) 2023-2026 European Commission
 * Licensed under the Apache License, Version 2.0 (https://www.apache.org/licenses/LICENSE-2.0).
 */
package bg.openwallet.services.pidprovider.abca

import jakarta.ws.rs.core.Response
import org.keycloak.Config
import org.keycloak.authentication.AuthenticationFlowError
import org.keycloak.authentication.ClientAuthenticationFlowContext
import org.keycloak.authentication.ClientAuthenticator
import org.keycloak.authentication.ClientAuthenticatorFactory
import org.keycloak.authentication.authenticators.client.ClientAuthUtil
import org.keycloak.common.util.Time
import org.keycloak.models.AuthenticationExecutionModel.Requirement
import org.keycloak.models.ClientModel
import org.keycloak.models.ClientSessionContext
import org.keycloak.models.KeycloakSession
import org.keycloak.models.KeycloakSessionFactory
import org.keycloak.models.ProtocolMapperModel
import org.keycloak.models.UserSessionModel
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenResponseMapper
import org.keycloak.protocol.oidc.mappers.TokenIntrospectionTokenMapper
import org.keycloak.provider.ProviderConfigProperty
import org.keycloak.representations.AccessToken
import org.keycloak.representations.AccessTokenResponse
import org.keycloak.timer.ScheduledTask
import org.keycloak.timer.TimerProvider
import java.time.Instant

private const val AUTHENTICATOR = "bgow-attest-jwt-client-auth"
private const val NOTE = "bgow-abca-verified-client-status"
private const val CLIENT_STATUS = "client_status"

class AbcaAuthenticatorFactory : ClientAuthenticatorFactory {
    override fun getId() = AUTHENTICATOR
    override fun getDisplayType() = "BGOW attested client"
    override fun getReferenceCategory() = "client-attestation"
    override fun getHelpText() = "Verifies wallet attestation, status and a one-time challenge proof."
    override fun isConfigurable() = false
    override fun isUserSetupAllowed() = false
    override fun getRequirementChoices() = arrayOf(Requirement.REQUIRED)
    override fun getConfigProperties() = emptyList<ProviderConfigProperty>()
    override fun getConfigPropertiesPerClient() = emptyList<ProviderConfigProperty>()
    override fun getAdapterConfiguration(session: KeycloakSession, client: ClientModel) = emptyMap<String, Any>()
    override fun getProtocolAuthenticatorMethods(loginProtocol: String) =
        if (loginProtocol == "openid-connect") setOf("attest_jwt_client_auth") else emptySet()

    override fun init(config: Config.Scope) = Unit
    override fun postInit(factory: KeycloakSessionFactory) {
        factory.create().use { session ->
            session.getProvider(TimerProvider::class.java).scheduleTask(ScheduledTask { taskSession ->
                val runtime = taskSession.getProvider(AbcaRuntime::class.java) ?: return@ScheduledTask
                runtime.state.maintain(runtime.binding, currentTime(), runtime.plannedTeardown)
            }, 60_000, "bgow-abca-state-retention")
        }
    }
    override fun close() = Unit
    override fun create() = AbcaAuthenticator
    override fun create(session: KeycloakSession) = AbcaAuthenticator
}

object AbcaAuthenticator : ClientAuthenticator {
    override fun authenticateClient(context: ClientAuthenticationFlowContext) {
        val session = context.session
        session.removeAttribute(NOTE)
        try {
            val clientId = requireNotNull(context.httpRequest.decodedFormParameters["client_id"]?.singleOrNull())
            val client = requireNotNull(session.clients().getClientByClientId(context.realm, clientId))
            require(client.isEnabled && client.clientAuthenticatorType == AUTHENTICATOR)
            val runtime = session.boundAbca(clientId)
            val now = currentTime()
            val headers = context.httpRequest.httpHeaders
            val attestation = requireNotNull(headers.getRequestHeader("OAuth-Client-Attestation")?.singleOrNull())
            val proof = requireNotNull(headers.getRequestHeader("OAuth-Client-Attestation-PoP")?.singleOrNull())
            val result = verifyAbcaProof(attestation, proof, runtime.binding, runtime.audience, now,
                runtime::admitsIssuer, runtime::admitsStatus)
            if (result.challenge == null || !runtime.state.consume(runtime.binding, result.challenge, result.holderSpkiSha256, now)) {
                val nonce = runtime.state.challenge(runtime.binding, result.holderSpkiSha256, now, runtime.plannedTeardown)
                val response = ClientAuthUtil.errorResponse(400, "use_attestation_challenge", "A fresh attestation challenge is required")
                return context.failure(AuthenticationFlowError.INVALID_CLIENT_CREDENTIALS,
                    Response.fromResponse(response).header("OAuth-Client-Attestation-Challenge", nonce)
                        .header("Cache-Control", "no-store").build())
            }
            session.setAttribute(NOTE, result.status)
            context.client = client
            context.success()
        } catch (_: Exception) {
            session.removeAttribute(NOTE)
            val response = ClientAuthUtil.errorResponse(400, "invalid_client_attestation", "Client attestation was refused")
            context.failure(AuthenticationFlowError.INVALID_CLIENT_CREDENTIALS,
                Response.fromResponse(response).header("Cache-Control", "no-store").build())
        }
    }

    override fun close() = Unit
}

class AbcaStatusMapper : AbstractOIDCProtocolMapper(), OIDCAccessTokenResponseMapper, TokenIntrospectionTokenMapper {
    override fun getId() = "bgow-abca-client-status"
    override fun getDisplayType() = "BGOW attested client status"
    override fun getDisplayCategory() = "Token mapper"
    override fun getHelpText() = "Associates verified client status with the signed token through the broker MAC."
    override fun getConfigProperties() = emptyList<ProviderConfigProperty>()

    override fun transformAccessTokenResponse(
        response: AccessTokenResponse,
        mappingModel: ProtocolMapperModel,
        session: KeycloakSession,
        userSession: UserSessionModel,
        clientSessionCtx: ClientSessionContext,
    ): AccessTokenResponse {
        val runtime = session.boundAbca(clientSessionCtx.clientSession.client.clientId)
        val now = currentTime()
        val status = checkNotNull(session.getAttribute(NOTE, AbcaStatus::class.java))
        val token = checkNotNull(response.token)
        check(response.expiresIn > 0)
        val issued = checkNotNull(session.tokens().decode(token, AccessToken::class.java))
        check(issued.issuedFor == runtime.binding.clientId)
        val until = associationExpiry(Instant.ofEpochSecond(checkNotNull(issued.exp)), status, now)
        val reference = associationReferences(runtime.mac, runtime.binding, token, lookup = false).single()
        runtime.state.associate(runtime.binding, reference, status, until, runtime.plannedTeardown)
        return response
    }

    override fun transformIntrospectionToken(
        token: AccessToken,
        mappingModel: ProtocolMapperModel,
        session: KeycloakSession,
        userSession: UserSessionModel,
        clientSessionCtx: ClientSessionContext,
    ): AccessToken {
        val runtime = session.boundAbca(clientSessionCtx.clientSession.client.clientId)
        val compact = checkNotNull(session.context.httpRequest.decodedFormParameters["token"]?.singleOrNull())
        val now = currentTime()
        val refs = associationReferences(runtime.mac, runtime.binding, compact, lookup = true)
        val status = checkNotNull(runtime.state.lookup(runtime.binding, refs, now))
        check(runtime.admitsStatus(status, now))
        check(CLIENT_STATUS !in token.otherClaims)
        token.setOtherClaims(CLIENT_STATUS, status.claim())
        return token
    }
}

private fun KeycloakSession.boundAbca(clientId: String): AbcaRuntime {
    val runtime = checkNotNull(getProvider(AbcaRuntime::class.java)) { "ABCA_RUNTIME_UNAVAILABLE" }
    check(runtime.binding.realmId == context.realm.id && runtime.binding.clientId == clientId)
    check(currentTime().isBefore(runtime.plannedTeardown)) { "ABCA run is sealed" }
    return runtime
}

private fun currentTime(): Instant = Instant.ofEpochSecond(Time.currentTime().toLong())
