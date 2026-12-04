package bg.openwallet.pidprovider

import org.springframework.http.CacheControl
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.beans.factory.annotation.Value
import org.springframework.core.io.buffer.DataBufferLimitException
import org.springframework.core.io.buffer.DataBufferUtils
import org.springframework.http.server.reactive.ServerHttpRequestDecorator
import org.springframework.util.MultiValueMap
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.bind.annotation.RestControllerAdvice
import org.springframework.web.server.ResponseStatusException
import org.springframework.web.server.ServerWebExchange
import org.springframework.web.server.ServerWebInputException
import reactor.core.publisher.Mono
import reactor.core.scheduler.Schedulers
import reactor.netty.http.server.HttpServerRequest
import tools.jackson.core.StreamReadFeature
import tools.jackson.core.json.JsonFactory
import tools.jackson.databind.ObjectMapper
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.time.Instant
import tools.jackson.databind.node.ObjectNode
import tools.jackson.databind.node.StringNode

data class ActivationHttpRequest(val issuance_transaction_id: String, val idempotency_key: String, val proofs: List<String>)
data class ErrorHttpResponse(val error: String)

@RestController
class PidController @Autowired constructor(
    private val service: PidIssuanceService,
    @param:Qualifier("jwks") private val jwks: Map<String, Any>,
    @Value("\${bgow.pid.nonce.trusted-proxy-ip:\${BGOW_PID_TRUSTED_PROXY_IP:}}") nonceTrustedProxy: String = "",
    @Value("\${bgow.pid.nonce.trusted-proxy-cidrs:\${BGOW_PID_TRUSTED_PROXY_CIDRS:}}") nonceTrustedProxyCidrs: String = "",
    @Value("\${bgow.pid.metadata.advertise-batch:\${BGOW_PID_ADVERTISE_BATCH_METADATA:false}}") advertiseBatchMetadata: String = "false",
    @param:Value("\${BGOW_PID_TERMINALIZATION_BEARER_TOKEN:}") private val terminalizationBearer: String = "",
) {
    private val nonceTrustedProxies = TrustedProxyNetworks.parse(nonceTrustedProxyCidrs, nonceTrustedProxy)

    /**
     * B-M1: advertise the separate batch endpoint and its maximum size in the credential issuer
     * metadata. Off by default because the canonical CORE profile pins `batch_credential_issuance`
     * as ABSENT and byte-pins the metadata response; only an explicitly configured deployment opts in.
     */
    private val advertiseBatch: Boolean = when (advertiseBatchMetadata.trim()) {
        "true" -> true
        "false", "" -> false
        else -> throw IllegalArgumentException("BGOW_PID_ADVERTISE_BATCH_METADATA must be true or false")
    }

    companion object {
        private const val ISSUANCE_TRANSACTION_HEADER = "BGOW-Issuance-Transaction-Id"
        private const val CONSENT_COOKIE = "BGOW_PID_CONSENT"
        private const val SAML_COOKIE = "__Host-bgow-eauth"
        private const val MAX_CREDENTIAL_REQUEST_BYTES = 65_536
        private const val MAX_BATCH_CREDENTIAL_REQUEST_BYTES = 131_072
        private val STRICT_JSON = ObjectMapper(JsonFactory.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build())
        private val REQUIRED_PAR_FIELDS = setOf("client_id", "code_challenge", "code_challenge_method",
            "redirect_uri", "response_type", "scope", "state")
        private val SUPPORTED_PAR_FIELDS = REQUIRED_PAR_FIELDS +
            setOf("dpop_jkt", "proof_of_age_replenishment_dpop_jkt", "proof_of_age_replenishment_dpop_proof")
        private val UNSUPPORTED_PAR_FIELDS = setOf("request", "request_uri", "authorization_details", "resource",
            "response_mode", "nonce", "prompt", "client_secret", "client_assertion", "client_assertion_type")
        private const val HARNESS_CONSENT_FIELD = "proof_of_age_replenishment_consent"
        private val CANONICAL_TOKEN_FIELDS = listOf("client_id", "code", "code_verifier", "grant_type",
            "proof_of_age_replenishment_dpop_proof", "redirect_uri")
        private val EXTENDED_TOKEN_FIELDS = CANONICAL_TOKEN_FIELDS - "proof_of_age_replenishment_dpop_proof"
    }

    @PostMapping("/internal/v1/poa/epoch-terminalization", consumes = [MediaType.APPLICATION_JSON_VALUE])
    fun terminalizeEpoch(exchange: ServerWebExchange): Mono<ResponseEntity<Map<String, Any>>> {
        val authorization = exactHeader(exchange, HttpHeaders.AUTHORIZATION)
        if (terminalizationBearer.isEmpty() || authorization == null || !java.security.MessageDigest.isEqual(
                "Bearer $terminalizationBearer".toByteArray(Charsets.US_ASCII), authorization.toByteArray(Charsets.UTF_8),
            )) return Mono.error(ProtocolFailure(FailureReason.WRONG_ATH))
        return exactBodyBytes(exchange, 2048).flatMap { body -> blocking {
            if (exchange.request.uri.rawQuery != null || exchange.request.headers[HttpHeaders.CONTENT_ENCODING] != null) {
                throw ProtocolFailure(FailureReason.WRONG_HEADER)
            }
            val command = try {
                STRICT_JSON.readTree(body) as? ObjectNode
            } catch (_: tools.jackson.core.JacksonException) {
                null
            } ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
            if (!Jcs.encode(command).contentEquals(body)) throw ProtocolFailure(FailureReason.WRONG_BODY)
            noStore(service.terminalizeEpoch(command))
        } }
    }

    @GetMapping("/health")
    fun health(): ResponseEntity<Map<String, String>> = noStore(mapOf("status" to "UP"))

    @GetMapping("/.well-known/oauth-authorization-server")
    fun authorizationMetadata(): ResponseEntity<ByteArray> {
        val run = service.runId()
        return publicJcs(linkedMapOf(
            "authorization_endpoint" to service.oauthEndpoint(run, "authorize"),
            "authorization_response_iss_parameter_supported" to true,
            "client_attestation_pop_signing_alg_values_supported" to listOf("ES256"),
            "client_attestation_signing_alg_values_supported" to listOf("ES256"),
            "code_challenge_methods_supported" to listOf("S256"),
            "dpop_signing_alg_values_supported" to listOf("ES256"),
            "grant_types_supported" to listOf("authorization_code", "refresh_token"),
            "issuer" to service.publicOrigin,
            "jwks_uri" to service.oauthEndpoint(run, "jwks.json"),
            "pushed_authorization_request_endpoint" to service.oauthEndpoint(run, "par"),
            "require_pushed_authorization_requests" to true,
            "response_types_supported" to listOf("code"),
            "token_endpoint" to service.oauthEndpoint(run, "token"),
            "token_endpoint_auth_methods_supported" to listOf("attest_jwt_client_auth"),
        ))
    }

    @GetMapping("/.well-known/openid-credential-issuer")
    fun issuerMetadata(): ResponseEntity<ByteArray> {
        val run = service.runId()
        val commonProof = mapOf("proof_signing_alg_values_supported" to listOf("ES256"), "key_attestations_required" to mapOf(
            "key_storage" to service.acceptedKeyAssurances(), "preferred_key_storage_status_period" to CanonicalPidProfile.preferredStatusPeriod,
            "user_authentication" to service.acceptedKeyAssurances()))
        fun row(format: String, scope: String, typeName: String, typeValue: String, signing: Any): Map<String, Any> = linkedMapOf(
            "cryptographic_binding_methods_supported" to listOf("jwk"),
            "credential_signing_alg_values_supported" to listOf(signing), "format" to format,
            "proof_types_supported" to CanonicalPidProfile.proofTypes.associateWith { commonProof },
            typeName to typeValue, "scope" to scope,
        )
        val metadata = linkedMapOf<String, Any>(
            "authorization_servers" to listOf(service.publicOrigin),
            "credential_configurations_supported" to linkedMapOf(
                CanonicalPidProfile.mdoc.configurationId to row(CanonicalPidProfile.mdoc.format, CanonicalPidProfile.mdoc.scope,
                    "doctype", CanonicalPidProfile.mdoc.typeIdentifier, -7),
                CanonicalPidProfile.sdJwt.configurationId to row(CanonicalPidProfile.sdJwt.format, CanonicalPidProfile.sdJwt.scope,
                    "vct", CanonicalPidProfile.sdJwt.typeIdentifier, "ES256"),
            ),
            "credential_endpoint" to service.credentialEndpoint(run),
            "credential_issuer" to service.publicOrigin,
            "nonce_endpoint" to service.nonceEndpoint(run),
            "preferred_client_status_period" to CanonicalPidProfile.preferredStatusPeriod,
        )
        service.signedNonceEndpoint(run)?.let { endpoint ->
            metadata["mobile_nonce_endpoint"] = endpoint
            metadata["signed_nonce_endpoint"] = endpoint
        }
        if (advertiseBatch) {
            metadata["batch_credential_endpoint"] = service.batchCredentialEndpoint(run)
            metadata["batch_credential_issuance"] = linkedMapOf("batch_size" to service.batchMaxSize())
        }
        return publicJcs(metadata)
    }

    @GetMapping("/oauth/{runId}/jwks.json")
    fun jwks(@PathVariable runId: String): ResponseEntity<Map<String, Any>> =
        if (runId == service.runId()) publicJson(jwks) else throw ProtocolFailure(FailureReason.WRONG_RUN)

    @PostMapping("/oauth/{runId}/par", consumes = [MediaType.APPLICATION_FORM_URLENCODED_VALUE])
    fun par(
        @PathVariable runId: String,
        exchange: ServerWebExchange,
    ): Mono<ResponseEntity<Map<String, Any>>> = exchange.formData.flatMap { form -> blocking {
            val wia = exactHeader(exchange, "OAuth-Client-Attestation") ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
            val wiaPop = exactHeader(exchange, "OAuth-Client-Attestation-PoP") ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
            val values = parForm(form)
            val proof = exchange.request.headers["DPoP"]?.let {
                it.singleOrNull()?.takeIf(String::isNotEmpty) ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
            }
            val result = service.par(ParCommand(runId, service.newTransactionId(), requestEndpoint(exchange), wia, wiaPop,
                values["dpop_jkt"].orEmpty(), values["proof_of_age_replenishment_dpop_jkt"].orEmpty(),
                values["proof_of_age_replenishment_dpop_proof"].orEmpty(), values.getValue("scope").split(' '),
                values.getValue("client_id"), values.getValue("code_challenge"), values.getValue("code_challenge_method"),
                values.getValue("redirect_uri"), values.getValue("response_type"), values.getValue("state"), proof))
            ResponseEntity.status(HttpStatus.CREATED).cacheControl(CacheControl.noStore()).header(HttpHeaders.PRAGMA, "no-cache")
                .body(mapOf("request_uri" to result.requestUri, "expires_in" to OAUTH_ARTIFACT_TTL_SECONDS))
        }
    }

    @GetMapping("/oauth/{runId}/authorize")
    fun authorize(@PathVariable runId: String, @RequestParam query: MultiValueMap<String, String>): Mono<ResponseEntity<ByteArray>> = blocking {
        fun parameter(name: String): String = query[name]?.singleOrNull()?.takeIf(String::isNotEmpty)
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val requestUri = parameter("request_uri")
        val clientId = parameter("client_id")
        val consent = if (query.containsKey(HARNESS_CONSENT_FIELD)) parameter(HARNESS_CONSENT_FIELD) else null
        if (service.eAuthBrowser != null) {
            val start = service.beginEAuth(runId, requestUri, clientId, consent)
            ResponseEntity.ok().contentType(MediaType.TEXT_HTML).cacheControl(CacheControl.noStore())
                .header(HttpHeaders.SET_COOKIE, samlCookie(start.browserSecret, OAUTH_ARTIFACT_TTL_SECONDS))
                .header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; form-action ${start.destination}")
                .header("Referrer-Policy", "no-referrer")
                .body(start.html())
        } else if (consent != null) {
            redirectAuthorization(service.authorize(runId, requestUri, clientId, consent))
        } else {
            browserAuthorization(service.authorizeCanonicalBrowser(runId, requestUri, clientId))
        }
    }

    @PostMapping("/eauth/acs", consumes = [MediaType.APPLICATION_FORM_URLENCODED_VALUE])
    fun eAuthAcs(exchange: ServerWebExchange): Mono<ResponseEntity<ByteArray>> =
        exactBodyBytes(exchange, 196_608).flatMap { body -> blocking {
            if (exchange.request.uri.rawQuery != null || exchange.request.headers[HttpHeaders.CONTENT_ENCODING] != null) {
                throw ProtocolFailure(FailureReason.WRONG_HEADER)
            }
            val form = exactEncodedForm(body, listOf("SAMLResponse", "RelayState"), ordered = false)
            val cookie = exchange.request.cookies[SAML_COOKIE]?.singleOrNull()?.value
                ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
            val response = try {
                java.util.Base64.getDecoder().decode(form.getValue("SAMLResponse"))
            } catch (_: IllegalArgumentException) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            requireUtf8(response) { throw ProtocolFailure(it) }
            val decision = service.finishEAuth(form.getValue("RelayState"), cookie, response.toString(Charsets.UTF_8))
            browserAuthorization(decision, clearSamlCookie = true)
        } }

    @PostMapping("/oauth/{runId}/consent", consumes = [MediaType.APPLICATION_FORM_URLENCODED_VALUE])
    fun consent(@PathVariable runId: String, exchange: ServerWebExchange): Mono<ResponseEntity<ByteArray>> =
        exactBodyBytes(exchange, 256).flatMap { body -> blocking {
            if (exchange.request.uri.rawQuery != null || exchange.request.headers[HttpHeaders.CONTENT_ENCODING] != null) {
                throw ProtocolFailure(FailureReason.WRONG_HEADER)
            }
            val form = exactEncodedForm(body, listOf("challenge", "decision"))
            val cookie = exchange.request.cookies[CONSENT_COOKIE]?.singleOrNull()?.value
                ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
            if (form.getValue("decision") != "grant") throw ProtocolFailure(FailureReason.WRONG_BODY)
            val transaction = service.finishBrowserConsent(runId, form.getValue("challenge"), cookie)
            redirectAuthorization(transaction, clearConsentCookie = true)
        } }

    private fun browserAuthorization(
        decision: PidIssuanceService.BrowserAuthorization, clearSamlCookie: Boolean = false,
    ): ResponseEntity<ByteArray> = when (decision) {
        is PidIssuanceService.BrowserAuthorization.Redirect -> redirectAuthorization(decision.transaction, clearSamlCookie)
        is PidIssuanceService.BrowserAuthorization.Consent -> {
            val response = ResponseEntity.ok().contentType(MediaType.TEXT_HTML).cacheControl(CacheControl.noStore())
                .header(HttpHeaders.SET_COOKIE, consentCookie(decision.runId, decision.browserSecret, OAUTH_ARTIFACT_TTL_SECONDS))
                .header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
                .header("Referrer-Policy", "no-referrer")
            if (clearSamlCookie) response.header(HttpHeaders.SET_COOKIE, samlCookie("", 0))
            response.body("""
                <!doctype html><html lang="en"><meta charset="utf-8"><title>Proof of Age consent</title>
                <h1>Allow Proof of Age replenishment?</h1>
                <p>Your wallet can request fresh Proof of Age credentials after your PID is activated.</p>
                <form method="post" action="/oauth/${decision.runId}/consent">
                <input type="hidden" name="challenge" value="${decision.challenge}">
                <button type="submit" name="decision" value="grant">Allow replenishment</button>
                </form></html>
            """.trimIndent().toByteArray(Charsets.UTF_8))
        }
    }

    private fun consentCookie(runId: String, value: String, ttlSeconds: Long): String =
        "$CONSENT_COOKIE=$value; Path=/oauth/$runId/consent; Max-Age=$ttlSeconds; HttpOnly; Secure; SameSite=Strict"

    private fun samlCookie(value: String, ttlSeconds: Long): String =
        "$SAML_COOKIE=$value; Path=/; Max-Age=$ttlSeconds; HttpOnly; Secure; SameSite=None"

    private fun redirectAuthorization(
        transaction: Transaction, clearSamlCookie: Boolean = false, clearConsentCookie: Boolean = false,
    ): ResponseEntity<ByteArray> {
        val separator = if (transaction.redirectUri.contains('?')) '&' else '?'
        val encodedIssuer = java.net.URLEncoder.encode(service.publicOrigin, Charsets.UTF_8)
        val location = transaction.redirectUri + separator + "code=${transaction.authorizationCode}&iss=$encodedIssuer&state=${transaction.stateValue}"
        val response = ResponseEntity.status(HttpStatus.FOUND).location(URI.create(location)).cacheControl(CacheControl.noStore())
        if (clearSamlCookie) response.header(HttpHeaders.SET_COOKIE, samlCookie("", 0))
        if (clearConsentCookie) response.header(HttpHeaders.SET_COOKIE, consentCookie(transaction.runId, "", 0))
        return response.build()
    }

    @RequestMapping("/oauth/{runId}/token")
    fun token(
        @PathVariable runId: String,
        exchange: ServerWebExchange,
    ): Mono<ResponseEntity<Any>> {
        val headerCandidate = isPoaTransportCandidate(exchange)
        return readBoundedTokenBody(exchange, CanonicalPidProfile.poaRefreshRequestBytes).flatMap { tokenBody ->
            val body = tokenBody.bytes
            if (headerCandidate || isPoaRefreshBody(body, tokenBody.oversized)) {
                val bodyCompleted = System.nanoTime()
                if (tokenBody.oversized) {
                    return@flatMap paddedProtocolFailure(
                        exchange, ProtocolFailure(FailureReason.WRONG_BODY), grant = false, bodyCompleted,
                    ).map { it.asAnyResponse() }
                }
                blockingPadded {
                    requireCoverHeaders(exchange, MediaType.APPLICATION_FORM_URLENCODED_VALUE,
                        CanonicalPidProfile.poaRefreshRequestBytes, CanonicalPidProfile.poaRefreshRequestHeaderNames)
                    val wia = exactHeader(exchange, "OAuth-Client-Attestation")
                        ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
                    val wiaPop = exactHeader(exchange, "OAuth-Client-Attestation-PoP")
                        ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
                    val dpop = exactHeader(exchange, "DPoP") ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
                    val inner = BgowPad.decode(ExactBytes(body.copyOf()), CanonicalPidProfile.poaRefreshRequestBytes)
                    val values = exactEncodedForm(inner, listOf("client_id", "grant_type", "refresh_token", "scope"))
                    if (values.getValue("grant_type") != "refresh_token") throw ProtocolFailure(FailureReason.WRONG_BODY)
                    val result = service.refreshPoa(PoaRefreshCommand(runId, requestEndpoint(exchange),
                        values.getValue("client_id"), values.getValue("refresh_token"), values.getValue("scope"),
                        wia, wiaPop, dpop))
                    ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON)
                        .header(HttpHeaders.CONTENT_ENCODING, "bgow-pad-v1")
                        .contentLength(CanonicalPidProfile.poaRefreshResponseBytes.toLong())
                        .cacheControl(CacheControl.noStore()).header(HttpHeaders.PRAGMA, "no-cache")
                        .body(result.paddedBody.bytes()) to result.releaseDeadline
                }.flatMap { (response, deadline) -> releasePadded(exchange, response, bodyCompleted, deadline) }
                    .onErrorResume(Exception::class.java) {
                        paddedProtocolFailure(exchange, it.asPaddedProtocolFailure(), grant = false, bodyCompleted)
                    }.map { it.asAnyResponse() }
            } else if (tokenBody.oversized) {
                Mono.error(ProtocolFailure(FailureReason.WRONG_BODY))
            } else {
                blocking {
                    if (exchange.request.method.name() != "POST" || exchange.request.uri.rawQuery != null ||
                        exactHeader(exchange, HttpHeaders.CONTENT_TYPE) != MediaType.APPLICATION_FORM_URLENCODED_VALUE ||
                        exchange.request.headers[HttpHeaders.CONTENT_ENCODING] != null) {
                        throw ProtocolFailure(FailureReason.WRONG_HEADER)
                    }
                    val wia = exactHeader(exchange, "OAuth-Client-Attestation")
                        ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
                    val wiaPop = exactHeader(exchange, "OAuth-Client-Attestation-PoP")
                        ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
                    val dpop = exactHeader(exchange, "DPoP") ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
                    val extendedForm = body.count { it == '&'.code.toByte() } == EXTENDED_TOKEN_FIELDS.size - 1
                    val values = exactEncodedForm(body, if (extendedForm) EXTENDED_TOKEN_FIELDS else CANONICAL_TOKEN_FIELDS,
                        ordered = !extendedForm)
                    val token = service.token(TokenCommand(runId, values.getValue("code"), requestEndpoint(exchange),
                        wia, wiaPop, dpop, values.getValue("code_verifier"), values.getValue("client_id"),
                        values.getValue("redirect_uri"), values.getValue("grant_type"),
                        values["proof_of_age_replenishment_dpop_proof"].orEmpty()))
                    val scope = token.scope
                    if (scope == null) {
                        ResponseEntity.ok().cacheControl(CacheControl.noStore())
                            .header(HttpHeaders.PRAGMA, "no-cache")
                            .header(ISSUANCE_TRANSACTION_HEADER, token.issuanceId!!)
                            .body<Any>(linkedMapOf("access_token" to token.accessToken, "expires_in" to 900,
                            "refresh_token" to token.refreshToken, "token_type" to "DPoP"))
                    } else {
                        // B-C2: an extended grant has no refresh token; the scope tells the wallet which
                        // attestation endpoint redeems it.
                        noStore<Any>(linkedMapOf("access_token" to token.accessToken, "expires_in" to token.expiresInSeconds,
                            "scope" to scope, "token_type" to "DPoP"))
                    }
                }
            }
        }.onErrorResume(ProtocolFailure::class.java) {
            if (headerCandidate) paddedProtocolFailure(exchange, it, grant = false, System.nanoTime()).map { response -> response.asAnyResponse() }
            else Mono.error(it)
        }
    }

    @RequestMapping("/proof-of-age/v1/{runId}/derivation-grants")
    fun poaGrant(
        @PathVariable runId: String,
        exchange: ServerWebExchange,
    ): Mono<ResponseEntity<ByteArray>> {
        return exactBodyBytes(exchange, CanonicalPidProfile.poaGrantRequestBytes).flatMap { body ->
            val bodyCompleted = System.nanoTime()
            blockingPadded {
                requireCoverHeaders(exchange, "application/vnd.bg-open-wallet.proof-of-age-derivation-grant-request.v1+json",
                    CanonicalPidProfile.poaGrantRequestBytes, CanonicalPidProfile.poaGrantRequestHeaderNames)
                val authorization = exactHeader(exchange, HttpHeaders.AUTHORIZATION)
                    ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
                val dpop = exactHeader(exchange, "DPoP") ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
                if (!authorization.startsWith("DPoP ") || authorization.length <= 5) {
                    throw ProtocolFailure(FailureReason.WRONG_HEADER)
                }
                val result = service.grantPoa(PoaGrantCommand(runId, requestEndpoint(exchange),
                    authorization.removePrefix("DPoP "), dpop, ExactBytes(body.copyOf())))
                ResponseEntity.ok().contentType(MediaType.parseMediaType(
                    "application/vnd.bg-open-wallet.proof-of-age-derivation-grant.v1+json"))
                    .header(HttpHeaders.CONTENT_ENCODING, "bgow-pad-v1")
                    .contentLength(CanonicalPidProfile.poaGrantResponseBytes.toLong())
                    .cacheControl(CacheControl.noStore()).body(result.paddedBody.bytes()) to result.releaseDeadline
            }.flatMap { (response, deadline) -> releasePadded(exchange, response, bodyCompleted, deadline) }
                .onErrorResume(Exception::class.java) {
                    paddedProtocolFailure(exchange, it.asPaddedProtocolFailure(), grant = true, bodyCompleted)
                }
        }.onErrorResume(ProtocolFailure::class.java) { paddedProtocolFailure(exchange, it, grant = true, System.nanoTime()) }
    }

    @PostMapping("/openid4vci/{runId}/nonce")
    fun nonce(
        @PathVariable runId: String, exchange: ServerWebExchange,
    ): Mono<ResponseEntity<Map<String, String>>> = nonceResponse(runId, exchange, service::nonce)

    @PostMapping("/openid4vci/{runId}/signed-nonce")
    fun signedNonce(
        @PathVariable runId: String, exchange: ServerWebExchange,
    ): Mono<ResponseEntity<Map<String, String>>> = nonceResponse(runId, exchange, service::signedNonce)

    private fun nonceResponse(
        runId: String, exchange: ServerWebExchange, issue: (String, String?) -> NonceResult,
    ): Mono<ResponseEntity<Map<String, String>>> = exactBodyBytes(exchange, 0).flatMap { body ->
        blocking {
            if (body.isNotEmpty()) throw ProtocolFailure(FailureReason.WRONG_BODY)
            noStore(mapOf("c_nonce" to issue(runId, nonceSourceIp(exchange)).nonce))
        }
    }

    private fun nonceSourceIp(exchange: ServerWebExchange): String {
        val request = ServerHttpRequestDecorator.getNativeRequest<Any>(exchange.request) as? HttpServerRequest
            ?: return "unknown"
        // Spring can rewrite the request's remote address and strip the forwarding headers.
        var peer: InetAddress? = null
        request.withConnection { peer = (it.channel().remoteAddress() as? InetSocketAddress)?.address }
        if (!nonceTrustedProxies.trusts(peer)) {
            return normalizedNonceSource(peer?.hostAddress?.substringBefore('%')) ?: "unknown"
        }
        // The trusted proxy must replace this header with a single client address.
        val forwarded = request.requestHeaders().getAll("X-Forwarded-For").singleOrNull()
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        return try {
            normalizedNonceSource(InetAddress.ofLiteral(forwarded).hostAddress.substringBefore('%')) ?: "unknown"
        } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
    }

    @RequestMapping("/openid4vci/{runId}/credential")
    fun credential(
        @PathVariable runId: String,
        exchange: ServerWebExchange,
    ): Mono<ResponseEntity<Map<String, Any>>> {
        val endpoint = requestEndpoint(exchange)
        val method = exchange.request.method.name()
        val authorization = exactHeader(exchange, HttpHeaders.AUTHORIZATION)
            ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
        val dpop = exactHeader(exchange, "DPoP") ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
        if (!authorization.startsWith("DPoP ") || authorization.length <= 5) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        val accessToken = authorization.substring(5)
        fun reject(reason: FailureReason): Nothing = rejectCredential(runId, endpoint, method, accessToken, dpop, reason)
        val transferEncodingValues = exchange.request.headers[HttpHeaders.TRANSFER_ENCODING]
        val transferEncoding = transferEncodingValues?.singleOrNull()
        val contentTypeHeader = exactHeader(exchange, HttpHeaders.CONTENT_TYPE)
        val acceptHeader = exactHeader(exchange, HttpHeaders.ACCEPT)
        val hasContentEncoding = exchange.request.headers[HttpHeaders.CONTENT_ENCODING] != null
        val hasCookie = exchange.request.headers[HttpHeaders.COOKIE] != null
        val contentLengthValues = exchange.request.headers[HttpHeaders.CONTENT_LENGTH]
        val declaredLength = contentLengthValues?.singleOrNull()?.toLongOrNull()

        return Mono.fromRunnable<Unit> {
            if (endpoint != service.credentialEndpoint(runId)) {
                reject(FailureReason.WRONG_ENDPOINT)
            }
            if (method != "POST") reject(FailureReason.WRONG_HEADER)
            if (contentTypeHeader != MediaType.APPLICATION_JSON_VALUE ||
                acceptHeader != MediaType.APPLICATION_JSON_VALUE ||
                hasContentEncoding ||
                (transferEncodingValues != null && (transferEncoding == null || !transferEncoding.equals("chunked", ignoreCase = true))) ||
                hasCookie) {
                reject(FailureReason.WRONG_HEADER)
            }
            if (contentLengthValues != null && (declaredLength == null || declaredLength < 0L)) reject(FailureReason.WRONG_HEADER)
            if (declaredLength != null && declaredLength > MAX_CREDENTIAL_REQUEST_BYTES) reject(FailureReason.WRONG_BODY)
        }.subscribeOn(Schedulers.boundedElastic()).then(credentialRequestBytes(exchange))
            .onErrorResume { failure -> Mono.fromCallable<ByteArray> {
                if (failure is ProtocolFailure) throw failure
                try {
                    reject(FailureReason.WRONG_BODY)
                } catch (protocol: ProtocolFailure) {
                    if (failure is DataBufferLimitException || protocol.reason != FailureReason.WRONG_BODY) throw protocol
                    throw failure
                }
            }.subscribeOn(Schedulers.boundedElastic()) }
            .flatMap { requestBytes -> blocking {
                requireUtf8(requestBytes, ::reject)
                val request = try {
                    STRICT_JSON.readTree(requestBytes.copyOf()) as? ObjectNode
                        ?: reject(FailureReason.WRONG_BODY)
                } catch (_: tools.jackson.core.JacksonException) {
                    reject(FailureReason.WRONG_BODY)
                }
                val configurationNode = request["credential_configuration_id"]
                    ?: reject(FailureReason.WRONG_BODY)
                if (configurationNode.isArray) reject(FailureReason.MIXED_BATCH)
                if (configurationNode !is StringNode) reject(FailureReason.WRONG_BODY)
                val proofObject = request["proofs"] as? ObjectNode
                    ?: reject(FailureReason.WRONG_BODY)
                val proofs = proofObject["jwt"] ?: reject(FailureReason.WRONG_BODY)
                if (!proofs.isArray || proofs.size() != 1 || proofs[0] !is StringNode) {
                    reject(FailureReason.MIXED_BATCH)
                }
                val issuanceId = service.issuanceIdForToken(accessToken)
                val issued = service.credential(CredentialCommand(runId, issuanceId, endpoint,
                    accessToken, dpop, listOf(configurationNode.asString()), proofs[0].asString()))
                val credential = when (issued.configuration) {
                    PidConfiguration.MDOC -> B64.encodeToString(issued.encoded.bytes())
                    PidConfiguration.SD_JWT -> issued.encoded.bytes().toString(Charsets.US_ASCII)
                }
                ResponseEntity.ok().cacheControl(CacheControl.noStore()).header(ISSUANCE_TRANSACTION_HEADER, issuanceId)
                    .body(mapOf("credentials" to listOf(mapOf("credential" to credential))))
            } }
    }

    @RequestMapping("/openid4vci/{runId}/pid-batch-credential")
    fun batchCredential(
        @PathVariable runId: String,
        exchange: ServerWebExchange,
    ): Mono<ResponseEntity<Map<String, Any>>> {
        val endpoint = requestEndpoint(exchange)
        val method = exchange.request.method.name()
        val rawQuery = exchange.request.uri.rawQuery
        val authorization = exactHeader(exchange, HttpHeaders.AUTHORIZATION)
        val dpop = exactHeader(exchange, "DPoP")
        val clientAttestation = exactHeader(exchange, "OAuth-Client-Attestation")
        val contentTypeHeader = exactHeader(exchange, HttpHeaders.CONTENT_TYPE)
        val acceptValues = exchange.request.headers[HttpHeaders.ACCEPT]
        val acceptHeader = acceptValues?.singleOrNull()
        val hasContentEncoding = exchange.request.headers[HttpHeaders.CONTENT_ENCODING] != null
        val hasCookie = exchange.request.headers[HttpHeaders.COOKIE] != null
        val transferEncodingValues = exchange.request.headers[HttpHeaders.TRANSFER_ENCODING]
        val transferEncoding = transferEncodingValues?.singleOrNull()
        val contentLengthValues = exchange.request.headers[HttpHeaders.CONTENT_LENGTH]
        val declaredLength = contentLengthValues?.singleOrNull()?.toLongOrNull()

        return Mono.fromCallable {
            if (method != "POST" || rawQuery != null) throw ProtocolFailure(FailureReason.WRONG_HEADER)
            if (authorization == null || !authorization.startsWith("DPoP ") || authorization.length <= 5) {
                throw ProtocolFailure(FailureReason.WRONG_ATH)
            }
            if (dpop.isNullOrBlank()) {
                throw ProtocolFailure(FailureReason.WRONG_JKT)
            }
            if (clientAttestation.isNullOrBlank()) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
            if (contentTypeHeader != MediaType.APPLICATION_JSON_VALUE ||
                (acceptValues != null && acceptHeader != MediaType.APPLICATION_JSON_VALUE && acceptHeader != MediaType.ALL_VALUE) ||
                hasContentEncoding ||
                hasCookie ||
                (transferEncodingValues != null && (transferEncoding == null || !transferEncoding.equals("chunked", ignoreCase = true)))
            ) {
                throw ProtocolFailure(FailureReason.WRONG_HEADER)
            }
            if (contentLengthValues != null && (declaredLength == null || declaredLength < 0L)) {
                throw ProtocolFailure(FailureReason.WRONG_HEADER)
            }
            if (declaredLength != null && declaredLength > MAX_BATCH_CREDENTIAL_REQUEST_BYTES) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            authorization.substring(5)
        }.subscribeOn(Schedulers.boundedElastic()).flatMap { accessToken ->
            exactBodyBytes(exchange, MAX_BATCH_CREDENTIAL_REQUEST_BYTES).flatMap { requestBytes ->
                blocking {
                    requireUtf8(requestBytes) { throw ProtocolFailure(it) }
                    val request = try {
                        STRICT_JSON.readTree(requestBytes.copyOf()) as? ObjectNode
                            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
                    } catch (_: tools.jackson.core.JacksonException) {
                        throw ProtocolFailure(FailureReason.WRONG_BODY)
                    }
                    val configurationId = (request["credential_configuration_id"] as? StringNode)?.asString()
                        ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
                    val configuration = when (configurationId) {
                        "bgow_pid_mdoc", CanonicalPidProfile.mdoc.configurationId -> PidConfiguration.MDOC
                        "bgow_pid_sd_jwt", CanonicalPidProfile.sdJwt.configurationId -> PidConfiguration.SD_JWT
                        else -> throw ProtocolFailure(FailureReason.WRONG_BODY)
                    }
                    val proofs = parseBatchCredentialProofs(request)
                    val issued = service.issueBatchCredential(
                        BatchCredentialCommand(
                            runId = runId,
                            endpoint = endpoint,
                            accessToken = accessToken,
                            dpop = dpop!!,
                            clientAttestation = clientAttestation!!,
                            configuration = configuration,
                            proofs = proofs,
                        ),
                    )
                    val formatWire = when (configuration) {
                        PidConfiguration.MDOC -> CanonicalPidProfile.mdoc.format
                        PidConfiguration.SD_JWT -> CanonicalPidProfile.sdJwt.format
                    }
                    val credentials = issued.credentials.map { instance ->
                        val encoded = when (instance.format) {
                            PidConfiguration.MDOC -> B64.encodeToString(instance.encodedCredential.bytes())
                            PidConfiguration.SD_JWT -> instance.encodedCredential.bytes().toString(Charsets.US_ASCII)
                        }
                        linkedMapOf<String, Any>(
                            "instance_id" to instance.instanceId,
                            "max_uses" to instance.maxUses,
                            "credential" to encoded,
                            "status_index" to instance.statusRef.idx,
                            "status_uri" to instance.statusRef.uri,
                        )
                    }
                    noStore<Map<String, Any>>(
                        linkedMapOf(
                            "batch_id" to issued.batchId,
                            "format" to formatWire,
                            "single_use" to issued.singleUse,
                            "issued_count" to issued.issuedCount,
                            "credentials" to credentials,
                        ),
                    )
                }
            }
        }.onErrorResume(ProtocolFailure::class.java) { failure ->
            Mono.just(batchError(failure))
        }
    }

    private fun parseBatchCredentialProofs(request: ObjectNode): List<String> {
        if (request.propertyNames().toSet() != setOf("credential_configuration_id", "proofs")) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val proofsNode = request["proofs"] as? ObjectNode
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (proofsNode.propertyNames().toSet() != setOf("jwt")) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val jwtArray = proofsNode["jwt"]?.takeIf { it.isArray }
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        return (0 until jwtArray.size()).map { idx ->
            (jwtArray[idx] as? StringNode)?.asString()?.takeIf(String::isNotBlank)
                ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
    }

    private fun batchError(failure: ProtocolFailure): ResponseEntity<Map<String, Any>> {
        val (status, code) = when (failure.reason) {
            FailureReason.WRONG_ATH -> HttpStatus.UNAUTHORIZED to "invalid_token"
            FailureReason.WRONG_JKT -> HttpStatus.UNAUTHORIZED to "invalid_dpop_proof"
            FailureReason.WRONG_KEY,
            FailureReason.KEY_REUSE,
            FailureReason.REPLAY,
            FailureReason.INVALID_NONCE,
            -> HttpStatus.BAD_REQUEST to "invalid_proof"
            else -> HttpStatus.BAD_REQUEST to "invalid_credential_request"
        }
        return ResponseEntity.status(status)
            .contentType(MediaType.APPLICATION_JSON)
            .cacheControl(CacheControl.noStore())
            .header(HttpHeaders.PRAGMA, "no-cache")
            .body(mapOf("error" to (failure.errorCode ?: code)))
    }

    @PostMapping("/{*unsupported}")
    fun rejectUnsupportedCredentialEndpoint(
        @RequestHeader("Authorization", required = false) authorization: String?,
        @RequestHeader("DPoP", required = false) dpop: String?,
        exchange: ServerWebExchange,
    ): Mono<ResponseEntity<Map<String, Any>>> = blocking {
        if (authorization == null || dpop == null) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        if (!authorization.startsWith("DPoP ") || authorization.length <= 5) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        rejectCredential(null, requestEndpoint(exchange), "POST", authorization.substring(5), dpop, FailureReason.WRONG_ENDPOINT)
    }

    @GetMapping("/openid4vci/{runId}/pid-pair-activation/{issuanceId}")
    fun activationChallenge(@PathVariable runId: String, @PathVariable issuanceId: String): Mono<ResponseEntity<Map<String, Any>>> = blocking {
        if (runId != service.runId()) throw ProtocolFailure(FailureReason.WRONG_RUN)
        val challenge = service.activationChallenge(issuanceId)
        noStore(linkedMapOf("activation_request_id" to challenge.requestId, "activation_challenge" to challenge.challenge,
            "ordered_pair_digest" to challenge.orderedPairDigest, "expires_at" to challenge.expiresAt.toString()))
    }

    @PostMapping("/openid4vci/{runId}/pid-pair-activation", consumes = [MediaType.APPLICATION_JSON_VALUE])
    fun activate(
        @PathVariable runId: String,
        exchange: ServerWebExchange,
    ): Mono<ResponseEntity<ActivationResult>> = exactBodyBytes(exchange, MAX_CREDENTIAL_REQUEST_BYTES).flatMap { requestBytes ->
        blocking {
            requireUtf8(requestBytes) { throw ProtocolFailure(it) }
            val request = try {
                STRICT_JSON.readTree(requestBytes.copyOf()) as? ObjectNode
                    ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
            } catch (_: tools.jackson.core.JacksonException) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            if (request.propertyNames().toSet() != setOf("issuance_transaction_id", "idempotency_key", "proofs")) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            val issuanceTransactionId = (request["issuance_transaction_id"] as? StringNode)?.asString()
                ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
            val idempotencyKey = (request["idempotency_key"] as? StringNode)?.asString()
                ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
            val proofsNode = request["proofs"]?.takeIf { it.isArray }
                ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
            val proofs = (0 until proofsNode.size()).map { index ->
                (proofsNode[index] as? StringNode)?.asString() ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            noStore(service.activate(ActivationCommand(runId, issuanceTransactionId, requestEndpoint(exchange), idempotencyKey, proofs)))
        }
    }

    private fun parForm(form: MultiValueMap<String, String>): Map<String, String> {
        if (!form.keys.containsAll(REQUIRED_PAR_FIELDS) || form.keys.any(UNSUPPORTED_PAR_FIELDS::contains)) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        return form.filterKeys(SUPPORTED_PAR_FIELDS::contains).mapValues { (_, values) ->
            values.singleOrNull()?.takeIf(String::isNotEmpty) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
    }
    private fun exactEncodedForm(body: ByteArray, expected: List<String>, ordered: Boolean = true): Map<String, String> {
        val ascii = try { body.toString(Charsets.US_ASCII) } catch (_: Exception) { throw ProtocolFailure(FailureReason.WRONG_BODY) }
        val rows = ascii.split('&')
        if (rows.size != expected.size || rows.any { '=' !in it }) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val result = linkedMapOf<String, String>()
        rows.forEach { row ->
            val (key, value) = try {
                URLDecoder.decode(row.substringBefore('='), Charsets.UTF_8) to
                    URLDecoder.decode(row.substringAfter('='), Charsets.UTF_8)
            } catch (_: IllegalArgumentException) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            if (key !in expected || value.isEmpty() || result.put(key, value) != null) throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        if (ordered && result.keys.toList() != expected) throw ProtocolFailure(FailureReason.WRONG_BODY)
        return result
    }
    private fun rejectCredential(runId: String?, endpoint: String, method: String, accessToken: String, dpop: String, reason: FailureReason): Nothing =
        service.rejectCredentialRequest(runId, endpoint, method, accessToken, dpop, reason)
    private fun exactHeader(exchange: ServerWebExchange, name: String): String? =
        exchange.request.headers[name]?.singleOrNull()
    private fun requireCoverHeaders(exchange: ServerWebExchange, contentType: String, exactBytes: Int, permitted: Set<String>) {
        val presented = mutableSetOf<String>()
        exchange.request.headers.forEach { name, _ -> presented += name.lowercase() }
        if ("dpop" in permitted && "dpop" !in presented && (presented + "dpop") == permitted) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER, "invalid_dpop_proof")
        }
        if (exchange.request.method.name() != "POST" || exchange.request.uri.rawQuery != null || presented != permitted ||
            exactHeader(exchange, HttpHeaders.CONTENT_TYPE) != contentType ||
            exactHeader(exchange, HttpHeaders.CONTENT_ENCODING) != "bgow-pad-v1" ||
            exactHeader(exchange, HttpHeaders.ACCEPT_ENCODING) != "bgow-pad-v1" ||
            exactHeader(exchange, HttpHeaders.CACHE_CONTROL) != "no-store" ||
            exactHeader(exchange, HttpHeaders.CONTENT_LENGTH)?.toIntOrNull() != exactBytes ||
            exchange.request.headers[HttpHeaders.COOKIE] != null ||
            exchange.request.headers[HttpHeaders.TRANSFER_ENCODING] != null) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
    }
    private fun isPoaTransportCandidate(exchange: ServerWebExchange): Boolean =
        listOf(HttpHeaders.CONTENT_ENCODING, HttpHeaders.ACCEPT_ENCODING).any { name ->
            exchange.request.headers[name].orEmpty().any { header ->
                header.split(',').any { it.substringBefore(';').trim().equals("bgow-pad-v1", ignoreCase = true) }
            }
        } || exactHeader(exchange, HttpHeaders.CONTENT_LENGTH)?.toIntOrNull() == CanonicalPidProfile.poaRefreshRequestBytes

    private fun isPoaRefreshBody(body: ByteArray, oversized: Boolean = false): Boolean =
        (!oversized && body.size == CanonicalPidProfile.poaRefreshRequestBytes) ||
            (body.size >= 8 && body.copyOfRange(0, 8).contentEquals("BGOWPAD1".toByteArray(Charsets.US_ASCII))) ||
            body.toString(Charsets.US_ASCII).split('&').any { parameter ->
                val key = runCatching { URLDecoder.decode(parameter.substringBefore('='), Charsets.UTF_8) }.getOrNull()
                val value = runCatching { URLDecoder.decode(parameter.substringAfter('=', ""), Charsets.UTF_8) }.getOrNull()
                (key == "grant_type" && value == "refresh_token") ||
                    (key == "scope" && value?.split(' ')?.contains(CanonicalPidProfile.proofOfAgeScope) == true)
            }

    private data class BoundedTokenBody(val bytes: ByteArray, val oversized: Boolean)

    private fun readBoundedTokenBody(exchange: ServerWebExchange, maximumBytes: Int): Mono<BoundedTokenBody> =
        Mono.defer {
            val prefix = java.io.ByteArrayOutputStream()
            var oversized = false
            exchange.request.body
                .takeWhile { !oversized }
                .doOnNext { buffer ->
                    try {
                        val remaining = maximumBytes - prefix.size()
                        val readable = buffer.readableByteCount()
                        if (readable > remaining) {
                            if (remaining > 0) {
                                val slice = ByteArray(remaining)
                                buffer.read(slice)
                                prefix.write(slice)
                            }
                            oversized = true
                        } else if (readable > 0) {
                            val slice = ByteArray(readable)
                            buffer.read(slice)
                            prefix.write(slice)
                        }
                    } finally {
                        DataBufferUtils.release(buffer)
                    }
                }
                .doOnDiscard(org.springframework.core.io.buffer.DataBuffer::class.java, DataBufferUtils::release)
                .then(Mono.fromCallable { BoundedTokenBody(prefix.toByteArray(), oversized) })
                .onErrorMap { failure ->
                    if (failure is ProtocolFailure) failure else ProtocolFailure(FailureReason.WRONG_BODY)
                }
        }

    @Suppress("UNCHECKED_CAST")
    private fun <T : Any> ResponseEntity<T>.asAnyResponse(): ResponseEntity<Any> = this as ResponseEntity<Any>
    private fun paddedProtocolFailure(exchange: ServerWebExchange, failure: ProtocolFailure, grant: Boolean, started: Long): Mono<ResponseEntity<ByteArray>> {
        val (status, errorCode) = if (grant) {
            val s = when (failure.reason) {
                FailureReason.WRONG_ATH, FailureReason.WRONG_JKT, FailureReason.WRONG_KEY -> HttpStatus.UNAUTHORIZED
                FailureReason.CONFLICT, FailureReason.REPLAY, FailureReason.AMBIGUOUS_FAILURE -> HttpStatus.CONFLICT
                FailureReason.EXPIRED -> HttpStatus.GONE
                else -> HttpStatus.BAD_REQUEST
            }
            s to failure.reason.name
        } else {
            when {
                failure.errorCode == "invalid_dpop_proof" -> HttpStatus.BAD_REQUEST to "invalid_dpop_proof"
                failure.errorCode == "invalid_grant" -> HttpStatus.BAD_REQUEST to "invalid_grant"
                failure.errorCode == "invalid_client" || failure.reason == FailureReason.WRONG_KEY -> HttpStatus.UNAUTHORIZED to "invalid_client"
                failure.reason == FailureReason.WRONG_ATH -> HttpStatus.BAD_REQUEST to "invalid_dpop_proof"
                failure.reason == FailureReason.WRONG_JKT -> HttpStatus.BAD_REQUEST to "invalid_grant"
                failure.reason in setOf(
                    FailureReason.EXPIRED, FailureReason.CONFLICT, FailureReason.REPLAY,
                    FailureReason.WIA_REUSE, FailureReason.WRONG_TIME, FailureReason.AMBIGUOUS_FAILURE,
                ) -> HttpStatus.BAD_REQUEST to "invalid_grant"
                else -> HttpStatus.BAD_REQUEST to "invalid_request"
            }
        }
        val size = if (grant) CanonicalPidProfile.poaGrantResponseBytes else CanonicalPidProfile.poaRefreshResponseBytes
        val mediaType = if (grant) MediaType.parseMediaType("application/vnd.bg-open-wallet.proof-of-age-derivation-grant.v1+json") else MediaType.APPLICATION_JSON
        val body = BgowPad.encode(Jcs.encode(JSON.createObjectNode().put("error", errorCode)), size, SecureRandom()).bytes()
        var builder = ResponseEntity.status(status).contentType(mediaType).header(HttpHeaders.CONTENT_ENCODING, "bgow-pad-v1")
            .contentLength(size.toLong()).cacheControl(CacheControl.noStore())
        if (!grant) {
            builder = builder.header(HttpHeaders.PRAGMA, "no-cache")
            if (status == HttpStatus.UNAUTHORIZED) {
                val challenge = when (errorCode) {
                    "invalid_client" -> """OAuth-Client-Attestation error="invalid_client""""
                    else -> """DPoP algs="ES256", error="$errorCode""""
                }
                builder = builder.header(HttpHeaders.WWW_AUTHENTICATE, challenge)
            }
        }
        return releasePadded(exchange, builder.body(body), started)
    }
    private fun Exception.asPaddedProtocolFailure(): ProtocolFailure =
        this as? ProtocolFailure ?: ProtocolFailure(FailureReason.AMBIGUOUS_FAILURE)

    private fun <T : Any> blockingPadded(body: () -> T): Mono<T> =
        blocking(body).timeout(Duration.ofMillis(CanonicalPidProfile.poaReleaseMinimumMillis - 50),
            Mono.error(ProtocolFailure(FailureReason.AMBIGUOUS_FAILURE)))

    private fun <T : Any> releasePadded(
        exchange: ServerWebExchange, response: ResponseEntity<T>, started: Long, deadline: Instant? = null,
    ): Mono<ResponseEntity<T>> {
        val remaining = service.poaReleaseDelay().minusNanos((System.nanoTime() - started).coerceAtLeast(0))
        val release = Mono.defer {
            if (System.nanoTime() - started > Duration.ofMillis(CanonicalPidProfile.poaReleaseMaximumMillis).toNanos()) {
                ServerHttpRequestDecorator.getNativeRequest<HttpServerRequest>(exchange.request)
                    .withConnection { it.dispose() }
                Mono.empty()
            } else if (response.statusCode.is2xxSuccessful &&
                (!service.poaResponseReleaseOpen() || (deadline != null && !service.poaBindingStillValid(deadline)))
            ) {
                Mono.error(ProtocolFailure(FailureReason.EXPIRED))
            } else Mono.just(response)
        }
        return if (remaining <= Duration.ZERO) release else Mono.delay(remaining).then(release)
    }
    private fun credentialRequestBytes(exchange: ServerWebExchange): Mono<ByteArray> =
        DataBufferUtils.join(exchange.request.body, MAX_CREDENTIAL_REQUEST_BYTES)
            .map { buffer ->
                try {
                    ByteArray(buffer.readableByteCount()).also(buffer::read)
                } finally {
                    DataBufferUtils.release(buffer)
                }
            }
            .defaultIfEmpty(ByteArray(0))
    private fun exactBodyBytes(exchange: ServerWebExchange, maximumBytes: Int): Mono<ByteArray> =
        DataBufferUtils.join(exchange.request.body, maximumBytes)
            .map { buffer ->
                try {
                    ByteArray(buffer.readableByteCount()).also(buffer::read)
                } finally {
                    DataBufferUtils.release(buffer)
                }
            }
            .defaultIfEmpty(ByteArray(0))
            .onErrorMap { failure ->
                if (failure is ProtocolFailure) failure else ProtocolFailure(FailureReason.WRONG_BODY)
            }
    private fun requireUtf8(bytes: ByteArray, reject: (FailureReason) -> Nothing) {
        try {
            StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes.copyOf()))
        } catch (_: CharacterCodingException) {
            reject(FailureReason.WRONG_BODY)
        }
    }
    private fun requestEndpoint(exchange: ServerWebExchange): String = exchange.request.uri.toASCIIString()
    private fun <T : Any> publicJson(body: T): ResponseEntity<T> = ResponseEntity.ok()
        .cacheControl(CacheControl.maxAge(Duration.ofSeconds(900)).cachePublic().mustRevalidate()).body(body)
    private fun publicJcs(body: Any): ResponseEntity<ByteArray> {
        val node: tools.jackson.databind.JsonNode = JSON.valueToTree(body)
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON)
            .cacheControl(CacheControl.maxAge(Duration.ofSeconds(900)).cachePublic().mustRevalidate())
            .body(Jcs.encode(node))
    }
    private fun <T : Any> noStore(body: T): ResponseEntity<T> = ResponseEntity.ok().cacheControl(CacheControl.noStore())
        .header(HttpHeaders.PRAGMA, "no-cache").body(body)
    private fun <T : Any> blocking(body: () -> T): Mono<T> =
        Mono.fromCallable(body).subscribeOn(Schedulers.boundedElastic())
}

@RestControllerAdvice
class PidFailureAdvice {
    @ExceptionHandler(ProtocolFailure::class)
    fun protocolFailure(failure: ProtocolFailure): ResponseEntity<ErrorHttpResponse> =
        ResponseEntity.status(when (failure.reason) {
            FailureReason.NONCE_CAPACITY -> HttpStatus.TOO_MANY_REQUESTS
            FailureReason.SIGNER_UNAVAILABLE -> HttpStatus.SERVICE_UNAVAILABLE
            else -> HttpStatus.BAD_REQUEST
        })
            .cacheControl(CacheControl.noStore()).header(HttpHeaders.PRAGMA, "no-cache").body(ErrorHttpResponse(failure.errorCode ?: failure.reason.name))

    @ExceptionHandler(ServerWebInputException::class)
    fun inputFailure(@Suppress("UNUSED_PARAMETER") failure: ServerWebInputException): ResponseEntity<ErrorHttpResponse> =
        ResponseEntity.status(HttpStatus.BAD_REQUEST)
            .contentType(MediaType.APPLICATION_JSON)
            .cacheControl(CacheControl.noStore()).header(HttpHeaders.PRAGMA, "no-cache").body(ErrorHttpResponse(FailureReason.WRONG_BODY.name))

    @ExceptionHandler(DataBufferLimitException::class)
    fun bodyLimitFailure(@Suppress("UNUSED_PARAMETER") failure: DataBufferLimitException): ResponseEntity<ErrorHttpResponse> =
        ResponseEntity.status(HttpStatus.BAD_REQUEST)
            .contentType(MediaType.APPLICATION_JSON)
            .cacheControl(CacheControl.noStore()).header(HttpHeaders.PRAGMA, "no-cache").body(ErrorHttpResponse(FailureReason.WRONG_BODY.name))

    @ExceptionHandler(Exception::class)
    fun unexpectedFailure(failure: Exception): ResponseEntity<ErrorHttpResponse> {
        if (failure is ResponseStatusException) {
            return ResponseEntity.status(failure.statusCode).cacheControl(CacheControl.noStore()).header(HttpHeaders.PRAGMA, "no-cache").build()
        }
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
            .contentType(MediaType.APPLICATION_JSON)
            .cacheControl(CacheControl.noStore()).header(HttpHeaders.PRAGMA, "no-cache").body(ErrorHttpResponse("INTERNAL_ERROR"))
    }
}
