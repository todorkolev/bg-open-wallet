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
import tools.jackson.databind.node.ObjectNode
import tools.jackson.databind.node.StringNode

data class ActivationHttpRequest(val issuance_transaction_id: String, val idempotency_key: String, val proofs: List<String>)
data class ErrorHttpResponse(val error: String)

@RestController
class PidController @Autowired constructor(
    private val service: PidIssuanceService,
    @param:Qualifier("jwks") private val jwks: Map<String, Any>,
    @Value("\${bgow.pid.nonce.trusted-proxy-ip:\${BGOW_PID_TRUSTED_PROXY_IP:}}") nonceTrustedProxy: String = "",
) {
    private val nonceTrustedProxyIp = nonceTrustedProxy.takeIf(String::isNotEmpty)?.let(InetAddress::ofLiteral)

    companion object {
        private const val MAX_CREDENTIAL_REQUEST_BYTES = 65_536
        private val STRICT_JSON = ObjectMapper(JsonFactory.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build())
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
            "issuer" to CanonicalPidProfile.authorizationServerIssuer,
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
            "key_storage" to listOf(CanonicalPidProfile.keyStorage), "preferred_key_storage_status_period" to CanonicalPidProfile.preferredStatusPeriod,
            "user_authentication" to listOf(CanonicalPidProfile.userAuthentication)))
        fun row(format: String, scope: String, typeName: String, typeValue: String, signing: Any): Map<String, Any> = linkedMapOf(
            "cryptographic_binding_methods_supported" to listOf("jwk"),
            "credential_signing_alg_values_supported" to listOf(signing), "format" to format,
            "proof_types_supported" to CanonicalPidProfile.proofTypes.associateWith { commonProof },
            typeName to typeValue, "scope" to scope,
        )
        return publicJcs(linkedMapOf(
            "authorization_servers" to listOf(CanonicalPidProfile.authorizationServerIssuer),
            "credential_configurations_supported" to linkedMapOf(
                CanonicalPidProfile.mdoc.configurationId to row(CanonicalPidProfile.mdoc.format, CanonicalPidProfile.mdoc.scope,
                    "doctype", CanonicalPidProfile.mdoc.typeIdentifier, -7),
                CanonicalPidProfile.sdJwt.configurationId to row(CanonicalPidProfile.sdJwt.format, CanonicalPidProfile.sdJwt.scope,
                    "vct", CanonicalPidProfile.sdJwt.typeIdentifier, "ES256"),
            ),
            "credential_endpoint" to service.credentialEndpoint(run),
            "credential_issuer" to CanonicalPidProfile.credentialIssuer,
            "nonce_endpoint" to service.nonceEndpoint(run),
            "preferred_client_status_period" to CanonicalPidProfile.preferredStatusPeriod,
        ))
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
            val values = exactForm(form, setOf("client_id", "code_challenge", "code_challenge_method", "dpop_jkt",
                "proof_of_age_replenishment_dpop_jkt", "proof_of_age_replenishment_dpop_proof", "redirect_uri", "response_type", "scope", "state"))
            val result = service.par(ParCommand(runId, service.newTransactionId(), requestEndpoint(exchange), wia, wiaPop,
                values.getValue("dpop_jkt"), values.getValue("proof_of_age_replenishment_dpop_jkt"),
                values.getValue("proof_of_age_replenishment_dpop_proof"), values.getValue("scope").split(' '),
                values.getValue("client_id"), values.getValue("code_challenge"), values.getValue("code_challenge_method"),
                values.getValue("redirect_uri"), values.getValue("response_type"), values.getValue("state")))
            noStore(mapOf("request_uri" to result.requestUri, "expires_in" to OAUTH_ARTIFACT_TTL_SECONDS))
        }
    }

    @GetMapping("/oauth/{runId}/authorize")
    fun authorize(@PathVariable runId: String, @RequestParam query: MultiValueMap<String, String>): Mono<ResponseEntity<Void>> = blocking {
        val values = exactForm(query, setOf("client_id", "proof_of_age_replenishment_consent", "request_uri"))
        val transaction = service.authorize(runId, values.getValue("request_uri"), values.getValue("client_id"),
            values.getValue("proof_of_age_replenishment_consent"))
        val separator = if (transaction.redirectUri.contains('?')) '&' else '?'
        val encodedIssuer = java.net.URLEncoder.encode(CanonicalPidProfile.authorizationServerIssuer, Charsets.UTF_8)
        val location = transaction.redirectUri + separator + "code=${transaction.authorizationCode}&iss=$encodedIssuer&state=${transaction.stateValue}"
        ResponseEntity.status(HttpStatus.FOUND).location(URI.create(location)).cacheControl(CacheControl.noStore()).build()
    }

    @RequestMapping("/oauth/{runId}/token")
    fun token(
        @PathVariable runId: String,
        exchange: ServerWebExchange,
    ): Mono<ResponseEntity<Any>> {
        val routeStarted = System.nanoTime()
        val headerCandidate = isPoaTransportCandidate(exchange)
        return exactBodyBytes(exchange, CanonicalPidProfile.poaRefreshRequestBytes).flatMap { body ->
            if (headerCandidate || body.size == CanonicalPidProfile.poaRefreshRequestBytes) {
                val bodyCompleted = System.nanoTime()
                blocking {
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
                        .body(result.paddedBody.bytes())
                }.flatMap { releasePadded(it, bodyCompleted) }
                    .onErrorResume(ProtocolFailure::class.java) {
                        paddedProtocolFailure(it, grant = false, bodyCompleted)
                    }.map { it.asAnyResponse() }
            } else {
                blocking {
                    if (exchange.request.method.name() != "POST" || exchange.request.uri.rawQuery != null ||
                        exactHeader(exchange, HttpHeaders.CONTENT_TYPE) != MediaType.APPLICATION_FORM_URLENCODED_VALUE) {
                        throw ProtocolFailure(FailureReason.WRONG_HEADER)
                    }
                    val wia = exactHeader(exchange, "OAuth-Client-Attestation")
                        ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
                    val wiaPop = exactHeader(exchange, "OAuth-Client-Attestation-PoP")
                        ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
                    val dpop = exactHeader(exchange, "DPoP") ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
                    val values = exactEncodedForm(body, listOf("client_id", "code", "code_verifier", "grant_type",
                        "proof_of_age_replenishment_dpop_proof", "redirect_uri"))
                    val token = service.token(TokenCommand(runId, values.getValue("code"), requestEndpoint(exchange),
                        wia, wiaPop, dpop, values.getValue("code_verifier"), values.getValue("client_id"),
                        values.getValue("redirect_uri"), values.getValue("grant_type"),
                        values.getValue("proof_of_age_replenishment_dpop_proof")))
                    noStore<Any>(linkedMapOf("access_token" to token.accessToken, "expires_in" to 900,
                        "refresh_token" to token.refreshToken, "token_type" to "DPoP"))
                }
            }
        }.onErrorResume(ProtocolFailure::class.java) {
            if (headerCandidate) paddedProtocolFailure(it, grant = false, routeStarted).map { response -> response.asAnyResponse() }
            else Mono.error(it)
        }
    }

    @RequestMapping("/proof-of-age/v1/{runId}/derivation-grants")
    fun poaGrant(
        @PathVariable runId: String,
        exchange: ServerWebExchange,
    ): Mono<ResponseEntity<ByteArray>> {
        val routeStarted = System.nanoTime()
        return exactBodyBytes(exchange, CanonicalPidProfile.poaGrantRequestBytes).flatMap { body ->
            val bodyCompleted = System.nanoTime()
            blocking {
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
                    .cacheControl(CacheControl.noStore()).body(result.paddedBody.bytes())
            }.flatMap { releasePadded(it, bodyCompleted) }
                .onErrorResume(ProtocolFailure::class.java) {
                    paddedProtocolFailure(it, grant = true, bodyCompleted)
                }
        }.onErrorResume(ProtocolFailure::class.java) { paddedProtocolFailure(it, grant = true, routeStarted) }
    }

    @PostMapping("/openid4vci/{runId}/nonce")
    fun nonce(
        @PathVariable runId: String, exchange: ServerWebExchange,
    ): Mono<ResponseEntity<Map<String, String>>> = exactBodyBytes(exchange, 0).flatMap { body ->
        blocking {
            if (body.isNotEmpty()) throw ProtocolFailure(FailureReason.WRONG_BODY)
            noStore(mapOf("c_nonce" to service.nonce(runId, nonceSourceIp(exchange)).nonce))
        }
    }

    private fun nonceSourceIp(exchange: ServerWebExchange): String {
        val request = ServerHttpRequestDecorator.getNativeRequest<Any>(exchange.request) as? HttpServerRequest
            ?: return "unknown"
        // Spring can rewrite the request's remote address and strip the forwarding headers.
        var peer: InetAddress? = null
        request.withConnection { peer = (it.channel().remoteAddress() as? InetSocketAddress)?.address }
        if (nonceTrustedProxyIp == null || peer != nonceTrustedProxyIp) return peer?.hostAddress?.substringBefore('%') ?: "unknown"
        // The trusted proxy must replace this header with a single client address.
        val forwarded = request.requestHeaders().getAll("X-Forwarded-For").singleOrNull()
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        return try {
            InetAddress.ofLiteral(forwarded).hostAddress.substringBefore('%')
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
                val issued = service.credential(CredentialCommand(runId, service.issuanceIdForToken(accessToken), endpoint,
                    accessToken, dpop, listOf(configurationNode.asString()), proofs[0].asString()))
                val credential = when (issued.configuration) {
                    PidConfiguration.MDOC -> B64.encodeToString(issued.encoded.bytes())
                    PidConfiguration.SD_JWT -> issued.encoded.bytes().toString(Charsets.US_ASCII)
                }
                noStore(mapOf("credentials" to listOf(mapOf("credential" to credential))))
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
            if (dpop.isNullOrBlank() || clientAttestation.isNullOrBlank()) {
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
            if (declaredLength != null && declaredLength > MAX_CREDENTIAL_REQUEST_BYTES) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            authorization.substring(5)
        }.subscribeOn(Schedulers.boundedElastic()).flatMap { accessToken ->
            exactBodyBytes(exchange, MAX_CREDENTIAL_REQUEST_BYTES).flatMap { requestBytes ->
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
                    val (nonce, holderKeys) = parseBatchCredentialPayload(request)
                    val issued = service.issueBatchCredential(
                        BatchCredentialCommand(
                            runId = runId,
                            endpoint = endpoint,
                            accessToken = accessToken,
                            dpop = dpop!!,
                            clientAttestation = clientAttestation!!,
                            configuration = configuration,
                            nonce = nonce,
                            holderPublicKeys = holderKeys,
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
            Mono.just(batchError(failure.reason))
        }
    }

    private fun parseBatchCredentialPayload(request: ObjectNode): Pair<String, List<PublicJwk>> {
        val keys = request.propertyNames().toSet()
        return when (keys) {
            setOf("credential_configuration_id", "nonce", "holder_public_keys") -> {
                val nonce = (request["nonce"] as? StringNode)?.asString()?.takeIf(String::isNotBlank)
                    ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
                val keysNode = request["holder_public_keys"]?.takeIf { it.isArray }
                    ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
                val parsedKeys = (0 until keysNode.size()).map { idx ->
                    parseBatchPublicJwk(keysNode[idx])
                }
                nonce to parsedKeys
            }
            setOf("credential_configuration_id", "proofs") -> {
                val proofsNode = request["proofs"] as? ObjectNode
                    ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
                if (proofsNode.propertyNames().toSet() != setOf("jwt")) {
                    throw ProtocolFailure(FailureReason.WRONG_BODY)
                }
                val jwtArray = proofsNode["jwt"]?.takeIf { it.isArray }
                    ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
                if (jwtArray.size() == 0) throw ProtocolFailure(FailureReason.WRONG_BODY)
                var batchNonce: String? = null
                val parsedKeys = (0 until jwtArray.size()).map { idx ->
                    val compact = (jwtArray[idx] as? StringNode)?.asString()
                        ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
                    val (jwk, proofNonce) = service.verifyBatchJwtProof(compact)
                    if (batchNonce == null) batchNonce = proofNonce
                    else if (batchNonce != proofNonce) throw ProtocolFailure(FailureReason.INVALID_NONCE)
                    jwk
                }
                batchNonce!! to parsedKeys
            }
            setOf("credential_configuration_id", "nonce", "proofs") -> {
                val nonce = (request["nonce"] as? StringNode)?.asString()?.takeIf(String::isNotBlank)
                    ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
                val proofsNode = request["proofs"] as? ObjectNode
                    ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
                val proofKeys = proofsNode.propertyNames().toSet()
                when (proofKeys) {
                    setOf("jwk") -> {
                        val jwkArray = proofsNode["jwk"]?.takeIf { it.isArray }
                            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
                        val parsedKeys = (0 until jwkArray.size()).map { idx ->
                            parseBatchPublicJwk(jwkArray[idx])
                        }
                        nonce to parsedKeys
                    }
                    setOf("jwt") -> {
                        val jwtArray = proofsNode["jwt"]?.takeIf { it.isArray }
                            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
                        val parsedKeys = (0 until jwtArray.size()).map { idx ->
                            val compact = (jwtArray[idx] as? StringNode)?.asString()
                                ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
                            val (jwk, proofNonce) = service.verifyBatchJwtProof(compact)
                            if (proofNonce != nonce) throw ProtocolFailure(FailureReason.INVALID_NONCE)
                            jwk
                        }
                        nonce to parsedKeys
                    }
                    else -> throw ProtocolFailure(FailureReason.WRONG_BODY)
                }
            }
            else -> throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
    }

    private fun parseBatchPublicJwk(node: tools.jackson.databind.JsonNode): PublicJwk {
        val jwk = try {
            PublicJwk.from(node)
        } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        if (jwk.crv != CanonicalPidProfile.deviceKeyCurve) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        jwk.publicKey()
        return jwk
    }

    private fun batchError(reason: FailureReason): ResponseEntity<Map<String, Any>> {
        val code = when (reason) {
            FailureReason.WRONG_KEY,
            FailureReason.KEY_REUSE,
            FailureReason.WRONG_JKT,
            FailureReason.WRONG_ATH,
            FailureReason.REPLAY,
            FailureReason.INVALID_NONCE,
            -> "invalid_proof"
            else -> "invalid_credential_request"
        }
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
            .contentType(MediaType.APPLICATION_JSON)
            .cacheControl(CacheControl.noStore())
            .header(HttpHeaders.PRAGMA, "no-cache")
            .body(mapOf("error" to code))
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

    private fun exactForm(form: MultiValueMap<String, String>, expected: Set<String>): Map<String, String> {
        if (form.keys != expected || form.any { it.value.size != 1 || it.value.single().isEmpty() }) throw ProtocolFailure(FailureReason.WRONG_BODY)
        return form.mapValues { it.value.single() }
    }
    private fun exactEncodedForm(body: ByteArray, expected: List<String>): Map<String, String> {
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
        if (result.keys.toList() != expected) throw ProtocolFailure(FailureReason.WRONG_BODY)
        return result
    }
    private fun rejectCredential(runId: String?, endpoint: String, method: String, accessToken: String, dpop: String, reason: FailureReason): Nothing =
        service.rejectCredentialRequest(runId, endpoint, method, accessToken, dpop, reason)
    private fun exactHeader(exchange: ServerWebExchange, name: String): String? =
        exchange.request.headers[name]?.singleOrNull()
    private fun requireCoverHeaders(exchange: ServerWebExchange, contentType: String, exactBytes: Int, permitted: Set<String>) {
        val presented = mutableSetOf<String>()
        exchange.request.headers.forEach { name, _ -> presented += name.lowercase() }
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
        listOf(HttpHeaders.CONTENT_ENCODING, HttpHeaders.ACCEPT_ENCODING, HttpHeaders.CACHE_CONTROL)
            .any { exchange.request.headers[it] != null } ||
            exactHeader(exchange, HttpHeaders.CONTENT_LENGTH)?.toIntOrNull() == CanonicalPidProfile.poaRefreshRequestBytes

    @Suppress("UNCHECKED_CAST")
    private fun <T : Any> ResponseEntity<T>.asAnyResponse(): ResponseEntity<Any> = this as ResponseEntity<Any>
    private fun paddedProtocolFailure(failure: ProtocolFailure, grant: Boolean, started: Long): Mono<ResponseEntity<ByteArray>> {
        val status = when (failure.reason) {
            FailureReason.WRONG_ATH, FailureReason.WRONG_JKT, FailureReason.WRONG_KEY -> HttpStatus.UNAUTHORIZED
            FailureReason.CONFLICT, FailureReason.REPLAY, FailureReason.AMBIGUOUS_FAILURE -> HttpStatus.CONFLICT
            FailureReason.EXPIRED -> HttpStatus.GONE
            else -> HttpStatus.BAD_REQUEST
        }
        val size = if (grant) CanonicalPidProfile.poaGrantResponseBytes else CanonicalPidProfile.poaRefreshResponseBytes
        val mediaType = if (grant) MediaType.parseMediaType("application/vnd.bg-open-wallet.proof-of-age-derivation-grant.v1+json") else MediaType.APPLICATION_JSON
        val body = BgowPad.encode(Jcs.encode(JSON.createObjectNode().put("error", failure.reason.name)), size, SecureRandom()).bytes()
        var builder = ResponseEntity.status(status).contentType(mediaType).header(HttpHeaders.CONTENT_ENCODING, "bgow-pad-v1")
            .contentLength(size.toLong()).cacheControl(CacheControl.noStore())
        if (!grant) builder = builder.header(HttpHeaders.PRAGMA, "no-cache")
        return releasePadded(builder.body(body), started)
    }
    private fun <T : Any> releasePadded(response: ResponseEntity<T>, started: Long): Mono<ResponseEntity<T>> {
        val remaining = service.poaReleaseDelay().minusNanos((System.nanoTime() - started).coerceAtLeast(0))
        return if (remaining.isNegative || remaining.isZero) Mono.just(response) else Mono.delay(remaining).map { response }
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
    private fun <T : Any> blocking(body: () -> ResponseEntity<T>): Mono<ResponseEntity<T>> =
        Mono.fromCallable(body).subscribeOn(Schedulers.boundedElastic())
}

@RestControllerAdvice
class PidFailureAdvice {
    @ExceptionHandler(ProtocolFailure::class)
    fun protocolFailure(failure: ProtocolFailure): ResponseEntity<ErrorHttpResponse> =
        ResponseEntity.status(if (failure.reason == FailureReason.NONCE_CAPACITY) HttpStatus.TOO_MANY_REQUESTS else HttpStatus.BAD_REQUEST)
            .cacheControl(CacheControl.noStore()).body(ErrorHttpResponse(failure.reason.name))

    @ExceptionHandler(ServerWebInputException::class)
    fun inputFailure(@Suppress("UNUSED_PARAMETER") failure: ServerWebInputException): ResponseEntity<ErrorHttpResponse> =
        ResponseEntity.status(HttpStatus.BAD_REQUEST)
            .contentType(MediaType.APPLICATION_JSON)
            .cacheControl(CacheControl.noStore()).body(ErrorHttpResponse(FailureReason.WRONG_BODY.name))

    @ExceptionHandler(DataBufferLimitException::class)
    fun bodyLimitFailure(@Suppress("UNUSED_PARAMETER") failure: DataBufferLimitException): ResponseEntity<ErrorHttpResponse> =
        ResponseEntity.status(HttpStatus.BAD_REQUEST)
            .contentType(MediaType.APPLICATION_JSON)
            .cacheControl(CacheControl.noStore()).body(ErrorHttpResponse(FailureReason.WRONG_BODY.name))

    @ExceptionHandler(Exception::class)
    fun unexpectedFailure(failure: Exception): ResponseEntity<ErrorHttpResponse> {
        if (failure is ResponseStatusException) {
            return ResponseEntity.status(failure.statusCode).cacheControl(CacheControl.noStore()).build()
        }
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
            .contentType(MediaType.APPLICATION_JSON)
            .cacheControl(CacheControl.noStore()).body(ErrorHttpResponse("INTERNAL_ERROR"))
    }
}
