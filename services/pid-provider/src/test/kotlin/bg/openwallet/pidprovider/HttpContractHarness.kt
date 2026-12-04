package bg.openwallet.pidprovider

import org.springframework.boot.WebApplicationType
import org.springframework.boot.autoconfigure.EnableAutoConfiguration
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.boot.web.server.reactive.context.ReactiveWebServerApplicationContext
import org.springframework.context.ApplicationContextInitializer
import org.springframework.context.annotation.Configuration
import org.springframework.context.support.GenericApplicationContext
import org.springframework.core.io.buffer.DataBuffer
import org.springframework.http.ResponseEntity
import org.springframework.http.HttpHeaders
import org.springframework.http.server.reactive.ServerHttpRequestDecorator
import org.springframework.util.ClassUtils
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.server.WebFilter
import org.springframework.web.reactive.config.EnableWebFlux
import reactor.core.publisher.Flux
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.net.Socket
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.time.Instant

@Configuration(proxyBeanMethods = false)
@EnableAutoConfiguration
@EnableWebFlux
private class ContractHttpConfiguration

@RestController
private class HarnessFailureController {
    @GetMapping("/harness/unattributed-404")
    fun notFound(): ResponseEntity<Map<String, String>> = ResponseEntity.status(404).body(mapOf("message" to "test-only unrelated failure"))

    @GetMapping("/harness/unattributed-418")
    fun unrecognisedClientFailure(): ResponseEntity<Map<String, String>> = ResponseEntity.status(418).body(mapOf("message" to "test-only unrelated failure"))
}

private class BodyPublisherFailureFilter : WebFilter {
    override fun filter(exchange: org.springframework.web.server.ServerWebExchange, chain: org.springframework.web.server.WebFilterChain) =
        if (exchange.request.headers.getFirst("X-BGOW-Test-Body-Publisher-Failure") == "true") {
            chain.filter(exchange.mutate().request(object : ServerHttpRequestDecorator(exchange.request) {
                override fun getBody(): Flux<DataBuffer> = Flux.error(IllegalStateException("synthetic body publisher failure"))
            }).build())
        } else {
            chain.filter(exchange)
        }
}

/** Forwarded is a harness-only origin rewrite; the application receives the canonical authority, not a non-canonical header. */
private class CanonicalEndpointHeaderFilter : WebFilter {
    override fun filter(exchange: org.springframework.web.server.ServerWebExchange, chain: org.springframework.web.server.WebFilterChain) =
        chain.filter(exchange.mutate().request(object : ServerHttpRequestDecorator(exchange.request) {
            override fun getHeaders(): HttpHeaders = HttpHeaders().also { headers ->
                headers.putAll(super.getHeaders())
                headers.remove("Forwarded")
                if (headers.getFirst(HttpHeaders.USER_AGENT)?.startsWith("Java-http-client/") == true) {
                    headers.remove(HttpHeaders.USER_AGENT)
                }
            }
        }).build())
}

internal class PoaRefreshOAuthError(
    val status: Int,
    val error: String,
    val wwwAuthenticate: String? = null,
) : RuntimeException("$status:$error")

internal class HttpContractHarness(
    private val service: PidIssuanceService,
    nonceTrustedProxy: String = "",
    nonceTrustedProxyCidrs: String = "",
    advertiseBatchMetadata: String = "false",
    terminalizationBearer: String = "",
) : AutoCloseable {
    companion object {
        private val running = mutableListOf<HttpContractHarness>()
        private val sharedClient = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(3)).followRedirects(HttpClient.Redirect.NEVER).build()
        fun closeAll() {
            running.toList().forEach { it.close() }
            running.clear()
            sharedClient.close()
        }
    }
    private val context = SpringApplicationBuilder(ContractHttpConfiguration::class.java)
        .web(WebApplicationType.REACTIVE)
        .properties(mapOf("server.port" to "0", "spring.main.banner-mode" to "off", "logging.level.root" to "ERROR",
            "server.forward-headers-strategy" to "framework",
            "spring.autoconfigure.exclude" to "org.springframework.boot.r2dbc.autoconfigure.R2dbcAutoConfiguration"))
        .initializers(ApplicationContextInitializer<GenericApplicationContext> { application ->
            application.beanFactory.registerSingleton("contractHarnessPidController", PidController(service, emptyMap(), nonceTrustedProxy, nonceTrustedProxyCidrs, advertiseBatchMetadata,
                    terminalizationBearer))
            application.beanFactory.registerSingleton("contractHarnessPidFailureAdvice", PidFailureAdvice())
            application.beanFactory.registerSingleton("harnessFailureController", HarnessFailureController())
            application.beanFactory.registerSingleton("bodyPublisherFailureFilter", BodyPublisherFailureFilter())
            application.beanFactory.registerSingleton("canonicalEndpointHeaderFilter", CanonicalEndpointHeaderFilter())
            application.beanFactory.registerSingleton(
                "contractHarnessH2Customizer",
                org.springframework.boot.web.server.WebServerFactoryCustomizer<org.springframework.boot.reactor.netty.NettyReactiveWebServerFactory> { factory ->
                    factory.addServerCustomizers(org.springframework.boot.reactor.netty.NettyServerCustomizer { httpServer ->
                        installPidH2HeaderOrderRecorder(httpServer)
                    })
                },
            )
            // A hostile singleton-shaped decoy proves composition tokens ignore manually
            // registered instances and require Spring-processed bean definitions.
            application.beanFactory.registerSingleton("manualCompositionDecoy", PidProviderApplication())
        }).run()
    init { running += this }

    /**
     * The Spring Boot configuration class(es) this context actually booted, read back from the
     * running context instead of repeated as a literal. A proof line must print this value, so an
     * evidence string can never name a composition root the harness did not start.
     */
    private val startedServerPort = (context as ReactiveWebServerApplicationContext).webServer?.port
        ?.also { check(context.isActive && it > 0) { "the HTTP composition did not start" } }
        ?: error("the HTTP composition has no started web server")
    internal val localPort: Int get() = startedServerPort

    val bootedCompositionRoot: String = context.getBeanNamesForAnnotation(EnableAutoConfiguration::class.java)
        .filter { context.beanFactory.containsBeanDefinition(it) && context.beanFactory.containsSingleton(it) }
        .mapNotNull { name -> context.beanFactory.getType(name, false) }
        .map { type -> ClassUtils.getUserClass(type).simpleName }.sorted().joinToString("+")
        .also { check(it.isNotEmpty() && PidProviderApplication::class.java.simpleName !in it && startedServerPort > 0) }

    /**
     * Simple names of application-owned classes built from processed bean definitions in the
     * running context. Manually registered singletons are deliberately excluded.
     */
    val bootedApplicationClasses: List<String> = context.beanFactory.beanDefinitionNames
        .filter { context.beanFactory.containsSingleton(it) }
        .mapNotNull { name -> context.beanFactory.getType(name, false) }
        .filter { type -> type.packageName == PidIssuanceService::class.java.packageName }
        .map { type -> ClassUtils.getUserClass(type).simpleName }.distinct().sorted()
        .also { check(it.isNotEmpty() && PidProviderApplication::class.java.simpleName !in it && startedServerPort > 0) }

    /**
     * Bean names this running context built from a [PidProviderApplication] `@Bean` factory method.
     * A bean definition carries that factory name only after Spring processed the class as a
     * configuration class, and `containsSingleton` is true only after the container instantiated
     * the bean, so neither half can be produced by registering a [PidProviderApplication] instance
     * as a plain singleton. An empty list therefore means the production composition is not started
     * here, and cannot be made to read otherwise without actually starting it.
     */
    val productionCompositionBeans: List<String> = context.beanFactory.beanDefinitionNames
        .filter { name ->
            val factory = runCatching { context.beanFactory.getBeanDefinition(name).factoryBeanName }.getOrNull()
            val factoryType = factory?.let { context.beanFactory.getType(it, false) }
            factoryType != null && PidProviderApplication::class.java.isAssignableFrom(ClassUtils.getUserClass(factoryType)) &&
                context.beanFactory.containsSingleton(name)
        }.sorted()

    /**
     * Fail if a manually registered singleton can coincidentally supply any bean-name value printed
     * as production-composition evidence. The composition observation comes from the distinct
     * main-only child JVM; this cross-check makes exact-name decoys in this contract harness visible
     * instead of allowing them to coexist with an otherwise truthful proof line.
     */
    fun requireNoManualCompositionDecoys(observation: ProductionCompositionObservation) {
        val printedProductionBeanNames = buildSet {
            add(observation.compositionRoot)
            add(observation.issuanceBean)
            addAll(observation.httpBeans)
            addAll(observation.productionBeans)
        }
        val manuallyRegisteredNames = context.beanFactory.singletonNames
            .filterNot(context.beanFactory::containsBeanDefinition).toSet()
        val collisions = manuallyRegisteredNames.intersect(printedProductionBeanNames)
        check(collisions.isEmpty()) {
            "manual singletons cannot supply production-composition proof tokens: $collisions"
        }
    }

    private val base = URI("http://127.0.0.1:$startedServerPort")
    private val client = sharedClient

    fun par(command: ParCommand, verifyResponse: (HttpResponse<ByteArray>) -> Unit = {}): ParResult {
        val body = form(linkedMapOf(
            "client_id" to command.clientId, "code_challenge" to command.codeChallenge,
            "code_challenge_method" to command.codeChallengeMethod, "dpop_jkt" to command.dpopJkt,
            "proof_of_age_replenishment_dpop_jkt" to command.poaDpopJkt,
            "proof_of_age_replenishment_dpop_proof" to command.poaDpopProof, "redirect_uri" to command.redirectUri,
            "response_type" to command.responseType, "scope" to command.scopes.joinToString(" "), "state" to command.stateValue,
        ))
        val response = exchange("POST", requestTarget(URI(command.endpoint)), body,
            mapOf("Content-Type" to "application/x-www-form-urlencoded", "OAuth-Client-Attestation" to command.wia,
                "OAuth-Client-Attestation-PoP" to command.wiaPop), command.endpoint)
        check(response.statusCode() == 201)
        verifyResponse(response)
        val requestUri = JSON.readTree(response.body())["request_uri"].asString()
        return ParResult(service.issuanceIdForRequestUri(requestUri), requestUri)
    }

    fun authorize(runId: String, requestUri: String, clientId: String, consentDecision: String): Transaction {
        val issuanceId = service.issuanceIdForRequestUri(requestUri)
        val path = "/oauth/$runId/authorize?client_id=${encode(clientId)}&proof_of_age_replenishment_consent=${encode(consentDecision)}&request_uri=${encode(requestUri)}"
        val response = exchange("GET", path, null, effectiveEndpoint = service.oauthEndpoint(runId, "authorize"))
        if (response.statusCode() != 302) failure(response)
        val location = response.headers().firstValue("Location").orElseThrow()
        val query = URI(location).rawQuery.split('&').associate { URLDecoder.decode(it.substringBefore('='), StandardCharsets.UTF_8) to URLDecoder.decode(it.substringAfter('='), StandardCharsets.UTF_8) }
        return service.storeView(issuanceId).also {
            check(it.authorizationCode == query.getValue("code") && it.stateValue == query.getValue("state"))
        }
    }

    fun authorizeBrowserConsent(runId: String, requestUri: String, clientId: String): Transaction {
        return acceptBrowserConsent(runId, service.issuanceIdForRequestUri(requestUri), beginBrowserConsent(runId, requestUri, clientId))
    }

    fun beginBrowserConsent(runId: String, requestUri: String, clientId: String): HttpResponse<ByteArray> {
        val issuanceId = service.issuanceIdForRequestUri(requestUri)
        val path = "/oauth/$runId/authorize?client_id=${encode(clientId)}&request_uri=${encode(requestUri)}"
        val prompt = exchange("GET", path, null, effectiveEndpoint = service.oauthEndpoint(runId, "authorize"))
        val pending = service.storeView(issuanceId)
        check(prompt.statusCode() == 200 && prompt.headers().firstValue("Location").isEmpty)
        check(pending.authorizationCode == null && pending.poaConsentDecisionDigest.isNullOrEmpty())
        return prompt
    }

    fun acceptBrowserConsent(runId: String, issuanceId: String, prompt: HttpResponse<ByteArray>): Transaction {
        val challenge = checkNotNull(Regex("""name="challenge" value="([A-Za-z0-9_-]+)"""").find(prompt.body().decodeToString())).groupValues[1]
        val cookie = prompt.headers().allValues("Set-Cookie").single { it.startsWith("BGOW_PID_CONSENT=") }.substringBefore(';')
        val body = form(linkedMapOf("challenge" to challenge, "decision" to "grant"))
        val path = "/oauth/$runId/consent"
        val endpoint = service.oauthEndpoint(runId, "consent")
        val headers = mapOf("Content-Type" to "application/x-www-form-urlencoded")
        check(exchange("POST", path, body, headers, endpoint, returnErrors = true).statusCode() == 400)
        val accepted = exchange("POST", path, body, headers + ("Cookie" to cookie), endpoint)
        check(accepted.statusCode() == 302)
        check(exchange("POST", path, body, headers + ("Cookie" to cookie), endpoint, returnErrors = true).statusCode() == 400)
        val query = URI(accepted.headers().firstValue("Location").orElseThrow()).rawQuery.split('&').associate {
            it.substringBefore('=') to URLDecoder.decode(it.substringAfter('='), StandardCharsets.UTF_8)
        }
        return service.storeView(issuanceId).also {
            check(it.authorizationCode == query.getValue("code") && it.stateValue == query.getValue("state") &&
                !it.poaConsentDecisionDigest.isNullOrEmpty())
        }
    }

    fun token(command: TokenCommand): TokenResult {
        val response = exchange("POST", requestTarget(URI(command.endpoint)), form(linkedMapOf(
            "client_id" to command.clientId, "code" to command.code, "code_verifier" to command.codeVerifier,
            "grant_type" to command.grantType, "proof_of_age_replenishment_dpop_proof" to command.poaDpopProof,
            "redirect_uri" to command.redirectUri,
        )), mapOf("Content-Type" to "application/x-www-form-urlencoded", "OAuth-Client-Attestation" to command.wia,
            "OAuth-Client-Attestation-PoP" to command.wiaPop, "DPoP" to command.dpop), command.endpoint)
        val body = JSON.readTree(response.body())
        check(body.propertyNames().toSet() == setOf("access_token", "expires_in", "refresh_token", "token_type"))
        check(response.headers().firstValue("Pragma").orElse(null) == "no-cache")
        val accessToken = body["access_token"].asString()
        val issuanceId = response.headers().firstValue("BGOW-Issuance-Transaction-Id").orElseThrow()
        check(issuanceId == service.issuanceIdForToken(accessToken))
        return TokenResult(accessToken, service.storeView(issuanceId).accessTokenExpiresAt!!,
            body["refresh_token"].asString(), issuanceId = issuanceId)
    }

    /** B-C2: an extended (mDL/EHIC) PAR has no proof-of-age replenishment fields. */
    fun parExtended(command: ParCommand): ParResult {
        val body = form(linkedMapOf(
            "client_id" to command.clientId, "code_challenge" to command.codeChallenge,
            "code_challenge_method" to command.codeChallengeMethod, "dpop_jkt" to command.dpopJkt,
            "redirect_uri" to command.redirectUri, "response_type" to command.responseType,
            "scope" to command.scopes.joinToString(" "), "state" to command.stateValue,
        ))
        val response = exchange("POST", requestTarget(URI(command.endpoint)), body,
            mapOf("Content-Type" to "application/x-www-form-urlencoded", "OAuth-Client-Attestation" to command.wia,
                "OAuth-Client-Attestation-PoP" to command.wiaPop), command.endpoint)
        check(response.statusCode() == 201)
        val requestUri = JSON.readTree(response.body())["request_uri"].asString()
        return ParResult(service.issuanceIdForRequestUri(requestUri), requestUri)
    }

    fun authorizeExtended(runId: String, requestUri: String, clientId: String): Transaction {
        val issuanceId = service.issuanceIdForRequestUri(requestUri)
        val path = "/oauth/$runId/authorize?client_id=${encode(clientId)}&request_uri=${encode(requestUri)}"
        val response = exchange("GET", path, null, effectiveEndpoint = service.oauthEndpoint(runId, "authorize"))
        if (response.statusCode() != 302) failure(response)
        val location = response.headers().firstValue("Location").orElseThrow()
        val query = URI(location).rawQuery.split('&').associate { URLDecoder.decode(it.substringBefore('='), StandardCharsets.UTF_8) to URLDecoder.decode(it.substringAfter('='), StandardCharsets.UTF_8) }
        return service.storeView(issuanceId).also {
            check(it.authorizationCode == query.getValue("code") && it.stateValue == query.getValue("state"))
        }
    }

    /** Returns the exact extended token response object: access_token, expires_in, scope and token_type. */
    fun tokenExtended(command: TokenCommand, mobileHeaders: Map<String, String> = emptyMap()): tools.jackson.databind.node.ObjectNode {
        val response = exchange("POST", requestTarget(URI(command.endpoint)), form(linkedMapOf(
            "client_id" to command.clientId, "code" to command.code, "code_verifier" to command.codeVerifier,
            "grant_type" to command.grantType, "redirect_uri" to command.redirectUri,
        )), mapOf("Content-Type" to "application/x-www-form-urlencoded", "OAuth-Client-Attestation" to command.wia,
            "OAuth-Client-Attestation-PoP" to command.wiaPop, "DPoP" to command.dpop) + mobileHeaders, command.endpoint)
        val body = JSON.readTree(response.body()) as tools.jackson.databind.node.ObjectNode
        check(body.propertyNames().toSet() == setOf("access_token", "expires_in", "scope", "token_type"))
        check(response.headers().firstValue("Cache-Control").orElse(null) == "no-store")
        return body
    }

    fun poaRefresh(
        command: PoaRefreshCommand,
        exactPaddedBody: ByteArray,
        headerOverrides: Map<String, String> = emptyMap(),
        removedHeaders: Set<String> = emptySet(),
        method: String = "POST",
        path: String = requestTarget(URI(command.endpoint)),
        chunked: Boolean = false,
        rawOrderedHeaders: List<Pair<String, String>>? = null,
    ): ByteArray {
        val headers = linkedMapOf(
            "DPoP" to command.dpop,
            "OAuth-Client-Attestation" to command.wia,
            "OAuth-Client-Attestation-PoP" to command.wiaPop,
            "Content-Type" to "application/x-www-form-urlencoded",
            "Content-Encoding" to "bgow-pad-v1",
            "Accept-Encoding" to "bgow-pad-v1",
            "Cache-Control" to "no-store",
        ).also { headers -> headers.putAll(headerOverrides); removedHeaders.forEach(headers::remove) }
        val response = exchange(method, path, exactPaddedBody.copyOf(), headers, command.endpoint, chunked, rawOrderedHeaders = rawOrderedHeaders)
        if (headers["Content-Encoding"] == "bgow-pad-v1") {
            check(response.headers().firstValue("Content-Encoding").orElse(null) == "bgow-pad-v1")
            check(response.headers().firstValue("Content-Length").orElseThrow().toInt() == BaselineOracle.poaRefreshResponseBytes)
        } else {
            check(response.headers().firstValue("Content-Encoding").isEmpty)
        }
        return response.body().copyOf()
    }

    fun poaGrant(
        command: PoaGrantCommand,
        headerOverrides: Map<String, String> = emptyMap(),
        removedHeaders: Set<String> = emptySet(),
        method: String = "POST",
        path: String = requestTarget(URI(command.endpoint)),
        body: ByteArray = command.exactPaddedRequest.bytes(),
        chunked: Boolean = false,
        rawOrderedHeaders: List<Pair<String, String>>? = null,
    ): ByteArray {
        val headers = linkedMapOf(
            "Authorization" to "DPoP ${command.accessToken}",
            "DPoP" to command.dpop,
            "Content-Type" to "application/vnd.bg-open-wallet.proof-of-age-derivation-grant-request.v1+json",
            "Content-Encoding" to "bgow-pad-v1",
            "Accept-Encoding" to "bgow-pad-v1",
            "Cache-Control" to "no-store",
        ).also { headers -> headers.putAll(headerOverrides); removedHeaders.forEach(headers::remove) }
        val response = exchange(method, path, body.copyOf(), headers, command.endpoint, chunked, rawOrderedHeaders = rawOrderedHeaders)
        check(response.headers().firstValue("Content-Encoding").orElse(null) == "bgow-pad-v1")
        check(response.headers().firstValue("Content-Length").orElseThrow().toInt() == BaselineOracle.poaGrantResponseBytes)
        return response.body().copyOf()
    }

    fun nonce(runId: String, headers: Map<String, String> = emptyMap()): NonceResult {
        val endpoint = service.nonceEndpoint(runId)
        val response = exchange("POST", requestTarget(URI(endpoint)), ByteArray(0), headers, endpoint)
        val value = JSON.readTree(response.body())["c_nonce"].asString()
        val dpopNonce = response.headers().firstValue("DPoP-Nonce").orElse(null)
        return NonceResult(value, Instant.now().plusSeconds(300), dpopNonce = dpopNonce)
    }

    fun credential(command: CredentialCommand): IssuedCredential {
        val response = credentialExchange(command, JSON.writeValueAsBytes(credentialBody(command)))
        val configuration = PidConfiguration.entries.single { it.wireId == command.configurations.single() }
        val body = JSON.readTree(response.body())
        check(body.propertyNames().toSet() == setOf("credentials") && body["credentials"].size() == 1 &&
            body["credentials"][0].propertyNames().toSet() == setOf("credential"))
        check(response.headers().firstValue("BGOW-Issuance-Transaction-Id").orElseThrow() == command.issuanceId)
        val wireCredential = body["credentials"][0]["credential"].asString()
        val encoded = when (configuration) {
            PidConfiguration.MDOC -> decodeBase64UrlNoPadding(wireCredential).also {
                check('~' !in wireCredential && '.' !in wireCredential) { "mdoc response is not base64url CBOR" }
            }
            PidConfiguration.SD_JWT -> wireCredential.toByteArray(StandardCharsets.US_ASCII).also {
                check(wireCredential.count { character -> character == '~' } >= 2 &&
                    wireCredential.substringBefore('~').count { character -> character == '.' } == 2) {
                    "SD-JWT VC response is not the compact standard string"
                }
            }
        }
        val status = when (configuration) {
            PidConfiguration.MDOC -> decodeMdoc(encoded).mso["status"]["status_list"].let {
                StatusReference(it["idx"].AsInt32(), it["uri"].AsString())
            }
            PidConfiguration.SD_JWT -> JSON
                .readTree(B64D.decode(wireCredential.substringBefore('~').split('.')[1]))["status"]["status_list"]
                .let { StatusReference(it["idx"].asInt(), it["uri"].asString()) }
        }
        val targetJkt = PublicJwk.from(Jose.decode(command.proof).header["jwk"]).thumbprint()
        return IssuedCredential(configuration, targetJkt, status, CredentialBytes(encoded.copyOf()))
    }

    fun credentialRaw(
        command: CredentialCommand,
        body: ByteArray?,
        path: String = requestTarget(URI(command.endpoint)),
        contentType: String? = "application/json",
        method: String = "POST",
        chunked: Boolean = false,
        extraHeaders: Map<String, String> = emptyMap(),
    ): HttpResponse<ByteArray> =
        credentialExchange(command, body?.copyOf(), path, contentType, method, chunked, extraHeaders)

    fun credentialBodyPublisherFailure(command: CredentialCommand, body: ByteArray) {
        credentialRaw(command, body, extraHeaders = mapOf("X-BGOW-Test-Body-Publisher-Failure" to "true"))
    }

    fun activationChallenge(runId: String, issuanceId: String): ActivationChallenge {
        val endpoint = "${service.activationEndpoint(runId)}/$issuanceId"
        val response = exchange("GET", requestTarget(URI(endpoint)), null, effectiveEndpoint = endpoint)
        val body = JSON.readTree(response.body())
        return ActivationChallenge(body["activation_request_id"].asString(), body["activation_challenge"].asString(),
            body["ordered_pair_digest"].asString(), Instant.parse(body["expires_at"].asString()))
    }

    fun activate(command: ActivationCommand): ActivationResult {
        val body = JSON.createObjectNode().put("issuance_transaction_id", command.issuanceId).put("idempotency_key", command.idempotencyKey)
            .set("proofs", JSON.valueToTree(command.proofs.toList()))
        val response = exchange("POST", requestTarget(URI(command.endpoint)), JSON.writeValueAsBytes(body),
            mapOf("Content-Type" to "application/json"), command.endpoint)
        val result = JSON.readTree(response.body())
        return ActivationResult(result["receipt"].asString(), Instant.parse(result["activatedAt"].asString()),
            Instant.parse(result["expiresAt"].asString()), result["idempotent"].asBoolean())
    }

    fun activateRaw(runId: String, rawBody: ByteArray) {
        val endpoint = "https://pid.bg-open-wallet.test/openid4vci/$runId/pid-pair-activation"
        exchange("POST", requestTarget(URI(endpoint)), rawBody, mapOf("Content-Type" to "application/json"), endpoint)
    }

    fun nonceRaw(runId: String, rawBody: ByteArray?): String {
        val endpoint = "https://pid.bg-open-wallet.test/openid4vci/$runId/nonce"
        val response = exchange("POST", requestTarget(URI(endpoint)), rawBody, emptyMap(), endpoint)
        return JSON.readTree(response.body())["c_nonce"].asString()
    }

    fun issuerMetadata(): tools.jackson.databind.node.ObjectNode {
        val endpoint = "https://pid.bg-open-wallet.test/.well-known/openid-credential-issuer"
        return exactJcsMetadata(endpoint)
    }

    fun authorizationMetadata(): tools.jackson.databind.node.ObjectNode {
        val endpoint = "https://pid.bg-open-wallet.test/.well-known/oauth-authorization-server"
        return exactJcsMetadata(endpoint)
    }

    fun unrelatedNotFoundFailure() { exchange("GET", "/harness/unattributed-404", null, mapOf("Accept" to "application/json")) }

    fun unrelatedClientFailure() { exchange("GET", "/harness/unattributed-418", null, mapOf("Accept" to "application/json")) }

    fun credentialWithoutContentLength(command: CredentialCommand) {
        val target = requestTarget(URI(command.endpoint))
        val request = buildString {
            append("POST ").append(target).append(" HTTP/1.1\r\n")
            append("Host: ").append(base.rawAuthority).append("\r\n")
            append("Forwarded: proto=https;host=\"pid.bg-open-wallet.test\"\r\n")
            append("Accept: application/json\r\n")
            append("Content-Type: application/json\r\n")
            append("Authorization: DPoP ").append(command.accessToken).append("\r\n")
            append("DPoP: ").append(command.dpop).append("\r\n")
            append("Connection: close\r\n\r\n")
        }.toByteArray(StandardCharsets.US_ASCII)
        val raw = Socket(base.host, base.port).use { socket ->
            socket.soTimeout = 10_000
            socket.getOutputStream().apply { write(request); flush() }
            socket.getInputStream().readBytes()
        }
        val marker = "\r\n\r\n".toByteArray(StandardCharsets.US_ASCII)
        val headerEnd = raw.indexOfSlice(marker)
        check(headerEnd >= 0) { "HTTP response omitted header terminator" }
        val headers = String(raw, 0, headerEnd, StandardCharsets.ISO_8859_1)
        val status = headers.lineSequence().first().split(' ')[1].toInt()
        val body = raw.copyOfRange(headerEnd + marker.size, raw.size).let {
            if (headers.lineSequence().any { line -> line.equals("Transfer-Encoding: chunked", ignoreCase = true) }) decodeChunked(it) else it
        }
        println("HTTP POST ${URI(target).rawPath} headers=[Accept, Authorization, Content-Type, DPoP, Forwarded] request=empty-no-content-length -> $status")
        if (status >= 400) failure(status, body)
    }

    private fun exactJcsMetadata(endpoint: String): tools.jackson.databind.node.ObjectNode {
        val bytes = exchange("GET", requestTarget(URI(endpoint)), null,
            mapOf("Accept" to "application/json"), endpoint).body()
        val node = JSON.readTree(bytes) as tools.jackson.databind.node.ObjectNode
        Jcs.requireExact(bytes, node)
        return node
    }

    internal fun exchange(
        method: String,
        path: String,
        body: ByteArray?,
        headers: Map<String, String> = emptyMap(),
        effectiveEndpoint: String? = null,
        chunked: Boolean = false,
        returnErrors: Boolean = false,
        uploadPauseMillis: Long = 0,
        rawOrderedHeaders: List<Pair<String, String>>? = null,
    ): HttpResponse<ByteArray> {
        val rawPath = URI(path).rawPath
        val paddedRoute = rawPath.let { it.endsWith("/token") || it.contains("/derivation-grants") }
        val useCoverSocket = rawOrderedHeaders != null ||
            (paddedRoute && (rawPath.contains("/derivation-grants") ||
                headers["Content-Encoding"] == "bgow-pad-v1" ||
                headers["Accept-Encoding"] == "bgow-pad-v1"))
        val effectiveHeaders = linkedMapOf<String, String>()
        effectiveEndpoint?.let { endpoint ->
            val uri = URI(endpoint)
            effectiveHeaders["Forwarded"] = "proto=${uri.scheme};host=\"${uri.rawAuthority}\""
        }
        effectiveHeaders.putAll(headers)
        val response = if (useCoverSocket) {
            sendRawCover(method, path, body ?: ByteArray(0), headers, effectiveEndpoint, chunked, uploadPauseMillis, rawOrderedHeaders)
        } else {
            val builder = HttpRequest.newBuilder(base.resolve(path)).timeout(Duration.ofSeconds(10))
            effectiveHeaders.forEach(builder::header)
            val publisher = when {
                body == null -> HttpRequest.BodyPublishers.noBody()
                uploadPauseMillis > 0 -> HttpRequest.BodyPublishers.fromPublisher(HttpRequest.BodyPublishers.ofInputStream {
                    java.io.SequenceInputStream(java.io.ByteArrayInputStream(body, 0, body.size - 1),
                        object : java.io.ByteArrayInputStream(byteArrayOf(body.last())) {
                            override fun read(bytes: ByteArray, offset: Int, length: Int): Int {
                                if (available() > 0) Thread.sleep(uploadPauseMillis)
                                return super.read(bytes, offset, length)
                            }
                        })
                }, body.size.toLong())
                chunked -> HttpRequest.BodyPublishers.fromPublisher(HttpRequest.BodyPublishers.ofByteArray(body.copyOf()))
                else -> HttpRequest.BodyPublishers.ofByteArray(body.copyOf())
            }
            client.send(builder.method(method, publisher).build(), HttpResponse.BodyHandlers.ofByteArray())
        }
        if (paddedRoute && headers["Content-Encoding"] == "bgow-pad-v1") {
            val expected = if (URI(path).rawPath.contains("/derivation-grants"))
                BaselineOracle.poaGrantResponseBytes else BaselineOracle.poaRefreshResponseBytes
            check(response.headers().firstValue("Content-Encoding").orElse(null) == "bgow-pad-v1")
            check(response.headers().firstValue("Content-Length").orElseThrow().toInt() == expected)
            check(response.headers().firstValue("Cache-Control").orElse(null) == "no-store")
        }
        val requestShape = when {
            body == null -> "empty"
            !paddedRoute && headers["Content-Type"] == "application/x-www-form-urlencoded" && headers["Content-Encoding"] == null -> String(body, StandardCharsets.US_ASCII)
                .split('&').filter(String::isNotBlank).map { URLDecoder.decode(it.substringBefore('='), StandardCharsets.UTF_8) }.sorted().joinToString(",", "form[", "]")
            headers["Content-Type"] == "application/json" -> runCatching { JSON.readTree(body).propertyNames().toList().sorted().joinToString(",", "json[", "]") }.getOrDefault("json")
            else -> "bytes[${body.size}]"
        }
        val responseShape = when {
            response.statusCode() == 302 -> "redirect[code,state]"
            response.body().isEmpty() -> "empty"
            else -> runCatching { JSON.readTree(response.body()).propertyNames().toList().sorted().joinToString(",", "json[", "]") }.getOrDefault("bytes[${response.body().size}]")
        }
        println("HTTP $method ${URI(path).rawPath} headers=${effectiveHeaders.keys.sorted()} request=$requestShape -> ${response.statusCode()} response=$responseShape")
        if (response.statusCode() >= 400 && !returnErrors) failure(response)
        return response
    }
    private fun sendRawCover(
        method: String,
        path: String,
        body: ByteArray,
        headers: Map<String, String>,
        effectiveEndpoint: String?,
        chunked: Boolean,
        uploadPauseMillis: Long,
        rawOrderedHeaders: List<Pair<String, String>>?,
    ): HttpResponse<ByteArray> {
        val targetUri = base.resolve(path)
        val canonicalBeforeLength = listOf(
            "Authorization", "DPoP", "OAuth-Client-Attestation", "OAuth-Client-Attestation-PoP",
            "Content-Type", "Content-Encoding", "Accept-Encoding",
        )
        val canonicalAll = (canonicalBeforeLength + "Cache-Control").map { it.lowercase() }.toSet()
        val requestHeaderBlock = buildString {
            append("$method $path HTTP/1.1\r\n")
            append("Host: ${base.rawAuthority}\r\n")
            if (rawOrderedHeaders != null) {
                rawOrderedHeaders.forEach { (name, value) -> append("$name: $value\r\n") }
            } else {
                for (name in canonicalBeforeLength) {
                    headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.let {
                        append("${it.key}: ${it.value}\r\n")
                    }
                }
                if (chunked) append("Transfer-Encoding: chunked\r\n")
                else append("Content-Length: ${body.size}\r\n")
                headers.entries.firstOrNull { it.key.equals("Cache-Control", ignoreCase = true) }?.let {
                    append("${it.key}: ${it.value}\r\n")
                }
                headers.forEach { (name, value) ->
                    if (name.lowercase() !in canonicalAll) append("$name: $value\r\n")
                }
            }
            effectiveEndpoint?.let { endpoint ->
                val uri = URI(endpoint)
                append("Forwarded: proto=${uri.scheme};host=\"${uri.rawAuthority}\"\r\n")
            }
            append("\r\n")
        }
        Socket(base.host, base.port).use { socket ->
            socket.soTimeout = 12_000
            val out = socket.getOutputStream()
            out.write(requestHeaderBlock.toByteArray(StandardCharsets.US_ASCII))
            if (chunked) {
                if (body.isNotEmpty()) {
                    out.write("${body.size.toString(16)}\r\n".toByteArray(StandardCharsets.US_ASCII))
                    out.write(body)
                    out.write("\r\n".toByteArray(StandardCharsets.US_ASCII))
                }
                out.write("0\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
            } else if (uploadPauseMillis > 0 && body.isNotEmpty()) {
                out.write(body, 0, body.size - 1)
                out.flush()
                Thread.sleep(uploadPauseMillis)
                out.write(body.last().toInt())
            } else if (body.isNotEmpty()) {
                out.write(body)
            }
            out.flush()
            val input = socket.getInputStream().buffered()
            fun readLine(): String {
                val line = java.io.ByteArrayOutputStream()
                while (true) {
                    val b = input.read()
                    if (b < 0) throw java.io.EOFException("Cover exchange aborted")
                    if (b == '\n'.code) return line.toString(StandardCharsets.US_ASCII).trimEnd('\r')
                    line.write(b)
                }
            }
            val status = readLine().split(' ')[1].toInt()
            val headerMap = linkedMapOf<String, MutableList<String>>()
            while (true) {
                val line = readLine()
                if (line.isEmpty()) break
                val name = line.substringBefore(':').trim()
                val value = line.substringAfter(':').trim()
                headerMap.computeIfAbsent(name) { mutableListOf() }.add(value)
            }
            val contentLength = headerMap.entries.firstOrNull { it.key.equals("Content-Length", ignoreCase = true) }
                ?.value?.singleOrNull()?.toIntOrNull()
            val isChunked = headerMap.entries.any {
                it.key.equals("Transfer-Encoding", ignoreCase = true) && it.value.any { v -> v.contains("chunked", ignoreCase = true) }
            }
            val respBody = when {
                contentLength != null -> input.readNBytes(contentLength)
                isChunked -> decodeChunked(input.readBytes())
                else -> ByteArray(0)
            }
            val httpHeaders = java.net.http.HttpHeaders.of(headerMap) { _, _ -> true }
            val req = HttpRequest.newBuilder(targetUri).build()
            return object : HttpResponse<ByteArray> {
                override fun statusCode(): Int = status
                override fun request(): HttpRequest = req
                override fun previousResponse(): java.util.Optional<HttpResponse<ByteArray>> = java.util.Optional.empty()
                override fun headers(): java.net.http.HttpHeaders = httpHeaders
                override fun body(): ByteArray = respBody
                override fun sslSession(): java.util.Optional<javax.net.ssl.SSLSession> = java.util.Optional.empty()
                override fun uri(): URI = targetUri
                override fun version(): HttpClient.Version = HttpClient.Version.HTTP_1_1
            }
        }
    }

    private fun failure(response: HttpResponse<ByteArray>): Nothing {
        failure(
            response.statusCode(),
            response.body(),
            wwwAuthenticate = response.headers().firstValue("WWW-Authenticate").orElse(null),
            pragma = response.headers().firstValue("Pragma").orElse(null),
        )
    }
    private fun failure(status: Int, body: ByteArray, wwwAuthenticate: String? = null, pragma: String? = null): Nothing {
        if (status >= 500) throw IllegalStateException("HTTP $status PID provider infrastructure failure")
        val paddedRefresh = body.size == BaselineOracle.poaRefreshResponseBytes &&
            body.copyOfRange(0, 8).contentEquals("BGOWPAD1".toByteArray(StandardCharsets.US_ASCII))
        val decoded = if (body.size in setOf(BaselineOracle.poaRefreshResponseBytes, BaselineOracle.poaGrantResponseBytes) &&
            body.copyOfRange(0, 8).contentEquals("BGOWPAD1".toByteArray(StandardCharsets.US_ASCII))) {
            oracleUnpad(body)
        } else body
        val error = runCatching { JSON.readTree(decoded) }.getOrElse {
            throw IllegalStateException("HTTP $status PID provider unattributed non-JSON failure", it)
        }
        if (paddedRefresh) {
            if (status !in setOf(400, 401) || pragma != "no-cache" ||
                !error.isObject || error.propertyNames().toSet() != setOf("error") ||
                error["error"] == null || !error["error"].isString
            ) {
                throw IllegalStateException("HTTP $status PID refresh non-RFC6749 failure (pragma=$pragma): ${String(decoded, StandardCharsets.UTF_8)}")
            }
            val code = error["error"].asString()
            check(code in setOf("invalid_request", "invalid_client", "invalid_grant", "invalid_dpop_proof")) {
                "PID refresh returned non-RFC6749/RFC9449 error code: $code"
            }
            if (status == 401) {
                check(!wwwAuthenticate.isNullOrBlank()) {
                    "HTTP 401 PID refresh error ($code) MUST include WWW-Authenticate per RFC 9110 §15.5.2"
                }
            }
            throw PoaRefreshOAuthError(status, code, wwwAuthenticate)
        }
        if (status !in setOf(400, 401, 409, 410, 429) || !error.isObject || error.propertyNames().toSet() != setOf("error") ||
            error["error"] == null || !error["error"].isString) {
            throw IllegalStateException("HTTP $status PID provider unattributed failure: ${String(body, StandardCharsets.UTF_8)}")
        }
        val reason = runCatching { FailureReason.valueOf(error["error"].asString()) }.getOrElse {
            throw IllegalStateException("HTTP 400 PID provider unknown protocol reason: ${error["error"].asString()}", it)
        }
        check((status == 429) == (reason == FailureReason.NONCE_CAPACITY))
        throw ProtocolFailure(reason)
    }
    private fun oracleUnpad(body: ByteArray): ByteArray {
        val length = java.nio.ByteBuffer.wrap(body, 8, 4).int
        if (length !in 0..(body.size - 12)) throw IllegalStateException("invalid padded protocol error")
        return body.copyOfRange(12, 12 + length)
    }
    private fun ByteArray.indexOfSlice(needle: ByteArray): Int = indices.firstOrNull { start ->
        start + needle.size <= size && needle.indices.all { this[start + it] == needle[it] }
    } ?: -1
    private fun decodeChunked(raw: ByteArray): ByteArray {
        var offset = 0
        val decoded = java.io.ByteArrayOutputStream()
        while (true) {
            val lineEnd = raw.indexOfSliceFrom("\r\n".toByteArray(StandardCharsets.US_ASCII), offset)
            check(lineEnd >= 0) { "invalid chunked HTTP response" }
            val size = String(raw, offset, lineEnd - offset, StandardCharsets.US_ASCII).substringBefore(';').toInt(16)
            offset = lineEnd + 2
            if (size == 0) return decoded.toByteArray()
            check(offset + size + 2 <= raw.size)
            decoded.write(raw, offset, size)
            offset += size + 2
        }
    }
    private fun ByteArray.indexOfSliceFrom(needle: ByteArray, from: Int): Int = (from until size).firstOrNull { start ->
        start + needle.size <= size && needle.indices.all { this[start + it] == needle[it] }
    } ?: -1
    private fun credentialBody(command: CredentialCommand) = JSON.createObjectNode().also { body ->
        if (command.configurations.size == 1) body.put("credential_configuration_id", command.configurations.single())
        else body.set("credential_configuration_id", JSON.valueToTree(command.configurations))
        body.set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(command.proof)))
    }
    private fun credentialExchange(
        command: CredentialCommand,
        body: ByteArray?,
        path: String = requestTarget(URI(command.endpoint)),
        contentType: String? = "application/json",
        method: String = "POST",
        chunked: Boolean = false,
        extraHeaders: Map<String, String> = emptyMap(),
    ) =
        exchange(method, path, body?.copyOf(), buildMap {
            contentType?.let { put("Content-Type", it) }
            put("Accept", "application/json")
            put("Authorization", "DPoP ${command.accessToken}")
            put("DPoP", command.dpop)
            putAll(extraHeaders)
        }, command.endpoint, chunked)
    private fun requestTarget(uri: URI): String = buildString {
        append(uri.rawPath)
        uri.rawQuery?.let { append('?').append(it) }
    }
    internal fun form(values: Map<String, String>): ByteArray = values.entries.joinToString("&") { "${encode(it.key)}=${encode(it.value)}" }.toByteArray(StandardCharsets.US_ASCII)
    private fun encode(value: String): String = URLEncoder.encode(value, StandardCharsets.UTF_8)
    override fun close() {
        context.close()
        running.remove(this)
    }
}
