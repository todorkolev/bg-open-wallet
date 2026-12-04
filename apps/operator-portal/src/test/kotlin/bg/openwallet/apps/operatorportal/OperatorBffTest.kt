package bg.openwallet.apps.operatorportal

import bg.openwallet.apps.operatorportal.OperatorModule.*
import bg.openwallet.apps.operatorportal.OperatorRole.*
import com.sun.net.httpserver.Headers
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.net.URLDecoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.TrustManagerFactory

private const val NOW = 1_800_000_000L
private val staticRoot = Path.of(System.getProperty("operator.static.root"))
private val localhost = InetAddress.ofLiteral("127.0.0.1")
private val bind = InetSocketAddress(localhost, 0)
private val hop = "hop_" + "1".repeat(32)
private val testTls by lazy(::fixtureTls)

private class TestClock : Clock() {
    private val time = AtomicLong(NOW)
    override fun instant(): Instant = Instant.ofEpochSecond(time.get())
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = Clock.fixed(instant(), zone)
    fun advance(seconds: Long) { time.addAndGet(seconds) }
}

private enum class Alg(val signature: String) {
    ES256("SHA256withECDSAinP1363Format"),
    RS256("SHA256withRSA"),
}

private data class BrowserLogin(val transaction: String, val state: String, val nonce: String, val challenge: String, val redirect: String)
private data class TokenExchange(val login: BrowserLogin, val config: OperatorConfig, val id: String, val access: String)
private data class CommandCall(val token: String, val json: JsonObject)

private class Fixture : AutoCloseable {
    val clock = TestClock()
    val keys = mapOf(
        Alg.ES256 to KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair(),
        Alg.RS256 to KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair(),
    )
    val tls = testTls
    val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).sslContext(tls).build()
    private val peer = OperatorPeer(tls)
    private val workers = Executors.newVirtualThreadPerTaskExecutor()
    private val remote = HttpsServer.create(bind, 10)
    private val tokenExchanges = ConcurrentHashMap<String, TokenExchange>()
    private val sequence = AtomicInteger()
    @Volatile var duplicateKeys = false
    @Volatile var es256Jwk: JsonObject? = null
    @Volatile var unavailable = false
    @Volatile var lastCommand: CommandCall? = null
    @Volatile var lastFilter: String? = null
    @Volatile var readReply: JsonObject? = null
    @Volatile var commandReply: ((JsonObject) -> Pair<Int, JsonObject>)? = null

    val origin = "https://127.0.0.1:${remote.address.port}"
    val issuer = "$origin/realms/operator"

    init {
        remote.httpsConfigurator = HttpsConfigurator(tls)
        remote.executor = workers
        remote.createContext("/") { exchange ->
            exchange.use {
                val path = exchange.requestURI.path
                val token = exchange.requestHeaders.getFirst("Authorization")
                val status: Int
                val response: JsonObject
                when {
                    path.endsWith("/token") -> {
                        val data = decodeForm(exchange.requestBody.readAllBytes().toString(UTF_8))
                        val pending = tokenExchanges.remove(data["code"])
                        val valid = pending != null && exchange.requestMethod == "POST" &&
                            data["grant_type"] == "authorization_code" && data["client_id"] == pending.config.audience &&
                            data["redirect_uri"] == pending.login.redirect && data["code_verifier"]?.let {
                                encodeBase64Url(MessageDigest.getInstance("SHA-256").digest(it.toByteArray(UTF_8)))
                            } == pending.login.challenge
                        status = if (valid) 200 else 400
                        response = if (valid) mapOf("id_token" to pending.id, "access_token" to pending.access)
                        else mapOf("error" to "invalid_grant")
                    }
                    path.endsWith("/certs") -> {
                        status = 200
                        val jwks = keys.map { (alg, key) ->
                            if (alg == Alg.ES256) es256Jwk ?: jwk(alg, key) else jwk(alg, key)
                        }
                        response = mapOf("keys" to if (duplicateKeys) jwks + jwks else jwks)
                    }
                    path.endsWith("/changes") && exchange.requestMethod == "POST" && token?.startsWith("Bearer ") == true -> {
                        val command = parseJson(exchange.requestBody.readAllBytes())
                        lastCommand = CommandCall(token.removePrefix("Bearer "), command)
                        val overridden = commandReply?.invoke(command)
                        when {
                            overridden != null -> {
                                status = overridden.first
                                response = overridden.second
                            }
                            unavailable -> {
                                status = 503
                                response = mapOf("secret" to "must not be relayed")
                            }
                            command["reference"] == "stale-record" -> {
                                status = 409
                                response = mapOf("reason" to "STALE_VERSION", "secret" to "must not be relayed")
                            }
                            command["action"] == "APPROVE_CHANGE" -> {
                                status = 200
                                response = mapOf("state" to "COMMITTED", "reference" to command["reference"],
                                    "auditReference" to hop, "secret" to "must not be relayed")
                            }
                            else -> {
                                status = 202
                                response = mapOf("state" to "PENDING", "reference" to command["reference"])
                            }
                        }
                    }
                    path.startsWith("/v1/operator/") && exchange.requestMethod == "GET" && token?.startsWith("Bearer ") == true -> {
                        lastFilter = exchange.requestURI.rawQuery
                        status = 200
                        val audit = mapOf("hopId" to hop, "occurredAt" to "2026-11-10T08:00:00Z", "event" to "ACCESS_CHECKED",
                            "outcome" to "ALLOWED", "privatePayload" to "must not be relayed")
                        val rp = mapOf("reference" to "rp-example", "version" to 1, "status" to "SUSPENDED", "admission" to "RP_REVOKED")
                        response = readReply ?: when (path.substringAfterLast('/')) {
                            "audit" -> mapOf("events" to listOf(audit))
                            "rp-registrar" -> mapOf("relyingParties" to listOf(rp), "changes" to emptyList<Any>())
                            "provider-registrar" -> mapOf(
                                "providers" to listOf(mapOf(
                                    "reference" to "provider-example", "version" to 1, "category" to "DEMO_ISSUER",
                                    "status" to "REGISTERED", "transport" to "NOT_ELIGIBLE", "publication" to "PUBLISHED",
                                )),
                                "catalogue" to listOf(mapOf(
                                    "reference" to "snapshot-example", "version" to 1, "releaseDigest" to "a".repeat(64),
                                    "snapshotDigest" to "b".repeat(64), "provenance" to "RELEASE_BOUND_PINNED_SYNTHETIC_FIXTURE",
                                    "trust" to "SYNTHETIC_ALLOWLISTED", "qualification" to "NOT_QUALIFIED",
                                )),
                                "changes" to emptyList<Any>(),
                            )
                            "incident" -> mapOf("incidents" to emptyList<Any>(), "changes" to emptyList<Any>())
                            else -> mapOf("changes" to emptyList<Any>())
                        }
                    }
                    else -> {
                        status = 404
                        response = emptyMap()
                    }
                }
                val bytes = encodeJson(response).toByteArray(UTF_8)
                exchange.responseHeaders.set("Content-Type", "application/json")
                exchange.sendResponseHeaders(status, bytes.size.toLong())
                exchange.responseBody.write(bytes)
            }
        }
        remote.start()
    }

    fun app(module: OperatorModule, trusted: List<String> = loopbackProxyCidrs, static: Boolean = false, directTls: Boolean = false, writesEnabled: Boolean = true): App {
        val config = OperatorConfig(module)
        val server = OperatorBffServer(bind, config, OperatorOidcVerifier(issuer, config, clock, peer),
            OperatorBackend(module, origin, peer, writesEnabled), clock, trusted, staticRoot.takeIf { static }, tls.takeIf { directTls })
        return App(config, server, client, directTls)
    }

    fun issue(
        app: App,
        login: BrowserLogin,
        alg: Alg,
        roles: List<OperatorRole>,
        accessEdits: MutableMap<String, Any?>.() -> Unit = {},
        idEdits: MutableMap<String, Any?>.() -> Unit = {},
        accessToken: (String) -> String = { it },
    ): Pair<String, String> {
        val key = sequence.incrementAndGet()
        val time = clock.instant().epochSecond
        val config = app.config
        val common: JsonObject = mapOf("iss" to issuer, "aud" to config.audience, "azp" to config.audience, "sub" to "operator-fixture",
            "iat" to time, "exp" to time + 3_600, "nbf" to time)
        val id = (common + mapOf("typ" to "ID", "nonce" to login.nonce)).toMutableMap().apply(idEdits)
        val access = (common + mapOf(
            "typ" to "Bearer", "jti" to "fixture-token-id-000$key", "scope" to "openid ${config.scope}",
            "operator_permission" to config.module.permission, "operator_roles" to roles.map { it.name },
            "acr" to MFA_ACR, "amr" to listOf("pwd", "webauthn"), "auth_time" to time,
            "operator_mfa" to mapOf("result" to "VERIFIED", "audience" to config.audience, "scope" to config.scope,
                "verified_at" to time, "expires_at" to time + 900),
        )).toMutableMap().apply(accessEdits)
        val code = "code-$key"
        val token = accessToken(sign(alg, access))
        tokenExchanges[code] = TokenExchange(login, config, sign(alg, id), token)
        return code to token
    }

    private fun sign(alg: Alg, claims: JsonObject): String {
        val header = encodeBase64Url(encodeJson(mapOf("alg" to alg.name, "kid" to "${alg.name}-fixture")).toByteArray(UTF_8))
        val payload = encodeBase64Url(encodeJson(claims).toByteArray(UTF_8))
        val bytes = Signature.getInstance(alg.signature).run {
            initSign(keys.getValue(alg).private)
            update("$header.$payload".toByteArray(UTF_8))
            sign()
        }
        return "$header.$payload.${encodeBase64Url(bytes)}"
    }

    override fun close() {
        remote.stop(0)
        workers.shutdownNow()
        client.close()
    }
}

private class App(val config: OperatorConfig, private val server: OperatorBffServer, private val client: HttpClient, private val tls: Boolean)
    : AutoCloseable {
    val port: Int get() = server.port

    fun call(
        path: String,
        cookies: List<String> = emptyList(),
        fields: List<Pair<String, String>>? = null,
        headers: Map<String, String> = emptyMap(),
        proxy: Boolean = !tls,
    ): HttpResponse<String> {
        val request = HttpRequest.newBuilder(URI("${if (tls) "https" else "http"}://127.0.0.1:${server.port}$path"))
            .timeout(Duration.ofSeconds(5))
        val defaults = mutableMapOf("Host" to config.authority)
        if (proxy) defaults["X-Forwarded-Proto"] = "https"
        if (cookies.isNotEmpty()) defaults["Cookie"] = cookies.joinToString("; ")
        if (fields != null) {
            defaults["Origin"] = config.origin
            defaults["Content-Type"] = "application/x-www-form-urlencoded"
            val body = fields.joinToString("&") { (key, value) -> formEncoding(mapOf(key to value)) }
            request.POST(HttpRequest.BodyPublishers.ofString(body))
        }
        (defaults + headers).forEach(request::header)
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString())
    }

    fun begin(previous: String? = null, json: Boolean = false): BrowserLogin {
        val result = call("${config.auth}/login?lang=en", listOfNotNull(previous),
            headers = if (json) mapOf("Accept" to "application/json") else emptyMap())
        val target = if (json) result.expect(200).json()["authorizationUrl"] as String else result.expect(303).header("Location")!!
        val query = decodeForm(URI(target).rawQuery)
        check(query["client_id"] == config.audience && query["scope"] == "openid ${config.scope}")
        check(query["prompt"] == "login" && query["max_age"] == "0" && query["acr_values"] == MFA_ACR)
        check(query["kc_locale"] == "en" && query["code_challenge_method"] == "S256")
        val redirect = query.getValue("redirect_uri")
        check(redirect == "${config.origin}${config.auth}/callback")
        val cookie = result.cookie(config.transactionCookie)
        check(cookie.contains("Max-Age=120") && cookie.contains("SameSite=Lax"))
        return BrowserLogin(cookie.substringBefore(';'), query.getValue("state"), query.getValue("nonce"),
            query.getValue("code_challenge"), redirect)
    }

    fun complete(login: BrowserLogin, code: String, state: String = login.state): HttpResponse<String> =
        call("${config.auth}/callback?${formEncoding(mapOf("state" to state, "code" to code))}", listOf(login.transaction))

    fun session(cookie: String) = call("${config.api}/session", listOf(cookie))
    fun view(cookie: String, query: String = "") = call("${config.api}/view$query", listOf(cookie))
    fun logout(cookie: String, csrf: String) = call("${config.auth}/logout", listOf(cookie), listOf("csrf" to csrf))
    fun csrf(cookie: String) = session(cookie).expect(200).json()["csrf"] as String
    override fun close() { server.close() }
}

private fun HttpResponse<String>.header(name: String): String? = headers().firstValue(name).orElse(null)
private fun HttpResponse<String>.cookie(name: String): String = headers().allValues("Set-Cookie").single { it.startsWith("$name=") }
private fun HttpResponse<String>.json() = parseJson(body().toByteArray(UTF_8))
private fun HttpResponse<String>.expect(status: Int, code: String? = null): HttpResponse<String> {
    check(statusCode() == status) { "Expected HTTP $status, received ${statusCode()}: ${body()}" }
    if (code != null) check(json()["error"] == code) { "Expected $code, received ${body()}" }
    check(header("Cache-Control") == "no-store, private")
    check(header("Content-Security-Policy") == OPERATOR_CSP)
    return this
}

private fun Fixture.signIn(app: App, alg: Alg, roles: List<OperatorRole>): String {
    val login = app.begin()
    val (code) = issue(app, login, alg, roles)
    val reply = app.complete(login, code).expect(303)
    check(reply.header("Location") == "${app.config.page}?lang=en")
    check(reply.cookie(app.config.transactionCookie).contains("Max-Age=0"))
    val cookie = reply.cookie(app.config.cookie)
    check(listOf("HttpOnly", "Secure", "SameSite=Strict", "Path=/").all(cookie::contains))
    val ttl = Regex("Max-Age=([0-9]+)").find(cookie)!!.groupValues[1].toLong()
    check(ttl in 1..SESSION_TTL)
    return cookie.substringBefore(';')
}

private fun loginMatrix() = Fixture().use { fixture ->
    val profiles = listOf(AUDIT to listOf(AUDITOR), RP to listOf(REGISTRAR, MAKER), PROVIDER to listOf(REGISTRAR, CHECKER),
        INCIDENT to listOf(MAKER), INCIDENT to listOf(CHECKER), APPROVAL to listOf(KEY_CUSTODIAN),
        APPROVAL to listOf(MAKER), APPROVAL to listOf(CHECKER))
    for (algorithm in Alg.entries) for ((module, roles) in profiles) fixture.app(module).use { app ->
        val cookie = fixture.signIn(app, algorithm, roles)
        val data = app.session(cookie).expect(200).json()
        check(data["roles"] == roles.map { it.name })
        check(jsonInteger(data["remaining"]) == MFA_MAX_AGE)
        check((data["csrf"] as? String)?.let(opaqueCredential::matches) == true)
        check("token" !in data && "subject" !in data)
        app.view(cookie).expect(200)
    }
}

private fun crossModuleIsolation() = Fixture().use { fixture ->
    fixture.app(AUDIT).use { audit ->
        fixture.app(APPROVAL).use { approval ->
            val auditor = fixture.signIn(audit, Alg.ES256, listOf(AUDITOR))
            approval.session(auditor).expect(403, "MODULE_BINDING_REJECTED")
            approval.session("${approval.config.cookie}=${auditor.substringAfter('=')}").expect(401, "SESSION_EXPIRED")
            audit.call(approval.config.api + "/session", listOf(auditor)).expect(403, "MODULE_BINDING_REJECTED")
            audit.call(audit.config.api + "/session", listOf(auditor), headers = mapOf("Host" to approval.config.authority))
                .expect(404, "ROUTE_REFUSED")
            audit.call(audit.config.api + "/session", listOf(auditor), headers = mapOf("Authorization" to "Bearer browser-replay"))
                .expect(403, "MODULE_BINDING_REJECTED")

            val login = approval.begin()
            val (code) = fixture.issue(approval, login, Alg.RS256, listOf(CHECKER), accessEdits = {
                this["aud"] = audit.config.audience
            })
            approval.complete(login, code).expect(403, "MODULE_BINDING_REJECTED")
            val next = approval.begin()
            val (otherCode) = fixture.issue(approval, next, Alg.ES256, listOf(CHECKER), idEdits = {
                this["aud"] = listOf(approval.config.audience, audit.config.audience)
            })
            approval.complete(next, otherCode).expect(403, "MODULE_BINDING_REJECTED")
        }
    }
}

private fun claimsAndRoles() = Fixture().use { fixture ->
    fixture.app(RP).use { app ->
        fun refuse(status: Int, code: String, edit: MutableMap<String, Any?>.() -> Unit) {
            val login = app.begin()
            val (handle) = fixture.issue(app, login, Alg.ES256, listOf(MAKER, REGISTRAR), accessEdits = edit)
            app.complete(login, handle).expect(status, code)
        }
        refuse(401, "TOKEN_REFUSED") { this["iss"] = fixture.issuer + "/other" }
        refuse(401, "TOKEN_REFUSED") { this["exp"] = NOW }
        refuse(401, "TOKEN_REFUSED") { this["nbf"] = NOW + 1 }
        refuse(401, "TOKEN_REFUSED") { this["iat"] = NOW + 1 }
        refuse(403, "MODULE_BINDING_REJECTED") { this["azp"] = "another-client" }
        refuse(403, "MODULE_BINDING_REJECTED") { this["scope"] = "openid ${app.config.scope} operator:audit" }
        refuse(403, "MODULE_BINDING_REJECTED") { this["operator_permission"] = "audit.read" }
        refuse(403, "ROLE_REFUSED") { this["operator_roles"] = listOf("REGISTRAR") }
        refuse(403, "ROLE_REFUSED") { this["operator_roles"] = listOf("REGISTRAR", "MAKER", "CHECKER") }
        refuse(403, "ROLE_REFUSED") { this["operator_roles"] = listOf("REGISTRAR", "MAKER", "MAKER") }
        refuse(403, "ROLE_REFUSED") { this["operator_roles"] = listOf("REGISTRAR", "MAKER", "SUPERADMIN") }
        val login = app.begin()
        val (handle) = fixture.issue(app, login, Alg.ES256, listOf(MAKER, REGISTRAR), accessEdits = {
            this["aud"] = listOf(app.config.audience)
        }, idEdits = { this["aud"] = listOf(app.config.audience) })
        app.complete(login, handle).expect(303)
    }
}

private fun phishingResistantMfa() = Fixture().use { fixture ->
    fixture.app(APPROVAL).use { app ->
        fun verify(status: Int, code: String? = null, edit: MutableMap<String, Any?>.() -> Unit) {
            val login = app.begin()
            val (handle) = fixture.issue(app, login, Alg.RS256, listOf(MAKER), accessEdits = edit)
            app.complete(login, handle).expect(status, code)
        }
        fun MutableMap<String, Any?>.mfa(vararg values: Pair<String, Any?>) {
            this["operator_mfa"] = jsonObject(get("operator_mfa")) + values
        }
        verify(403, "MFA_MISSING") { remove("operator_mfa") }
        verify(403, "MFA_FAILED") { remove("auth_time") }
        verify(403, "MFA_FAILED") { this["amr"] = listOf("pwd") }
        verify(403, "MFA_FAILED") { this["acr"] = "urn:password" }
        verify(403, "MFA_FAILED") { this["auth_time"] = NOW + 1 }
        verify(403, "MFA_EXPIRED") { this["auth_time"] = NOW - 10; mfa("verified_at" to NOW - 10, "expires_at" to NOW) }
        verify(403, "MFA_STALE") { this["auth_time"] = NOW - MFA_MAX_AGE; mfa("verified_at" to NOW - MFA_MAX_AGE) }
        verify(403, "MFA_BINDING_REJECTED") { mfa("scope" to "operator:incident") }
        verify(303) { remove("amr") } // Current Keycloak clients assert the exact acr and module-bound evidence.
    }
}

private fun pkceAndReplay() = Fixture().use { fixture ->
    fixture.app(APPROVAL).use { app ->
        val login = app.begin(json = true)
        val (code, token) = fixture.issue(app, login, Alg.RS256, listOf(CHECKER))
        app.complete(login, code).expect(303)
        app.complete(login, code).expect(401, "LOGIN_REFUSED")
        val replay = app.begin()
        val (replayCode) = fixture.issue(app, replay, Alg.RS256, listOf(CHECKER), accessToken = { token })
        app.complete(replay, replayCode).expect(401, "TOKEN_REPLAYED")
        val invalid = app.begin()
        val (wrongNonce) = fixture.issue(app, invalid, Alg.RS256, listOf(CHECKER), idEdits = { this["nonce"] = randomCredential() })
        app.complete(invalid, wrongNonce).expect(401, "TOKEN_REFUSED")
        val badState = app.begin()
        val (unused) = fixture.issue(app, badState, Alg.RS256, listOf(CHECKER))
        app.complete(badState, unused, randomCredential()).expect(401, "LOGIN_REFUSED")
        app.complete(badState, unused).expect(401, "LOGIN_REFUSED")
    }
}

private fun signatureRejection() = Fixture().use { fixture ->
    fixture.app(INCIDENT).use { app ->
        for (alg in Alg.entries) {
            val login = app.begin()
            val (code) = fixture.issue(app, login, alg, listOf(MAKER), accessToken = { token ->
                val signature = decodeBase64Url(token.substringAfterLast('.'))
                signature[signature.lastIndex] = (signature.last().toInt() xor 1).toByte()
                "${token.substringBeforeLast('.')}.${encodeBase64Url(signature)}"
            })
            app.complete(login, code).expect(401, "TOKEN_REFUSED")
        }
        val login = app.begin()
        val (code) = fixture.issue(app, login, Alg.ES256, listOf(MAKER))
        fixture.duplicateKeys = true
        app.complete(login, code).expect(401, "TOKEN_REFUSED")
    }
}

private fun wrongCurveJwk() = Fixture().use { fixture ->
    // Keep the signing key and kid valid so the declared curve is the only reason to refuse it.
    fixture.es256Jwk = jwk(Alg.ES256, fixture.keys.getValue(Alg.ES256)) + ("crv" to "P-384")
    fixture.app(INCIDENT).use { app ->
        val login = app.begin()
        val (code) = fixture.issue(app, login, Alg.ES256, listOf(MAKER))
        app.complete(login, code).expect(401, "TOKEN_REFUSED")
    }
}

private fun conflictingAlgorithmJwk() = Fixture().use { fixture ->
    // This is the same P-256 key that signed the token. Only the JWK algorithm conflicts.
    fixture.es256Jwk = jwk(Alg.ES256, fixture.keys.getValue(Alg.ES256)) + ("alg" to "ES384")
    fixture.app(INCIDENT).use { app ->
        val login = app.begin()
        val (code) = fixture.issue(app, login, Alg.ES256, listOf(MAKER))
        app.complete(login, code).expect(401, "TOKEN_REFUSED")
    }
}

private fun ecdsaEncoding() {
    val raw = ByteArray(64).apply { this[0] = 0x80.toByte(); this[63] = 1 }
    val der = P256Signature.toDer(raw)
    check(der[3] == 33.toByte() && der[4] == 0.toByte())
    check(P256Signature.toP1363(der).contentEquals(raw))
    for (invalid in listOf(der + byteArrayOf(0), der.copyOf().apply { this[1] = 0x81.toByte() },
        byteArrayOf(0x30, 7, 2, 2, 0, 1, 2, 1, 1), byteArrayOf(0x30, 6, 2, 1, -1, 2, 1, 1))
    ) {
        check(runCatching { P256Signature.toP1363(invalid) }.isFailure)
    }
    check(runCatching { P256Signature.toDer(ByteArray(64)) }.isFailure)
    check(runCatching { P256Signature.toDer(ByteArray(64) { -1 }) }.isFailure)
    check(runCatching { P256Signature.toDer(raw.copyOf(63)) }.isFailure)
}

private fun auditReadOnly() = Fixture().use { fixture ->
    fixture.app(AUDIT).use { app ->
        val cookie = fixture.signIn(app, Alg.ES256, listOf(AUDITOR))
        val csrf = app.csrf(cookie)
        app.call(app.config.api + "/changes", listOf(cookie), listOf("csrf" to csrf)).expect(403, "AUDITOR_WRITE_DENIED")
        check(fixture.lastCommand == null)
        val view = app.view(cookie, "?event=ACCESS_CHECKED&outcome=ALLOWED").expect(200).body()
        check(fixture.lastFilter == "event=ACCESS_CHECKED&outcome=ALLOWED")
        check(hop in view && "privatePayload" !in view && "must not be relayed" !in view)
        app.view(cookie, "?subject=operator-fixture").expect(400, "INVALID_INPUT")
        app.view(cookie, "?event=ACCESS_CHECKED&event=OPERATION_DECIDED").expect(400, "INVALID_INPUT")
        app.logout(cookie, csrf).expect(200)
    }
}

private fun readOnlyPeer() = Fixture().use { fixture ->
    fixture.app(RP, writesEnabled = false).use { app ->
        val cookie = fixture.signIn(app, Alg.ES256, listOf(REGISTRAR, MAKER))
        val session = app.session(cookie).expect(200).json()
        check((session["commands"] as List<*>).isEmpty())
        app.view(cookie).expect(200)
        app.call("${app.config.api}/changes", listOf(cookie),
            listOf("csrf" to (session["csrf"] as String), "action" to "REGISTER_RP"))
            .expect(403, "BACKEND_READ_ONLY")
    }
}

private fun csrfAndOrigin() = Fixture().use { fixture ->
    fixture.app(RP).use { app ->
        val cookie = fixture.signIn(app, Alg.RS256, listOf(MAKER, REGISTRAR))
        val csrf = app.csrf(cookie)
        val route = app.config.api + "/changes"
        val command = listOf("action" to "SUSPEND_RP", "reference" to "rp-example", "version" to "1", "approval" to "abba.bbab.baba")
        app.call(route, fields = command).expect(401, "SESSION_REFUSED")
        app.call(route, listOf(cookie), command).expect(403, "CSRF_REFUSED")
        app.call(route, listOf(cookie), command + ("csrf" to randomCredential())).expect(403, "CSRF_REFUSED")
        app.call(route, listOf(cookie), command + listOf("csrf" to csrf, "csrf" to csrf)).expect(403, "CSRF_REFUSED")
        app.call(route, listOf(cookie), command + ("csrf" to csrf), headers = mapOf("Origin" to "https://other.test"))
            .expect(403, "ORIGIN_REFUSED")
        app.call(app.config.auth + "/logout", listOf(cookie), emptyList()).expect(403, "CSRF_REFUSED")
        val checked = command + ("csrf" to csrf)
        val wrongModule = checked.map { if (it.first == "action") "action" to "CONTAIN" else it }
        app.call(route, listOf(cookie), wrongModule).expect(403, "ACTION_REFUSED")
        for (invalid in listOf(checked + ("extra" to "unexpected"), checked.filterNot { it.first == "version" },
            checked.map { if (it.first == "version") "version" to "9007199254740992" else it },
        )) {
            app.call(route, listOf(cookie), invalid).expect(400, "INVALID_INPUT")
        }
        check(fixture.lastCommand == null)
        app.call(route, listOf(cookie), checked).expect(202)
        val sent = fixture.lastCommand!!
        check(sent.token.count { it == '.' } == 2)
        check(sent.json.keys == setOf("action", "reference", "version", "approval"))
        check(sent.json["action"] == "SUSPEND_RP" && sent.json["reference"] == "rp-example")
        check(jsonInteger(sent.json["version"]) == 1L && sent.json["approval"] == "abba.bbab.baba")

        app.call(route, listOf(cookie), command.map { if (it.first == "reference") "reference" to "stale-record" else it } +
            ("csrf" to csrf)).expect(409).json().also {
            check(it == mapOf("state" to "FAILED", "reason" to "STALE_VERSION"))
        }
        fixture.unavailable = true
        app.call(route, listOf(cookie), command + ("csrf" to csrf)).expect(202).json().also {
            check(it == mapOf("state" to "PENDING", "reason" to "BACKEND_UNAVAILABLE"))
        }
    }
}

private fun approvalRoleAndReceipt() = Fixture().use { fixture ->
    fixture.app(APPROVAL).use { app ->
        val readOnly = fixture.signIn(app, Alg.ES256, listOf(KEY_CUSTODIAN))
        val checker = fixture.signIn(app, Alg.ES256, listOf(CHECKER))
        val action = listOf("action" to "APPROVE_CHANGE", "reference" to "priv-200", "version" to "4", "approval" to "aaa.bbb.ccc")
        app.call(app.config.api + "/changes", listOf(readOnly), action + ("csrf" to app.csrf(readOnly))).expect(403, "ACTION_REFUSED")
        val reply = app.call(app.config.api + "/changes", listOf(checker), action + ("csrf" to app.csrf(checker))).expect(200).json()
        check(reply == mapOf("state" to "COMMITTED", "reference" to "priv-200", "auditReference" to hop))
    }
}

private fun checkedMakerPreview() = Fixture().use { fixture ->
    fixture.app(APPROVAL).use { app ->
        val checker = fixture.signIn(app, Alg.ES256, listOf(CHECKER))
        val until = "2026-12-01T10:00:00Z"
        val artifact = "c".repeat(64)
        val maker = sortedMapOf("action" to "REQUEST_RELEASE", "digest" to artifact, "expiresAt" to until,
            "purpose" to "SYNTHETIC_RELEASE", "reference" to "release-42", "version" to 12)
        val hash = java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
            .digest(encodeJson(maker).toByteArray(UTF_8)))
        val preview = mapOf("reference" to "change-42", "version" to 1, "action" to "REQUEST_RELEASE",
            "targetRef" to "release-42", "targetVersion" to 12, "artifactDigest" to artifact, "targetExpiresAt" to until,
            "purpose" to "SYNTHETIC_RELEASE", "changeDigest" to hash, "expiresAt" to "2026-12-01T09:59:00Z",
            "state" to "PENDING", "approval" to "private.proof.material", "unexpected" to "private text")
        fixture.readReply = mapOf("changes" to listOf(preview))
        val raw = app.view(checker).expect(200).json()
        val table = jsonObject((raw["tables"] as List<*>).single())
        val row = jsonObject((table["rows"] as List<*>).single())
        check(row["targetRef"] == "release-42" && jsonInteger(row["targetVersion"]) == 12L)
        check(row["artifactDigest"] == artifact && row["targetExpiresAt"] == until && row["changeDigest"] == hash)
        check("approval" !in row && "unexpected" !in row)
        for (invalid in listOf(preview - "targetRef", preview + ("targetVersion" to 13),
            preview + ("artifactDigest" to "d".repeat(64)), preview + ("targetExpiresAt" to "2026-12-01T10:01:00Z"),
        )) {
            fixture.readReply = mapOf("changes" to listOf(invalid))
            app.view(checker).expect(503, "BACKEND_UNAVAILABLE")
        }
    }
}

private fun scopedProjectionAndReceipts() = Fixture().use { fixture ->
    fixture.app(PROVIDER).use { app ->
        val maker = fixture.signIn(app, Alg.ES256, listOf(REGISTRAR, MAKER))
        val checker = fixture.signIn(app, Alg.ES256, listOf(REGISTRAR, CHECKER))
        val path = app.config.api + "/changes"
        val tables = app.view(maker).expect(200).json().getValue("tables") as List<*>
        fun row(kind: String): Map<*, *> {
            val table = tables.map { it as Map<*, *> }.single { it["kind"] == kind }
            return (table["rows"] as List<*>).single() as Map<*, *>
        }
        check(row("providers")["transport"] == "NOT_ELIGIBLE" && row("providers")["publication"] == "PUBLISHED")
        val snapshot = row("catalogue")
        check(snapshot["releaseDigest"] == "a".repeat(64) && snapshot["snapshotDigest"] == "b".repeat(64))
        check(snapshot["trust"] == "SYNTHETIC_ALLOWLISTED" && snapshot["qualification"] == "NOT_QUALIFIED")

        fun command(cookie: String, action: String, extra: List<Pair<String, String>> = emptyList()) =
            app.call(path, listOf(cookie), listOf(
                "csrf" to app.csrf(cookie), "action" to action, "reference" to "provider-example",
                "version" to "1", "approval" to "a.b.c",
            ) + extra)

        val registration = listOf("category" to "DEMO_ISSUER")
        command(checker, "REGISTER_PROVIDER", registration).expect(403, "ACTION_REFUSED")
        command(maker, "APPROVE_CHANGE").expect(403, "ACTION_REFUSED")
        command(maker, "REGISTER_PROVIDER", registration).expect(202)
        check(fixture.lastCommand?.json?.get("category") == "DEMO_ISSUER")
        command(maker, "PUBLISH_SNAPSHOT", listOf(
            "digest" to "b".repeat(64), "purpose" to "CATALOGUE_UPDATE", "expiresAt" to "2026-12-01T10:00:00Z",
        )).expect(202)
        for (reason in listOf("CATEGORY_NOT_ELIGIBLE", "AUTHORITY_REQUIRED", "SAME_PRINCIPAL", "SAME_KEY",
            "APPROVAL_REPLAYED", "BREAK_GLASS_EXPIRED",
        )) {
            fixture.commandReply = { 409 to mapOf("reason" to reason, "privatePayload" to "peer details") }
            check(command(checker, "APPROVE_CHANGE").expect(409).json() == mapOf("state" to "FAILED", "reason" to reason))
        }
        fixture.commandReply = { 200 to mapOf("state" to "COMMITTED", "reference" to "provider-example") }
        check(command(checker, "APPROVE_CHANGE").expect(202).json()["reason"] == "RECEIVER_OUTCOME_UNKNOWN")
        fixture.commandReply = { 200 to mapOf(
            "state" to "COMMITTED", "reference" to "provider-example", "auditReference" to hop, "reason" to "LOCAL_DISCOVERY_ONLY",
        ) }
        check(command(checker, "APPROVE_CHANGE").expect(200).json()["reason"] == "LOCAL_DISCOVERY_ONLY")
    }
}

private fun expiryAndLogout() = Fixture().use { fixture ->
    fixture.app(INCIDENT).use { app ->
        val cookie = fixture.signIn(app, Alg.RS256, listOf(MAKER))
        val pending = app.begin(previous = cookie)
        val csrf = app.csrf(cookie)
        val logout = app.logout(cookie, csrf).expect(200)
        check(logout.cookie(app.config.cookie).contains("Max-Age=0"))
        check(logout.header("Clear-Site-Data") == "\"cache\", \"storage\"")
        app.session(cookie).expect(401, "SESSION_EXPIRED")
        val (pendingCode) = fixture.issue(app, pending, Alg.RS256, listOf(MAKER))
        app.complete(pending, pendingCode).expect(401, "LOGIN_REFUSED")

        val expiring = fixture.signIn(app, Alg.ES256, listOf(CHECKER))
        fixture.clock.advance(MFA_MAX_AGE - 1)
        check(jsonInteger(app.session(expiring).expect(200).json()["remaining"]) == 1L)
        fixture.clock.advance(1)
        val response = app.session(expiring).expect(401)
        check(response.cookie(app.config.cookie).contains("Max-Age=0"))
        app.session(expiring).expect(401, "SESSION_EXPIRED")
    }
}

private fun tokenAndTransactionExpiry() = Fixture().use { fixture ->
    fixture.app(INCIDENT).use { app ->
        val login = app.begin()
        val (code) = fixture.issue(app, login, Alg.ES256, listOf(MAKER), accessEdits = { this["exp"] = NOW + 7 })
        val session = app.complete(login, code).expect(303).cookie(app.config.cookie)
        check("Max-Age=7;" in session)
        fixture.clock.advance(7)
        app.session(session.substringBefore(';')).expect(401, "SESSION_EXPIRED")

        val stale = app.begin()
        val (lateCode) = fixture.issue(app, stale, Alg.ES256, listOf(MAKER))
        fixture.clock.advance(120)
        app.complete(stale, lateCode).expect(401, "LOGIN_REFUSED")
    }
}

private fun pendingLoginLimit() = Fixture().use { fixture ->
    fixture.app(AUDIT).use { app ->
        val route = app.config.auth + "/login"
        val firstSource = mapOf("X-Forwarded-For" to "192.0.2.10")
        repeat(20) { app.call(route, headers = firstSource).expect(303) }
        app.call(route, headers = firstSource).expect(429, "SOURCE_RATE_LIMITED")
        app.call(route, headers = mapOf("X-Forwarded-For" to "192.0.2.11")).expect(303)
        fixture.clock.advance(121)
        app.call(route, headers = firstSource).expect(303)
    }
}

private fun rejectsTls12OnlyPeer() {
    val server = HttpsServer.create(bind, 4)
    server.httpsConfigurator = object : HttpsConfigurator(testTls) {
        override fun configure(parameters: HttpsParameters) {
            parameters.setSSLParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.2") })
        }
    }
    server.createContext("/") { exchange ->
        exchange.use {
            it.responseHeaders.set("Content-Type", "application/json")
            it.sendResponseHeaders(200, 2)
            it.responseBody.write("{}".toByteArray(UTF_8))
        }
    }
    server.start()
    try {
        val target = URI("https://127.0.0.1:${server.address.port}/")
        HttpClient.newBuilder().sslContext(testTls)
            .sslParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.2") }).build().use { control ->
                val response = control.send(HttpRequest.newBuilder(target).GET().build(), HttpResponse.BodyHandlers.ofString())
                check(response.statusCode() == 200 && response.sslSession().orElseThrow().protocol == "TLSv1.2")
            }
        val failure = runCatching { OperatorPeer(testTls).request(target) }.exceptionOrNull()
        check(failure is java.util.concurrent.ExecutionException && failure.cause is javax.net.ssl.SSLHandshakeException)
    } finally {
        server.stop(0)
    }
}

private fun trustedProxy() = Fixture().use { fixture ->
    val forwarded = mapOf("X-Forwarded-Host" to OperatorConfig(AUDIT).authority,
        "X-Forwarded-Proto" to "https", "X-Forwarded-For" to "127.0.0.1", "Host" to "foreign.test")
    fixture.app(AUDIT).use { app ->
        app.call(app.config.auth + "/login", headers = forwarded).expect(303)
        app.call(app.config.auth + "/login", proxy = false).expect(403, "TLS_REQUIRED")
    }
    fixture.app(AUDIT, trusted = listOf("192.0.2.0/24")).use { app ->
        app.call(app.config.auth + "/login", headers = forwarded).expect(404, "ROUTE_REFUSED")
        app.call(app.config.auth + "/login", headers = forwarded - "Host").expect(403, "TLS_REQUIRED")
        app.call("/healthz", headers = forwarded).expect(200)
    }
    fixture.app(AUDIT, trusted = emptyList(), directTls = true).use { app ->
        app.call(app.config.auth + "/login", headers = mapOf("X-Forwarded-Host" to "foreign.test",
            "X-Forwarded-For" to "not-an-ip-address", "X-Forwarded-Proto" to "http")).expect(303)
    }
    val headers = Headers().apply {
        set("Host", "direct.test")
        set("X-Forwarded-Host", "edge.test")
        set("X-Forwarded-Proto", "https")
        set("X-Forwarded-For", "198.51.100.77, 203.0.113.8, 10.1.1.2")
    }
    val edge = OperatorEdge(listOf("10.0.0.0/8", "2001:db8::/33"))
    val direct = edge.resolve(localhost, false, headers)
    check(direct.clientAddress == localhost && direct.authority == "direct.test" && !direct.secure)
    val trusted = edge.resolve(InetAddress.ofLiteral("2001:db8::1"), false, headers)
    check(trusted.clientAddress == InetAddress.ofLiteral("203.0.113.8") && trusted.authority == "edge.test" && trusted.secure)
}

private fun staticAssets() = Fixture().use { fixture ->
    fixture.app(AUDIT).use { app -> app.call(app.config.page).expect(404, "ROUTE_REFUSED") }
    fixture.app(AUDIT, static = true).use { app ->
        val html = app.call(app.config.page).expect(200).body()
        val js = app.call("/app.js").expect(200).body()
        val css = app.call("/style.css").expect(200).body()
        check(html == Files.readString(staticRoot.resolve("index.html")))
        val scripts = Regex("<script\\b([^>]*)>(.*?)</script>", setOf(RegexOption.DOT_MATCHES_ALL, RegexOption.IGNORE_CASE))
            .findAll(html).toList()
        check(scripts.size == 1 && "src=\"/app.js\"" in scripts.single().groupValues[1] && scripts.single().groupValues[2].isBlank())
        check(!Regex("\\s(?:style|on[a-z]+)\\s*=", RegexOption.IGNORE_CASE).containsMatchIn(html))
        check("<style" !in html && "localStorage" !in html + js + css && "sessionStorage" !in html + js + css)
        check(!Regex("trust mark|analytics", RegexOption.IGNORE_CASE).containsMatchIn(html + js + css))
        check("SYNTHETIC TEST / NOT CERTIFIED" !in html && "САМО ЗА СИНТЕТИЧНИ ТЕСТОВЕ" !in html)
        check(listOf("lang=\"bg\"", "lang=\"en\"",
            "<main", "<h1", "aria-live=\"polite\"").all(html::contains))
        check(listOf("Audit viewer", "Одитен преглед", "credentials: \"same-origin\"").all(js::contains))
        check(OPERATOR_CSP in Files.readString(staticRoot.resolve("nginx-operator.conf")))
        app.call("/nginx-operator.conf").expect(404, "ROUTE_REFUSED")
        app.call("/modules/approval").expect(404, "ROUTE_REFUSED")
        app.call("/modules/%61udit").expect(404, "ROUTE_REFUSED")
    }
}

private fun jsonFailureCases() {
    for (raw in listOf("""{"x":null,"x":2}""", """{"x":01}""", """{"x":"\uD800"}""", """{"x":1}false""",
        """{"x":NaN}""", """{"x":1,}""", """{"x":1e1000000000}""", """{"x":""" + "[".repeat(40) + "]".repeat(40) + "}")
    ) {
        check(runCatching { parseJson(raw.toByteArray(UTF_8)) }.isFailure) { "Unexpectedly parsed $raw" }
    }
    val strings = mapOf("value" to "Български \"тест\" \\ \n")
    check(parseJson(encodeJson(strings).toByteArray(UTF_8)) == strings)
}

private fun directTlsRequiresTls13() = Fixture().use { fixture ->
    fixture.app(AUDIT, trusted = emptyList(), directTls = true).use { app ->
        val target = URI("https://127.0.0.1:${app.port}/healthz")
        HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).sslContext(fixture.tls)
            .sslParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.2") }).build().use { tls12Client ->
                val request = HttpRequest.newBuilder(target).header("Host", app.config.authority).GET().build()
                val failure = runCatching { tls12Client.send(request, HttpResponse.BodyHandlers.ofString()) }.exceptionOrNull()
                check(generateSequence(failure) { it.cause }.any { it is javax.net.ssl.SSLHandshakeException }) {
                    "Expected direct-TLS listener to reject TLS 1.2 client, got $failure"
                }
            }
        HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).sslContext(fixture.tls)
            .sslParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.3") }).build().use { tls13Client ->
                val request = HttpRequest.newBuilder(target).header("Host", app.config.authority).GET().build()
                val response = tls13Client.send(request, HttpResponse.BodyHandlers.ofString())
                response.expect(200)
                check(response.sslSession().orElseThrow().protocol == "TLSv1.3")
            }
    }
}

private fun duplicateAcceptOnLoginNoSideEffects() = Fixture().use { fixture ->
    fixture.app(AUDIT).use { app ->
        val route = app.config.auth + "/login"
        val source = "192.0.2.50"
        val target = URI("http://127.0.0.1:${app.port}$route")
        repeat(25) {
            val request = HttpRequest.newBuilder(target)
                .timeout(Duration.ofSeconds(5))
                .header("Host", app.config.authority)
                .header("X-Forwarded-Proto", "https")
                .header("X-Forwarded-For", source)
                .header("Accept", "application/json")
                .header("Accept", "text/html")
                .GET()
                .build()
            val response = fixture.client.send(request, HttpResponse.BodyHandlers.ofString())
            response.expect(404, "ROUTE_REFUSED")
            check(response.headers().allValues("Set-Cookie").isEmpty()) {
                "Duplicate Accept on login must not emit Set-Cookie: ${response.headers().allValues("Set-Cookie")}"
            }
        }
        val headers = mapOf("X-Forwarded-For" to source)
        repeat(20) { app.call(route, headers = headers).expect(303) }
        app.call(route, headers = headers).expect(429, "SOURCE_RATE_LIMITED")
    }
}

private fun malformedModuleCookieRecovery() = Fixture().use { fixture ->
    fixture.app(AUDIT).use { app ->
        val badSession = "${app.config.cookie}=corrupt!value"
        val badTransaction = "${app.config.transactionCookie}=corrupt!tx"

        val refusedSession = app.call("${app.config.api}/session", listOf(badSession)).expect(401, "SESSION_REFUSED")
        check(refusedSession.cookie(app.config.cookie).contains("Max-Age=0"))

        val duplicateSession = app.call(
            "${app.config.api}/session",
            listOf("${app.config.cookie}=${randomCredential()}", "${app.config.cookie}=${randomCredential()}"),
        ).expect(401, "SESSION_REFUSED")
        check(duplicateSession.cookie(app.config.cookie).contains("Max-Age=0"))

        val refusedTxOnApi = app.call("${app.config.api}/session", listOf(badTransaction)).expect(401, "SESSION_REFUSED")
        check(refusedTxOnApi.cookie(app.config.transactionCookie).contains("Max-Age=0"))
        check(refusedTxOnApi.cookie(app.config.transactionCookie).contains("SameSite=Lax"))

        val refusedTxOnCallback = app.call("${app.config.auth}/callback?state=s&code=c", listOf(badTransaction))
            .expect(401, "SESSION_REFUSED")
        check(refusedTxOnCallback.cookie(app.config.transactionCookie).contains("Max-Age=0"))

        val crossModuleLogin = app.call("${app.config.auth}/login", listOf("${OperatorConfig(APPROVAL).cookie}=${randomCredential()}"))
            .expect(403, "MODULE_BINDING_REJECTED")
        check(crossModuleLogin.headers().allValues("Set-Cookie").isEmpty())

        val recoveredLogin = app.call("${app.config.auth}/login?lang=en", listOf(badSession, badTransaction)).expect(303)
        check(recoveredLogin.cookie(app.config.cookie).contains("Max-Age=0"))
        val txCookie = recoveredLogin.cookie(app.config.transactionCookie)
        check(txCookie.contains("Max-Age=120") && txCookie.contains("SameSite=Lax"))
        val query = decodeForm(URI(recoveredLogin.header("Location")!!).rawQuery)
        val login = BrowserLogin(
            txCookie.substringBefore(';'),
            query.getValue("state"),
            query.getValue("nonce"),
            query.getValue("code_challenge"),
            query.getValue("redirect_uri"),
        )
        val (code) = fixture.issue(app, login, Alg.ES256, listOf(AUDITOR))
        val sessionCookie = app.complete(login, code).expect(303).cookie(app.config.cookie).substringBefore(';')
        app.session(sessionCookie).expect(200)
    }
}

fun main() {
    val cases = listOf(
        "ES256 and RS256 login across all modules and roles" to ::loginMatrix,
        "cross-module cookie, token and host isolation" to ::crossModuleIsolation,
        "issuer, time, resource and role claims" to ::claimsAndRoles,
        "phishing-resistant MFA evidence and freshness" to ::phishingResistantMfa,
        "PKCE, state, nonce and token replay" to ::pkceAndReplay,
        "invalid signatures and ambiguous JWKS" to ::signatureRejection,
        "ES256 rejects a matching kid on the wrong curve" to ::wrongCurveJwk,
        "ES256 rejects a matching kid with a conflicting algorithm" to ::conflictingAlgorithmJwk,
        "strict ECDSA DER and P1363 encodings" to ::ecdsaEncoding,
        "auditor write denial and least-data view" to ::auditReadOnly,
        "read-only peer advertises and enforces no writes" to ::readOnlyPeer,
        "CSRF, origin and signed command forwarding" to ::csrfAndOrigin,
        "approval role and authoritative receipt" to ::approvalRoleAndReceipt,
        "checker preview is allowlisted and bound to the canonical maker digest" to ::checkedMakerPreview,
        "provider projections and strict authority receipts" to ::scopedProjectionAndReceipts,
        "MFA TTL, logout and pending login purge" to ::expiryAndLogout,
        "token and login transaction expiry" to ::tokenAndTransactionExpiry,
        "per-source pending login cap" to ::pendingLoginLimit,
        "Operator HTTPS peer requires TLS 1.3" to ::rejectsTls12OnlyPeer,
        "Operator direct TLS listener requires TLS 1.3" to ::directTlsRequiresTls13,
        "Operator PEM and PKCS12 HTTPS/mTLS loading rejects unauthenticated clients" to ::pemAndPkcs12MtlsEnforcement,
        "duplicate Accept on login refuses without side effects" to ::duplicateAcceptOnLoginNoSideEffects,
        "malformed module cookies are cleared and login recovers" to ::malformedModuleCookieRecovery,
        "trusted proxy, direct TLS and spoofing refusal" to ::trustedProxy,
        "read-only bilingual static assets" to ::staticAssets,
        "strict JSON parsing" to ::jsonFailureCases,
    )
    for ((name, run) in cases) {
        run()
        println("PASS $name")
    }
    println("APP-OPERATOR BFF OK: ${cases.size} scenarios (16 successful signed login combinations in the role matrix)")
}

private fun decodeForm(query: String): Map<String, String> = query.split('&').associate {
    URLDecoder.decode(it.substringBefore('='), UTF_8) to URLDecoder.decode(it.substringAfter('='), UTF_8)
}

private fun jwk(alg: Alg, pair: KeyPair): JsonObject {
    val base = mapOf("kid" to "${alg.name}-fixture", "use" to "sig", "alg" to alg.name)
    return when (val key = pair.public) {
        is ECPublicKey -> {
            val x = key.w.affineX.toString(16).padStart(64, '0').chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            val y = key.w.affineY.toString(16).padStart(64, '0').chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            base + mapOf("kty" to "EC", "crv" to "P-256", "x" to encodeBase64Url(x), "y" to encodeBase64Url(y))
        }
        is RSAPublicKey -> base + mapOf("kty" to "RSA", "n" to encodeBase64Url(key.modulus.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()),
            "e" to encodeBase64Url(key.publicExponent.toByteArray()))
        else -> error("Unexpected fixture key")
    }
}

private fun pemEncode(type: String, der: ByteArray): String {
    val body = Base64.getMimeEncoder(64, "\n".toByteArray(UTF_8)).encodeToString(der)
    return "-----BEGIN $type-----\n$body\n-----END $type-----\n"
}

private fun runKeytool(vararg args: String) {
    val keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString()
    val process = ProcessBuilder(keytool, *args).redirectErrorStream(true).start()
    if (!process.waitFor(20, TimeUnit.SECONDS)) {
        process.destroyForcibly()
        error("Fixture keytool timed out")
    }
    check(process.exitValue() == 0) { process.inputStream.readAllBytes().toString(UTF_8) }
}

private fun loadPkcs12(path: Path, password: String): KeyStore = Files.newInputStream(path).use {
    KeyStore.getInstance("PKCS12").apply { load(it, password.toCharArray()) }
}

private fun clientSslContext(trustedServerCert: Certificate, clientKeyStore: KeyStore? = null, clientPassword: String = ""): SSLContext {
    val trust = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        setCertificateEntry("server", trustedServerCert)
    }
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trust) }
    val km = clientKeyStore?.let { ks ->
        KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(ks, clientPassword.toCharArray())
        }.keyManagers
    }
    return SSLContext.getInstance("TLSv1.3").apply { init(km, tmf.trustManagers, null) }
}

private fun pemAndPkcs12MtlsEnforcement() = Fixture().use { fixture ->
    val root = Files.createTempDirectory("operator-mtls-test")
    val password = "operator-mtls-test-pass"
    try {
        val serverP12 = root.resolve("server.p12")
        val clientP12 = root.resolve("client.p12")
        val untrustedP12 = root.resolve("untrusted.p12")
        val trustP12 = root.resolve("trust.p12")
        val passFile = root.resolve("pass.txt")
        Files.writeString(passFile, "$password\n", UTF_8)

        runKeytool(
            "-genkeypair", "-alias", "server", "-keyalg", "EC", "-groupname", "secp256r1",
            "-dname", "CN=loopback-server", "-ext", "SAN=ip:127.0.0.1", "-validity", "2",
            "-storetype", "PKCS12", "-keystore", serverP12.toString(), "-storepass", password, "-noprompt",
        )
        runKeytool(
            "-genkeypair", "-alias", "client", "-keyalg", "EC", "-groupname", "secp256r1",
            "-dname", "CN=ingress-client", "-validity", "2",
            "-storetype", "PKCS12", "-keystore", clientP12.toString(), "-storepass", password, "-noprompt",
        )
        runKeytool(
            "-genkeypair", "-alias", "untrusted", "-keyalg", "EC", "-groupname", "secp256r1",
            "-dname", "CN=rogue-client", "-validity", "2",
            "-storetype", "PKCS12", "-keystore", untrustedP12.toString(), "-storepass", password, "-noprompt",
        )

        val serverKs = loadPkcs12(serverP12, password)
        val clientKs = loadPkcs12(clientP12, password)
        val untrustedKs = loadPkcs12(untrustedP12, password)
        val serverCert = serverKs.getCertificate("server")
        val serverKey = serverKs.getKey("server", password.toCharArray()) as PrivateKey
        val clientCert = clientKs.getCertificate("client")

        val certPem = root.resolve("tls.crt")
        val keyPem = root.resolve("tls.key")
        val caPem = root.resolve("ca.crt")
        Files.writeString(certPem, pemEncode("CERTIFICATE", serverCert.encoded), UTF_8)
        Files.writeString(keyPem, pemEncode("PRIVATE KEY", serverKey.encoded), UTF_8)
        Files.writeString(caPem, pemEncode("CERTIFICATE", clientCert.encoded), UTF_8)

        KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setCertificateEntry("client-ca", clientCert)
            Files.newOutputStream(trustP12).use { store(it, password.toCharArray()) }
        }

        // Fail-closed config checks
        check(runCatching { loadOperatorTls(emptyMap()) }.isFailure) {
            "Missing TLS credentials must fail closed instead of falling back to SSLContext.getDefault()"
        }
        check(runCatching {
            loadOperatorTls(mapOf("OPERATOR_TLS_CERT_FILE" to certPem.toString(), "OPERATOR_TLS_KEY_FILE" to keyPem.toString()))
        }.isFailure) {
            "Default mTLS mode without client CA must fail closed"
        }
        for (envName in listOf("production", "staging", "")) {
            check(runCatching {
                loadOperatorTls(mapOf(
                    "BGOW_ENVIRONMENT" to envName,
                    "OPERATOR_TLS_CERT_FILE" to certPem.toString(),
                    "OPERATOR_TLS_KEY_FILE" to keyPem.toString(),
                    "OPERATOR_TLS_CLIENT_AUTH" to "none",
                ))
            }.isFailure) {
                "Disabling client auth must fail closed in environment '$envName'"
            }
        }
        val devNoClientAuth = loadOperatorTls(mapOf(
            "BGOW_ENVIRONMENT" to "development",
            "OPERATOR_TLS_CERT_FILE" to certPem.toString(),
            "OPERATOR_TLS_KEY_FILE" to keyPem.toString(),
            "OPERATOR_TLS_CLIENT_AUTH" to "none",
        ))
        check(!devNoClientAuth.needClientAuth) { "Development explicit CLIENT_AUTH=none should disable needClientAuth" }

        val authedClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(3))
            .sslContext(clientSslContext(serverCert, clientKs, password))
            .build()
        val unauthedClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(3))
            .sslContext(clientSslContext(serverCert))
            .build()
        val rogueClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(3))
            .sslContext(clientSslContext(serverCert, untrustedKs, password))
            .build()

        fun verifyMtlsServer(tlsConfig: OperatorTlsConfig) {
            check(tlsConfig.needClientAuth) { "Expected mTLS needClientAuth=true" }
            val cfg = OperatorConfig(AUDIT)
            OperatorBffServer(
                bind,
                cfg,
                OperatorOidcVerifier(fixture.issuer, cfg, fixture.clock, OperatorPeer(fixture.tls)),
                OperatorBackend(AUDIT, fixture.origin, OperatorPeer(fixture.tls)),
                fixture.clock,
                tls = tlsConfig.sslContext,
                requireClientAuth = tlsConfig.needClientAuth,
            ).use { server ->
                val healthReq = HttpRequest.newBuilder(URI("https://127.0.0.1:${server.port}/healthz")).GET().build()
                val ok = authedClient.send(healthReq, HttpResponse.BodyHandlers.ofString())
                check(ok.statusCode() == 200 && "\"available\":true" in ok.body()) {
                    "Authenticated mTLS client failed: status=${ok.statusCode()} body=${ok.body()}"
                }
                check(runCatching { unauthedClient.send(healthReq, HttpResponse.BodyHandlers.ofString()) }.isFailure) {
                    "Unauthenticated HTTPS client (no client cert) must be rejected by mTLS"
                }
                check(runCatching { rogueClient.send(healthReq, HttpResponse.BodyHandlers.ofString()) }.isFailure) {
                    "Untrusted client certificate must be rejected by mTLS"
                }
            }
        }

        // 1. PEM mode (matches Helm /etc/bgow/tls mount)
        verifyMtlsServer(loadOperatorTls(mapOf(
            "BGOW_ENVIRONMENT" to "staging",
            "OPERATOR_TLS_CERT_FILE" to certPem.toString(),
            "OPERATOR_TLS_KEY_FILE" to keyPem.toString(),
            "OPERATOR_TLS_CLIENT_CA_FILE" to caPem.toString(),
            "OPERATOR_TLS_CLIENT_AUTH" to "require",
        )))

        // 2. PKCS12 keystore/truststore mode
        verifyMtlsServer(loadOperatorTls(mapOf(
            "BGOW_ENVIRONMENT" to "staging",
            "OPERATOR_TLS_KEYSTORE_PATH" to serverP12.toString(),
            "OPERATOR_TLS_KEYSTORE_PASSWORD_FILE" to passFile.toString(),
            "OPERATOR_TLS_TRUSTSTORE_PATH" to trustP12.toString(),
            "OPERATOR_TLS_TRUSTSTORE_PASSWORD_FILE" to passFile.toString(),
            "OPERATOR_TLS_CLIENT_AUTH" to "require",
        )))
    } finally {
        Files.walk(root).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}

private fun fixtureTls(): SSLContext {
    val root = Files.createTempDirectory("operator-tls")
    val storeFile = root.resolve("fixture.p12")
    val password = "operator-fixture-only"
    try {
        val keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString()
        val generate = ProcessBuilder(keytool, "-genkeypair", "-alias", "fixture", "-keyalg", "EC", "-groupname", "secp256r1",
            "-dname", "CN=loopback", "-ext", "SAN=ip:127.0.0.1", "-validity", "2", "-storetype", "PKCS12",
            "-keystore", storeFile.toString(), "-storepass", password, "-noprompt").redirectErrorStream(true).start()
        if (!generate.waitFor(20, TimeUnit.SECONDS)) {
            generate.destroyForcibly()
            error("Fixture keytool timed out")
        }
        check(generate.exitValue() == 0) { generate.inputStream.readAllBytes().toString(UTF_8) }
        val store = Files.newInputStream(storeFile).use {
            KeyStore.getInstance("PKCS12").apply { load(it, password.toCharArray()) }
        }
        val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, password.toCharArray()) }
        val trust = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setCertificateEntry("fixture", store.getCertificate("fixture"))
        }
        val trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trust) }
        return SSLContext.getInstance("TLS").apply { init(keys.keyManagers, trustManagers.trustManagers, null) }
    } finally {
        Files.deleteIfExists(storeFile)
        Files.deleteIfExists(root)
    }
}
