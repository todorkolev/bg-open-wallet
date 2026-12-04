package bg.openwallet.apps.operatorportal

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsExchange
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import java.io.ByteArrayInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.nio.charset.StandardCharsets.US_ASCII
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Path
import java.nio.file.Files
import java.security.KeyFactory
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.time.Clock
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

internal const val OPERATOR_CSP = "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; " +
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
private const val MAX_AUTH_RECORDS = 1_000
private const val MAX_PENDING_LOGINS_PER_SOURCE = 20
private const val LOGIN_TTL = 120L
private const val FORM_MEDIA = "application/x-www-form-urlencoded"

internal data class OperatorTlsConfig(
    val sslContext: SSLContext,
    val needClientAuth: Boolean,
)

internal class OperatorBffServer(
    address: InetSocketAddress,
    private val config: OperatorConfig,
    private val oidc: OperatorOidcVerifier,
    private val backend: OperatorBackend,
    private val clock: Clock = Clock.systemUTC(),
    trustedProxyCidrs: List<String> = loopbackProxyCidrs,
    staticRoot: Path? = null,
    tls: SSLContext? = null,
    private val requireClientAuth: Boolean = false,
) : AutoCloseable {
    private class Session(val identity: OperatorIdentity, val csrf: String, val expiry: Long, val expiryReason: String) {
        val requests = OperatorRequests()
    }

    private data class Transaction(val login: OperatorLogin, val expiry: Long, val priorSession: String?, val source: InetAddress)
    private data class Asset(val media: String, val content: ByteArray)
    private val edge = OperatorEdge(trustedProxyCidrs)
    private val assets = staticRoot?.let { directory ->
        mapOf(
            "/index.html" to Asset("text/html; charset=utf-8", Files.readAllBytes(directory.resolve("index.html"))),
            "/app.js" to Asset("text/javascript; charset=utf-8", Files.readAllBytes(directory.resolve("app.js"))),
            "/style.css" to Asset("text/css; charset=utf-8", Files.readAllBytes(directory.resolve("style.css"))),
        )
    }.orEmpty()
    private val server = if (tls == null) HttpServer.create(address, 64) else HttpsServer.create(address, 64).apply {
        httpsConfigurator = object : HttpsConfigurator(tls) {
            override fun configure(parameters: HttpsParameters) {
                parameters.setSSLParameters(tls.defaultSSLParameters.apply {
                    protocols = arrayOf("TLSv1.3")
                    needClientAuth = requireClientAuth
                })
            }
        }
    }
    private val workers = Executors.newVirtualThreadPerTaskExecutor()
    private val sweeper = Executors.newSingleThreadScheduledExecutor { Thread(it, "operator-session-expiry").apply { isDaemon = true } }
    private val state = Any()
    private val sessions = mutableMapOf<String, Session>()
    private val transactions = mutableMapOf<String, Transaction>()
    private val usedTokens = mutableMapOf<String, Long>()
    private var closed = false

    val port: Int get() = server.address.port

    init {
        server.executor = workers
        server.createContext("/") { exchange -> exchange.use { handle(it) } }
        server.start()
        sweeper.scheduleAtFixedRate({ synchronized(state) { sweep(now()) } }, 1, 1, TimeUnit.SECONDS)
    }

    override fun close() {
        synchronized(state) {
            if (closed) return
            closed = true
            sessions.values.forEach { it.requests.close() }
            sessions.clear()
            transactions.clear()
            usedTokens.clear()
        }
        sweeper.shutdownNow()
        server.stop(0)
        workers.shutdownNow()
    }

    private fun now() = clock.instant().epochSecond

    // The state lock is held by callers. Peer requests are always outside it.
    private fun sweep(now: Long) {
        sessions.entries.removeIf { (_, session) ->
            (session.expiry <= now).also { expired -> if (expired) session.requests.close() }
        }
        transactions.values.removeIf { it.expiry <= now }
        usedTokens.values.removeIf { it <= now }
    }

    private fun handle(exchange: HttpExchange) {
        val request = Request(exchange)
        val response = Response(exchange)
        try {
            route(request, response)
        } catch (failure: OperatorRefusal) {
            if (failure.status == 401) {
                if ((request.sessionKey != null && request.sessionRefused) || request.malformedSessionCookie) {
                    response.cookie(config.cookie, "", 0)
                }
                if (request.malformedTransactionCookie) {
                    response.cookie(config.transactionCookie, "", 0, "Lax")
                }
            }
            response.json(failure.status, mapOf("error" to failure.code))
        } catch (_: Exception) {
            response.json(503, mapOf("error" to "BACKEND_UNAVAILABLE"))
        }
        response.send()
    }

    private fun route(request: Request, response: Response) {
        val method = request.method
        val path = request.route
        if (path == "/healthz" && method == "GET") {
            response.json(200, mapOf("available" to true))
            return
        }

        val ingress = edge.resolve(request.exchange.remoteAddress.address, request.exchange is HttpsExchange, request.exchange.requestHeaders)
        if (!ingress.authority.equals(config.authority, ignoreCase = true)) throw OperatorRefusal("ROUTE_REFUSED", 404)
        if (!ingress.secure) throw OperatorRefusal("TLS_REQUIRED")
        if (synchronized(state) { closed }) throw OperatorRefusal("BACKEND_UNAVAILABLE", 503)

        if (method == "GET" || method == "HEAD") {
            if (path == "/" && assets.isNotEmpty()) {
                response.redirect(config.page)
                return
            }
            val asset = assets[if (path == config.page) "/index.html" else path]
            if (asset != null) {
                response.asset(asset.media, asset.content)
                return
            }
        }

        if (!path.startsWith("/auth/") && !path.startsWith("/api/")) throw OperatorRefusal("ROUTE_REFUSED", 404)
        if (!path.startsWith(config.auth + "/") && !path.startsWith(config.api + "/")) {
            throw OperatorRefusal("MODULE_BINDING_REJECTED")
        }
        val isLogin = path == "${config.auth}/login" && method == "GET"
        request.readCredentials(allowMalformed = isLogin)
        val logout = path == "${config.auth}/logout" && method == "POST"
        if (config.module == OperatorModule.AUDIT && request.sessionKey != null &&
            method !in setOf("GET", "HEAD", "OPTIONS") && !logout
        ) authenticated(request) { throw OperatorRefusal("AUDITOR_WRITE_DENIED") }

        when {
            isLogin -> login(request, response, ingress.clientAddress)
            path == "${config.auth}/callback" && method == "GET" -> callback(request, response)
            logout -> authenticated(request) { session ->
                val fields = checkedMutation(request, session)
                if (fields.keys != setOf("csrf")) throw OperatorRefusal("INVALID_INPUT", 400)
                synchronized(state) {
                    assertCurrent(request.sessionKey!!, session)
                    sessions.remove(request.sessionKey)?.requests?.close()
                    transactions.entries.removeIf { (key, transaction) ->
                        key == request.transactionKey || transaction.priorSession == request.sessionKey
                    }
                }
                response.cookie(config.cookie, "", 0)
                response.cookie(config.transactionCookie, "", 0, "Lax")
                response.headers.set("Clear-Site-Data", "\"cache\", \"storage\"")
                response.json(200, mapOf("signedOut" to true))
            }
            path == "${config.api}/session" && method == "GET" -> authenticated(request) { session ->
                response.json(200, sessionView(session))
            }
            path == "${config.api}/view" && method == "GET" -> authenticated(request) { session ->
                val parameters = uniqueFields(request.query())
                val tables = try { backend.read(session.identity, parameters, session.requests) } finally {
                    synchronized(state) { assertCurrent(request.sessionKey!!, session, rotatedInFlight = true) }
                }
                response.json(200, mapOf("tables" to tables))
            }
            path == "${config.api}/changes" && method == "POST" -> authenticated(request) { session ->
                val fields = checkedMutation(request, session)
                val receipt = try { backend.submit(session.identity, fields, session.requests) } finally {
                    synchronized(state) { assertCurrent(request.sessionKey!!, session, rotatedInFlight = true) }
                }
                response.json(receipt.status, receipt.data)
            }
            else -> throw OperatorRefusal("ROUTE_REFUSED", 404)
        }
    }

    private fun login(request: Request, response: Response, source: InetAddress) {
        val fetchSite = request.exchange.requestHeaders.single("Sec-Fetch-Site")
        if (fetchSite != null && fetchSite != "same-origin" && fetchSite != "none") {
            throw OperatorRefusal("ORIGIN_REFUSED")
        }
        val wantsJson = request.exchange.requestHeaders.single("Accept") == "application/json"
        val locale = if (request.query()["lang"] == listOf("en")) "en" else "bg"
        val login = OperatorLogin(randomCredential(), randomCredential(), randomCredential(), locale)
        val transactionId = randomCredential()
        synchronized(state) {
            val now = now()
            sweep(now)
            request.transactionKey?.let(transactions::remove)
            if (closed || transactions.size >= MAX_AUTH_RECORDS) throw OperatorRefusal("IAM_UNAVAILABLE", 503)
            if (transactions.values.count { it.source == source } >= MAX_PENDING_LOGINS_PER_SOURCE) {
                throw OperatorRefusal("SOURCE_RATE_LIMITED", 429)
            }
            val prior = request.sessionKey?.takeIf(sessions::containsKey)
            transactions[transactionId] = Transaction(login, now + LOGIN_TTL, prior, source)
        }
        if (request.malformedSessionCookie) {
            response.cookie(config.cookie, "", 0)
        }
        response.cookie(config.transactionCookie, transactionId, LOGIN_TTL, "Lax")
        val location = oidc.authorization(login)
        if (wantsJson) {
            response.json(200, mapOf("authorizationUrl" to location))
        } else {
            response.redirect(location)
        }
    }

    private fun callback(request: Request, response: Response) {
        response.cookie(config.transactionCookie, "", 0, "Lax")
        val transaction = synchronized(state) { request.transactionKey?.let(transactions::remove) }
        val query = request.query()
        val code = query["code"]?.singleOrNull()
        if (transaction == null || transaction.expiry <= now() || query["state"] != listOf(transaction.login.state) ||
            code.isNullOrBlank() || code.length > 2_048 || "error" in query
        ) throw OperatorRefusal("LOGIN_REFUSED", 401)

        val verified = oidc.exchange(code, transaction.login)
        val identity = verified.identity
        val key = randomCredential()
        val ttl = synchronized(state) {
            val now = now()
            sweep(now)
            if (closed || usedTokens.size >= MAX_AUTH_RECORDS || sessions.size >= MAX_AUTH_RECORDS) {
                throw OperatorRefusal("IAM_UNAVAILABLE", 503)
            }
            if (transaction.expiry <= now || transaction.priorSession?.let { it !in sessions } == true) {
                throw OperatorRefusal("LOGIN_REFUSED", 401)
            }
            if (verified.replayId in usedTokens) throw OperatorRefusal("TOKEN_REPLAYED", 401)
            val expiry = minOf(identity.expiresAt, now + SESSION_TTL)
            if (expiry <= now) throw OperatorRefusal(identity.expiryReason, 401)
            request.sessionKey?.let { sessions.remove(it)?.requests?.close() }
            transaction.priorSession?.let { sessions.remove(it)?.requests?.close() }
            val reason = if (expiry == identity.expiresAt) identity.expiryReason else "SESSION_EXPIRED"
            sessions[key] = Session(identity, randomCredential(), expiry, reason)
            usedTokens[verified.replayId] = identity.expiresAt
            expiry - now
        }
        response.cookie(config.cookie, key, ttl)
        response.redirect("${config.page}?lang=${transaction.login.locale}")
    }

    private fun authenticated(request: Request, action: (Session) -> Unit) {
        val key = request.sessionKey ?: throw OperatorRefusal("SESSION_REFUSED", 401)
        try {
            val session = synchronized(state) {
                val found = sessions[key] ?: throw OperatorRefusal("SESSION_EXPIRED", 401)
                assertCurrent(key, found)
                found
            }
            action(session)
        } catch (failure: OperatorRefusal) {
            request.sessionRefused = failure.status == 401 && failure.code != "SESSION_ROTATED"
            throw failure
        }
    }

    private fun assertCurrent(key: String, session: Session, rotatedInFlight: Boolean = false) {
        if (session.expiry <= now()) {
            sessions.remove(key)?.requests?.close()
            throw OperatorRefusal(session.expiryReason, 401)
        }
        if (sessions[key] !== session) {
            throw OperatorRefusal(if (rotatedInFlight) "SESSION_ROTATED" else "SESSION_REFUSED", 401)
        }
    }

    private fun sessionView(session: Session): JsonObject = mapOf(
        "roles" to session.identity.roles.map { it.name },
        "remaining" to (session.expiry - now()).coerceAtLeast(0),
        "csrf" to session.csrf,
        "commands" to config.module.actions.filter { backend.writesEnabled && config.module.allowsAction(it, session.identity.roles) }
            .map { mapOf("action" to it, "fields" to config.module.extraFields(it)) },
        "filters" to if (config.module == OperatorModule.AUDIT) auditFilters else emptyMap(),
        "options" to mapOf("category" to providerCategories, "purpose" to changePurposes),
    )

    private fun checkedMutation(request: Request, session: Session): Map<String, String> {
        if (request.exchange.requestHeaders["Origin"] != listOf(config.origin)) throw OperatorRefusal("ORIGIN_REFUSED")
        val fetchSite = request.exchange.requestHeaders.single("Sec-Fetch-Site")
        if (fetchSite != null && fetchSite != "same-origin") throw OperatorRefusal("ORIGIN_REFUSED")
        val fields = request.form()
        synchronized(state) { assertCurrent(request.sessionKey!!, session) }
        val csrf = fields["csrf"]?.singleOrNull()
        if (csrf == null || !opaqueCredential.matches(csrf) ||
            !MessageDigest.isEqual(csrf.toByteArray(US_ASCII), session.csrf.toByteArray(US_ASCII))
        ) throw OperatorRefusal("CSRF_REFUSED")
        return uniqueFields(fields)
    }

    private inner class Request(val exchange: HttpExchange) {
        val method = exchange.requestMethod
        val route: String get() {
            val uri = exchange.requestURI
            val path = uri.rawPath.orEmpty()
            if (uri.isAbsolute || uri.rawAuthority != null || uri.rawFragment != null ||
                !path.startsWith('/') || path.startsWith("//") ||
                '%' in path || '\\' in path || path != uri.normalize().rawPath
            ) throw OperatorRefusal("ROUTE_REFUSED", 404)
            return path
        }

        var sessionKey: String? = null
            private set
        var transactionKey: String? = null
            private set
        var malformedSessionCookie = false
            private set
        var malformedTransactionCookie = false
            private set
        var sessionRefused = false

        fun readCredentials(allowMalformed: Boolean = false) {
            if ("Authorization" in exchange.requestHeaders) throw OperatorRefusal("MODULE_BINDING_REJECTED")
            val cookies = exchange.requestHeaders["Cookie"].orEmpty().flatMap { it.split(';') }.map { it.trim() }
            val relevant = cookies.filter { it.substringBefore('=').trim().startsWith("__Host-operator-") }
                .groupBy { it.substringBefore('=').trim() }
            if (relevant.keys.any { it != config.cookie && it != config.transactionCookie }) {
                throw OperatorRefusal("MODULE_BINDING_REJECTED")
            }

            fun parseCookie(name: String): Pair<String?, Boolean> {
                val matches = relevant[name] ?: return null to false
                val value = matches.singleOrNull()?.substringAfter('=', "")
                val valid = value?.takeIf(opaqueCredential::matches)
                return valid to (valid == null)
            }
            val (session, badSession) = parseCookie(config.cookie)
            val (transaction, badTransaction) = parseCookie(config.transactionCookie)
            sessionKey = session
            transactionKey = transaction
            malformedSessionCookie = badSession
            malformedTransactionCookie = badTransaction
            if (!allowMalformed && (badSession || badTransaction)) {
                sessionRefused = badSession
                throw OperatorRefusal("SESSION_REFUSED", 401)
            }
        }

        fun query(): Map<String, List<String>> = fields(exchange.requestURI.rawQuery.orEmpty(), 8_192)

        fun form(): Map<String, List<String>> {
            if (exchange.requestHeaders.single("Content-Type")?.substringBefore(';')?.trim()?.lowercase() != FORM_MEDIA) {
                throw OperatorRefusal("INVALID_INPUT", 400)
            }
            val limit = 18_000
            val bytes = exchange.requestBody.readNBytes(limit + 1)
            if (bytes.size > limit) throw OperatorRefusal("INVALID_INPUT", 400)
            val text = try { strictUtf8(bytes) } catch (_: java.nio.charset.CharacterCodingException) {
                throw OperatorRefusal("INVALID_INPUT", 400)
            }
            return fields(text, limit)
        }

        private fun fields(text: String, limit: Int): Map<String, List<String>> {
            if (text.length > limit) throw OperatorRefusal("INVALID_INPUT", 400)
            return try {
                text.split('&').filter(String::isNotEmpty).groupBy({
                    URLDecoder.decode(it.substringBefore('='), UTF_8)
                }, {
                    URLDecoder.decode(it.substringAfter('=', ""), UTF_8)
                })
            } catch (_: IllegalArgumentException) {
                throw OperatorRefusal("INVALID_INPUT", 400)
            }
        }
    }

    private class Response(private val exchange: HttpExchange) {
        val headers = exchange.responseHeaders
        private var status = 200
        private var body = ByteArray(0)

        init {
            headers.set("Cache-Control", "no-store, private")
            headers.set("Content-Security-Policy", OPERATOR_CSP)
            headers.set("Referrer-Policy", "no-referrer")
            headers.set("X-Content-Type-Options", "nosniff")
            headers.set("X-Frame-Options", "DENY")
            headers.set("Strict-Transport-Security", "max-age=31536000")
            headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        }

        fun json(status: Int, data: JsonObject) {
            this.status = status
            asset("application/json; charset=utf-8", encodeJson(data).toByteArray(UTF_8))
        }

        fun redirect(location: String) {
            status = 303
            headers.set("Location", location)
        }

        fun cookie(name: String, value: String, seconds: Long, sameSite: String = "Strict") {
            headers.add("Set-Cookie", "$name=$value; Max-Age=$seconds; Path=/; HttpOnly; Secure; SameSite=$sameSite")
        }

        fun asset(media: String, bytes: ByteArray) {
            headers.set("Content-Type", media)
            body = bytes
        }

        fun send() {
            val hasBody = exchange.requestMethod != "HEAD" && body.isNotEmpty()
            exchange.sendResponseHeaders(status, if (hasBody) body.size.toLong() else -1)
            if (hasBody) exchange.responseBody.write(body)
        }
    }
}

private fun uniqueFields(fields: Map<String, List<String>>): Map<String, String> = fields.mapValues { (_, values) ->
    values.singleOrNull() ?: throw OperatorRefusal("INVALID_INPUT", 400)
}

private val pemBlockPattern = Regex(
    "-----BEGIN ([A-Z0-9 ]+)-----\\s*([A-Za-z0-9+/=\\s]+?)\\s*-----END \\1-----",
)

private fun parsePemBlocks(text: String, expectedType: String): List<ByteArray> {
    val decoder = Base64.getMimeDecoder()
    val blocks = pemBlockPattern.findAll(text).mapNotNull { match ->
        if (match.groupValues[1] != expectedType) null else decoder.decode(match.groupValues[2])
    }.toList()
    require(blocks.isNotEmpty()) { "Expected at least one PEM block of type $expectedType" }
    return blocks
}

private fun loadPemCertificates(path: Path): List<X509Certificate> {
    val factory = CertificateFactory.getInstance("X.509")
    val pemText = Files.readString(path, UTF_8)
    return parsePemBlocks(pemText, "CERTIFICATE").map { der ->
        factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }
}

private fun loadPkcs8PrivateKey(path: Path, keyAlgorithm: String): PrivateKey {
    val pemText = Files.readString(path, UTF_8)
    val blocks = parsePemBlocks(pemText, "PRIVATE KEY")
    require(blocks.size == 1) { "Expected exactly one PKCS#8 PRIVATE KEY PEM block in $path" }
    val spec = PKCS8EncodedKeySpec(blocks.single())
    val algorithms = linkedSetOf(keyAlgorithm, "EC", "RSA", "EdDSA")
    var lastError: Exception? = null
    for (alg in algorithms) {
        try {
            return KeyFactory.getInstance(alg).generatePrivate(spec)
        } catch (ex: Exception) {
            lastError = ex
        }
    }
    throw IllegalArgumentException("Failed to decode PKCS#8 private key from $path for algorithm $keyAlgorithm", lastError)
}

private fun readPassword(env: Map<String, String>, fileKey: String, directKey: String): CharArray {
    val filePath = env[fileKey]?.trim().orEmpty()
    if (filePath.isNotEmpty()) {
        return Files.readString(Path.of(filePath), UTF_8).trimEnd('\r', '\n').toCharArray()
    }
    val direct = env[directKey]
    require(!direct.isNullOrEmpty()) { "Missing password: set $fileKey or $directKey" }
    return direct.toCharArray()
}

internal fun loadOperatorTls(env: Map<String, String>): OperatorTlsConfig {
    val environment = env["BGOW_ENVIRONMENT"]?.trim()?.lowercase().orEmpty()
    val clientAuthMode = env["OPERATOR_TLS_CLIENT_AUTH"]?.trim()?.lowercase()?.ifEmpty { null } ?: "require"
    require(clientAuthMode in setOf("require", "none")) {
        "OPERATOR_TLS_CLIENT_AUTH must be 'require' or 'none' (got '$clientAuthMode')"
    }
    val needClientAuth = clientAuthMode == "require"
    if (!needClientAuth) {
        require(environment in setOf("development", "test")) {
            "OPERATOR_TLS_CLIENT_AUTH=none is prohibited outside development/test environments (BGOW_ENVIRONMENT='$environment')"
        }
    }

    val certFile = env["OPERATOR_TLS_CERT_FILE"]?.trim().orEmpty()
    val keyFile = env["OPERATOR_TLS_KEY_FILE"]?.trim().orEmpty()
    val keystorePath = env["OPERATOR_TLS_KEYSTORE_PATH"]?.trim().orEmpty()
    val hasPem = certFile.isNotEmpty() || keyFile.isNotEmpty()
    val hasKeystore = keystorePath.isNotEmpty()
    require(hasPem xor hasKeystore) {
        "TLS enabled (--tls=true) requires either PEM (OPERATOR_TLS_CERT_FILE + OPERATOR_TLS_KEY_FILE) " +
            "or PKCS12 (OPERATOR_TLS_KEYSTORE_PATH) server credentials, never SSLContext.getDefault()"
    }

    val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
    if (hasPem) {
        require(certFile.isNotEmpty() && keyFile.isNotEmpty()) {
            "PEM TLS requires both OPERATOR_TLS_CERT_FILE and OPERATOR_TLS_KEY_FILE"
        }
        val chain = loadPemCertificates(Path.of(certFile))
        val privateKey = loadPkcs8PrivateKey(Path.of(keyFile), chain.first().publicKey.algorithm)
        val ephemeral = randomCredential().toCharArray()
        try {
            val ks = KeyStore.getInstance("PKCS12").apply {
                load(null, null)
                setKeyEntry("server", privateKey, ephemeral, chain.toTypedArray())
            }
            kmf.init(ks, ephemeral)
        } finally {
            ephemeral.fill('\u0000')
        }
    } else {
        val password = readPassword(env, "OPERATOR_TLS_KEYSTORE_PASSWORD_FILE", "OPERATOR_TLS_KEYSTORE_PASSWORD")
        try {
            val ks = KeyStore.getInstance("PKCS12").apply {
                Files.newInputStream(Path.of(keystorePath)).use { load(it, password) }
            }
            val aliases = ks.aliases().toList()
            require(aliases.any { ks.isKeyEntry(it) }) { "PKCS12 keystore $keystorePath contains no private key entry" }
            kmf.init(ks, password)
        } finally {
            password.fill('\u0000')
        }
    }

    val clientCaFile = env["OPERATOR_TLS_CLIENT_CA_FILE"]?.trim().orEmpty()
    val truststorePath = env["OPERATOR_TLS_TRUSTSTORE_PATH"]?.trim().orEmpty()
    require(!(clientCaFile.isNotEmpty() && truststorePath.isNotEmpty())) {
        "Configure either OPERATOR_TLS_CLIENT_CA_FILE or OPERATOR_TLS_TRUSTSTORE_PATH, not both"
    }
    val trustManagers = when {
        clientCaFile.isNotEmpty() -> {
            val caCerts = loadPemCertificates(Path.of(clientCaFile))
            val ts = KeyStore.getInstance("PKCS12").apply {
                load(null, null)
                caCerts.forEachIndexed { idx, cert -> setCertificateEntry("client-ca-$idx", cert) }
            }
            TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ts) }.trustManagers
        }
        truststorePath.isNotEmpty() -> {
            val password = readPassword(env, "OPERATOR_TLS_TRUSTSTORE_PASSWORD_FILE", "OPERATOR_TLS_TRUSTSTORE_PASSWORD")
            try {
                val ts = KeyStore.getInstance("PKCS12").apply {
                    Files.newInputStream(Path.of(truststorePath)).use { load(it, password) }
                }
                val aliases = ts.aliases().toList()
                require(aliases.any { ts.isCertificateEntry(it) }) {
                    "PKCS12 truststore $truststorePath contains no trusted CA certificate"
                }
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ts) }.trustManagers
            } finally {
                password.fill('\u0000')
            }
        }
        needClientAuth -> throw IllegalArgumentException(
            "mTLS client authentication (OPERATOR_TLS_CLIENT_AUTH=require) requires OPERATOR_TLS_CLIENT_CA_FILE or OPERATOR_TLS_TRUSTSTORE_PATH",
        )
        else -> null
    }

    val context = SSLContext.getInstance("TLSv1.3").apply {
        init(kmf.keyManagers, trustManagers, null)
    }
    return OperatorTlsConfig(context, needClientAuth)
}

fun main(args: Array<String>) {
    val flags = args.associate {
        require(it in setOf("--serve-static=true", "--serve-static=false", "--tls=true", "--tls=false"))
        it.substringBefore('=') to it.substringAfter('=').toBooleanStrict()
    }
    require(flags.size == args.size)
    val env = System.getenv()
    val module = OperatorModule.entries.singleOrNull { it.id == env["OPERATOR_MODULE"] }
        ?: error("OPERATOR_MODULE must be one of: ${OperatorModule.entries.joinToString { it.id }}")
    val config = env["OPERATOR_ORIGIN"]?.let { OperatorConfig(module, it) } ?: OperatorConfig(module)
    val port = (env["OPERATOR_PORT"] ?: "8080").toInt().also { require(it in 0..65535) }
    val clock = Clock.systemUTC()
    val peer = OperatorPeer()
    val tlsConfig = if (flags["--tls"] == true) loadOperatorTls(env) else null
    val server = OperatorBffServer(
        InetSocketAddress(env["OPERATOR_BIND_ADDRESS"] ?: "0.0.0.0", port),
        config,
        OperatorOidcVerifier(env.getValue("OPERATOR_ISSUER"), config, clock, peer),
        OperatorBackend(
            module, env.getValue("OPERATOR_BACKEND_ORIGIN"), peer,
            writesEnabled = env["OPERATOR_BACKEND_WRITES"]?.toBooleanStrict() ?: false,
        ),
        clock,
        env["OPERATOR_TRUSTED_PROXY_CIDRS"]?.let { cidrs ->
            if (cidrs.isBlank()) emptyList() else cidrs.split(',').map(String::trim)
        } ?: loopbackProxyCidrs,
        if (flags["--serve-static"] == true) Path.of(env["OPERATOR_STATIC_ROOT"] ?: "static") else null,
        tlsConfig?.sslContext,
        tlsConfig?.needClientAuth ?: false,
    )
    Runtime.getRuntime().addShutdownHook(Thread(server::close, "operator-shutdown"))
    if (port == 0) println("OPERATOR_PORT ${server.port}")
}
