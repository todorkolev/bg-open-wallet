package bg.openwallet.verifier

import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

internal const val PORTAL_ORIGIN = "https://verifier.bg-open-wallet.test"
internal const val PORTAL_REQUESTS = "/api/portal/requests"
internal const val PORTAL_SESSION = "/auth/portal/session"
internal const val PID_USE_CASE = """{"useCaseId":"RP-SYN-EGOV-LOGIN"}"""
internal const val AGE_USE_CASE = """{"useCaseId":"RP-SYN-DEMO-MEMBERSHIP-B"}"""
internal const val MEMBERSHIP_USE_CASE = """{"useCaseId":"RP-SYN-DEMO-MEMBERSHIP-A"}"""
internal const val MDL_USE_CASE = """{"useCaseId":"RP-SYN-CAR-RENTAL-MDL"}"""
internal const val EHIC_USE_CASE = """{"useCaseId":"RP-SYN-EU-HEALTH-EHIC"}"""

internal class VerifierBffClient(port: Int) : AutoCloseable {
    private val endpoint = "http://127.0.0.1:$port"
    private val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3))
        .version(HttpClient.Version.HTTP_1_1).build()

    data class Session(val origin: String, val cookie: String, val csrf: String)

    fun session(origin: String = PORTAL_ORIGIN): Session {
        val response = request(PORTAL_SESSION, "POST", origin = origin)
        check(response.statusCode() == 200)
        val cookie = response.headers().firstValue("Set-Cookie").orElseThrow()
        check(cookie.matches(Regex("__Host-bgow-verifier=[A-Za-z0-9_-]{43}; Path=/; Max-Age=900; HttpOnly; Secure; SameSite=Strict")))
        check(response.json().keys == setOf("csrfToken", "expiresAt"))
        return Session(origin, cookie.substringBefore(';'), response.json().getValue("csrfToken") as String)
    }

    fun request(
        path: String,
        method: String,
        body: String? = null,
        session: Session? = null,
        origin: String = session?.origin ?: PORTAL_ORIGIN,
        forwardedHost: String? = URI(origin).host,
        csrf: String? = session?.csrf,
        contentType: String = "application/json",
        forwardedAddress: String = "192.0.2.45",
        forwardedProto: String = "https",
    ): HttpResponse<ByteArray> {
        val builder = HttpRequest.newBuilder(URI(endpoint + path)).timeout(Duration.ofSeconds(5)).header("Origin", origin)
        if (forwardedHost != null) builder.header("X-Forwarded-Host", forwardedHost)
        builder.header("X-Forwarded-For", forwardedAddress).header("X-Forwarded-Proto", forwardedProto)
        session?.let { builder.header("Cookie", it.cookie) }
        csrf?.let { builder.header("X-CSRF-Token", it) }
        if (body != null) builder.header("Content-Type", contentType)
        val publisher = if (body == null) HttpRequest.BodyPublishers.noBody() else HttpRequest.BodyPublishers.ofString(body)
        val response = client.send(builder.method(method, publisher).build(), HttpResponse.BodyHandlers.ofByteArray())
        if (path.startsWith("/api/") || path.startsWith("/auth/")) {
            check(response.headers().firstValue("Cache-Control").orElseThrow() == "no-store, private")
            check("frame-ancestors 'none'" in response.headers().firstValue("Content-Security-Policy").orElseThrow())
            check(response.headers().firstValue("Access-Control-Allow-Origin").isEmpty)
        }
        return response
    }

    override fun close() = client.close()
}

internal fun HttpResponse<ByteArray>.json() = StrictJson.objectValue(body())

internal fun verifierBffStaticAssets() {
    val root = Path.of("apps/verifier/static")
    val html = Files.readString(root.resolve("index.html"))
    val script = Files.readString(root.resolve("app.js"))
    val style = Files.readString(root.resolve("style.css"))
    check("<main" in html && "<nav" in html && "<h1" in html && "aria-live" in html)
    check("""<html lang="bg">""" in html && """lang="en">English""" in html && "Български" in script)
    check("SYNTHETIC TEST / NOT CERTIFIED" !in html && "Trust Mark" !in html)
    check(Regex("<script[^>]*>.*?</script>", RegexOption.DOT_MATCHES_ALL).findAll(html).map { it.value }.toList() ==
        listOf("""<script type="module" src="/app.js"></script>"""))
    check("localStorage" !in script && "sessionStorage" !in script && "innerHTML" !in script)
    check("@import" !in style && "<style" !in html)
    val edge = Files.readString(Path.of("services/verifier/portal-nginx.conf"))
    check("script-src 'self'" in edge && "'unsafe-inline'" !in edge && "proxy_pass http://svc-verifier" in edge)
    check("location = /app.js { try_files" in edge && "location / { return 404; }" in edge)
}

internal fun withVerifierBff(
    backend: PresentationBackend,
    trustedProxyCidrs: List<String> = listOf("127.0.0.1/32"),
    useCases: Set<String> = setOf("RP-SYN-EGOV-LOGIN"),
    test: (VerifierBffClient) -> Unit,
) {
    VerifierHttpServer(InetSocketAddress("127.0.0.1", 0), backend, "A".repeat(32), trustedProxyCidrs, useCases).use { server ->
        server.start()
        VerifierBffClient(server.port).use(test)
    }
}
