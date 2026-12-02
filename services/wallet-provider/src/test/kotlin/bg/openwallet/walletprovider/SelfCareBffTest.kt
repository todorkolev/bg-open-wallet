package bg.openwallet.walletprovider

import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import kotlinx.coroutines.runBlocking
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

internal class SelfCareBffClient(
    service: WalletProviderService,
    lifecycle: WalletLifecycleService?,
    trustedProxyCidrs: List<String> = listOf("127.0.0.1/32"),
    mailboxUrl: String = System.getenv("BGOW_SELFCARE_MAILBOX_URL") ?: "https://mailbox.bg-open-wallet.test/",
    private val host: String = SELFCARE_RP_ID,
) : AutoCloseable {
    private val server = embeddedServer(CIO, port = 0, host = "127.0.0.1") {
        walletProviderApi(service, lifecycle, trustedProxyCidrs = trustedProxyCidrs, selfCareMailboxUrl = mailboxUrl)
    }.start(wait = false)
    val port = runBlocking { server.engine.resolvedConnectors().single().port }
    private val endpoint = "http://127.0.0.1:$port"
    private val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3))
        .version(HttpClient.Version.HTTP_1_1).build()

    data class Session(val cookie: String, val csrf: String, val expiresAt: Long)

    fun session(response: HttpResponse<String>): Session {
        check(response.statusCode() == 200) { response.body() }
        val body = response.json()
        check(body.fields.keys == setOf("csrfToken", "expiresAt"))
        val cookie = response.headers().firstValue("Set-Cookie").orElseThrow()
        check(cookie.matches(Regex("__Host-bgow-selfcare=[A-Za-z0-9_-]{43}; Path=/; Max-Age=900; HttpOnly; Secure; SameSite=Strict")))
        return Session(cookie.substringBefore(';'), body.string("csrfToken"),
            (body.fields.getValue("expiresAt") as JsonValue.NumberValue).value.toLong())
    }

    fun request(
        path: String,
        body: Map<String, String>? = null,
        session: Session? = null,
        csrf: String? = session?.csrf,
        origin: String? = "https://$host",
        source: String = "192.0.2.34",
        cookie: String? = session?.cookie,
        bearer: String? = null,
        forwardedHost: String = host,
    ): HttpResponse<String> {
        val builder = HttpRequest.newBuilder(URI(endpoint + path)).timeout(Duration.ofSeconds(5))
            .header("X-Forwarded-Host", forwardedHost).header("X-Forwarded-For", source)
            .header("X-Forwarded-Proto", "https")
        origin?.let { builder.header("Origin", it) }
        csrf?.let { builder.header("X-CSRF-Token", it) }
        cookie?.let { builder.header("Cookie", it) }
        bearer?.let { builder.header("Authorization", "Bearer $it") }
        if (body == null) {
            builder.GET()
        } else {
            val json = Json.objectOf(*body.map { (key, value) -> key to Json.quote(value) }.toTypedArray())
            builder.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(json))
        }
        val response = client.send(builder.build(), HttpResponse.BodyHandlers.ofString())
        if (path.startsWith("/api/") || path.startsWith("/auth/")) {
            check(response.headers().firstValue("Cache-Control").orElse(null) == "no-store, private") { response.body() }
            check("frame-ancestors 'none'" in response.headers().firstValue("Content-Security-Policy").orElseThrow())
            check(response.headers().firstValue("Access-Control-Allow-Origin").isEmpty)
        }
        return response
    }

    override fun close() {
        client.close()
        server.stop(100, 1000)
    }
}

internal fun HttpResponse<String>.json() = Json.parse(body()) as JsonValue.Object

internal fun selfCareBffStaticAssets() {
    val root = Path.of("../../apps/selfcare-portal/static")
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
    val edge = Files.readString(Path.of("portal-nginx.conf"))
    check("script-src 'self'" in edge && "'unsafe-inline'" !in edge && "proxy_pass http://svc-wp" in edge)
    check("location = /app.js { try_files" in edge && "location / { return 404; }" in edge)
}
