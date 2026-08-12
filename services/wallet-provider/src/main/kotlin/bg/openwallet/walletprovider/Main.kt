package bg.openwallet.walletprovider

import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64

class HttpKeyOperations(
    private val baseUri: URI,
    private val bearerToken: String,
    private val client: HttpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build(),
) : KeyOperations {
    override fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray {
        val requestBody = Json.objectOf(
            "algorithm" to Json.quote("ES256"),
            "logical_key_id" to Json.quote(logicalKeyId),
            "signing_input" to Json.quote(Encoding.base64Url(signingInput)),
        )
        val request = HttpRequest.newBuilder(baseUri.resolve("/v1/sign"))
            .timeout(Duration.ofSeconds(3))
            .header("Authorization", "Bearer $bearerToken")
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(requestBody, StandardCharsets.UTF_8))
            .build()
        val response = client.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
        if (response.statusCode() != 200) throw WalletProviderException("WUA_SIGNING_FAILED")
        val body = Json.parse(response.body()) as? JsonValue.Object ?: throw WalletProviderException("WUA_SIGNING_FAILED")
        return Encoding.decodeBase64Url(body.string("signature"))
    }

    override fun ready(): Boolean = try {
        val request = HttpRequest.newBuilder(baseUri.resolve("/readyz")).timeout(Duration.ofSeconds(2)).GET().build()
        client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode() == 200
    } catch (_: Exception) {
        false
    }
}

fun main() {
    val environment = System.getenv()
    fun required(name: String): String = environment[name]?.takeIf(String::isNotBlank)
        ?: error("required environment variable is missing: $name")

    val clock = Clock.systemUTC()
    val repository = JdbcWalletRepository(
        required("BGOW_WP_JDBC_URL"), required("BGOW_WP_DATABASE_USER"), required("BGOW_WP_DATABASE_PASSWORD"),
    )
    val keyOperations = HttpKeyOperations(URI(required("BGOW_WP_OPS_KEYS_URL")), required("BGOW_WP_OPS_KEYS_TOKEN"))
    val adapterKey = publicKeyFromX509(Base64.getDecoder().decode(required("BGOW_WP_SYNTHETIC_ADAPTER_PUBLIC_KEY_X509")))
    val config = WalletProviderConfig(
        clientId = "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1",
        runId = required("BGOW_RUN_ID"),
        plannedTeardown = Instant.parse(required("BGOW_PLANNED_TEARDOWN")),
        statusRootNotAfter = Instant.parse(required("BGOW_STATUS_ROOT_NOT_AFTER")),
        wiaStatusUri = "https://status.bg-open-wallet.test/wia/v1/${required("BGOW_RUN_ID")}/active",
        kaStatusUri = "https://status.bg-open-wallet.test/ka/v1/${required("BGOW_RUN_ID")}/active",
        certificationUri = "https://certification.bg-open-wallet.test/key-storage/v1",
        walletCertificationUri = "https://certification.bg-open-wallet.test/wallet-solution/v1",
        walletVersion = required("BGOW_WALLET_VERSION"),
        walletLink = "https://wallet.bg-open-wallet.test/info",
        x5c = required("BGOW_WP_SIGNING_X5C").split(',').filter(String::isNotBlank),
        expectedIssuers = mapOf(
            IssuanceKind.PID_MDOC to "https://pid.bg-open-wallet.test",
            IssuanceKind.PID_SD_JWT_VC to "https://pid.bg-open-wallet.test",
            IssuanceKind.PROOF_OF_AGE to "https://attest.bg-open-wallet.test",
        ),
        issuerCallbackSecret = Encoding.decodeBase64Url(required("BGOW_WP_ISSUER_CALLBACK_SECRET")),
    )
    val service = WalletProviderService(
        repository,
        WebAuthnVerifier(clock),
        DeviceEvidenceVerifier(adapterKey),
        keyOperations,
        config,
        clock,
    )
    val port = environment["BGOW_WP_PORT"]?.toIntOrNull() ?: 8080
    embeddedServer(CIO, port = port, host = "0.0.0.0") { walletProviderApi(service) }.start(wait = true)
}
