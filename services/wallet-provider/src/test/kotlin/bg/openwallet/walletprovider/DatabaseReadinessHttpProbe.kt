package bg.openwallet.walletprovider

import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Duration
import java.time.Instant

/** Host-orchestrated HTTP proof for healthy, unavailable and schema-absent PostgreSQL states. */
fun databaseReadinessHttpProbe(args: Array<String>) {
    require(args.size == 5) { "jdbc-url user password port expected-status are required" }
    val clock = Clock.systemUTC()
    val keyPair = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }
    val service = WalletProviderService(
        JdbcWalletRepository(args[0], args[1], args[2]),
        WebAuthnVerifier(clock),
        DeviceEvidenceVerifier(keyPair.public),
        object : KeyOperations {
            override fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray = ByteArray(64)
            override fun ready(): Boolean = true
        },
        WalletProviderConfig(
            "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1",
            "AAAAAAAAAAAAAAAAAAAAAA",
            Instant.now().plusSeconds(86_400),
            Instant.now().plusSeconds(61L * 86_400),
            "https://status.bg-open-wallet.test/wia/test",
            "https://status.bg-open-wallet.test/ka/test",
            "https://certification.bg-open-wallet.test/key-storage/v1",
            "https://certification.bg-open-wallet.test/wallet-solution/v1",
            "readiness-probe",
            "https://wallet.bg-open-wallet.test/info",
            listOf("probe-leaf", "probe-intermediate"),
            mapOf(
                IssuanceKind.PID_MDOC to "https://pid.bg-open-wallet.test",
                IssuanceKind.PID_SD_JWT_VC to "https://pid.bg-open-wallet.test",
                IssuanceKind.PROOF_OF_AGE to "https://attest.bg-open-wallet.test",
            ),
            ByteArray(32),
        ),
        clock,
    )
    val port = args[3].toInt()
    val expected = args[4].toInt()
    val server = embeddedServer(CIO, port = port, host = "127.0.0.1") { walletProviderApi(service) }
    server.start(wait = false)
    try {
        val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build()
        val response = client.send(
            HttpRequest.newBuilder(URI("http://127.0.0.1:$port/readyz")).timeout(Duration.ofSeconds(5)).GET().build(),
            HttpResponse.BodyHandlers.ofString(),
        )
        check(response.statusCode() == expected) { "expected HTTP $expected, got ${response.statusCode()}" }
        println("READINESS_HTTP_${response.statusCode()} ${response.body()}")
    } finally {
        server.stop(100, 1_000)
    }
}

fun main(args: Array<String>) = databaseReadinessHttpProbe(args)
