package bg.openwallet.pidprovider

import java.io.IOException
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.spec.PKCS8EncodedKeySpec
import java.time.Clock
import java.time.Duration
import java.util.Base64

private const val CLEANUP_PATH = "/internal/v1/wia-ka-cleanups"
private const val AUDIENCE = "https://wallet-provider.bg-open-wallet.test"
private const val CAPABILITY = "COMMIT_WIA_KA_CLEANUP"
private const val CREDENTIAL = "pid-cleanup-v1"
private const val WORKLOAD = "svc-pid"
private const val DOMAIN = "BGOW_WP_LIFECYCLE_WORKLOAD_V1"
private const val RECEIPT_TYPE = "application/vnd.bg-open-wallet.wallet-cleanup-receipt.v1+jwt"

internal fun configuredWalletCleanup(
    environment: Map<String, String>,
    clock: Clock,
    client: HttpClient? = null,
): WalletCleanupCounterpart {
    val destination = environment["BGOW_PID_WALLET_CLEANUP_URL"]
    val privateKey = environment["BGOW_PID_WALLET_CLEANUP_PRIVATE_KEY_PKCS8"]
    if (destination == null && privateKey == null) return UnavailableWalletCleanupCounterpart
    require(!destination.isNullOrBlank() && !privateKey.isNullOrBlank()) {
        "Wallet Provider cleanup requires both its HTTPS URL and workload signing key"
    }
    val uri = URI(destination)
    require(uri.scheme == "https" && uri.host != null && uri.rawPath == CLEANUP_PATH &&
        uri.rawQuery == null && uri.rawFragment == null && uri.rawUserInfo == null)
    val key = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(Base64.getDecoder().decode(privateKey)))
    require(key is ECPrivateKey && key.params.curve.field.fieldSize == 256)
    val transport = client ?: HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3))
        .version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER).build()
    require(transport.followRedirects() == HttpClient.Redirect.NEVER)
    return HttpWalletCleanup(uri, key, clock, transport)
}

private class HttpWalletCleanup(
    private val endpoint: URI,
    private val key: PrivateKey,
    private val clock: Clock,
    private val client: HttpClient,
) : WalletCleanupCounterpart {
    override fun command(command: WalletCleanupCommand): String {
        val body = Jcs.encode(JSON.createObjectNode().put("command_sha256", command.commandDigest)
            .put("issuance_id", command.issuanceId).put("ka_sha256", command.kaDigest)
            .put("run_id", command.runId).put("wia_sha256", command.wiaDigest))
        val timestamp = clock.instant().epochSecond.toString()
        val prefix = listOf(DOMAIN, CREDENTIAL, WORKLOAD, AUDIENCE, CAPABILITY, timestamp)
            .joinToString(separator = "\n", postfix = "\n").toByteArray(Charsets.US_ASCII)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(key)
            update(prefix)
            update(body)
            B64.encodeToString(sign())
        }
        val request = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(5))
            .version(HttpClient.Version.HTTP_1_1)
            .header("Content-Type", "application/json")
            .header("X-BGOW-Workload-Credential", CREDENTIAL).header("X-BGOW-Workload-Id", WORKLOAD)
            .header("X-BGOW-Lifecycle-Audience", AUDIENCE).header("X-BGOW-Lifecycle-Timestamp", timestamp)
            .header("X-BGOW-Lifecycle-Signature", signature)
            .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build()
        val response = try {
            client.send(request) {
                HttpResponse.BodySubscribers.limiting(HttpResponse.BodySubscribers.ofByteArray(), 32_768L)
            }
        } catch (_: IOException) {
            throw ProtocolFailure(FailureReason.AMBIGUOUS_FAILURE)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw ProtocolFailure(FailureReason.AMBIGUOUS_FAILURE)
        }
        if (response.statusCode() != 200 ||
            response.headers().allValues("Content-Type").singleOrNull()?.substringBefore(';')?.trim() != RECEIPT_TYPE ||
            response.body().isEmpty() || response.body().any { it !in 0x21..0x7e }
        ) throw ProtocolFailure(FailureReason.AMBIGUOUS_FAILURE)
        return response.body().toString(Charsets.US_ASCII)
    }
}
