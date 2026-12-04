package bg.openwallet.pidprovider

import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.KeyPair
import java.time.Duration
import java.time.Instant
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class IssuerNonceTokens(
    private val signer: KeyPair,
    callbackBaseUrl: String? = null,
    callbackSecret: ByteArray? = null,
    client: HttpClient = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
        .connectTimeout(Duration.ofSeconds(2)).build(),
) {
    private val callback = callbackBaseUrl?.let { base ->
        val secret = callbackSecret ?: throw IllegalArgumentException("Wallet Provider nonce callback requires a deployment HMAC key")
        IssuerNonceCallback(base, secret, client)
    }

    init {
        require(PublicJwk.fromKey(signer.public).crv == "P-256") { "Issuer nonce signer must use P-256" }
        requireBoundSigningKey(signer, signer.public, FailureReason.SIGNER_UNAVAILABLE)
    }

    internal fun issue(issuer: String, id: String, issuedAt: Instant, expiresAt: Instant): String = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").put("typ", "bgow-issuer-nonce+jwt"),
        JSON.createObjectNode().put("iss", issuer).put("jti", id)
            .put("iat", issuedAt.epochSecond).put("exp", expiresAt.epochSecond),
        signer,
    )

    internal fun verifies(nonce: String, issuer: String): Boolean = runCatching {
        val jws = Jose.decode(nonce)
        Jose.exact(jws.header, setOf("alg", "typ"), FailureReason.INVALID_NONCE)
        Jose.exact(jws.payload, setOf("iss", "jti", "iat", "exp"), FailureReason.INVALID_NONCE)
        require(jws.header["alg"].asString() == "ES256" && jws.header["typ"].asString() == "bgow-issuer-nonce+jwt" &&
            jws.payload["iss"].asString() == issuer && isCanonicalB64Octets(jws.payload["jti"].asString(), 16))
        Jose.verify(jws, signer.public)
        true
    }.getOrDefault(false)

    internal fun register(nonce: String, now: Instant) {
        callback?.register(Jcs.encode(JSON.createObjectNode().put("signed_nonce", nonce)), now)
    }
}

class IssuerNonceCallback(
    baseUrl: String,
    secret: ByteArray,
    private val client: HttpClient = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
        .connectTimeout(Duration.ofSeconds(2)).build(),
) {
    private val endpoint = baseUrl.let { base ->
        val uri = try {
            URI(base)
        } catch (failure: java.net.URISyntaxException) {
            throw IllegalArgumentException("BGOW_WP_INTERNAL_BASE_URL must be an HTTP(S) origin with a valid port", failure)
        }
        require(uri.scheme in setOf("http", "https") && hasValidUriAuthority(uri) &&
            uri.rawQuery == null && uri.rawFragment == null &&
            uri.rawPath in setOf("", "/")) {
            "BGOW_WP_INTERNAL_BASE_URL must be an HTTP(S) origin with a valid port"
        }
        URI.create(base.trimEnd('/') + "/internal/v1/issuer-nonces")
    }
    private val secret = secret.copyOf()

    init {
        require(this.secret.size >= 32) {
            "Wallet Provider nonce callback requires a deployment HMAC key"
        }
    }

    internal fun registerPid(runId: String, nonce: NonceResult, now: Instant) {
        register(
            Jcs.encode(
                JSON.createObjectNode()
                    .put("pid_nonce", nonce.nonce)
                    .put("run_id", runId)
                    .put("issued_at", nonce.issuedAt.toString())
                    .put("expires_at", nonce.expiresAt.toString()),
            ),
            now,
        )
    }

    internal fun register(body: ByteArray, now: Instant) {
        val timestamp = now.epochSecond.toString()
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret, "HmacSHA256"))
        val signature = B64.encodeToString(mac.doFinal("$timestamp.".toByteArray(Charsets.US_ASCII) + body))
        val request = HttpRequest.newBuilder(endpoint).version(HttpClient.Version.HTTP_1_1).timeout(Duration.ofSeconds(3))
            .header("Content-Type", "application/json")
            .header("X-BGOW-Issuer-Timestamp", timestamp)
            .header("X-BGOW-Issuer-Signature", signature)
            .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build()
        val response = try {
            client.send(request, HttpResponse.BodyHandlers.discarding())
        } catch (_: java.io.IOException) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        }
        if (response.statusCode() != 200) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
    }
}
