package bg.openwallet.verifier

import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.util.Date

private val REMOTE_CLAIMS = listOf("family_name", "given_name", "personal_administrative_number")
private val DEFAULT_VP_FORMATS_SUPPORTED: Map<String, Any?> = mapOf(
    "dc+sd-jwt" to mapOf(
        "kb-jwt_alg_values" to listOf("ES256"),
        "sd-jwt_alg_values" to listOf("ES256"),
    ),
)

class OnlineRequestBuilder(
    private val clock: Clock,
    private val entropy: Entropy,
    private val credentials: OnlineRequestCredentials,
    private val pidAuthorityKeyIdentifier: ByteArray,
    private val responseAgreements: OnlineResponseAgreements? = null,
) {
    internal val projection: ProjectionBinding get() = credentials.projection
    internal val pidAuthority: String get() = b64Url(pidAuthorityKeyIdentifier)

    init {
        require(pidAuthorityKeyIdentifier.isNotEmpty()) { "PID authority key identifier is required" }
        validateCredentials(clock.instant())
    }

    fun create(requestedClaims: Set<String>): RequestArtifact {
        require(requestedClaims == REMOTE_CLAIMS.toSet()) { "remote claims do not match the registered allowlist" }
        require(credentials.projection.allowedClaims == REMOTE_CLAIMS.toSet()) {
            "projection claims do not match the active remote profile"
        }
        val claims = REMOTE_CLAIMS.map { claim -> mapOf("id" to claim, "path" to listOf(claim)) }
        val dcql = mapOf(
            "credentials" to listOf(
                mapOf(
                    "claims" to claims,
                    "format" to "dc+sd-jwt",
                    "id" to "pid",
                    "meta" to mapOf("vct_values" to listOf("urn:eudi:pid:1")),
                    "trusted_authorities" to listOf(
                        mapOf("type" to "aki", "values" to listOf(b64Url(pidAuthorityKeyIdentifier))),
                    ),
                ),
            ),
        )
        return createSigned("https://egov-login.rp.bg-open-wallet.test", "direct_post.jwt", dcql)
    }

    internal fun createSigned(
        origin: String,
        responseMode: String,
        dcql: Map<String, Any?>,
        extra: Map<String, Any?> = emptyMap(),
        browser: Boolean = false,
        vpFormatsSupported: Map<String, Any?> = DEFAULT_VP_FORMATS_SUPPORTED,
    ): RequestArtifact {
        val now = clock.instant().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        validateCredentials(now)
        val requestId = b64Url(entropy.bytes(32))
        val nonce = b64Url(entropy.bytes(32))
        val state = b64Url(entropy.bytes(32))
        val agreement = if (projection.full == null) null else checkNotNull(responseAgreements).open(requestId, nonce)
        val responseKid = agreement?.keyId ?: b64Url(entropy.bytes(16))
        val responseKey = if (agreement == null) entropy.p256KeyPair() else null
        val responsePublic = responseKey?.public?.let(::requireP256)
        val clientId = "x509_hash:${b64Url(sha256(credentials.leafDer))}"
        val requestUri = "$origin/oid4vp/request/$requestId"
        val responseUri = "$origin/oid4vp/${if (browser) "browser-response" else "response"}/$requestId"
        val issuedAt = now.epochSecond
        val expiresAt = issuedAt + REQUEST_TTL_SECONDS

        val header = linkedMapOf<String, Any?>(
            "alg" to "ES256",
            "typ" to "oauth-authz-req+jwt",
            "x5c" to credentials.chainWithoutRoot.map(B64_STANDARD::encodeToString),
        )
        val responseX = agreement?.x ?: b64Url(fixedUnsigned(checkNotNull(responsePublic).w.affineX))
        val responseY = agreement?.y ?: b64Url(fixedUnsigned(checkNotNull(responsePublic).w.affineY))
        val responseEncryptionJwkThumbprint = sha256(
            CanonicalJson.bytes(
                linkedMapOf(
                    "crv" to "P-256",
                    "kty" to "EC",
                    "x" to responseX,
                    "y" to responseY,
                ),
            ),
        )
        val clientMetadata = linkedMapOf<String, Any?>(
            "encrypted_response_enc_values_supported" to listOf("A256GCM", "A128GCM"),
            "jwks" to mapOf(
                "keys" to listOf(
                    mapOf(
                        "alg" to "ECDH-ES",
                        "crv" to "P-256",
                        "kid" to responseKid,
                        "kty" to "EC",
                        "use" to "enc",
                        "x" to responseX,
                        "y" to responseY,
                    ),
                ),
            ),
            "vp_formats_supported" to vpFormatsSupported,
        )
        val payload = linkedMapOf<String, Any?>(
            "aud" to "https://self-issued.me/v2",
            "client_id" to clientId,
            "client_metadata" to clientMetadata,
            "dcql_query" to dcql,
            "exp" to expiresAt,
            "iat" to issuedAt,
            "nonce" to nonce,
            "response_mode" to responseMode,
            "response_type" to "vp_token",
            "response_uri" to responseUri,
            "state" to state,
        )
        check(extra.keys.intersect(payload.keys).isEmpty())
        payload.putAll(extra)
        val encodedHeader = b64Url(CanonicalJson.bytes(header))
        val encodedPayload = b64Url(CanonicalJson.bytes(payload))
        val signingInput = "$encodedHeader.$encodedPayload".toByteArray(StandardCharsets.US_ASCII)
        val signature = try {
            credentials.signer.sign(signingInput).also {
                require(it.size == 64 && verify(signingInput, it, credentials.signer.publicKey)) {
                    "request signer did not produce a verifiable ES256 signature"
                }
            }
        } catch (failure: Exception) {
            runCatching { agreement?.discard() }
            runCatching { responseKey?.private?.destroy() }
            throw failure
        }
        val jar = "$encodedHeader.$encodedPayload.${b64Url(signature)}".toByteArray(StandardCharsets.US_ASCII)
        return RequestArtifact(
            requestId,
            requestUri,
            responseUri,
            clientId,
            nonce,
            jar,
            responseKid,
            state,
            responseKey,
            now,
            Instant.ofEpochSecond(expiresAt),
            agreement,
            responseEncryptionJwkThumbprint,
        )
    }

    private fun validateCredentials(now: Instant) {
        require(credentials.chainWithoutRoot.isNotEmpty()) { "x5c must contain the access leaf" }
        require(credentials.chainWithoutRoot.first().contentEquals(credentials.leafDer)) { "x5c leaf mismatch" }
        require(credentials.chainWithoutRoot.none { it.contentEquals(credentials.trustRootDer) }) { "x5c must omit the root" }
        val factory = CertificateFactory.getInstance("X.509")
        val chain = credentials.chainWithoutRoot.map { encoded ->
            factory.generateCertificate(ByteArrayInputStream(encoded)) as X509Certificate
        }
        val leaf = chain.first()
        val root = factory.generateCertificate(ByteArrayInputStream(credentials.trustRootDer)) as X509Certificate
        (chain + root).forEach { it.checkValidity(Date.from(now)) }
        chain.zipWithNext().forEach { (child, issuer) -> child.verify(issuer.publicKey) }
        chain.last().verify(root.publicKey)
        root.verify(root.publicKey)
        require(leaf.basicConstraints < 0) { "access leaf must not be a CA" }
        require(leaf.keyUsage?.getOrNull(0) == true) { "access leaf is not authorized for digital signatures" }
        (chain.drop(1) + root).forEach { issuer ->
            require(issuer.basicConstraints >= 0) { "access-chain issuer is not a CA" }
            issuer.keyUsage?.let { usage ->
                require(usage.getOrNull(5) == true) { "access-chain issuer is not authorized to sign certificates" }
            }
        }
        requireP256(leaf.publicKey)
        require(leaf.publicKey.encoded.contentEquals(credentials.signer.publicKey.encoded)) { "signer does not match access leaf" }
        require(credentials.projection.rpId.isNotBlank()) { "registered RP identifier is required" }
        require(credentials.projection.serviceId.isNotBlank()) { "registered service identifier is required" }
        require(credentials.projection.serviceInstanceId.isNotBlank()) { "registered service instance is required" }
        require(credentials.projection.intendedUse.isNotBlank()) { "registered intended use is required" }
        require(credentials.projection.policyVersion.isNotBlank()) { "registered policy version is required" }
        require(credentials.projection.leafDerSha256 == sha256Hex(credentials.leafDer)) { "projection leaf DER mismatch" }
        require(credentials.projection.leafSpkiSha256 == sha256Hex(leaf.publicKey.encoded)) { "projection leaf SPKI mismatch" }
        val proof = "BGOW_VERIFIER_REQUEST_SIGNER_BINDING_V1".toByteArray(StandardCharsets.US_ASCII)
        require(verify(proof, credentials.signer.sign(proof), leaf.publicKey)) { "signer proof failed" }
    }

    private fun verify(input: ByteArray, signature: ByteArray, publicKey: java.security.PublicKey): Boolean =
        Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(publicKey)
            update(input)
            verify(signature)
        }
}
