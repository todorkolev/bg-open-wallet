package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.CanonicalJson
import bg.openwallet.androidwallet.JsonObject
import bg.openwallet.androidwallet.JsonString
import java.net.URI
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64

/** Offline provisioning format: one compact, issuer-signed status list JWS per line. */
class VerifierStatusListBundle private constructor(
    private val snapshots: Map<String, ByteArray>,
) {
    internal fun snapshot(uri: String): ByteArray? = snapshots[uri]

    /** Verify every snapshot before replacing the operator's previous bundle. */
    fun authenticate(roots: List<X509Certificate>, now: Instant) {
        val verifier = TokenStatusListVerifier()
        for ((uri, token) in snapshots) {
            require(roots.any { root ->
                runCatching { verifier.verify(token, uri, now, root) }.isSuccess
            }) { "Status bundle contains an untrusted or stale snapshot" }
        }
    }

    companion object {
        const val MAX_BYTES = 4 * 1024 * 1024
        private const val MAX_SNAPSHOTS = 32
        private const val MAX_TOKEN_BYTES = 1024 * 1024
        private val compactJws = Regex("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+")

        fun parse(text: String): VerifierStatusListBundle {
            require(text.length in 1..MAX_BYTES) { "Status bundle size out of bounds" }
            val snapshots = linkedMapOf<String, ByteArray>()
            val decoder = Base64.getUrlDecoder()
            for (line in text.trim().lineSequence().map(String::trim)) {
                require(snapshots.size < MAX_SNAPSHOTS && line.length <= MAX_TOKEN_BYTES)
                require(compactJws.matches(line)) { "Expected one compact JWS per line" }
                val parts = line.split('.').map(decoder::decode)
                val payload = CanonicalJson.parse(parts[1], "status list payload")
                    as? JsonObject ?: throw StatusListRejected("Expected a status list payload object")
                val subject = (payload.values["sub"] as? JsonString)?.value
                    ?: throw StatusListRejected("Status list has no subject")
                val uri = URI.create(subject)
                require(uri.scheme == "https" && !uri.host.isNullOrEmpty() && uri.userInfo == null && uri.fragment == null)
                require(snapshots.put(subject, line.toByteArray(Charsets.US_ASCII)) == null) {
                    "Duplicate status snapshot URI"
                }
            }
            require(snapshots.isNotEmpty())
            return VerifierStatusListBundle(snapshots)
        }
    }
}

/** Resolves only locally provisioned snapshots and authenticates them against the credential's IACA. */
class OfflineTokenStatusListChecker(
    private val bundle: () -> VerifierStatusListBundle?,
) : CredentialStatusChecker {
    private val verifier = TokenStatusListVerifier()

    override fun status(reference: MsoStatusReference, now: Instant, issuingIaca: X509Certificate): CredentialStatus =
        try {
            val token = bundle()?.snapshot(reference.uri)
            if (token == null) CredentialStatus.UNKNOWN
            else verifier.verify(token, reference.uri, now, issuingIaca).evidence.status(reference, now)
        } catch (_: RuntimeException) {
            CredentialStatus.UNKNOWN
        }
}
