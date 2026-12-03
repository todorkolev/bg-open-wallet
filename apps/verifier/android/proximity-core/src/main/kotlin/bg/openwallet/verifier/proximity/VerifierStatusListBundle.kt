package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.CanonicalJson
import bg.openwallet.androidwallet.JsonArray
import bg.openwallet.androidwallet.JsonObject
import bg.openwallet.androidwallet.X509Certificates
import bg.openwallet.androidwallet.JsonString
import java.net.URI
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Base64

/** Trust material from the run's verified release projection, provisioned with the verifier. */
class PoaVerifierTrust(
    val runId: String,
    val statusIssuer: String,
    val statusRoots: List<X509Certificate>,
    private val signingHistory: List<Signer>,
    private val documentSignerCrl: X509CRL?,
) {
    data class Signer(
        val logicalId: String,
        val kid: String,
        val certificateDigest: String,
        val spkiDigest: String,
        val state: String,
        val signingNotBefore: Instant,
        val signingNotAfter: Instant,
    )

    init {
        val decoded = Base64.getUrlDecoder().decode(runId)
        require(decoded.size == 16 && Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) == runId)
        val issuer = URI.create(statusIssuer)
        require(issuer.scheme == "https" && issuer.host != null && issuer.rawUserInfo == null &&
            issuer.rawQuery == null && issuer.rawFragment == null && issuer.rawPath.isEmpty())
        require(statusRoots.isNotEmpty() && signingHistory.map(Signer::kid).distinct().size == signingHistory.size)
    }

    internal fun requireSigner(logicalId: String, kid: String, certificate: X509Certificate, signedAt: Instant) {
        val spki = certificate.publicKey.encoded
        require(kid == keyVersion(logicalId, spki))
        require(signingHistory.any {
            it.logicalId == logicalId && it.kid == kid &&
                it.certificateDigest == digest(certificate.encoded).hex() && it.spkiDigest == digest(spki).hex() &&
                it.state in setOf("CURRENT", "RETIRED_VALIDATION_ONLY") &&
                !signedAt.isBefore(it.signingNotBefore) && signedAt.isBefore(it.signingNotAfter)
        }) { "Proof-of-age signer is outside its authorized signing history" }
    }

    fun requireDocumentSigner(leaf: X509Certificate, iaca: X509Certificate, signedAt: Instant, now: Instant) {
        val crl = documentSignerCrl ?: throw CredentialStatusUnknown("Document signer CRL is unavailable")
        require(statusRoots.none { it.encoded.contentEquals(iaca.encoded) }) { "Status and document roots must be distinct" }
        require(crl.version == 2 && crl.issuerX500Principal == iaca.subjectX500Principal &&
            leaf.issuerX500Principal == iaca.subjectX500Principal && iaca.keyUsage?.getOrNull(6) == true)
        val from = crl.thisUpdate.toInstant()
        val until = crl.nextUpdate?.toInstant() ?: throw CredentialStatusUnknown("Document signer CRL has no expiry")
        require(!now.isBefore(from) && now.isBefore(until) && Duration.between(from, until) <= Duration.ofDays(1))
        crl.verify(iaca.publicKey)
        if (crl.isRevoked(leaf)) throw CredentialRevoked()
        requireSigner(DOCUMENT_SIGNER, keyVersion(DOCUMENT_SIGNER, leaf.publicKey.encoded), leaf, signedAt)
    }

    companion object {
        const val STATUS_SIGNER = "poa-status-signer"
        const val DOCUMENT_SIGNER = "poa-mdoc-document-signer"
        const val PROFILE = "onboarding-synthetic-v1"

        fun keyVersion(logicalId: String, spki: ByteArray): String =
            logicalId + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(digest(spki))

        private fun digest(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

        fun fromRelease(encoded: String, crlBytes: ByteArray): PoaVerifierTrust {
            val root = CanonicalJson.parse(encoded.toByteArray(Charsets.UTF_8), "verifier trust") as JsonObject
            fun JsonObject.string(name: String) = (values.getValue(name) as JsonString).value
            require(root.string("profile_id") == PROFILE)
            val history = (root.values.getValue("key_history") as JsonArray).values.mapNotNull {
                val row = it as JsonObject
                val logicalId = row.string("logical_key_id")
                if (logicalId !in setOf(STATUS_SIGNER, DOCUMENT_SIGNER)) return@mapNotNull null
                Signer(logicalId, row.string("key_version_id"), row.string("certificate_der_sha256"), row.string("spki_sha256"),
                    row.string("state"), Instant.parse(row.string("signing_not_before")), Instant.parse(row.string("signing_not_after")))
            }
            val roots = (root.values.getValue("status_roots") as JsonArray).values.map {
                X509Certificates.parse(Base64.getDecoder().decode((it as JsonString).value))
            }
            val crl = CertificateFactory.getInstance("X.509").generateCRL(crlBytes.inputStream()) as X509CRL
            require(crl.encoded.contentEquals(crlBytes))
            return PoaVerifierTrust(root.string("run_id"), root.string("status_issuer"), roots, history, crl)
        }
    }
}

private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

/** Offline provisioning format: one compact, issuer-signed status list JWS per line. */
class VerifierStatusListBundle private constructor(
    private val snapshots: Map<String, ByteArray>,
) {
    internal fun snapshot(uri: String): ByteArray? = snapshots[uri]

    /** Verify every snapshot before replacing the operator's previous bundle. */
    fun authenticate(trust: PoaVerifierTrust, now: Instant) {
        val verifier = TokenStatusListVerifier()
        for ((uri, token) in snapshots) {
            verifier.verifyPoa(token, uri, now, trust)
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

/** Resolves locally provisioned snapshots under the dedicated proof-of-age status trust domain. */
class OfflineTokenStatusListChecker(
    private val trust: () -> PoaVerifierTrust? = { null },
    private val bundle: () -> VerifierStatusListBundle?,
) : CredentialStatusChecker {
    private val verifier = TokenStatusListVerifier()

    override fun status(reference: MsoStatusReference, now: Instant, issuingIaca: X509Certificate): CredentialStatus =
        try {
            val statusTrust = trust()
            val token = bundle()?.snapshot(reference.uri)
            if (token == null || statusTrust == null ||
                statusTrust.statusRoots.any { it.encoded.contentEquals(issuingIaca.encoded) }
            ) CredentialStatus.UNKNOWN
            else verifier.verifyPoa(token, reference.uri, now, statusTrust).evidence.status(reference, now)
        } catch (_: RuntimeException) {
            CredentialStatus.UNKNOWN
        }
}
