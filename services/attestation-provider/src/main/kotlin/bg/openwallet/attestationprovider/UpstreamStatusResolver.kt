package bg.openwallet.attestationprovider

import tools.jackson.databind.node.ObjectNode
import java.security.GeneralSecurityException
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.zip.DataFormatException
import java.util.zip.Inflater

enum class UpstreamStatusRole { WIA, KA }

fun interface UpstreamStatusResolver {
    /** Require a VALID (bit == 0) entry from a fresh, signature-verified, non-rolled-back statuslist+jwt. */
    fun requireValid(role: UpstreamStatusRole, status: UpstreamStatus, runId: String, now: Instant): Instant
}

object UnavailableUpstreamStatusResolver : UpstreamStatusResolver {
    override fun requireValid(role: UpstreamStatusRole, status: UpstreamStatus, runId: String, now: Instant): Instant =
        throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
}

internal const val MAX_UPSTREAM_STATUS_JWT_BYTES = 16 * 1024

/** Verifies the latest signed statuslist+jwt projection for WIA and KA upstream status references. */
class SignedUpstreamStatusResolver(
    private val issuerCertificate: X509Certificate,
    admittedWiaStatusSignerSpkiSha256: Set<String>,
    admittedKaStatusSignerSpkiSha256: Set<String>,
    private val latestProjection: (UpstreamStatusRole, String) -> String?,
) : UpstreamStatusResolver {
    private val wiaSignerSpkis = admittedWiaStatusSignerSpkiSha256.toSet()
    private val kaSignerSpkis = admittedKaStatusSignerSpkiSha256.toSet()
    private val observedHeads = mutableMapOf<Triple<String, UpstreamStatusRole, String>, Pair<Instant, String>>()

    init {
        require(issuerCertificate.basicConstraints >= 0 && issuerCertificate.keyUsage?.getOrNull(5) != false) {
            "Upstream status signer issuer must be a CA allowed to sign certificates"
        }
        val hexSha256 = Regex("[0-9a-f]{64}")
        require(wiaSignerSpkis.isNotEmpty() && kaSignerSpkis.isNotEmpty()) {
            "WIA and KA status lists require non-empty admitted signer SPKI SHA-256 allowlists"
        }
        require(wiaSignerSpkis.all(hexSha256::matches) && kaSignerSpkis.all(hexSha256::matches)) {
            "Admitted status signer pins must be lowercase 64-hex SHA-256 SPKI digests"
        }
        require(wiaSignerSpkis.intersect(kaSignerSpkis).isEmpty()) {
            "WIA and KA status lists require distinct admitted signing keys"
        }
        val issuerSpki = sha256Hex(issuerCertificate.publicKey.encoded)
        require(issuerSpki !in wiaSignerSpkis && issuerSpki !in kaSignerSpkis) {
            "Upstream status CA key cannot be admitted as a leaf signer"
        }
    }

    @Synchronized
    override fun requireValid(role: UpstreamStatusRole, status: UpstreamStatus, runId: String, now: Instant): Instant {
        val compact = latestProjection(role, status.uri) ?: throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        if (compact.length > MAX_UPSTREAM_STATUS_JWT_BYTES) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val jws = Jose.decode(compact, projectWire = true)
        Jose.exact(jws.header, setOf("alg", "kid", "typ", "x5c"), FailureReason.WRONG_HEADER)
        if (jws.header["alg"].requireText(FailureReason.WRONG_HEADER) != "ES256" ||
            jws.header["typ"].requireText(FailureReason.WRONG_HEADER) != "statuslist+jwt") {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        val leaf = verifySignerLeaf(jws.header, role, now)
        val logicalKeyId = when (role) {
            UpstreamStatusRole.WIA -> CanonicalAttestationProfile.wiaStatusSigner
            UpstreamStatusRole.KA -> CanonicalAttestationProfile.kaStatusSigner
        }
        if (PublicJwk.fromKey(leaf.publicKey).crv != "P-256" ||
            jws.header["kid"].requireText(FailureReason.WRONG_KEY) != deriveKeyVersionId(logicalKeyId, leaf.publicKey)
        ) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        Jose.verify(jws, leaf.publicKey)

        val payload = jws.payload
        Jose.exact(
            payload,
            setOf("exp", "iat", "iss", "profile_id", "run_id", "status_list", "sub", "ttl"),
            FailureReason.WRONG_BODY,
        )
        if (payload["sub"].requireText(FailureReason.WRONG_BODY) != status.uri ||
            payload["iss"].requireText(FailureReason.WRONG_BODY) != CanonicalAttestationProfile.statusIssuer ||
            payload["run_id"].requireText(FailureReason.WRONG_BODY) != runId ||
            payload["profile_id"].requireText(FailureReason.WRONG_BODY) != CanonicalAttestationProfile.rootProfileId
        ) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val ttl = CanonicalAttestationProfile.statusTtlSeconds
        if (payload["ttl"].requireLong(FailureReason.WRONG_BODY) != ttl) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val issuedAt = payload["iat"].requireEpochInstant(FailureReason.WRONG_TIME)
        val expiresAt = payload["exp"].requireEpochInstant(FailureReason.WRONG_TIME)
        if (issuedAt.isAfter(now) || !now.isBefore(expiresAt) || expiresAt <= issuedAt ||
            expiresAt.epochSecond - issuedAt.epochSecond > CanonicalAttestationProfile.statusTokenExpirySeconds
        ) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        val validUntil = minOf(expiresAt, issuerCertificate.notAfter.toInstant(), leaf.notAfter.toInstant())
        if (!now.isBefore(validUntil)) throw ProtocolFailure(FailureReason.WRONG_TIME)
        try {
            leaf.checkValidity(Date.from(issuedAt))
        } catch (_: CertificateException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }

        val statusList = payload["status_list"] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val bits = statusList.get("bits")
        val encoded = statusList.get("lst")
        if (bits?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong() != 1L || encoded?.isString != true ||
            status.index !in 0 until CanonicalAttestationProfile.statusEntriesPerList
        ) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val packed = inflateOneBitList(encoded.asString())
        val listKey = Triple(runId, role, status.uri)
        val digest = sha256B64(compact)
        val currentHead = observedHeads[listKey]
        if (currentHead != null && (issuedAt.isBefore(currentHead.first) ||
                (issuedAt == currentHead.first && digest != currentHead.second))
        ) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        // Record authentic status projections before evaluating the referenced status bit.
        if (currentHead == null || issuedAt.isAfter(currentHead.first)) {
            observedHeads[listKey] = issuedAt to digest
        }
        val bitValue = (packed[status.index / 8].toInt() ushr (status.index % 8)) and 1
        if (bitValue != 0) throw ProtocolFailure(FailureReason.WRONG_KEY)
        return validUntil
    }

    private fun verifySignerLeaf(header: ObjectNode, role: UpstreamStatusRole, now: Instant): X509Certificate {
        val chain = header["x5c"]
        if (!chain.isArray || chain.size() != 1 || !chain[0].isString) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        val leaf = try {
            val rawCert = chain[0].asString()
            val encoded = Base64.getDecoder().decode(rawCert)
            if (Base64.getEncoder().encodeToString(encoded) != rawCert) throw ProtocolFailure(FailureReason.WRONG_KEY)
            val certificate = CertificateFactory.getInstance("X.509")
                .generateCertificate(encoded.inputStream()) as X509Certificate
            if (!encoded.contentEquals(certificate.encoded)) throw ProtocolFailure(FailureReason.WRONG_KEY)
            certificate.checkValidity(Date.from(now))
            issuerCertificate.checkValidity(Date.from(now))
            certificate.verify(issuerCertificate.publicKey)
            certificate
        } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        } catch (_: GeneralSecurityException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        val admittedSpkis = when (role) {
            UpstreamStatusRole.WIA -> wiaSignerSpkis
            UpstreamStatusRole.KA -> kaSignerSpkis
        }
        if (leaf.basicConstraints != -1 ||
            leaf.keyUsage?.getOrNull(0) == false ||
            leaf.hasUnsupportedCriticalExtension() ||
            leaf.issuerX500Principal != issuerCertificate.subjectX500Principal ||
            leaf.subjectX500Principal == leaf.issuerX500Principal ||
            sha256Hex(leaf.publicKey.encoded) !in admittedSpkis
        ) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        return leaf
    }

    private fun inflateOneBitList(encoded: String): ByteArray {
        val compressed = decodeBase64Url(encoded)
        val packed = ByteArray(CanonicalAttestationProfile.statusEntriesPerList / 8)
        val inflater = Inflater()
        try {
            inflater.setInput(compressed)
            var offset = 0
            while (!inflater.finished() && offset < packed.size) {
                val read = inflater.inflate(packed, offset, packed.size - offset)
                if (read == 0 && (inflater.needsDictionary() || inflater.needsInput())) break
                offset += read
            }
            if (offset == packed.size && !inflater.finished()) {
                val extra = ByteArray(1)
                if (inflater.inflate(extra) != 0) throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            if (offset != packed.size || !inflater.finished() || inflater.needsDictionary() || inflater.remaining != 0) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            return packed
        } catch (_: DataFormatException) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        } finally {
            inflater.end()
        }
    }
}
