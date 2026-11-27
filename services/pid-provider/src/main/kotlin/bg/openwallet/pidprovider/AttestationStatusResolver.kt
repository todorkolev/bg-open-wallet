package bg.openwallet.pidprovider

import java.security.cert.CertificateException
import java.time.DateTimeException
import java.time.Instant
import java.util.Date
import java.util.zip.DataFormatException
import java.util.zip.Inflater
import tools.jackson.databind.node.ObjectNode

fun interface AttestationStatusResolver {
    /** Require a VALID entry and return the exclusive freshness deadline of that evidence. */
    fun requireValid(role: AttestationSignerRole, reference: StatusReference, runId: String, now: Instant): Instant
}

internal val unavailableAttestationStatus = AttestationStatusResolver { _, _, _, _ ->
    throw ProtocolFailure(FailureReason.PENDING)
}

/** Verifies the latest signed projection from a deployment-controlled local source for each role. */
class SignedAttestationStatusResolver(
    private val signerTrust: AttestationSignerTrust,
    private val latestProjection: (AttestationSignerRole) -> String?,
) : AttestationStatusResolver {
    private data class ProjectionHead(val issuedAt: Instant, val digest: String)

    private val observedHeads = mutableMapOf<Pair<AttestationSignerRole, String>, ProjectionHead>()

    @Synchronized
    override fun requireValid(role: AttestationSignerRole, reference: StatusReference, runId: String, now: Instant): Instant {
        val compact = latestProjection(role) ?: throw ProtocolFailure(FailureReason.PENDING)
        if (compact.length > MAX_ATTESTATION_STATUS_JWT_BYTES) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val jws = Jose.decodeProjectWire(compact)
        Jose.exact(jws.header, setOf("alg", "kid", "typ", "x5c"), FailureReason.WRONG_HEADER)
        if (jws.header["alg"].asString() != "ES256" || jws.header["typ"].asString() != "statuslist+jwt") {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        val leaf = signerTrust.verifyLeaf(jws.header, role, now)
        val logicalKeyId = when (role) {
            AttestationSignerRole.WIA -> CanonicalPidProfile.wiaStatusSigner
            AttestationSignerRole.KA -> CanonicalPidProfile.kaStatusSigner
        }
        if (PublicJwk.fromKey(leaf.publicKey).crv != "P-256" ||
            jws.header["kid"].asString() != deriveKeyVersionId(logicalKeyId, leaf.publicKey)) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        Jose.verify(jws, leaf.publicKey)

        val payload = jws.payload
        Jose.exact(payload, setOf("exp", "iat", "iss", "profile_id", "run_id", "status_list", "sub", "ttl"), FailureReason.WRONG_BODY)
        if (payload["sub"].asString() != reference.uri || payload["iss"].asString() != CanonicalPidProfile.statusIssuer ||
            payload["run_id"].asString() != runId || payload["profile_id"].asString() != CanonicalPidProfile.profileId) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val ttl = CanonicalPidProfile.statusTtlSeconds
        if (!payload["ttl"].isIntegralNumber || payload["ttl"].asString() != ttl.toString()) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val issuedAt = statusTime(payload, "iat")
        val expiresAt = statusTime(payload, "exp")
        if (issuedAt.isAfter(now) || !now.isBefore(expiresAt) ||
            expiresAt.epochSecond - issuedAt.epochSecond != CanonicalPidProfile.statusTokenExpirySeconds) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        val validUntil = minOf(expiresAt, issuedAt.plusSeconds(ttl), signerTrust.validUntil(leaf))
        if (!now.isBefore(validUntil)) throw ProtocolFailure(FailureReason.WRONG_TIME)
        try {
            leaf.checkValidity(Date.from(issuedAt))
        } catch (_: CertificateException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }

        val statusList = payload["status_list"] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val bits = statusList.get("bits")
        val encoded = statusList.get("lst")
        if (bits?.isIntegralNumber != true || bits.asString() != "1" || encoded?.isString != true ||
            reference.idx !in 0 until CanonicalPidProfile.statusEntriesPerList) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val packed = inflateOneBitList(encoded.asString())
        val key = role to reference.uri
        val head = ProjectionHead(issuedAt, sha256B64(compact))
        val prior = observedHeads[key]
        if (prior != null && (head.issuedAt < prior.issuedAt || (head.issuedAt == prior.issuedAt && head.digest != prior.digest))) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        // Remember authentic invalid lists too, so an earlier VALID value cannot be replayed.
        observedHeads[key] = head
        val value = (packed[reference.idx / 8].toInt() ushr (reference.idx % 8)) and 1
        if (value != 0) throw ProtocolFailure(FailureReason.WRONG_KEY)
        return validUntil
    }

    private fun statusTime(payload: ObjectNode, field: String): Instant {
        val value = payload[field].takeIf { it.isIntegralNumber }?.asString()?.toLongOrNull()
            ?: throw ProtocolFailure(FailureReason.WRONG_TIME)
        return try {
            Instant.ofEpochSecond(value)
        } catch (_: DateTimeException) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
    }

    private fun inflateOneBitList(encoded: String): ByteArray {
        val compressed = try {
            decodeBase64UrlNoPadding(encoded)
        } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val packed = ByteArray(CanonicalPidProfile.statusEntriesPerList / 8)
        val inflater = Inflater()
        try {
            inflater.setInput(compressed)
            val size = inflater.inflate(packed)
            if (size != packed.size || !inflater.finished() || inflater.remaining != 0) {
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

internal const val MAX_ATTESTATION_STATUS_JWT_BYTES = 16 * 1024
