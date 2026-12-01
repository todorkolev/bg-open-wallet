package bg.openwallet.pidprovider

import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.security.cert.CertificateException
import java.time.DateTimeException
import java.time.Instant
import java.util.Date
import java.util.zip.DataFormatException
import java.util.zip.Inflater
import tools.jackson.databind.node.ObjectNode

fun interface AttestationStatusResolver {
    /** Require a VALID entry and return the exclusive hard validity deadline. */
    fun requireValid(role: AttestationSignerRole, reference: StatusReference, runId: String, now: Instant): Instant
}

internal val unavailableAttestationStatus = AttestationStatusResolver { _, _, _, _ ->
    throw ProtocolFailure(FailureReason.PENDING)
}

enum class StatusRefreshHealth { UNKNOWN, CURRENT, REFRESH_DUE, EXPIRED }

internal fun isWalletStatusListUri(initialUri: String, uri: String): Boolean {
    if (uri == initialUri) return true
    if (!initialUri.endsWith("/list-1")) return false
    val prefix = initialUri.removeSuffix("1")
    if (!uri.startsWith(prefix)) return false
    val generation = uri.substring(prefix.length)
    return generation.isNotEmpty() && generation[0] in '1'..'9' && generation.all { it in '0'..'9' }
}

internal fun readWalletStatusProjection(
    role: AttestationSignerRole, uri: String, initialUri: String, initialPath: Path,
): String? {
    if (!isWalletStatusListUri(initialUri, uri)) throw ProtocolFailure(FailureReason.WRONG_BODY)
    val path = if (uri == initialUri) initialPath else {
        val digest = sha256Hex(uri.toByteArray(Charsets.UTF_8))
        initialPath.resolveSibling("${role.name.lowercase()}-$digest.jwt")
    }
    return try {
        Files.newInputStream(path).use { stream ->
            val bytes = stream.readNBytes(MAX_ATTESTATION_STATUS_JWT_BYTES + 1)
            if (bytes.size > MAX_ATTESTATION_STATUS_JWT_BYTES) throw ProtocolFailure(FailureReason.WRONG_BODY)
            bytes.toString(Charsets.US_ASCII).trimEnd('\r', '\n')
        }
    } catch (_: IOException) {
        null
    }
}

/** Verifies the latest signed projection from a deployment-controlled local source for each list. */
class SignedAttestationStatusResolver internal constructor(
    private val signerTrust: AttestationSignerTrust,
    private val observedHeads: AttestationStatusHeadStore,
    private val latestProjection: (AttestationSignerRole, String) -> String?,
) : AttestationStatusResolver {
    constructor(signerTrust: AttestationSignerTrust, latestProjection: (AttestationSignerRole) -> String?) :
        this(signerTrust, MemoryAttestationStatusHeadStore(), { role, _ -> latestProjection(role) })

    /** Reports the last admitted projection without reading its source or checking a credential. */
    fun refreshHealth(role: AttestationSignerRole, uri: String, runId: String, now: Instant): StatusRefreshHealth {
        val head = observedHeads.load(AttestationStatusList(runId, role, uri)) ?: return StatusRefreshHealth.UNKNOWN
        return when {
            !now.isBefore(head.validUntil) -> StatusRefreshHealth.EXPIRED
            !now.isBefore(head.issuedAt.plusSeconds(CanonicalPidProfile.statusTtlSeconds)) -> StatusRefreshHealth.REFRESH_DUE
            else -> StatusRefreshHealth.CURRENT
        }
    }

    @Synchronized
    override fun requireValid(role: AttestationSignerRole, reference: StatusReference, runId: String, now: Instant): Instant {
        val compact = latestProjection(role, reference.uri) ?: throw ProtocolFailure(FailureReason.PENDING)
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
        val leafJwk = try {
            PublicJwk.fromKey(leaf.publicKey)
        } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        if (leafJwk.crv != "P-256" ||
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
        if (issuedAt.isAfter(now) || !now.isBefore(expiresAt) || expiresAt <= issuedAt ||
            expiresAt.epochSecond - issuedAt.epochSecond > CanonicalPidProfile.statusTokenExpirySeconds) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        val validUntil = minOf(expiresAt, signerTrust.validUntil(leaf))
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
        val list = AttestationStatusList(runId, role, reference.uri)
        val head = AttestationStatusHead(issuedAt, sha256B64(compact), validUntil)
        // Record authentic revocations before consulting the referenced entry.
        if (!observedHeads.accept(list, head)) throw ProtocolFailure(FailureReason.WRONG_TIME)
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
