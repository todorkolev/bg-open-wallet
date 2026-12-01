package bg.openwallet.pidprovider

import tools.jackson.databind.node.ObjectNode
import java.nio.ByteBuffer
import java.security.PublicKey
import java.security.SecureRandom
import java.time.Instant

data class WalletCleanupCommand(
    val commandDigest: String,
    val runId: String,
    val issuanceId: String,
    val wiaDigest: String,
    val kaDigest: String,
)

data class WalletCleanupReceipt(val commandDigest: String, val committed: Boolean)

fun interface WalletCleanup {
    fun commit(command: WalletCleanupCommand): WalletCleanupReceipt
}

fun interface WalletCleanupCounterpart {
    fun command(command: WalletCleanupCommand): String
}

class VerifiedWalletCleanup(
    private val publicKey: PublicKey,
    private val now: () -> Instant,
    private val counterpart: WalletCleanupCounterpart,
) : WalletCleanup {
    override fun commit(command: WalletCleanupCommand): WalletCleanupReceipt {
        val payload = verifyExternalArtifact(counterpart.command(command), publicKey, CLEANUP_ARTIFACT_TYPE,
            setOf("command_sha256", "committed", "exp", "iat", "issuance_id", "ka_sha256", "profile_id", "run_id", "wia_sha256"), now())
        if (!payload["committed"].requireBoolean(FailureReason.AMBIGUOUS_FAILURE) ||
            payload["command_sha256"].requireText(FailureReason.AMBIGUOUS_FAILURE) != command.commandDigest ||
            payload["issuance_id"].requireText(FailureReason.AMBIGUOUS_FAILURE) != command.issuanceId ||
            payload["run_id"].requireText(FailureReason.AMBIGUOUS_FAILURE) != command.runId ||
            payload["profile_id"].requireText(FailureReason.AMBIGUOUS_FAILURE) != CanonicalPidProfile.profileId ||
            payload["wia_sha256"].requireText(FailureReason.AMBIGUOUS_FAILURE) != command.wiaDigest ||
            payload["ka_sha256"].requireText(FailureReason.AMBIGUOUS_FAILURE) != command.kaDigest) {
            throw ProtocolFailure(FailureReason.AMBIGUOUS_FAILURE)
        }
        return WalletCleanupReceipt(command.commandDigest, true)
    }
}

object UnavailableWalletCleanupCounterpart : WalletCleanupCounterpart {
    override fun command(command: WalletCleanupCommand): String = throw ProtocolFailure(FailureReason.AMBIGUOUS_FAILURE)
}

data class PoaConsentExpectation(
    val runId: String,
    val requestUri: String,
    val clientId: String,
    val ordinaryDpopJkt: String,
    val poaDpopJkt: String,
    val parProofDigest: String,
)

fun interface PoaConsentAuthority {
    fun verify(compact: String, expectation: PoaConsentExpectation): String
}

class VerifiedPoaConsentAuthority(private val publicKey: PublicKey, private val now: () -> Instant) : PoaConsentAuthority {
    override fun verify(compact: String, expectation: PoaConsentExpectation): String {
        val payload = verifyExternalArtifact(compact, publicKey, CONSENT_ARTIFACT_TYPE,
            setOf("client_id", "decision", "exp", "iat", "ordinary_dpop_jkt", "par_proof_sha256", "poa_dpop_jkt",
                "profile_id", "request_uri", "run_id", "scope"), now())
        if (payload["decision"].requireText(FailureReason.WRONG_BODY) != "GRANTED" ||
            payload["client_id"].requireText(FailureReason.WRONG_BODY) != expectation.clientId ||
            payload["ordinary_dpop_jkt"].requireText(FailureReason.WRONG_BODY) != expectation.ordinaryDpopJkt ||
            payload["poa_dpop_jkt"].requireText(FailureReason.WRONG_BODY) != expectation.poaDpopJkt ||
            payload["par_proof_sha256"].requireText(FailureReason.WRONG_BODY) != expectation.parProofDigest ||
            payload["profile_id"].requireText(FailureReason.WRONG_BODY) != CanonicalPidProfile.profileId ||
            payload["request_uri"].requireText(FailureReason.WRONG_BODY) != expectation.requestUri ||
            payload["run_id"].requireText(FailureReason.WRONG_BODY) != expectation.runId ||
            payload["scope"].requireText(FailureReason.WRONG_BODY) != CanonicalPidProfile.proofOfAgeScope) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        return sha256Hex(compact.toByteArray(Charsets.US_ASCII))
    }
}

data class UnitInvalidationExpectation(
    val runId: String,
    val predecessorPairReference: String,
    val statusCommitReference: String,
    val wiaDigests: Set<String>,
    val kaDigests: Set<String>,
    val poaMaterialDigests: Set<String>,
)

data class UnitInvalidationEvidence(val artifactDigest: String, val validUntil: Instant)

fun interface UnitInvalidationAuthority {
    fun verify(compact: String, expectation: UnitInvalidationExpectation): UnitInvalidationEvidence
}

class VerifiedUnitInvalidationAuthority(private val publicKey: PublicKey, private val now: () -> Instant) : UnitInvalidationAuthority {
    override fun verify(compact: String, expectation: UnitInvalidationExpectation): UnitInvalidationEvidence {
        val payload = verifyExternalArtifact(compact, publicKey, UNIT_INVALIDATION_ARTIFACT_TYPE,
            setOf("committed", "exp", "iat", "ka_sha256", "poa_material_sha256", "predecessor_pair_reference", "profile_id",
                "run_id", "status_commit_reference", "wia_sha256"), now())
        fun exactDigests(name: String): Set<String> {
            val node = payload[name]
            if (!node.isArray) throw ProtocolFailure(FailureReason.WRONG_BODY)
            val values = (0 until node.size()).map { node[it].requireText(FailureReason.WRONG_BODY) }
            if (values != values.sorted() || values.distinct().size != values.size || values.any { !it.isSha256() }) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            return values.toSet()
        }
        if (!payload["committed"].requireBoolean(FailureReason.PENDING) ||
            payload["profile_id"].requireText(FailureReason.PENDING) != CanonicalPidProfile.profileId ||
            payload["run_id"].requireText(FailureReason.PENDING) != expectation.runId ||
            payload["predecessor_pair_reference"].requireText(FailureReason.PENDING) != expectation.predecessorPairReference ||
            payload["status_commit_reference"].requireText(FailureReason.PENDING) != expectation.statusCommitReference ||
            exactDigests("wia_sha256") != expectation.wiaDigests || exactDigests("ka_sha256") != expectation.kaDigests ||
            exactDigests("poa_material_sha256") != expectation.poaMaterialDigests) throw ProtocolFailure(FailureReason.PENDING)
        return UnitInvalidationEvidence(sha256Hex(compact.toByteArray(Charsets.US_ASCII)),
            payload["exp"].requireEpochInstant(FailureReason.WRONG_BODY))
    }
}

private const val CLEANUP_ARTIFACT_TYPE = "application/vnd.bg-open-wallet.wallet-cleanup-receipt.v1+jwt"
private const val CONSENT_ARTIFACT_TYPE = "application/vnd.bg-open-wallet.poa-consent-decision.v1+jwt"
private const val UNIT_INVALIDATION_ARTIFACT_TYPE = "application/vnd.bg-open-wallet.unit-invalidation-receipt.v1+jwt"

private fun verifyExternalArtifact(
    compact: String,
    publicKey: PublicKey,
    type: String,
    fields: Set<String>,
    now: Instant,
): ObjectNode {
    val artifact = Jose.decodeProjectWire(compact)
    Jose.exact(artifact.header, setOf("alg", "typ"), FailureReason.WRONG_HEADER)
    Jose.exact(artifact.payload, fields, FailureReason.WRONG_BODY)
    if (artifact.header["alg"].requireText(FailureReason.WRONG_HEADER) != "ES256" ||
        artifact.header["typ"].requireText(FailureReason.WRONG_HEADER) != type) {
        throw ProtocolFailure(FailureReason.WRONG_HEADER)
    }
    Jose.verify(artifact, publicKey)
    val issuedAt = artifact.payload["iat"].requireEpochInstant(FailureReason.WRONG_TIME)
    val expiresAt = artifact.payload["exp"].requireEpochInstant(FailureReason.WRONG_TIME)
    if (issuedAt.isAfter(now.plusSeconds(5)) || issuedAt.isBefore(now.minusSeconds(300)) || !now.isBefore(expiresAt)) {
        throw ProtocolFailure(FailureReason.EXPIRED)
    }
    return artifact.payload
}

private fun String.isSha256(): Boolean = matches(Regex("[0-9a-f]{64}"))

data class PoaRefreshCommand(
    val runId: String,
    val endpoint: String,
    val clientId: String,
    val refreshToken: String,
    val scope: String,
    val wia: String,
    val wiaPop: String,
    val dpop: String,
)

data class PoaGrantCommand(
    val runId: String,
    val endpoint: String,
    val accessToken: String,
    val dpop: String,
    val exactPaddedRequest: ExactBytes,
)

internal object BgowPad {
    private val magic = "BGOWPAD1".toByteArray(Charsets.US_ASCII)
    private const val PREFIX_BYTES = 12

    fun encode(inner: ByteArray, size: Int, random: SecureRandom): ExactBytes {
        if (inner.size > size - PREFIX_BYTES) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val result = ByteArray(size)
        magic.copyInto(result)
        ByteBuffer.wrap(result, magic.size, 4).putInt(inner.size)
        inner.copyInto(result, PREFIX_BYTES)
        if (PREFIX_BYTES + inner.size < size) {
            val padding = ByteArray(size - PREFIX_BYTES - inner.size).also(random::nextBytes)
            padding.copyInto(result, PREFIX_BYTES + inner.size)
        }
        return ExactBytes(result)
    }

    fun decode(value: ExactBytes, exactSize: Int): ByteArray {
        val bytes = value.bytes()
        if (bytes.size != exactSize || !bytes.copyOfRange(0, magic.size).contentEquals(magic)) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val length = ByteBuffer.wrap(bytes, magic.size, 4).int
        if (length < 0 || length > bytes.size - PREFIX_BYTES) throw ProtocolFailure(FailureReason.WRONG_BODY)
        return bytes.copyOfRange(PREFIX_BYTES, PREFIX_BYTES + length)
    }

    fun decodeJcs(value: ExactBytes, exactSize: Int): ObjectNode {
        val bytes = decode(value, exactSize)
        val node = try { JSON.readTree(bytes.copyOf()) as? ObjectNode } catch (_: Exception) { null }
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        Jcs.requireExact(bytes, node)
        return node
    }
}

internal fun poaTargetKeySetDigest(keys: List<PublicJwk>): String {
    val rows = JSON.createArrayNode()
    keys.forEachIndexed { ordinal, key ->
        rows.add(JSON.createObjectNode().put("credential_ordinal", ordinal).put("rfc7638_jkt", key.thumbprint()))
    }
    val aggregate = JSON.createObjectNode().put("domain", CanonicalPidProfile.poaTargetKeySetDomain).set("keys", rows)
    return sha256Hex(Jcs.encode(aggregate))
}
