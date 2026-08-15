package bg.openwallet.pidprovider

import java.time.Instant

enum class FailureReason {
    WRONG_ENDPOINT, WRONG_KEY, WRONG_JKT, WRONG_TIME, WRONG_ATH, WRONG_HEADER, WRONG_BODY,
    KEY_REUSE, MIXED_BATCH, REPLAY, WRONG_RUN, INVALID_NONCE, SECOND_INVALID_NONCE,
    AMBIGUOUS_FAILURE, WRONG_ORDER, EXPIRED, CONFLICT, PARTIAL_ACTIVATION, PENDING,
    WIA_REUSE, SIGNER_REPLACED, SIGNER_UNAVAILABLE,
}

class ProtocolFailure(val reason: FailureReason) : RuntimeException(reason.name)

enum class PairState {
    CREATED, PROOFING_PENDING, SOURCE_PENDING, READY_TO_ISSUE, ISSUED_PENDING_ACTIVATION,
    ACTIVE, CANCELLED, EXPIRED, REJECTED, REVOKED,
}

enum class PidConfiguration { MDOC, SD_JWT }

class CredentialBytes(bytes: ByteArray) {
    private val value = bytes.copyOf()
    fun bytes(): ByteArray = value.copyOf()
    override fun equals(other: Any?): Boolean = other is CredentialBytes && value.contentEquals(other.value)
    override fun hashCode(): Int = value.contentHashCode()
}

data class StatusReference(val idx: Int, val uri: String)

class CanonicalPidRecord(
    val sourceId: String,
    val retrievedAt: Instant,
    val validFrom: Instant,
    val validUntil: Instant,
    val matchResult: String,
    claims: Map<String, Any>,
    provenance: Map<String, Map<String, String>>,
) {
    private val claimValues = copyClaims(claims)
    private val provenanceValues = provenance.mapValues { (_, value) -> value.toMap() }.toMap()
    val claims: Map<String, Any> get() = copyClaims(claimValues)
    val provenance: Map<String, Map<String, String>> get() = provenanceValues.mapValues { (_, value) -> value.toMap() }

    private fun copyClaims(source: Map<String, Any>): Map<String, Any> = source.mapValues { (_, value) -> copyValue(value) }.toMap()

    private fun copyValue(value: Any?): Any = when (value) {
        is ByteArray -> value.copyOf()
        is List<*> -> value.map(::copyValue)
        is Map<*, *> -> value.entries.associate { copyValue(it.key) to copyValue(it.value) }
        null -> throw IllegalArgumentException("canonical PID claims cannot contain null")
        else -> value
    }
}

data class IssuedCredential(
    val configuration: PidConfiguration,
    val targetJkt: String,
    val status: StatusReference,
    val encoded: CredentialBytes,
)

data class PairView(
    val issuanceId: String,
    val state: PairState,
    val issuedConfigurations: Set<PidConfiguration>,
    val usable: Boolean,
    val predecessorDisposition: String?,
    val statusOutboxCommit: String?,
)

data class NonceResult(val nonce: String, val expiresAt: Instant)
data class TokenResult(val accessToken: String, val expiresAt: Instant)
data class ActivationResult(val receipt: String, val activatedAt: Instant, val expiresAt: Instant, val idempotent: Boolean)
