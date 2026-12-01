package bg.openwallet.verifier

import java.security.KeyPair
import java.security.PublicKey
import java.time.Instant

const val REQUEST_TTL_SECONDS: Long = 300
const val RAW_RESPONSE_TTL_SECONDS: Long = 900
const val RESULT_TTL_SECONDS: Long = 900
const val REPLAY_TTL_SECONDS: Long = 86_400

enum class ValidationOutcome {
    VALID,
    INVALID,
    INDETERMINATE,
    UNSUPPORTED,
}

enum class ValidationObservation {
    SUCCESS,
    SYNTAX_INVALID,
    SIGNATURE_INVALID,
    CHAIN_INVALID,
    TIME_INVALID,
    STATUS_INVALID,
    BINDING_INVALID,
    POLICY_INVALID,
    REVOKED,
    TRUST_UNKNOWN,
    STATUS_UNKNOWN,
    TIME_UNCERTAIN,
    DEPENDENCY_FAILURE,
    STALE,
    WARNING,
    UNSUPPORTED_FORMAT,
    UNSUPPORTED_PROFILE,
    UNSUPPORTED_CHANNEL,
    UNSUPPORTED_ZKP,
    UNSUPPORTED_REPRESENTATION,
    UNSUPPORTED_PAYMENT_SCA,
}

enum class RefusalCode {
    UNSUPPORTED_ROUTE,
    CLAIM_NOT_ALLOWED,
    POLICY_MISMATCH,
    REQUEST_NOT_FOUND,
    REQUEST_EXPIRED,
    REQUEST_TERMINAL,
    METHOD_NOT_ALLOWED,
    RESPONSE_ENCRYPTION_INVALID,
    RESPONSE_REPLAY,
    RAW_RESPONSE_EXPIRED,
    RAW_RESPONSE_ALREADY_CONSUMED,
    RESULT_EXPIRED,
    RESULT_ALREADY_DELIVERED,
    RP_REVOKED,
    INTERMEDIARY_MISMATCH,
    BROWSER_ORIGIN_MISMATCH,
    EXPIRED_CONSENT,
    PSP_OUTAGE,
    WRONG_PAYMENT_POLICY,
    UNSUPPORTED_IN_CURRENT_CONTEXT,
}

class VerifierRefusal(val code: RefusalCode) : IllegalStateException(code.name)

data class PresentationIntent(
    val routeId: String,
    val requestedClaims: Set<String>,
    val transactionData: String? = null,
)

sealed interface StartResult {
    data class Remote(val requestId: String, val requestUri: String, val clientId: String) : StartResult
    data class Proximity(val profile: String, val requestedElement: String, val intentToRetain: Boolean) : StartResult
}

data class FetchResponse(val status: Int, val contentType: String, val body: ByteArray)

data class ProjectionBinding(
    val rpId: String,
    val serviceId: String,
    val serviceInstanceId: String,
    val intendedUse: String,
    val policyVersion: String,
    val allowedClaims: Set<String>,
    val leafDerSha256: String,
    val leafSpkiSha256: String,
    val full: FullRpScope? = null,
)

data class FullRpScope(
    val origin: String,
    val audience: String,
    val leafKeyId: String,
    val allowedDownstreamRp: String? = null,
    val transactionTypes: Set<String> = emptySet(),
    val predicates: Set<String> = emptySet(),
)

interface Es256Signer {
    val publicKey: PublicKey
    fun sign(signingInput: ByteArray): ByteArray
}

data class OnlineRequestCredentials(
    val leafDer: ByteArray,
    val chainWithoutRoot: List<ByteArray>,
    val trustRootDer: ByteArray,
    val signer: Es256Signer,
    val projection: ProjectionBinding,
)

interface Entropy {
    fun bytes(size: Int): ByteArray
    fun p256KeyPair(): KeyPair
}

data class RequestArtifact(
    val requestId: String,
    val requestUri: String,
    val responseUri: String,
    val clientId: String,
    val nonce: String,
    val jar: ByteArray,
    val responseKeyId: String,
    val state: String,
    val responseKeyPair: KeyPair?,
    val createdAt: Instant,
    val expiresAt: Instant,
    val responseAgreement: OnlineResponseAgreement? = null,
    val responseEncryptionJwkThumbprint: ByteArray = ByteArray(0),
) {
    internal fun discardKey() {
        runCatching { responseKeyPair?.private?.destroy() }
        runCatching { responseAgreement?.discard() }
    }
}

data class MinimizedResult(
    val requestId: String,
    val outcome: ValidationOutcome,
    val findingCodes: Set<String>,
    val resultDigest: String,
    val createdAt: Instant,
    val expiresAt: Instant,
    val claims: Map<String, String> = emptyMap(),
    val ageProof: AgeProofPublicResult? = null,
)

data class EvidenceRecord(val resultDigest: String, val outcome: ValidationOutcome)

data class StoreDiagnostics(
    val sessions: Int,
    val rawResponses: Int,
    val results: Int,
    val replayDigests: Int,
    val evidenceRecords: List<EvidenceRecord>,
)

fun interface DestructionObserver {
    fun destroyed(rawAllZero: Boolean, keyAllZero: Boolean)
}
