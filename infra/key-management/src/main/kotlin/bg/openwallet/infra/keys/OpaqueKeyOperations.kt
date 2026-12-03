package bg.openwallet.infra.keys

import java.io.InputStream
import java.time.Duration
import java.time.Instant

enum class KeyStatus { CURRENT, NEXT, RETIRED_VALIDATION_ONLY, REVOKED, DESTROYED }

enum class KeyBrokerRefusalReason {
    UNKNOWN_KEY,
    EMPTY_CERTIFICATE_CHAIN,
    MALFORMED_CERTIFICATE,
    REVERSED_CERTIFICATE_CHAIN,
    SELF_SIGNED_CERTIFICATE,
    EXPIRED_CREDENTIAL,
    NOT_YET_VALID_CREDENTIAL,
    CA_LEAF_CREDENTIAL,
    EXCESSIVE_CREDENTIAL_LIFETIME,
    MISSING_DIGITAL_SIGNATURE_USAGE,
    MISSING_URI_SAN,
    MULTIPLE_URI_SANS,
    INVALID_SPIFFE_ID,
    UNVERIFIABLE_CREDENTIAL,
    WRONG_IDENTITY,
    WRONG_DOMAIN,
    WRONG_PURPOSE,
    NON_CURRENT_KEY_STATUS,
    WRONG_OPERATION,
    KEY_REUSE,
    INVALID_PLAINTEXT_SIZE,
    PLAINTEXT_DIGEST_MISMATCH,
    MALFORMED_WRAPPED_KEY,
    AUTHENTICATION_FAILED,
    INVALID_AGREEMENT,
    AGREEMENT_EXPIRED,
    CIPHERTEXT_ALREADY_BOUND,
    ROTATION_NOT_DUE,
    ROTATION_REQUIRED,
    MISSING_DISTINCT_APPROVAL,
    DECRYPT_OVERLAP_EXPIRED,
    NONCE_REUSE,
    UNPROVEN_VERIFICATION_HORIZON,
    UNVERIFIED_RUN_HORIZON,
    TEMPORAL_REPLAY,
    MISSED_EXACT_TIME,
    INVALID_REFERENCE,
    REFERENCE_HORIZON_ACTIVE,
    UNAUTHENTICATED_TIME,
    INVALID_GENESIS_OBJECT,
}

class KeyBrokerRefusalException internal constructor(
    val reason: KeyBrokerRefusalReason,
    cause: Throwable? = null,
) : IllegalStateException("key broker refused: ${reason.name}", cause)

data class Approval(
    val role: String,
    val subject: String,
    val proof: String = "",
    val jti: String = "",
    val expiresAtEpochSecond: Long = 0L,
) {
    init {
        require(role.isNotBlank() && role.length <= 64 && role.none(Char::isISOControl)) {
            "invalid approval role"
        }
        require(subject.isNotBlank() && subject.length <= 256 && subject.none(Char::isISOControl)) {
            "invalid approval subject"
        }
        require(proof.length <= 4096 && proof.none(Char::isISOControl)) {
            "invalid approval proof"
        }
        require(jti.length <= 128 && jti.none(Char::isISOControl)) {
            "invalid approval jti"
        }
        require(expiresAtEpochSecond >= 0L) {
            "invalid approval expiry"
        }
    }
}

fun approvalSigningPayload(
    action: String,
    domain: String,
    keyId: String,
    role: String,
    subject: String,
    runId: String,
    keyVersionId: String,
    jti: String,
    expiresAtEpochSecond: Long,
): ByteArray =
    "BGOW-KEY-APPROVAL-V2\n$action\n$domain\n$keyId\n$runId\n$keyVersionId\n$role\n$subject\n$jti\n$expiresAtEpochSecond"
        .toByteArray(Charsets.UTF_8)

/** Optional fast-path check allowing the RPC listener to reject unauthorized peers before buffering large payloads. */
enum class TemporalCaller { MANAGER, TIME_PRODUCER, REFERENCE_PRODUCER, PID_STATUS_PRODUCER }

internal interface TemporalPreReadAuthorizer {
    fun requireTemporalIdentity(svid: WorkloadSvid, caller: TemporalCaller)
}

interface PreReadOperationAuthorizer {
    fun requireSignAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String)
    fun requireMacAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String)
    fun requireMacLookupAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String)
    fun requireWrapAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String)
    fun requireUnwrapAuthorised(svid: WorkloadSvid, keyId: String)
    fun requireAgreementPublicAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String)
    fun requireDecryptAgreementAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String)

    /**
     * Key status is disclosed only to the key's authorised owner identity or the run manager
     * (`ops-platform`). An RPC listener without this authorizer refuses status requests.
     */
    fun requireStatusAuthorised(svid: WorkloadSvid, keyId: String)
}

/**
 * The SPIFFE trust domain of every workload identity the broker and its clients compare against.
 * `BGOW_SPIFFE_TRUST_DOMAIN` selects it; the `bg-open-wallet.test` run domain is the default only
 * in a non-production environment. Production requires an explicit domain.
 */
internal object SpiffeTrustDomain {
    const val DEFAULT: String = "bg-open-wallet.test"
    private val DNS_NAME = Regex("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")

    val name: String by lazy { resolve(System.getenv()) }

    fun resolve(environment: Map<String, String>): String {
        val production = BrokerEnvironment.isProduction(environment)
        val configured = environment["BGOW_SPIFFE_TRUST_DOMAIN"]?.takeIf(String::isNotBlank)
        if (configured == null) {
            require(!production) {
                "BGOW_SPIFFE_TRUST_DOMAIN is required in production"
            }
            return DEFAULT
        }
        require(configured.length <= 255 && DNS_NAME.matches(configured)) { "invalid SPIFFE trust domain" }
        return configured
    }

    /** `spiffe://<trust domain>/<path>` for one exact workload path. */
    fun id(path: String): String {
        require(path.isNotEmpty() && !path.startsWith("/") && ".." !in path) { "invalid SPIFFE path" }
        return "spiffe://$name/$path"
    }
}

/** The run manager identity that drives prospective, lifecycle and status operations. */
internal val OPS_PLATFORM_MANAGER_SPIFFE_ID: String get() = SpiffeTrustDomain.id("ops-platform")

class OpaqueSignature internal constructor(
    val keyVersionId: String,
    signature: ByteArray,
    publicKeySpki: ByteArray,
) {
    private val storedSignature = signature.clone()
    private val storedPublicKeySpki = publicKeySpki.clone()
    val signature: ByteArray get() = storedSignature.clone()
    val publicKeySpki: ByteArray get() = storedPublicKeySpki.clone()
}

class OpaqueWrappedObject(
    val logicalKeyId: String,
    val keyVersionId: String,
    objectNonce: ByteArray,
    ciphertext: ByteArray,
    wrappingNonce: ByteArray,
    wrappedDek: ByteArray,
) {
    private val storedObjectNonce = objectNonce.clone()
    private val storedCiphertext = ciphertext.clone()
    private val storedWrappingNonce = wrappingNonce.clone()
    private val storedWrappedDek = wrappedDek.clone()

    val objectNonce: ByteArray get() = storedObjectNonce.clone()
    val ciphertext: ByteArray get() = storedCiphertext.clone()
    val wrappingNonce: ByteArray get() = storedWrappingNonce.clone()
    val wrappedDek: ByteArray get() = storedWrappedDek.clone()
}

/** Only P-256 public coordinates and an immutable version ID cross the broker boundary. */
class OpaqueAgreementPublic internal constructor(
    val keyVersionId: String,
    x: ByteArray,
    y: ByteArray,
) {
    private val storedX = x.clone()
    private val storedY = y.clone()
    val x: ByteArray get() = storedX.clone()
    val y: ByteArray get() = storedY.clone()
}

/** The manager selects this immutable triple before any run key is generated. */
data class RunHorizon(
    val profileId: String,
    val executionOverlay: String,
    val runId: String,
    val generatedAt: Instant,
    val runStart: Instant,
    val expiresAt: Instant,
) {
    fun validate() {
        // One of the two selected synthetic profiles; the running broker additionally requires its own selection.
        require((profileId == "onboarding-synthetic-v1" && executionOverlay == "SYNTHETIC_E2E_V1") ||
            (profileId == "synthetic-full-v1" && executionOverlay == "SYNTHETIC_FULL_V1"))
        require(runId.matches(Regex("[A-Za-z0-9_-]{1,64}")))
        require(generatedAt.nano == 0 && runStart.nano == 0 && expiresAt.nano == 0)
        require(generatedAt < runStart && runStart < expiresAt)
        require(Duration.between(generatedAt, runStart) <= Duration.ofMinutes(15))
        val duration = Duration.between(runStart, expiresAt)
        require(duration > Duration.ofHours(24) && duration <= Duration.ofDays(30))
    }
}

/** Public inputs only; the broker compares them with the prepared run and its token objects. */
class BootstrapInputs(
    val signerVersionId: String,
    signerSpki: ByteArray,
    val trustRootRowsSha256: String,
    val lockSha256: String,
    sequenceZeroDigests: Map<String, String>,
) {
    private val storedSignerSpki = signerSpki.clone()
    private val storedDigests = sequenceZeroDigests.toMap()
    val signerSpki: ByteArray get() = storedSignerSpki.clone()
    val sequenceZeroDigests: Map<String, String> get() = storedDigests.toMap()
}

class PreparedSignerPublic internal constructor(val keyVersionId: String, spki: ByteArray) {
    private val storedSpki = spki.clone()
    val spki: ByteArray get() = storedSpki.clone()
}

/**
 * A dependent compact JWS whose payload contains the SHA-256 hex digests of
 * the preceding compact JWSs, exactly once each and in signing order.
 */
class FinalJwsDigestTemplate private constructor(internal val frames: List<ByteArray>) {
    constructor(protectedHeader: ByteArray, payloadFragments: List<ByteArray>) :
        this(copyTemplateFrames(protectedHeader, payloadFragments))

    private val header = frames.first()
    private val fragments = frames.subList(1, frames.size)

    fun signingInput(compactJwsDigests: List<String>): ByteArray {
        require(fragments.size == compactJwsDigests.size + 1)
        val payload = java.io.ByteArrayOutputStream()
        fragments.forEachIndexed { index, fragment ->
            if (index > 0) {
                val digest = compactJwsDigests[index - 1]
                require(digest.matches(sha256Hex))
                payload.write(digest.toByteArray(Charsets.US_ASCII))
            }
            payload.write(fragment)
        }
        val encoder = java.util.Base64.getUrlEncoder().withoutPadding()
        return "${encoder.encodeToString(header)}.${encoder.encodeToString(payload.toByteArray())}"
            .toByteArray(Charsets.US_ASCII)
    }

    internal fun validFor(count: Int): Boolean =
        header.isNotEmpty() && fragments.size == count + 1 &&
            header.size.toLong() + fragments.sumOf { it.size.toLong() } + count * 64L <= MAX_FINAL_HEAD_BYTES * 3L / 4L - 4

    internal companion object {
        private val sha256Hex = Regex("[0-9a-f]{64}")

        /** Called only by the decoder after it has bounded and allocated every frame. */
        fun fromDecodedFrames(frames: List<ByteArray>) = FinalJwsDigestTemplate(frames)

        private fun copyTemplateFrames(header: ByteArray, fragments: List<ByteArray>): List<ByteArray> {
            require(header.size in 1..MAX_FINAL_HEAD_BYTES && fragments.size in 1..MAX_FINAL_STATUS_LISTS + 1)
            val frames = mutableListOf(header.copyOf())
            var remaining = MAX_FINAL_HEAD_BYTES - header.size
            for (fragment in fragments) {
                require(frames.size <= MAX_FINAL_STATUS_LISTS + 1 && fragment.size <= remaining)
                remaining -= fragment.size
                frames.add(fragment.copyOf())
            }
            return frames
        }
    }
}

// Each list holds 9,216 assignments before rollover. A final head can reference all four domains' lists.
const val MAX_FINAL_STATUS_LISTS = 4_096
internal const val MAX_FINAL_PAYLOAD_BYTES = 1_000_000
internal const val MAX_FINAL_HEAD_BYTES = 4 * 1024 * 1024
internal const val MAX_FINAL_SET_BYTES = 64 * 1024 * 1024

/** Carries frame ownership from the RPC decoder to the broker. */
class DecodedFinalSet private constructor(
    internal val payloads: List<ByteArray>,
    internal val snapshot: FinalJwsDigestTemplate?,
) {
    internal companion object {
        @JvmSynthetic
        fun owned(payloads: List<ByteArray>, snapshot: FinalJwsDigestTemplate?) = DecodedFinalSet(payloads, snapshot)
    }
}

internal interface FinalSetRpcBackend {
    fun requireFinalSignAuthorised(svid: WorkloadSvid, keyId: String, keyVersionId: String,
        purpose: String, domain: String, pidSnapshot: Boolean)
    fun signDecodedFinalSet(svid: WorkloadSvid, keyId: String, version: String, purpose: String,
        domain: String, frames: DecodedFinalSet): List<OpaqueSignature>
}

internal fun boundedFinalPayloads(payloads: List<ByteArray>, domain: String, copy: Boolean = true): List<ByteArray> {
    require(payloads.size in 1..MAX_FINAL_STATUS_LISTS)
    val limit = finalPayloadLimit(domain)
    var remaining = MAX_FINAL_SET_BYTES
    val copies = ArrayList<ByteArray>()
    for (payload in payloads) {
        require(copies.size < MAX_FINAL_STATUS_LISTS && payload.size in 1..minOf(limit, remaining))
        remaining -= payload.size
        copies.add(if (copy) payload.copyOf() else payload)
    }
    require(copies.isNotEmpty())
    return copies
}

internal fun finalPayloadLimit(domain: String): Int =
    if (domain == "trust") MAX_FINAL_HEAD_BYTES else MAX_FINAL_PAYLOAD_BYTES

/** These management calls exist only on the normal SPIFFE-authenticated broker endpoint. */
interface TemporalRunOperations {
    fun prepareProspective(svid: WorkloadSvid, horizon: RunHorizon, lockSha256: String): Boolean
    fun preparedPublic(svid: WorkloadSvid, keyId: String): PreparedSignerPublic
    fun bindBootstrapInputs(svid: WorkloadSvid, inputs: BootstrapInputs): Boolean
    fun signBootstrap(svid: WorkloadSvid, payload: ByteArray): String
    fun retireBootstrap(svid: WorkloadSvid, compactJws: String): Boolean
    fun acceptBootstrap(svid: WorkloadSvid, compactJws: String): Boolean
    fun stageTrustNext(svid: WorkloadSvid): PreparedSignerPublic
    fun recordInitialProjection(svid: WorkloadSvid, compactJws: String): Boolean
    fun cutoverTrust(svid: WorkloadSvid, expectedVersionId: String): Boolean
    fun finalSign(svid: WorkloadSvid, keyId: String, keyVersionId: String,
        purpose: String, domain: String, payload: ByteArray): OpaqueSignature
    fun finalSignSet(svid: WorkloadSvid, keyId: String, keyVersionId: String,
        purpose: String, domain: String, payloads: List<ByteArray>): List<OpaqueSignature>
    fun finalSignPidSet(svid: WorkloadSvid, keyId: String, keyVersionId: String,
        purpose: String, domain: String, payloads: List<ByteArray>, snapshot: FinalJwsDigestTemplate): List<OpaqueSignature>
    /** Confirms the exact signed PID snapshot once the publisher's ordinary head CAS is durable. */
    fun recordPublishedPidSnapshot(svid: WorkloadSvid, compactJws: String): Boolean =
        throw KeyBrokerRefusalException(KeyBrokerRefusalReason.WRONG_OPERATION)
    fun retainSignedReference(svid: WorkloadSvid, compactProof: String): Boolean
    fun canRemoveVerification(svid: WorkloadSvid, keyVersionId: String): Boolean
    fun acceptTimeAnchor(svid: WorkloadSvid, compactAnchor: String): Boolean
    /** Contiguous chain from the durable head (or sequence zero); only the last link needs to be fresh. */
    fun acceptTimeChain(svid: WorkloadSvid, compactAnchors: List<String>): Boolean
    /** One-use pre-verification signature of a sequence-zero object by this domain's own run key. */
    fun signGenesis(svid: WorkloadSvid, artefactId: String, payload: ByteArray): String
    /** One-use pre-run certificate of a planned CA root or static leaf; the result is the complete certificate DER. */
    fun signRunCertificate(svid: WorkloadSvid, subjectKeyId: String, subjectSpki: ByteArray, tbsCertificate: ByteArray): ByteArray
}

/** No caller can select a provider, token, private handle or fallback. */
interface OpaqueKeyOperations {
    fun sign(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray): OpaqueSignature
    fun mac(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray): ByteArray
    /**
     * The lookup form of [mac]: the current key's 32-octet tag first, then at most one bounded verify-only
     * predecessor's tag (a MAC-30 key stays verify-only for at most 24 hours after its replacement). Same class,
     * purpose, domain, opaque id and authorisation as [mac]; no key, handle or version identifier is returned.
     */
    fun macLookup(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray): List<ByteArray>
    fun wrap(
        svid: WorkloadSvid,
        keyId: String,
        purpose: String,
        domain: String,
        authenticatedData: ByteArray,
        plaintext: InputStream,
        expectedPlaintextSha256: String,
        maximumPlaintextBytes: Long,
    ): OpaqueWrappedObject
    fun unwrap(
        svid: WorkloadSvid,
        wrapped: OpaqueWrappedObject,
        purpose: String,
        domain: String,
        authenticatedData: ByteArray,
        maximumPlaintextBytes: Long,
    ): ByteArray
    fun agreementPublic(
        svid: WorkloadSvid,
        keyId: String,
        purpose: String,
        domain: String,
        expectedPartyV: ByteArray,
        advertisedEnc: Set<String>,
    ): OpaqueAgreementPublic
    fun decryptAgreement(
        svid: WorkloadSvid,
        keyId: String,
        purpose: String,
        domain: String,
        compactJwe: ByteArray,
    ): ByteArray
    fun finishAgreement(
        svid: WorkloadSvid,
        keyId: String,
        purpose: String,
        domain: String,
        ciphertextDigestHex: String,
    ): Boolean
    fun destroyForCryptoErasure(svid: WorkloadSvid, keyId: String, purpose: String, domain: String): Boolean
    fun rotateEnvelope(svid: WorkloadSvid, keyId: String, purpose: String, domain: String,
                       approvals: Set<Approval>): String
    fun revoke(svid: WorkloadSvid, keyId: String, domain: String, approvals: Set<Approval>): Boolean
    fun destroy(svid: WorkloadSvid, keyId: String, domain: String, approvals: Set<Approval>): Boolean
    fun status(keyId: String): KeyStatus?
}
