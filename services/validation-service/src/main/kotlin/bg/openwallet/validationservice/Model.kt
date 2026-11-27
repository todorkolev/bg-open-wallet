package bg.openwallet.validationservice

import bg.openwallet.infra.keys.KeyStatus
import java.time.Instant

enum class ValidationOutcome { VALID, INVALID, INDETERMINATE, UNSUPPORTED }

enum class FindingDimension { SYNTAX, SIGNATURE, CHAIN, TIME, STATUS, BINDING, POLICY }

enum class ValidationObservation {
    SUCCESS,
    SYNTAX_INVALID, SIGNATURE_INVALID, CHAIN_INVALID, TIME_INVALID, STATUS_INVALID, BINDING_INVALID,
    POLICY_INVALID, REVOKED,
    TRUST_UNKNOWN, STATUS_UNKNOWN, TIME_UNCERTAIN, DEPENDENCY_FAILURE, STALE, WARNING,
    UNSUPPORTED_FORMAT, UNSUPPORTED_PROFILE, UNSUPPORTED_CHANNEL, UNSUPPORTED_ZKP,
    UNSUPPORTED_REPRESENTATION, UNSUPPORTED_PAYMENT_SCA, UNSUPPORTED_QES,
    UNSUPPORTED_QSEAL, UNSUPPORTED_QUALIFIED_TIMESTAMP, UNSUPPORTED_PRESERVATION,
}

enum class FindingCode {
    VALIDATED,
    INPUT_EMPTY, INPUT_OVERSIZE, INPUT_TIMEOUT, D4_SECRET_PROHIBITED, MALFORMED_ENCODING,
    WRONG_FORMAT, WRONG_PROFILE, CROSS_FORMAT_REPACKAGE, UNKNOWN_LOCAL_PROFILE,
    HEADER_NOT_EXACT, HEADER_NOT_JCS, DUPLICATE_MEMBER, FORBIDDEN_REMOTE_KEY,
    WRONG_ALGORITHM, WRONG_TYPE, WRONG_KEY_ID, WRONG_KEY, HIGH_S_SIGNATURE, SIGNATURE_FAILED,
    CHAIN_FAILED, ROOT_INCLUDED, WRONG_CERTIFICATE_PROFILE, CRL_MISSING, CRL_STALE, CRL_FAILED, CRL_ROLLBACK,
    REVOKED,
    TIME_ORDER, EXPIRED, NOT_YET_VALID, TIME_UNCERTAIN,
    STATUS_UNKNOWN, STATUS_INVALID, STATUS_SUSPENDED, STATUS_ROLLBACK, MIXED_STATUS_EPOCH,
    STATUS_LIST_PROFILE, STATUS_LIST_DECOMPRESSION,
    BINDING_FAILED, NONCE_MISMATCH, AUDIENCE_MISMATCH, REPLAYED, KEY_COUNT,
    STATUS_REFERENCE_EXPIRY, DISCLOSURE_DIGEST, SD_HASH, DEVICE_KEY_BINDING,
    MDOC_PROFILE, MDOC_DIGEST_ID, MDOC_RANDOM, MDOC_VALIDITY, MDOC_CERTIFICATE,
    MDOC_DS_KEY_USAGE, MDOC_IACA_KEY_USAGE, MDOC_ANCHOR_IDENTITY, MDOC_AKI_SKI,
    MDOC_CERTIFICATE_INTERVAL, MDOC_CRITICAL_EXTENSION, MDOC_EXACT_PATH,
    PADES_BYTE_RANGE, PADES_CMS, PADES_ATTRIBUTES, PADES_CERTIFICATE, PADES_REVOCATION,
    CAPSULE_BINDING, CAPSULE_SCHEMA, BOOTSTRAP_PIN, PROJECTION_CHAIN, MANIFEST_BINDING,
    TRANSPARENCY_BUNDLE, CHECKPOINT_NOTE, MERKLE_INCLUSION, WITNESS_QUORUM, WITNESS_SIGNATURE,
    QUALIFIED_CAPABILITY_DISABLED, LEGAL_EFFECT_NOT_ASSESSED, NO_CALLER_FETCH, NO_PERSISTENCE,
}

data class ValidationFinding(
    val dimension: FindingDimension,
    val code: FindingCode,
    val observation: ValidationObservation,
    val detail: String,
)

data class ValidationContext(
    val artefactVersion: String,
    val profileId: String,
    val profileVersion: String,
    val policyId: String,
    val policyVersion: String,
    val validatedAt: Instant,
)

/** Policy identifiers are absent when the request could not be resolved to an admitted policy. */
data class ValidationReport(
    val result: ValidationOutcome,
    val artefactType: String,
    val artefactVersion: String,
    val profileId: String?,
    val profileVersion: String?,
    val policyId: String?,
    val policyVersion: String?,
    val validatedAt: Instant,
    val findings: List<ValidationFinding>,
)

sealed interface ValidationRequest { val context: ValidationContext }

enum class OneUseState { FRESH, REPLAYED, UNKNOWN }
enum class LocalStatus { VALID, INVALID, SUSPENDED, UNKNOWN }
enum class PidCredentialFormat { MSO_MDOC, DC_SD_JWT }

class StatusTrustTimeRequest(
    override val context: ValidationContext,
    statusListJwt: ByteArray,
    trustedRootDer: ByteArray,
    val expectedKid: String,
    val expectedIssuer: String,
    val expectedRunId: String,
    val bits: Int,
    val index: Int,
    val signerStatus: KeyStatus,
    val signingNotBefore: Instant,
    val signingNotAfter: Instant,
    val trustedNow: Instant,
    pidSnapshotJws: ByteArray? = null,
    snapshotSignerSpki: ByteArray? = null,
    val expectedSnapshotEpoch: Long? = null,
    val signerLogicalKeyId: String? = null,
    val priorAcceptedIssuedAt: Instant? = null,
    val priorAcceptedCompactSha256: String? = null,
    val expectedListUri: String?,
    val expectedCredentialFormat: PidCredentialFormat? = null,
    statusSignerSpki: ByteArray? = null,
) : ValidationRequest {
    constructor(
        context: ValidationContext,
        statusListJwt: ByteArray,
        trustedRootDer: ByteArray,
        expectedKid: String,
        expectedIssuer: String,
        expectedRunId: String,
        bits: Int,
        index: Int,
        signerStatus: KeyStatus,
        signingNotBefore: Instant,
        signingNotAfter: Instant,
        trustedNow: Instant,
        pidSnapshotJws: ByteArray? = null,
        snapshotSignerSpki: ByteArray? = null,
        expectedSnapshotEpoch: Long? = null,
        signerLogicalKeyId: String? = null,
        priorAcceptedIssuedAt: Instant? = null,
        priorAcceptedCompactSha256: String? = null,
    ) : this(context, statusListJwt, trustedRootDer, expectedKid, expectedIssuer, expectedRunId,
        bits, index, signerStatus, signingNotBefore, signingNotAfter, trustedNow,
        pidSnapshotJws, snapshotSignerSpki, expectedSnapshotEpoch, signerLogicalKeyId,
        priorAcceptedIssuedAt, priorAcceptedCompactSha256, null, null)

    internal val statusListJwt = statusListJwt.copyOf()
    internal val trustedRootDer = trustedRootDer.copyOf()
    internal val pidSnapshotJws = pidSnapshotJws?.copyOf()
    internal val snapshotSignerSpki = snapshotSignerSpki?.copyOf()
    internal val statusSignerSpki = statusSignerSpki?.copyOf()
}

class WiaKaRequest(
    override val context: ValidationContext,
    wiaJwt: ByteArray,
    kaJwt: ByteArray,
    trustedRootDer: ByteArray,
    val expectedClientId: String,
    val expectedNonce: String,
    val expectedTargetIssuerValidUntil: Instant,
    val teardown: Instant,
    val statusRootNotAfter: Instant,
    val expectedKeyCount: Int,
    val useState: OneUseState,
    internal val signerTrust: WalletAttestationSignerTrust? = null,
) : ValidationRequest {
    internal val wiaJwt = wiaJwt.copyOf()
    internal val kaJwt = kaJwt.copyOf()
    internal val trustedRootDer = trustedRootDer.copyOf()
}

class PoaRequest(
    override val context: ValidationContext,
    proofJwt: ByteArray,
    kaJwt: ByteArray,
    trustedRootDer: ByteArray,
    val expectedAudience: String,
    val expectedNonce: String,
    val expectedKeyCount: Int,
    val useState: OneUseState,
    internal val signerTrust: WalletAttestationSignerTrust? = null,
) : ValidationRequest {
    internal val proofJwt = proofJwt.copyOf()
    internal val kaJwt = kaJwt.copyOf()
    internal val trustedRootDer = trustedRootDer.copyOf()
}

/** Admitted leaf SPKIs for the two wallet attestation roles. */
class WalletAttestationSignerTrust(wiaSignerSpkis: Collection<ByteArray>, kaSignerSpkis: Collection<ByteArray>) {
    internal val wiaSpkis = wiaSignerSpkis.map(ByteArray::copyOf)
    internal val kaSpkis = kaSignerSpkis.map(ByteArray::copyOf)

    init {
        require(wiaSpkis.isNotEmpty() && kaSpkis.isNotEmpty())
        require((wiaSpkis + kaSpkis).none { it.isEmpty() })
        require(wiaSpkis.none { wia -> kaSpkis.any(wia::contentEquals) }) {
            "WIA and KA must have disjoint admitted signer keys"
        }
    }
}

class MdocRequest(
    override val context: ValidationContext,
    issuerSigned: ByteArray,
    iacaDer: ByteArray,
    crlDer: ByteArray,
    val trustedNow: Instant,
    val signerActivation: Instant,
    val teardown: Instant,
    val expectedDocType: String = "eu.europa.ec.eudi.pid.1",
    /** Local signed PID status list and snapshot, with admitted verifier inputs. */
    internal val statusEvidence: StatusTrustTimeRequest? = null,
) : ValidationRequest {
    internal val issuerSigned = issuerSigned.copyOf()
    internal val iacaDer = iacaDer.copyOf()
    internal val crlDer = crlDer.copyOf()
}

class SdJwtRequest(
    override val context: ValidationContext,
    presentation: ByteArray,
    trustedRootDer: ByteArray,
    val expectedAudience: String,
    val expectedNonce: String,
    val trustedNow: Instant,
    val status: LocalStatus,
    val issuerTrust: PidSdJwtIssuerTrust?,
) : ValidationRequest {
    constructor(
        context: ValidationContext,
        presentation: ByteArray,
        trustedRootDer: ByteArray,
        expectedAudience: String,
        expectedNonce: String,
        trustedNow: Instant,
        status: LocalStatus,
    ) : this(context, presentation, trustedRootDer, expectedAudience, expectedNonce, trustedNow, status, null)

    internal val presentation = presentation.copyOf()
    internal val trustedRootDer = trustedRootDer.copyOf()
}

/** Issuer and signing keys from the admitted PID trust configuration. */
class PidSdJwtIssuerTrust(val expectedIssuer: String, admittedSignerSpkis: Collection<ByteArray>) {
    internal val signerSpkis = admittedSignerSpkis.map { it.copyOf() }
    private val signerPins = signerSpkis.map(Encoding::b64Url).toSet()

    internal fun matches(other: PidSdJwtIssuerTrust): Boolean =
        expectedIssuer == other.expectedIssuer && signerPins == other.signerPins

    init {
        require(expectedIssuer.isNotBlank())
        require(signerSpkis.isNotEmpty() && signerSpkis.all { it.isNotEmpty() })
    }
}

class PadesRequest(
    override val context: ValidationContext,
    pdf: ByteArray,
    trustedRootDer: ByteArray,
    crlDer: ByteArray,
    val trustedNow: Instant,
) : ValidationRequest {
    internal val pdf = pdf.copyOf()
    internal val trustedRootDer = trustedRootDer.copyOf()
    internal val crlDer = crlDer.copyOf()
}

class ReleaseKeySet(
    val manifestKid: String,
    manifestSpki: ByteArray,
    val checkpointKid: String,
    checkpointSpki: ByteArray,
    val logKeyName: String,
    logSpki: ByteArray,
    witnessProjectSpki: Map<String, ByteArray>,
    witnessProjectKids: Map<String, String>,
    witnessExternalSpki: Map<String, ByteArray>,
    witnessExternalNames: Map<String, String>,
    projectionSpkiByKid: Map<String, ByteArray>,
) {
    internal val manifestSpki = manifestSpki.copyOf()
    internal val checkpointSpki = checkpointSpki.copyOf()
    internal val logSpki = logSpki.copyOf()
    internal val witnessProjectSpki = witnessProjectSpki.mapValues { it.value.copyOf() }.toMap()
    internal val witnessProjectKids = witnessProjectKids.toMap()
    internal val witnessExternalSpki = witnessExternalSpki.mapValues { it.value.copyOf() }.toMap()
    internal val witnessExternalNames = witnessExternalNames.toMap()
    internal val projectionSpkiByKid = projectionSpkiByKid.mapValues { it.value.copyOf() }.toMap()
}

class ReleaseOrigin(
    manifestJws: ByteArray,
    transparencyBundle: ByteArray,
    predecessorManifestJws: ByteArray? = null,
) {
    internal val manifestJws = manifestJws.copyOf()
    internal val transparencyBundle = transparencyBundle.copyOf()
    internal val predecessorManifestJws = predecessorManifestJws?.copyOf()
}

class ReleaseRequest(
    override val context: ValidationContext,
    manifestJws: ByteArray,
    capsule: ByteArray,
    transparencyBundle: ByteArray,
    projectionHistory: Map<String, ByteArray>,
    candidateCutRecord: ByteArray,
    candidateCutTimeProofJws: ByteArray,
    implementationLockIndex: ByteArray,
    baseline: ByteArray,
    closureObjects: Map<String, ByteArray>,
    predecessorManifestJws: ByteArray? = null,
    rollbackOrigin: ReleaseOrigin? = null,
    bootstrapSignerSpki: ByteArray,
    val expectedBootstrapSignerSpkiSha256: String,
    val keys: ReleaseKeySet,
    val durableAt: Instant,
) : ValidationRequest {
    internal val manifestJws = manifestJws.copyOf()
    internal val capsule = capsule.copyOf()
    internal val transparencyBundle = transparencyBundle.copyOf()
    internal val projectionHistory = projectionHistory.mapValues { it.value.copyOf() }.toMap()
    internal val candidateCutRecord = candidateCutRecord.copyOf()
    internal val candidateCutTimeProofJws = candidateCutTimeProofJws.copyOf()
    internal val implementationLockIndex = implementationLockIndex.copyOf()
    internal val baseline = baseline.copyOf()
    internal val closureObjects = closureObjects.mapValues { it.value.copyOf() }.toMap()
    internal val predecessorManifestJws = predecessorManifestJws?.copyOf()
    internal val rollbackOrigin = rollbackOrigin
    internal val bootstrapSignerSpki = bootstrapSignerSpki.copyOf()
}

enum class DisabledCapability {
    QES, QSEAL, QUALIFIED_TIMESTAMP, QUALIFIED_PRESERVATION, ZKP, PAYMENT_SCA, REPRESENTATION,
}

class UnsupportedRequest(
    override val context: ValidationContext,
    val capability: DisabledCapability,
) : ValidationRequest
