package bg.openwallet.validationservice

import bg.openwallet.infra.keys.KeyStatus
import bg.openwallet.infra.keys.TypedKeyBroker

/** CTR-011 facade with a local CRL high-water mark. No artefacts or reports are retained. */
class ValidationService private constructor(
    private val statusKeyResolver: ((String, String) -> StatusVerificationKey?)?,
    private val pidSdJwtIssuerTrust: PidSdJwtIssuerTrust?,
    private val minimumKeyAssurance: MinimumKeyAssurance,
    private val extendedTrust: ExtendedCredentialTrust?,
) {
    private val crlHeads = CrlHeads()

    constructor() : this(null, null, MinimumKeyAssurance.HIGH, null)

    constructor(minimumKeyAssurance: MinimumKeyAssurance) : this(null, null, minimumKeyAssurance, null)

    /** Read-only OPS-KEYS adapter for the broker's immutable signing key versions. */
    constructor(
        broker: TypedKeyBroker,
        minimumKeyAssurance: MinimumKeyAssurance = MinimumKeyAssurance.HIGH,
    ) : this({ logicalId, kid ->
        broker.signingPublicKeys(logicalId)[kid]?.let { spki ->
            // This broker provisions one immutable signing version per logical ID.
            broker.status(logicalId)?.let { StatusVerificationKey(spki, it) }
        }
    }, null, minimumKeyAssurance, null)

    constructor(
        pidSdJwtIssuerTrust: PidSdJwtIssuerTrust,
        minimumKeyAssurance: MinimumKeyAssurance = MinimumKeyAssurance.HIGH,
    ) : this(null, pidSdJwtIssuerTrust, minimumKeyAssurance, null)

    /** Server-pinned mDL/EHIC trust; extended credential requests never carry their own anchors. */
    constructor(
        extendedTrust: ExtendedCredentialTrust,
        minimumKeyAssurance: MinimumKeyAssurance = MinimumKeyAssurance.HIGH,
    ) : this(null, null, minimumKeyAssurance, extendedTrust)

    fun validate(request: ValidationRequest): ValidationReport {
        val context = request.context
        val artefactType = artefactType(request)
        val policy = policies[PolicyId(context.profileId, context.profileVersion, context.policyId, context.policyVersion)]
            ?.takeIf { it.requestType == null || it.requestType == request.javaClass }
        return try {
            val budget = Budget()
            preflight(request, budget)
            if (policy == null) {
                val unknownProfile = context.profileId != ACTIVE_PROFILE
                refuse(FindingDimension.POLICY,
                    if (unknownProfile) FindingCode.UNKNOWN_LOCAL_PROFILE else FindingCode.WRONG_PROFILE,
                    ValidationObservation.UNSUPPORTED_PROFILE, "no admitted validation policy matches this profile, version and artefact")
            }
            val findings = when (request) {
                is StatusTrustTimeRequest -> StatusTrustTimeEngine.validate(
                    request, budget, statusKeyResolver,
                )
                is WiaKaRequest -> WalletAttestationEngine.validate(request, budget, minimumKeyAssurance)
                is PoaRequest -> PoaEngine.validate(request, budget, minimumKeyAssurance)
                is MdocRequest -> MdocEngine.validate(request, budget, crlHeads, statusKeyResolver)
                is SdJwtRequest -> SdJwtEngine.validate(request, budget, resolvePidIssuerTrust(request.issuerTrust))
                is PadesRequest -> PadesEngine.validate(request, budget, crlHeads)
                is ReleaseRequest -> ReleaseEngine.validate(request, budget)
                is MdlValidationRequest -> MdlEngine.validate(request, budget, extendedTrust?.mdl)
                is EhicValidationRequest -> EhicEngine.validate(request, budget, extendedTrust?.ehic)
                is UnsupportedRequest -> listOf(unsupported(request))
            }
            report(context, policy, artefactType, findings)
        } catch (failure: Refusal) {
            report(context, policy, artefactType, ValidationFinding(
                failure.dimension, failure.code, failure.observation,
                failure.message ?: failure.code.name,
            ))
        } catch (_: Exception) {
            report(context, policy, artefactType, ValidationFinding(
                FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING,
                ValidationObservation.SYNTAX_INVALID, "bounded engine rejected malformed input",
            ))
        }
    }

    private fun resolvePidIssuerTrust(requestTrust: PidSdJwtIssuerTrust?): PidSdJwtIssuerTrust? {
        val configuredTrust = pidSdJwtIssuerTrust ?: return requestTrust
        requireRule(requestTrust == null || configuredTrust.matches(requestTrust),
            FindingDimension.CHAIN, FindingCode.WRONG_KEY, ValidationObservation.CHAIN_INVALID,
            "request PID issuer trust conflicts with service configuration")
        return configuredTrust
    }

    private fun preflight(request: ValidationRequest, budget: Budget) {
        if (request is PadesRequest && request.pdf.size > Limits.PDF) {
            refuse(FindingDimension.POLICY, FindingCode.INPUT_OVERSIZE,
                ValidationObservation.POLICY_INVALID, "PDF exceeds the 8 MiB size limit")
        }
        requireRule(request.context.artefactVersion.isNotBlank(), FindingDimension.POLICY, FindingCode.WRONG_PROFILE,
            ValidationObservation.POLICY_INVALID, "artefact version must be non-empty")
        if (requestBytes(request).any { containsD4(it, budget) }) {
            refuse(FindingDimension.POLICY, FindingCode.D4_SECRET_PROHIBITED,
                ValidationObservation.POLICY_INVALID, "D4 secret-bearing payload rejected before parsing")
        }
    }

    private fun unsupported(request: UnsupportedRequest): ValidationFinding {
        val observation = when (request.capability) {
            DisabledCapability.QES -> ValidationObservation.UNSUPPORTED_QES
            DisabledCapability.QSEAL -> ValidationObservation.UNSUPPORTED_QSEAL
            DisabledCapability.QUALIFIED_TIMESTAMP -> ValidationObservation.UNSUPPORTED_QUALIFIED_TIMESTAMP
            DisabledCapability.QUALIFIED_PRESERVATION -> ValidationObservation.UNSUPPORTED_PRESERVATION
            DisabledCapability.ZKP -> ValidationObservation.UNSUPPORTED_ZKP
            DisabledCapability.PAYMENT_SCA -> ValidationObservation.UNSUPPORTED_PAYMENT_SCA
            DisabledCapability.REPRESENTATION -> ValidationObservation.UNSUPPORTED_REPRESENTATION
        }
        return ValidationFinding(FindingDimension.POLICY, FindingCode.QUALIFIED_CAPABILITY_DISABLED, observation,
            "${request.capability} is executable-disabled in SYNTHETIC_E2E_V1; no certification, qualified-service or legal-effect claim")
    }

    private fun report(
        context: ValidationContext,
        policy: ValidationPolicy?,
        artefactType: String,
        finding: ValidationFinding,
    ): ValidationReport = report(context, policy, artefactType, listOf(finding))

    private fun report(
        context: ValidationContext,
        policy: ValidationPolicy?,
        artefactType: String,
        findings: List<ValidationFinding>,
    ): ValidationReport {
        val result = findings.map { mapValidation(it.observation) }.maxBy(::rank)
        return ValidationReport(
            result, artefactType, context.artefactVersion, policy?.id?.profile, policy?.id?.profileVersion,
            policy?.id?.policy, policy?.id?.policyVersion, context.validatedAt,
            java.util.List.copyOf(findings),
        )
    }

    private fun rank(outcome: ValidationOutcome): Int = when (outcome) {
        ValidationOutcome.VALID -> 0
        ValidationOutcome.INDETERMINATE -> 1
        ValidationOutcome.UNSUPPORTED -> 2
        ValidationOutcome.INVALID -> 3
    }

    private fun artefactType(request: ValidationRequest): String = when (request) {
        is StatusTrustTimeRequest -> "status/trust/time"
        is WiaKaRequest -> "WIA/KA"
        is PoaRequest -> "PoA"
        is MdocRequest -> "PID mdoc"
        is SdJwtRequest -> "PID SD-JWT VC"
        is PadesRequest -> "PAdES B-B synthetic device signing"
        is ReleaseRequest -> "release capsule/transparency"
        is MdlValidationRequest -> "mDL mdoc"
        is EhicValidationRequest -> "EHIC SD-JWT VC"
        is UnsupportedRequest -> request.capability.name
    }

    private fun requestBytes(request: ValidationRequest): List<ByteArray> = when (request) {
        is StatusTrustTimeRequest -> listOfNotNull(request.statusListJwt, request.trustedRootDer,
            request.pidSnapshotJws, request.snapshotSignerSpki, request.statusSignerSpki)
        is WiaKaRequest -> listOf(request.wiaJwt, request.kaJwt, request.trustedRootDer)
        is PoaRequest -> listOf(request.proofJwt, request.kaJwt, request.trustedRootDer)
        is MdocRequest -> listOf(request.issuerSigned, request.iacaDer, request.crlDer) +
            request.statusEvidence?.let(::requestBytes).orEmpty()
        is SdJwtRequest -> listOf(request.presentation, request.trustedRootDer) +
            request.issuerTrust?.signerSpkis.orEmpty() + pidSdJwtIssuerTrust?.signerSpkis.orEmpty()
        is PadesRequest -> listOf(request.pdf, request.trustedRootDer, request.crlDer)
        is ReleaseRequest -> listOf(request.manifestJws, request.capsule, request.transparencyBundle,
            request.candidateCutRecord, request.candidateCutTimeProofJws, request.implementationLockIndex,
            request.baseline, request.bootstrapSignerSpki) + request.projectionHistory.values +
            request.closureObjects.values + listOfNotNull(request.predecessorManifestJws,
                request.rollbackOrigin?.manifestJws, request.rollbackOrigin?.transparencyBundle,
                request.rollbackOrigin?.predecessorManifestJws)
        is MdlValidationRequest -> listOfNotNull(request.deviceResponse, request.statusListJwt,
            request.documentSignerCrlDer, (request.session as? ExactSessionTranscript)?.sessionTranscript)
        is EhicValidationRequest -> listOf(request.presentation, request.statusListJwt)
        is UnsupportedRequest -> emptyList()
    }

    private data class PolicyId(val profile: String, val profileVersion: String, val policy: String, val policyVersion: String)

    private data class ValidationPolicy(val id: PolicyId, val requestType: Class<out ValidationRequest>? = null)

    companion object {
        internal const val ACTIVE_PROFILE = "onboarding-synthetic-v1"
        internal const val MDL_POLICY_ID = "mdl-presentation-policy-v1"
        internal const val EHIC_POLICY_ID = "ehic-presentation-policy-v1"

        // Exact tuples supported by the compiled onboarding release and its in-process consumers.
        private val policies = listOf(
            ValidationPolicy(PolicyId(ACTIVE_PROFILE, "2026-08-29", "svc-val-active-policy", "1.0.0")),
            ValidationPolicy(PolicyId(ACTIVE_PROFILE, "1", "rp-syn-egov-login", "rp-syn-egov-login-policy-v1"),
                SdJwtRequest::class.java),
            ValidationPolicy(PolicyId(ACTIVE_PROFILE, "1", "synthetic-device-signing-policy-v1", "1"),
                PadesRequest::class.java),
            ValidationPolicy(PolicyId(ACTIVE_PROFILE, "1", "disabled-capabilities-v1", "1"),
                UnsupportedRequest::class.java),
            ValidationPolicy(PolicyId(ACTIVE_PROFILE, "1", MDL_POLICY_ID, "1"), MdlValidationRequest::class.java),
            ValidationPolicy(PolicyId(ACTIVE_PROFILE, "1", EHIC_POLICY_ID, "1"), EhicValidationRequest::class.java),
        ).associateBy(ValidationPolicy::id)
    }
}
