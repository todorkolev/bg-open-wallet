package bg.openwallet.validationservice

import bg.openwallet.infra.keys.KeyStatus
import bg.openwallet.infra.keys.TypedKeyBroker

/**
 * Stateless CTR-011 facade.  It has no transport client, repository, cache,
 * report signer or mutable request state; caller-provided octets are consumed
 * only from the defensive snapshots held by the request types.
 */
class ValidationService private constructor(
    private val keyStatusResolver: ((String) -> KeyStatus?)?,
    private val pidSdJwtIssuerTrust: PidSdJwtIssuerTrust?,
) {
    constructor() : this(null, null)

    /** Read-only OPS-KEYS adapter: only lifecycle status is observed; signing is unreachable. */
    constructor(broker: TypedKeyBroker) : this(broker::status, null)

    constructor(pidSdJwtIssuerTrust: PidSdJwtIssuerTrust) : this(null, pidSdJwtIssuerTrust)

    fun validate(request: ValidationRequest): ValidationReport {
        val context = request.context
        val artefactType = artefactType(request)
        val refusal = preflight(request)
        if (refusal != null) return report(context, artefactType, refusal)
        if (context.profileId != ACTIVE_PROFILE) {
            return report(context, artefactType, ValidationFinding(
                FindingDimension.POLICY, FindingCode.UNKNOWN_LOCAL_PROFILE,
                ValidationObservation.UNSUPPORTED_PROFILE,
                "unknown local release-bound validation profile; no catalogue resolution or external fetch exists",
            ))
        }
        return try {
            val budget = Budget()
            val findings = when (request) {
                is StatusTrustTimeRequest -> StatusTrustTimeEngine.validate(
                    request, budget, resolveSignerStatus(request),
                )
                is WiaKaRequest -> WalletAttestationEngine.validate(request, budget)
                is PoaRequest -> PoaEngine.validate(request, budget)
                is MdocRequest -> MdocEngine.validate(request, budget)
                is SdJwtRequest -> SdJwtEngine.validate(request, budget, resolvePidIssuerTrust(request.issuerTrust))
                is PadesRequest -> PadesEngine.validate(request, budget)
                is ReleaseRequest -> ReleaseEngine.validate(request, budget)
                is UnsupportedRequest -> listOf(unsupported(request))
            }
            report(context, artefactType, findings)
        } catch (failure: Refusal) {
            report(context, artefactType, ValidationFinding(
                failure.dimension, failure.code, failure.observation,
                failure.message ?: failure.code.name,
            ))
        } catch (_: Exception) {
            report(context, artefactType, ValidationFinding(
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

    private fun resolveSignerStatus(request: StatusTrustTimeRequest): KeyStatus {
        val logicalKeyId = request.signerLogicalKeyId ?: return request.signerStatus
        val resolver = keyStatusResolver ?: return request.signerStatus
        return resolver(logicalKeyId) ?: refuse(
            FindingDimension.CHAIN, FindingCode.WRONG_KEY, ValidationObservation.TRUST_UNKNOWN,
            "OPS-KEYS has no local lifecycle state for status signer",
        )
    }

    private fun preflight(request: ValidationRequest): ValidationFinding? {
        val context = request.context
        if (listOf(context.artefactVersion, context.profileId, context.profileVersion,
                context.policyId, context.policyVersion).any(String::isBlank)
        ) return ValidationFinding(FindingDimension.POLICY, FindingCode.WRONG_PROFILE,
            ValidationObservation.POLICY_INVALID, "report version fields must be exact and non-empty")
        return requestBytes(request).firstOrNull(::containsD4)?.let {
            ValidationFinding(FindingDimension.POLICY, FindingCode.D4_SECRET_PROHIBITED,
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
        artefactType: String,
        finding: ValidationFinding,
    ): ValidationReport = report(context, artefactType, listOf(finding))

    private fun report(
        context: ValidationContext,
        artefactType: String,
        findings: List<ValidationFinding>,
    ): ValidationReport {
        val result = findings.map { mapValidation(it.observation) }.maxBy(::rank)
        return ValidationReport(
            result, artefactType, context.artefactVersion, context.profileId, context.profileVersion,
            context.policyId, context.policyVersion, context.validatedAt,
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
        is UnsupportedRequest -> request.capability.name
    }

    private fun requestBytes(request: ValidationRequest): List<ByteArray> = when (request) {
        is StatusTrustTimeRequest -> listOfNotNull(request.statusListJwt, request.trustedRootDer,
            request.pidSnapshotJws, request.snapshotSignerSpki, request.statusSignerSpki)
        is WiaKaRequest -> listOf(request.wiaJwt, request.kaJwt, request.trustedRootDer)
        is PoaRequest -> listOf(request.proofJwt, request.kaJwt, request.trustedRootDer)
        is MdocRequest -> listOf(request.issuerSigned, request.iacaDer, request.crlDer)
        is SdJwtRequest -> listOf(request.presentation, request.trustedRootDer) +
            request.issuerTrust?.signerSpkis.orEmpty() + pidSdJwtIssuerTrust?.signerSpkis.orEmpty()
        is PadesRequest -> listOf(request.pdf, request.trustedRootDer, request.crlDer)
        is ReleaseRequest -> listOf(request.manifestJws, request.capsule, request.transparencyBundle,
            request.candidateCutRecord, request.candidateCutTimeProofJws, request.implementationLockIndex,
            request.baseline, request.bootstrapSignerSpki) + request.projectionHistory.values +
            request.closureObjects.values + listOfNotNull(request.predecessorManifestJws,
                request.rollbackOrigin?.manifestJws, request.rollbackOrigin?.transparencyBundle,
                request.rollbackOrigin?.predecessorManifestJws)
        is UnsupportedRequest -> emptyList()
    }

    companion object { private const val ACTIVE_PROFILE = "onboarding-synthetic-v1" }
}
