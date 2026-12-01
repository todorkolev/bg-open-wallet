package bg.openwallet.verifier

import bg.openwallet.adapters.paymentsca.PAYMENT_RP_ID
import bg.openwallet.adapters.paymentsca.PaymentRpProjection
import bg.openwallet.adapters.paymentsca.PaymentRpRegistration
import bg.openwallet.adapters.paymentsca.PaymentStateStore
import bg.openwallet.adapters.paymentsca.SCA_RESPONSE_MODE
import bg.openwallet.adapters.paymentsca.SCA_VCT
import bg.openwallet.adapters.paymentsca.ScaAuthentication
import bg.openwallet.adapters.paymentsca.ScaConnector
import bg.openwallet.adapters.paymentsca.ScaRefusal
import bg.openwallet.adapters.paymentsca.ScaRefusalCode
import bg.openwallet.adapters.paymentsca.ScaRequestBinding
import bg.openwallet.validationservice.AGE_PROOF_PROFILE
import bg.openwallet.validationservice.AGE_PROOF_REQUEST_LIMIT
import bg.openwallet.validationservice.AgeProofContext
import bg.openwallet.validationservice.AgeProofFindings
import bg.openwallet.validationservice.AgeProofVerifier
import bg.openwallet.validationservice.FullCredentialContext
import bg.openwallet.validationservice.FullCredentialFinding
import bg.openwallet.validationservice.FullSdJwtVerifier
import bg.openwallet.validationservice.ScaProofContext
import java.util.Base64

const val BROWSER_INTERMEDIARY_ROUTE = "BROWSER_INTERMEDIARY"
const val AGE_PROOF_ROUTE = "AGE_AT_LEAST_18_V1"
const val PAYMENT_SCA_ROUTE = "SYNTHETIC_TS12_SCA"
const val MDL_CAR_RENTAL_ROUTE = "SYNTHETIC_MDL_CAR_RENTAL"
const val EHIC_HEALTH_ROUTE = "SYNTHETIC_EHIC_HEALTH"
private const val AGE_PREDICATE = "age_at_least_18"
private const val INTERMEDIARY_RP = "rp-syn-browser-intermediary"
private const val MEMBERSHIP_RP = "rp-syn-demo-membership-a"
private const val AGE_RP = "rp-syn-demo-membership-b"
private const val MDL_RP = "rp-syn-car-rental-mdl"
private const val MDL_DOCTYPE = "org.iso.18013.5.1.mDL"
private const val MDL_NAMESPACE = "org.iso.18013.5.1"
private val MDL_CLAIMS = listOf("driving_privileges", "document_number", "expiry_date")
private const val EHIC_RP = "rp-syn-eu-health-ehic"
private const val EHIC_VCT = "urn:eudi:ehic:1"
private val EHIC_CLAIMS = listOf("personal_administrative_number", "document_number", "authentic_source", "ending_date")
private const val BROWSER_PROFILE = "synthetic-browser-intermediary-v1"
private val MDOC_VP_FORMATS_SUPPORTED: Map<String, Any?> = mapOf(
    "mso_mdoc" to mapOf(
        "issuerauth_alg_values" to listOf(-7),
        "deviceauth_alg_values" to listOf(-7),
    ),
)

class AgeProofPublicResult internal constructor(
    val profileId: String,
    val profileVersion: Int,
    val findings: AgeProofFindings,
)

fun paymentRpProjection(registry: RpRegistryProjection, runId: String): PaymentRpProjection = PaymentRpProjection {
    val binding = registry.registeredBinding(runId, PAYMENT_RP_ID) ?: return@PaymentRpProjection null
    val scope = binding.full ?: return@PaymentRpProjection null
    PaymentRpRegistration(binding.rpId, scope.origin, binding.intendedUse, scope.transactionTypes,
        binding.leafDerSha256, binding.leafSpkiSha256, scope.leafKeyId)
}

/** Optional FULL composition. Only actor-specific credentials matching the current signed projection can start a lane. */
class FullPresentationLanes(
    private val registry: RpRegistryProjection,
    private val credentialValidation: FullSdJwtVerifier,
    private val intermediarySigner: OnlineRequestBuilder? = null,
    private val paymentSigner: OnlineRequestBuilder? = null,
    private val paymentConnector: ScaConnector? = null,
    private val paymentStates: PaymentStateStore? = null,
    private val ageSigner: OnlineRequestBuilder? = null,
    private val ageVerifier: AgeProofVerifier? = null,
    paymentAttestationPolicy: ByteArray? = null,
    private val mdlSigner: OnlineRequestBuilder? = null,
    private val mdlValidator: OnlinePresentationValidation? = null,
    private val ehicSigner: OnlineRequestBuilder? = null,
    private val ehicValidator: OnlinePresentationValidation? = null,
) {
    private val paymentPolicy = paymentAttestationPolicy?.let(::b64Url)

    internal data class Lane(
        val artifact: RequestArtifact,
        val registrations: List<ProjectionBinding>,
        val responseOrigin: String?,
        val process: (Map<String, Any?>) -> VerifiedPresentation,
        val abort: () -> Unit = {},
        val onCommit: (VerifiedPresentation) -> Unit = {},
    )

    internal fun start(runId: String, intent: PresentationIntent, pid: OnlinePresentationValidation): Lane = when (intent.routeId) {
        BROWSER_INTERMEDIARY_ROUTE -> startBrowser(runId, intent, pid)
        PAYMENT_SCA_ROUTE -> startPayment(runId, intent)
        AGE_PROOF_ROUTE -> startAge(runId, intent)
        MDL_CAR_RENTAL_ROUTE -> startMdl(runId, intent)
        EHIC_HEALTH_ROUTE -> startEhic(runId, intent)
        else -> refuse(RefusalCode.UNSUPPORTED_ROUTE)
    }

    internal fun isCurrent(runId: String, lane: Lane): Boolean =
        lane.registrations.all { registry.registeredBinding(runId, it.rpId) == it }

    internal fun purgeExpired() {
        paymentStates?.purgeExpired()
        credentialValidation.purgeExpired()
    }

    private fun startBrowser(runId: String, intent: PresentationIntent, pid: OnlinePresentationValidation): Lane {
        val builder = intermediarySigner ?: refuse(RefusalCode.UNSUPPORTED_ROUTE)
        val intermediary = registered(runId, INTERMEDIARY_RP)
        val downstream = registered(runId, MEMBERSHIP_RP)
        val scope = checkNotNull(intermediary.full)
        val finalRp = checkNotNull(downstream.full)
        if (scope.allowedDownstreamRp != downstream.rpId || builder.projection != intermediary ||
            intermediary.allowedClaims.isNotEmpty() || scope.audience == finalRp.audience
        ) refuse(RefusalCode.INTERMEDIARY_MISMATCH)
        exact(intent, setOf("given_name", "member"))
        if (downstream.allowedClaims != intent.requestedClaims) refuse(RefusalCode.CLAIM_NOT_ALLOWED)
        val audience = "origin:${finalRp.audience}"
        val artifact = builder.createSigned(scope.origin, "dc_api.jwt", queries(
            credential("pid", "urn:eudi:pid:1", listOf("given_name"), builder.pidAuthority),
            credential("membership", "urn:bg-open-wallet:synthetic:demo-membership:1", listOf("member")),
        ), mapOf(
            "browser_profile" to BROWSER_PROFILE, "origin" to finalRp.origin,
            "intermediary" to mapOf("id" to intermediary.rpId, "role" to "INTERMEDIARY", "audience" to scope.audience),
            "downstream_rp" to mapOf("id" to downstream.rpId, "audience" to audience, "purpose" to downstream.intendedUse),
        ), browser = true)
        return Lane(artifact, listOf(intermediary, downstream), finalRp.origin, { response ->
            if (response.keys != setOf("state", "origin", "aud", "vp_token") || response["origin"] != finalRp.origin ||
                response["aud"] != audience
            ) return@Lane finding(ValidationObservation.BINDING_INVALID)
            val tokens = response["vp_token"] as? Map<*, *> ?: return@Lane finding(ValidationObservation.SYNTAX_INVALID)
            if (tokens.keys != setOf("pid", "membership")) return@Lane finding(ValidationObservation.POLICY_INVALID)
            val pidToken = token(tokens, "pid") ?: return@Lane finding(ValidationObservation.SYNTAX_INVALID)
            val membershipToken = token(tokens, "membership") ?: return@Lane finding(ValidationObservation.SYNTAX_INVALID)
            val identity = runCatching {
                pid.verify(
                    pidToken,
                    OnlineResponseContext(
                        audience,
                        artifact.nonce,
                        setOf("given_name"),
                        artifact.responseUri,
                        artifact.responseEncryptionJwkThumbprint.copyOf(),
                    ),
                )
            }
                .getOrElse { return@Lane finding(ValidationObservation.DEPENDENCY_FAILURE) }
            val membership = credentialValidation.verifyMembership(membershipToken, FullCredentialContext(audience, artifact.nonce))
            if (identity.observation != ValidationObservation.SUCCESS) return@Lane identity.copy(claims = emptyMap())
            if (!membership.valid) return@Lane credentialFinding(membership.finding)
            val name = identity.claims["given_name"]
            if (identity.claims.keys != setOf("given_name") || name.isNullOrBlank() || name.length > 256)
                return@Lane finding(ValidationObservation.POLICY_INVALID)
            VerifiedPresentation(ValidationObservation.SUCCESS, setOf("COMBINED_VALIDATED"), mapOf("given_name" to name, "member" to "true"))
        })
    }

    private fun startPayment(runId: String, intent: PresentationIntent): Lane {
        val builder = paymentSigner ?: refuse(RefusalCode.UNSUPPORTED_ROUTE)
        val connector = paymentConnector ?: refuse(RefusalCode.UNSUPPORTED_ROUTE)
        val states = paymentStates ?: refuse(RefusalCode.UNSUPPORTED_ROUTE)
        val policy = paymentPolicy ?: refuse(RefusalCode.UNSUPPORTED_ROUTE)
        val registered = registered(runId, PAYMENT_RP_ID)
        val scope = checkNotNull(registered.full)
        if (registered != builder.projection || registered.allowedClaims.isNotEmpty()) refuse(RefusalCode.RP_REVOKED)
        val data = intent.transactionData ?: refuse(RefusalCode.WRONG_PAYMENT_POLICY)
        if (intent.requestedClaims.isNotEmpty() || data.length !in 1..65_536 || !data.matches(Regex("[A-Za-z0-9_-]+")))
            refuse(RefusalCode.WRONG_PAYMENT_POLICY)
        val artifact = builder.createSigned(scope.origin, SCA_RESPONSE_MODE, queries(credential("sca", SCA_VCT, emptyList())),
            mapOf("transaction_data" to listOf(data), "sca_attestation_policy" to policy))
        val handoff = try {
            connector.forward(registered.rpId, artifact.requestId, artifact.jar)
        } catch (failure: ScaRefusal) {
            artifact.discardKey()
            refuse(when (failure.code) {
                ScaRefusalCode.RP_REVOKED -> RefusalCode.RP_REVOKED
                ScaRefusalCode.PSP_OUTAGE -> RefusalCode.PSP_OUTAGE
                ScaRefusalCode.EXPIRED_CONSENT -> RefusalCode.EXPIRED_CONSENT
                else -> RefusalCode.WRONG_PAYMENT_POLICY
            })
        }
        try {
            states.open(handoff.binding)
        } catch (failure: Exception) {
            artifact.discardKey()
            throw failure
        }
        return Lane(artifact.copy(jar = handoff.walletRequest()), listOf(registered), null, { response ->
            processPayment(response, connector, handoff.binding)
        }, abort = {
            runCatching { states.authenticate(artifact.requestId, ScaAuthentication.REFUSED) }
        }, onCommit = { result ->
            states.authenticate(artifact.requestId,
                if (result.observation == ValidationObservation.SUCCESS) ScaAuthentication.AUTHENTICATED else ScaAuthentication.REFUSED)
        })
    }

    private fun processPayment(
        response: Map<String, Any?>,
        connector: ScaConnector,
        binding: ScaRequestBinding,
    ): VerifiedPresentation {
        try { connector.assertPeerAvailable() } catch (_: ScaRefusal) {
            return VerifiedPresentation(ValidationObservation.DEPENDENCY_FAILURE, setOf("PSP_OUTAGE"))
        }
        if (response.keys != setOf("state", "vp_token")) return finding(ValidationObservation.SYNTAX_INVALID)
        val tokens = response["vp_token"] as? Map<*, *> ?: return finding(ValidationObservation.SYNTAX_INVALID)
        if (tokens.keys != setOf("sca")) return finding(ValidationObservation.POLICY_INVALID)
        val scaToken = token(tokens, "sca") ?: return finding(ValidationObservation.SYNTAX_INVALID)
        val result = credentialValidation.verifySca(scaToken, ScaProofContext(
            FullCredentialContext(binding.audience, binding.nonce), binding.responseMode,
            binding.transactionHash, binding.expiresAt))
        return if (result.valid) VerifiedPresentation(ValidationObservation.SUCCESS, setOf("SCA_AUTHENTICATED"))
            else credentialFinding(result.finding)
    }

    private fun startAge(runId: String, intent: PresentationIntent): Lane {
        val builder = ageSigner ?: refuse(RefusalCode.UNSUPPORTED_ROUTE)
        val engine = ageVerifier ?: refuse(RefusalCode.UNSUPPORTED_ROUTE)
        exact(intent, setOf(AGE_PREDICATE))
        val registered = registered(runId, AGE_RP)
        val scope = checkNotNull(registered.full)
        if (AGE_PREDICATE !in scope.predicates || builder.projection != registered) refuse(RefusalCode.RP_REVOKED)
        val policy = engine.policy
        if (!engine.ready()) refuse(RefusalCode.UNSUPPORTED_ROUTE)
        val artifact = builder.createSigned(scope.origin, "direct_post.jwt", queries(mapOf(
            "id" to "age_proof", "format" to "bgow-longfellow-v1", "meta" to mapOf("doctype_value" to "eu.europa.ec.av.1"),
        )), mapOf(
            "origin" to scope.origin, "zkp_mode" to "ZKP_REQUIRED", "profile_alternatives" to listOf(mapOf(
                "profile_id" to AGE_PROOF_PROFILE, "version" to 1, "circuit_sha256" to policy.circuitSha256,
                "parameter_version" to policy.parameterVersion, "definition_sha256" to policy.definitionSha256,
                "state_sha256" to policy.stateSha256, "deployment_sha256" to policy.deploymentSha256,
            )),
        ))
        val context = AgeProofContext(artifact.requestId, artifact.clientId, artifact.nonce, scope.origin,
            sha256Hex(artifact.jar), artifact.createdAt, artifact.expiresAt)
        return Lane(artifact, listOf(registered), null, { response ->
            if (response.keys != setOf("state", "vp_token")) return@Lane finding(ValidationObservation.SYNTAX_INVALID)
            val tokens = response["vp_token"] as? Map<*, *> ?: return@Lane finding(ValidationObservation.SYNTAX_INVALID)
            if (tokens.keys != setOf("age_proof")) return@Lane finding(ValidationObservation.POLICY_INVALID)
            val proof = token(tokens, "age_proof") ?: return@Lane finding(ValidationObservation.SYNTAX_INVALID)
            if (proof.length > (AGE_PROOF_REQUEST_LIMIT * 4 + 2) / 3) return@Lane unavailableAgeProof()
            val bytes = try { Base64.getUrlDecoder().decode(proof) } catch (_: IllegalArgumentException) {
                return@Lane finding(ValidationObservation.SYNTAX_INVALID)
            }
            try {
                if (b64Url(bytes) != proof) return@Lane finding(ValidationObservation.SYNTAX_INVALID)
                val result = engine.verify(context, bytes)
                val observation = when (result.outcome.name) {
                    "INDETERMINATE" -> ValidationObservation.WARNING
                    "INVALID" -> ValidationObservation.POLICY_INVALID
                    else -> ValidationObservation.UNSUPPORTED_ZKP
                }
                val public = result.findings?.takeIf {
                    result.predicate == true && observation == ValidationObservation.WARNING
                }?.let { AgeProofPublicResult(AGE_PROOF_PROFILE, 1, it) }
                VerifiedPresentation(observation, setOf(result.reason), ageProof = public)
            } finally { bytes.fill(0) }
        })
    }

    private fun startMdl(runId: String, intent: PresentationIntent): Lane {
        val builder = mdlSigner ?: refuse(RefusalCode.UNSUPPORTED_ROUTE)
        val validator = mdlValidator ?: refuse(RefusalCode.UNSUPPORTED_ROUTE)
        val expectedClaims = MDL_CLAIMS.toSet()
        exact(intent, expectedClaims)
        val registered = registered(runId, MDL_RP)
        val scope = checkNotNull(registered.full)
        if (builder.projection != registered) refuse(RefusalCode.RP_REVOKED)
        if (registered.allowedClaims != expectedClaims) refuse(RefusalCode.CLAIM_NOT_ALLOWED)
        val artifact = builder.createSigned(
            scope.origin,
            "direct_post.jwt",
            queries(mdocCredential("mdl", MDL_DOCTYPE, MDL_NAMESPACE, MDL_CLAIMS)),
            vpFormatsSupported = MDOC_VP_FORMATS_SUPPORTED,
        )
        return Lane(artifact, listOf(registered), null, { response ->
            verifySingleCredentialResponse(response, "mdl", artifact, expectedClaims, validator)
        })
    }

    private fun startEhic(runId: String, intent: PresentationIntent): Lane {
        val builder = ehicSigner ?: refuse(RefusalCode.UNSUPPORTED_ROUTE)
        val validator = ehicValidator ?: refuse(RefusalCode.UNSUPPORTED_ROUTE)
        val expectedClaims = EHIC_CLAIMS.toSet()
        exact(intent, expectedClaims)
        val registered = registered(runId, EHIC_RP)
        val scope = checkNotNull(registered.full)
        if (builder.projection != registered) refuse(RefusalCode.RP_REVOKED)
        if (registered.allowedClaims != expectedClaims) refuse(RefusalCode.CLAIM_NOT_ALLOWED)
        val artifact = builder.createSigned(
            scope.origin,
            "direct_post.jwt",
            queries(credential("ehic", EHIC_VCT, EHIC_CLAIMS)),
        )
        return Lane(artifact, listOf(registered), null, { response ->
            verifySingleCredentialResponse(response, "ehic", artifact, expectedClaims, validator)
        })
    }

    private fun verifySingleCredentialResponse(
        response: Map<String, Any?>,
        credentialId: String,
        artifact: RequestArtifact,
        expectedClaims: Set<String>,
        validator: OnlinePresentationValidation,
    ): VerifiedPresentation {
        if (response.keys != setOf("state", "vp_token")) return finding(ValidationObservation.SYNTAX_INVALID)
        val tokens = response["vp_token"] as? Map<*, *> ?: return finding(ValidationObservation.SYNTAX_INVALID)
        if (tokens.keys != setOf(credentialId)) return finding(ValidationObservation.POLICY_INVALID)
        val presentation = token(tokens, credentialId) ?: return finding(ValidationObservation.SYNTAX_INVALID)
        val verified = runCatching {
            validator.verify(
                presentation,
                OnlineResponseContext(
                    artifact.clientId,
                    artifact.nonce,
                    expectedClaims,
                    artifact.responseUri,
                    artifact.responseEncryptionJwkThumbprint.copyOf(),
                ),
            )
        }.getOrElse { return finding(ValidationObservation.DEPENDENCY_FAILURE) }
        if (verified.observation != ValidationObservation.SUCCESS) return verified.copy(claims = emptyMap())
        if (verified.claims.keys != expectedClaims || verified.claims.values.any { it.isBlank() || it.length > 256 }) {
            return finding(ValidationObservation.POLICY_INVALID)
        }
        return verified
    }

    private fun registered(runId: String, rpId: String): ProjectionBinding =
        registry.registeredBinding(runId, rpId)?.takeIf { it.rpId == rpId && it.full != null }
            ?: refuse(RefusalCode.RP_REVOKED)

    private fun exact(intent: PresentationIntent, claims: Set<String>) {
        if (intent.transactionData != null || intent.requestedClaims != claims) refuse(RefusalCode.CLAIM_NOT_ALLOWED)
    }

    private fun token(tokens: Map<*, *>, name: String): String? =
        ((tokens[name] as? List<*>)?.singleOrNull() as? String)?.takeIf(String::isNotEmpty)

    private fun mdocCredential(id: String, doctype: String, namespace: String, claims: List<String>): Map<String, Any?> = mapOf(
        "id" to id,
        "format" to "mso_mdoc",
        "meta" to mapOf("doctype_value" to doctype),
        "claims" to claims.map { mapOf("id" to it, "path" to listOf(namespace, it), "intent_to_retain" to false) },
    )

    private fun credential(id: String, vct: String, claims: List<String>, aki: String? = null): Map<String, Any?> = buildMap {
        put("id", id)
        put("format", "dc+sd-jwt")
        put("meta", mapOf("vct_values" to listOf(vct)))
        if (claims.isNotEmpty()) put("claims", claims.map { mapOf("path" to listOf(it)) })
        if (aki != null) put("trusted_authorities", listOf(mapOf("type" to "aki", "values" to listOf(aki))))
    }

    private fun queries(vararg credentials: Map<String, Any?>): Map<String, Any?> = mapOf("credentials" to credentials.toList())
    private fun unavailableAgeProof() = VerifiedPresentation(ValidationObservation.UNSUPPORTED_ZKP,
        setOf("UNSUPPORTED_IN_CURRENT_CONTEXT"))
    private fun finding(observation: ValidationObservation) = VerifiedPresentation(observation, setOf(observation.name))
    private fun refuse(reason: RefusalCode): Nothing = throw VerifierRefusal(reason)

    private fun credentialFinding(finding: FullCredentialFinding): VerifiedPresentation {
        val observation = when (finding) {
            FullCredentialFinding.STATUS_UNAVAILABLE, FullCredentialFinding.PROVIDER_NOT_ADMITTED ->
                ValidationObservation.STATUS_UNKNOWN
            FullCredentialFinding.REPLAY_CAPACITY_EXCEEDED -> ValidationObservation.DEPENDENCY_FAILURE
            else -> ValidationObservation.POLICY_INVALID
        }
        return VerifiedPresentation(observation, setOf(finding.name))
    }
}
