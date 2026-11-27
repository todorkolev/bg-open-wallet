package bg.openwallet.verifier

import bg.openwallet.validationservice.LocalStatus
import bg.openwallet.validationservice.SdJwtRequest
import bg.openwallet.validationservice.ValidationContext
import bg.openwallet.validationservice.ValidationService
import java.nio.charset.StandardCharsets.US_ASCII
import java.time.Clock
import java.time.Instant
import java.util.Base64

/** Resolves an exact list member from the run's verified local status projection. No URI dereference. */
fun interface PidStatusProjection {
    fun resolve(listUri: String, index: Int, now: Instant): LocalStatus
}

class ValidatedPidPresentation(
    private val clock: Clock,
    trustedPidRoot: ByteArray,
    private val status: PidStatusProjection,
    private val validation: ValidationService = ValidationService(),
) : OnlinePresentationValidation {
    private val root = trustedPidRoot.copyOf()

    override fun verify(presentation: String, context: OnlineResponseContext): VerifiedPresentation {
        val parts = presentation.split('~')
        val issuer = parts.first().split('.')
        if (parts.size < 3 || issuer.size != 3) return finding(ValidationObservation.SYNTAX_INVALID)
        val now = clock.instant()
        val reference = try {
            val payload = StrictJson.objectValue(decode(issuer[1]))
            val statusList = (payload["status"] as? Map<*, *>)?.get("status_list") as? Map<*, *>
            val uri = statusList?.get("uri") as? String ?: return finding(ValidationObservation.SYNTAX_INVALID)
            val index = statusList["idx"] as? Long ?: return finding(ValidationObservation.SYNTAX_INVALID)
            if (index !in 0 until 16_384 || uri.length !in 1..512) return finding(ValidationObservation.STATUS_INVALID)
            uri to index.toInt()
        } catch (_: Exception) {
            return finding(ValidationObservation.SYNTAX_INVALID)
        }
        val encoded = presentation.toByteArray(US_ASCII)
        val report = try {
            val validationContext = ValidationContext("dc+sd-jwt", "onboarding-synthetic-v1", "1",
                "rp-syn-egov-login", "rp-syn-egov-login-policy-v1", now)
            validation.validate(SdJwtRequest(validationContext, encoded, root,
                context.audience, context.nonce, now, status.resolve(reference.first, reference.second, now)))
        } finally { encoded.fill(0) }
        val observation = report.findings.map { ValidationObservation.valueOf(it.observation.name) }
            .first { mapValidation(it).name == report.result.name }
        val codes = report.findings.mapTo(linkedSetOf()) { it.code.name }
        if (observation != ValidationObservation.SUCCESS) return VerifiedPresentation(observation, codes)
        // SVC-VAL has already verified the issuer's disclosure hashes and the holder's KB-JWT.
        // Extract only the exact RP allowlist from those same proven disclosure octets.
        val claims = linkedMapOf<String, String>()
        for (part in parts.subList(1, parts.lastIndex)) {
            val disclosure = try { StrictJson.value(decode(part)) as? List<*> } catch (_: Exception) { null }
            val key = disclosure?.getOrNull(1) as? String ?: return finding(ValidationObservation.POLICY_INVALID)
            val value = disclosure.getOrNull(2) as? String ?: return finding(ValidationObservation.POLICY_INVALID)
            if (key !in context.requestedClaims || claims.putIfAbsent(key, value) != null) return finding(ValidationObservation.POLICY_INVALID)
        }
        if (claims.keys != context.requestedClaims) return finding(ValidationObservation.POLICY_INVALID)
        return VerifiedPresentation(observation, codes, claims)
    }

    private fun decode(value: String): ByteArray = Base64.getUrlDecoder().decode(value).also { require(b64Url(it) == value) }
    private fun finding(observation: ValidationObservation) = VerifiedPresentation(observation, setOf(observation.name))
}
