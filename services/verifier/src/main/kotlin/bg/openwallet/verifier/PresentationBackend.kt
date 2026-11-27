package bg.openwallet.verifier

import java.net.URLEncoder
import java.nio.charset.StandardCharsets.UTF_8
import java.time.Clock
import java.time.Instant

/** A local RP registry projection reader. Missing, inactive or unusable entries return null. */
fun interface RpRegistryProjection {
    fun registeredBinding(runId: String, rpId: String): ProjectionBinding?
}

data class OnlineResponseContext(val audience: String, val nonce: String, val requestedClaims: Set<String>)

data class VerifiedPresentation(
    val observation: ValidationObservation,
    val findingCodes: Set<String>,
    val claims: Map<String, String> = emptyMap(),
)

/** Server-side credential, holder, trust and status validation. No HTTP caller supplies a verdict. */
fun interface OnlinePresentationValidation {
    fun verify(presentation: String, context: OnlineResponseContext): VerifiedPresentation
}

data class PortalPresentation(val requestId: String, val channel: String, val expiresAt: Instant, val engagement: String)

/** The BFF can restart independently. All active request and result authority stays in this run's verifier. */
class PresentationBackend(
    val runId: String,
    private val clock: Clock,
    private val requestBuilder: OnlineRequestBuilder,
    private val registry: RpRegistryProjection,
    private val validator: OnlinePresentationValidation,
    private val store: EphemeralVerifierStore = EphemeralVerifierStore(clock),
    private val entropy: Entropy = SystemEntropy(),
) {
    private data class OnlineBinding(val state: String, val context: OnlineResponseContext)
    private data class Active(val request: PortalPresentation, val binding: ProjectionBinding, val online: OnlineBinding?)
    private data class Terminal(val code: RefusalCode, val expiresAt: Instant)

    private val sessions = mutableMapOf<String, Active>()
    private val terminated = mutableMapOf<String, Terminal>()

    init { require(runId.matches(Regex("[A-Za-z0-9_-]{21}[AQgw]"))) }

    @Synchronized
    fun start(intent: PresentationIntent): PortalPresentation {
        val policy = ACTIVE_ROUTE_POLICIES[intent.routeId] ?: refuse(RefusalCode.UNSUPPORTED_ROUTE)
        if ((intent.requestedClaims - policy.claims).isNotEmpty()) refuse(RefusalCode.CLAIM_NOT_ALLOWED)
        if (intent.requestedClaims != policy.claims) refuse(RefusalCode.POLICY_MISMATCH)
        val online = intent.routeId == "ONLINE_OPENID4VP"
        val rpId = if (online) "rp-syn-egov-login" else "rp-syn-age-check"
        val binding = registry.registeredBinding(runId, rpId) ?: refuse(RefusalCode.RP_REVOKED)
        val service = if (online) "egov-login" else "age-check"
        val purpose = if (online) "SYNTHETIC_EGOV_ACCOUNT_LOGIN" else "SYNTHETIC_AGE_OVER_18_CHECK"
        if (binding.rpId != rpId || binding.allowedClaims != policy.claims || binding.intendedUse != purpose ||
            binding.serviceId != "urn:bgow:synthetic:service:$service" || binding.serviceInstanceId != "$rpId-v1" ||
            binding.policyVersion != "$rpId-policy-v1" || (online && binding != requestBuilder.projection)
        ) refuse(RefusalCode.RP_REVOKED)
        purgeExpired()
        val artifact = if (online) requestBuilder.create(intent.requestedClaims) else null
        val requestId = artifact?.requestId ?: b64Url(entropy.bytes(32))
        check(requestId !in sessions && requestKey(requestId) !in terminated)
        val engagement = artifact?.let {
            "openid4vp://?client_id=${URLEncoder.encode(it.clientId, UTF_8)}&request_uri=${URLEncoder.encode(it.requestUri, UTF_8)}"
        }.orEmpty()
        val request = PortalPresentation(requestId, intent.routeId,
            artifact?.expiresAt ?: clock.instant().plusSeconds(REQUEST_TTL_SECONDS), engagement)
        val responseBinding = artifact?.let { OnlineBinding(it.state, OnlineResponseContext(it.clientId, it.nonce, policy.claims)) }
        if (artifact != null) store.createSession(artifact)
        sessions[requestId] = Active(request, binding, responseBinding)
        return request
    }

    @Synchronized
    fun session(requestId: String): PortalPresentation = active(requestId).request

    @Synchronized
    fun fetch(requestId: String): FetchResponse {
        purgeExpired()
        // Preserve the same fixed GONE reply for unknown, revoked, expired and terminal requests.
        sessions[requestId]?.let { if (!registered(it)) terminalize(it, RefusalCode.RP_REVOKED) }
        return store.fetch("GET", requestId)
    }

    @Synchronized
    fun submit(requestId: String, encrypted: ByteArray) {
        val session = active(requestId, submitting = true)
        val binding = session.online ?: refuse(RefusalCode.UNSUPPORTED_ROUTE)
        if (store.hasResult(requestId)) refuse(RefusalCode.RESPONSE_REPLAY)
        store.receiveRaw(requestId, sha256Hex(encrypted), encrypted)
        try {
            store.processVerifiedRaw(requestId) { plaintext -> verifyResponse(plaintext, binding) }
        } catch (failure: VerifierRefusal) {
            terminalize(session, failure.code)
            throw failure
        }
    }

    @Synchronized
    fun takeResult(requestId: String): MinimizedResult? {
        val session = active(requestId)
        if (!store.hasResult(requestId)) return null
        val result = store.deliver(requestId)
        terminalize(session, RefusalCode.RESULT_ALREADY_DELIVERED)
        return result
    }

    @Synchronized
    fun cancel(requestId: String) = terminalize(active(requestId), RefusalCode.REQUEST_TERMINAL)

    @Synchronized
    fun purgeExpired() {
        val now = clock.instant()
        sessions.values.filter { !now.isBefore(it.request.expiresAt) }
            .forEach { terminalize(it, RefusalCode.REQUEST_EXPIRED) }
        terminated.entries.removeIf { !now.isBefore(it.value.expiresAt) }
        store.purgeExpired()
    }

    private fun active(requestId: String, submitting: Boolean = false): Active {
        purgeExpired()
        val session = sessions[requestId] ?: run {
            val code = terminated[requestKey(requestId)]?.code ?: RefusalCode.REQUEST_NOT_FOUND
            if (submitting && code in setOf(RefusalCode.RESULT_ALREADY_DELIVERED, RefusalCode.RESPONSE_ENCRYPTION_INVALID)) {
                refuse(RefusalCode.RESPONSE_REPLAY)
            }
            refuse(code)
        }
        if (!registered(session)) {
            terminalize(session, RefusalCode.RP_REVOKED)
            refuse(RefusalCode.RP_REVOKED)
        }
        return session
    }

    private fun registered(session: Active): Boolean =
        registry.registeredBinding(runId, session.binding.rpId) == session.binding

    private fun terminalize(session: Active, reason: RefusalCode) {
        val id = session.request.requestId
        store.cancel(id)
        sessions.remove(id)
        terminated[requestKey(id)] = Terminal(reason, session.request.expiresAt.plusSeconds(REPLAY_TTL_SECONDS))
    }

    private fun requestKey(value: String): String = sha256Hex(value.toByteArray(UTF_8))

    private fun verifyResponse(plaintext: ByteArray, binding: OnlineBinding): VerifiedPresentation {
        val response = try { StrictJson.objectValue(plaintext) } catch (_: Exception) {
            return finding(ValidationObservation.SYNTAX_INVALID)
        }
        if (response.keys != setOf("state", "vp_token")) return finding(ValidationObservation.SYNTAX_INVALID)
        if (response["state"] != binding.state) return finding(ValidationObservation.BINDING_INVALID)
        val tokens = response["vp_token"] as? Map<*, *> ?: return finding(ValidationObservation.SYNTAX_INVALID)
        val presentation = (tokens["pid"] as? List<*>)?.singleOrNull() as? String
        if (presentation.isNullOrEmpty() || tokens.keys != setOf("pid")) return finding(ValidationObservation.POLICY_INVALID)
        val verified = try { validator.verify(presentation, binding.context) } catch (_: Exception) {
            return finding(ValidationObservation.DEPENDENCY_FAILURE)
        }
        if (verified.observation == ValidationObservation.SUCCESS &&
            (verified.claims.keys != binding.context.requestedClaims || verified.claims.values.any { it.isBlank() || it.length > 256 })
        ) return finding(ValidationObservation.POLICY_INVALID)
        return verified
    }

    private fun finding(observation: ValidationObservation) = VerifiedPresentation(observation, setOf(observation.name))
    private fun refuse(reason: RefusalCode): Nothing = throw VerifierRefusal(reason)
}
