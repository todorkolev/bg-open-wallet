package bg.openwallet.verifier

import com.upokecenter.cbor.CBORObject
import java.net.URLEncoder
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Path
import java.time.Clock
import java.time.Instant
import java.util.Base64

/** A local RP registry projection reader. Missing, inactive or unusable entries return null. */
fun interface RpRegistryProjection {
    fun registeredBinding(runId: String, rpId: String): ProjectionBinding?
}

data class OnlineResponseContext(
    val audience: String,
    val nonce: String,
    val requestedClaims: Set<String>,
    val responseUri: String = "",
    val responseEncryptionJwkThumbprint: ByteArray = ByteArray(0),
) {
    /** OpenID4VP 1.0 Section B.2.6.1 handover for ISO 18013-5 SessionTranscript binding. */
    fun openId4VpHandover(): ByteArray {
        require(audience.isNotEmpty() && nonce.isNotEmpty() && responseUri.isNotEmpty()) {
            "OpenID4VP handover requires client_id, nonce, and response_uri"
        }
        val jwkThumbprint = if (responseEncryptionJwkThumbprint.isEmpty()) {
            CBORObject.Null
        } else {
            require(responseEncryptionJwkThumbprint.size == 32) {
                "OpenID4VP response encryption JWK thumbprint must be 32 octets"
            }
            CBORObject.FromObject(responseEncryptionJwkThumbprint)
        }
        val handoverInfo = CBORObject.NewArray().apply {
            Add(audience)
            Add(nonce)
            Add(jwkThumbprint)
            Add(responseUri)
        }
        val handoverInfoHash = sha256(handoverInfo.EncodeToBytes())
        return CBORObject.NewArray().apply {
            Add("OpenID4VPHandover")
            Add(CBORObject.FromObject(handoverInfoHash))
        }.EncodeToBytes()
    }

    override fun equals(other: Any?): Boolean = other is OnlineResponseContext &&
        audience == other.audience &&
        nonce == other.nonce &&
        requestedClaims == other.requestedClaims &&
        responseUri == other.responseUri &&
        responseEncryptionJwkThumbprint.contentEquals(other.responseEncryptionJwkThumbprint)

    override fun hashCode(): Int {
        var result = audience.hashCode()
        result = 31 * result + nonce.hashCode()
        result = 31 * result + requestedClaims.hashCode()
        result = 31 * result + responseUri.hashCode()
        result = 31 * result + responseEncryptionJwkThumbprint.contentHashCode()
        return result
    }
}

data class VerifiedPresentation(
    val observation: ValidationObservation,
    val findingCodes: Set<String>,
    val claims: Map<String, String> = emptyMap(),
    val ageProof: AgeProofPublicResult? = null,
)

/** Server-side credential, holder, trust and status validation. No HTTP caller supplies a verdict. */
fun interface OnlinePresentationValidation {
    fun verify(presentation: String, context: OnlineResponseContext): VerifiedPresentation
}

data class PortalPresentation(val requestId: String, val channel: String, val expiresAt: Instant, val engagement: String)

/** The BFF can restart independently. All active request and result authority stays in this run's verifier. */
class PresentationBackend(
    val runId: String,
    internal val clock: Clock,
    private val requestBuilder: OnlineRequestBuilder,
    private val registry: RpRegistryProjection,
    private val validator: OnlinePresentationValidation,
    private val store: EphemeralVerifierStore = EphemeralVerifierStore(clock),
    private val entropy: Entropy = SystemEntropy(),
    private val fullLanes: FullPresentationLanes? = null,
    stateDirectory: Path? = System.getenv("BGOW_VERIFIER_PORTAL_STATE_DIR")?.let(Path::of),
) : AutoCloseable {
    private data class OnlineBinding(val state: String, val context: OnlineResponseContext)
    private data class Active(
        val request: PortalPresentation,
        val binding: ProjectionBinding,
        val online: OnlineBinding? = null,
        val full: FullPresentationLanes.Lane? = null,
    )
    private data class Terminal(val code: RefusalCode, val expiresAt: Instant)

    internal val portalSessions: PortalSessions
    private val sessions = mutableMapOf<String, Active>()
    private val terminated = linkedMapOf<String, Terminal>()

    private val stateFile: PortalStateFile?
    private var stateWriteFailed = false
    private var portalSessionsDirty = false

    init {
        require(runId.matches(Regex("[A-Za-z0-9_-]{21}[AQgw]")))
        stateFile = stateDirectory?.let { PortalStateFile(it, runId) }
        try {
            val saved = stateFile?.read()
            val sourceKey = stateFile?.sourceKey(saved) ?: SystemEntropy().bytes(32)
            try {
                portalSessions = PortalSessions(sourceKey)
            } finally {
                sourceKey.fill(0)
            }
            if (stateFile != null && saved != null) {
                val now = clock.instant()
                restorePortalState(stateFile.purgeExpired(saved, now))
                persistPortalState()
            }
        } catch (failure: Exception) {
            stateFile?.close()
            throw failure
        }
    }

    @Synchronized
    override fun close() {
        try {
            if (stateFile != null && !stateWriteFailed) {
                purgeExpired()
                flushPortalSessions()
            }
        } finally {
            stateWriteFailed = true
            stateFile?.close()
        }
    }

    @Synchronized
    internal fun requirePortalState() {
        check(!stateWriteFailed) { "Verifier portal state is unavailable" }
    }

    internal fun markPortalSessionsDirty() {
        portalSessionsDirty = true
    }

    @Synchronized
    internal fun flushPortalSessions() {
        if (portalSessionsDirty) persistPortalState()
    }

    /** Call under the backend lock, including when changing browser ownership. */
    internal fun persistPortalState() {
        val file = stateFile ?: return
        requirePortalState()
        try {
            val owned = portalSessions.sessions.values.flatMap { it.requests.keys }.toSet()
            val online = sessions.values.filter { it.online != null && requestKey(it.request.requestId) in owned }
            file.write(mapOf(
                "sessions" to portalSessions.snapshot(),
                "requests" to online.associate { session ->
                    val request = session.request
                    request.requestId to mapOf(
                        "expiresAt" to request.expiresAt.toString(),
                        "engagement" to request.engagement,
                        "audience" to checkNotNull(session.online).context.audience,
                        "nonce" to session.online.context.nonce,
                        "responseUri" to session.online.context.responseUri,
                        "responseEncryptionJwkThumbprint" to b64Url(session.online.context.responseEncryptionJwkThumbprint),
                        "state" to session.online.state,
                        "binding" to bindingDigest(session.binding),
                        "artifact" to store.pendingArtifact(request.requestId)?.portalSnapshot(),
                        "result" to store.pendingResult(request.requestId)?.portalSnapshot(),
                    )
                },
                "terminal" to terminated.filterKeys { it in owned }.mapValues { (_, terminal) ->
                    mapOf("code" to terminal.code.name, "expiresAt" to terminal.expiresAt.toString())
                },
            ))
            portalSessionsDirty = false
        } catch (failure: Exception) {
            stateWriteFailed = true
            // The independent worker must be able to expire the last readable snapshot.
            try {
                file.close()
            } catch (closeFailure: Exception) {
                failure.addSuppressed(closeFailure)
            }
            throw failure
        }
    }

    private fun restorePortalState(snapshot: Map<String, Any?>) {
        portalSessions.restore(snapshot.obj("sessions"), snapshot["version"] == 1L)
        val owned = portalSessions.sessions.values.flatMap { it.requests.keys }.toSet()
        for (key in snapshot.obj("terminal").keys.intersect(owned)) {
            val saved = snapshot.obj("terminal").obj(key)
            val expiresAt = saved.instant("expiresAt")
            terminated[key] = Terminal(RefusalCode.valueOf(saved.text("code")), expiresAt)
        }
        val requests = snapshot.obj("requests")
        for (id in requests.keys) {
            val key = requestKey(id)
            if (key !in owned) continue
            require(Regex("[A-Za-z0-9_-]{43}").matches(id) && key !in terminated)
            val saved = requests.obj(id)
            val expiry = saved.instant("expiresAt")
            val binding = requestBuilder.projection
            if (saved.text("binding") != bindingDigest(binding) || registry.registeredBinding(runId, binding.rpId) != binding) {
                terminated[key] = Terminal(RefusalCode.RP_REVOKED, expiry.plusSeconds(REPLAY_TTL_SECONDS))
                continue
            }
            val pending = saved["artifact"] != null
            val ready = saved["result"] != null
            require(!pending || !ready)
            var restoredArtifact: RequestArtifact? = null
            if (pending) {
                val artifact = restorePortalArtifact(saved.obj("artifact"))
                require(artifact.requestId == id && artifact.expiresAt == expiry &&
                    artifact.clientId == saved.text("audience") && artifact.nonce == saved.text("nonce") &&
                    artifact.state == saved.text("state") && nativeEngagement(artifact) == saved.text("engagement"))
                store.createSession(artifact)
                restoredArtifact = artifact
            } else if (ready) {
                val restoredResult = restorePortalResult(id, saved.obj("result"))
                store.restoreResult(restoredResult)
                portalSessions.sessions.values.forEach { portalSession ->
                    val current = portalSession.requests[key]
                    if (current != null && restoredResult.expiresAt.isAfter(current)) {
                        portalSession.requests[key] = restoredResult.expiresAt
                    }
                }
            } else {
                // A crash during response validation cannot make that response admissible again.
                terminated[key] = Terminal(RefusalCode.REQUEST_TERMINAL, expiry.plusSeconds(REPLAY_TTL_SECONDS))
                continue
            }
            val savedResponseUri = (saved["responseUri"] as? String) ?: restoredArtifact?.responseUri.orEmpty()
            val savedThumbprint = (saved["responseEncryptionJwkThumbprint"] as? String)
                ?.takeIf(String::isNotEmpty)
                ?.let { Base64.getUrlDecoder().decode(it) }
                ?: restoredArtifact?.responseEncryptionJwkThumbprint?.copyOf()
                ?: ByteArray(0)
            val context = OnlineResponseContext(
                saved.text("audience"),
                saved.text("nonce"),
                binding.allowedClaims,
                savedResponseUri,
                savedThumbprint,
            )
            sessions[id] = Active(PortalPresentation(id, "ONLINE_OPENID4VP", expiry, saved.text("engagement")),
                binding, OnlineBinding(saved.text("state"), context))
        }
    }

    private fun bindingDigest(binding: ProjectionBinding): String = sha256Hex(CanonicalJson.bytes(listOf(
        binding.rpId, binding.serviceId, binding.serviceInstanceId, binding.intendedUse, binding.policyVersion,
        binding.allowedClaims.sorted(), binding.leafDerSha256, binding.leafSpkiSha256,
    )))

    private fun portalOwns(id: String): Boolean {
        if (stateFile == null) return false
        val key = requestKey(id)
        return portalSessions.sessions.values.any { key in it.requests }
    }

    @Synchronized
    fun start(intent: PresentationIntent): PortalPresentation {
        if (intent.routeId in FULL_ROUTES) return startFull(intent)
        if (intent.transactionData != null) refuse(RefusalCode.POLICY_MISMATCH)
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
        if (sessions.size >= 4096) refuse(RefusalCode.REQUEST_TERMINAL)
        val artifact = if (online) requestBuilder.create(intent.requestedClaims) else null
        val requestId = artifact?.requestId ?: b64Url(entropy.bytes(32))
        check(requestId !in sessions && requestKey(requestId) !in terminated)
        val engagement = artifact?.let(::nativeEngagement).orEmpty()
        val request = PortalPresentation(requestId, intent.routeId,
            artifact?.expiresAt ?: clock.instant().plusSeconds(REQUEST_TTL_SECONDS), engagement)
        val responseBinding = artifact?.let {
            OnlineBinding(
                it.state,
                OnlineResponseContext(
                    it.clientId,
                    it.nonce,
                    policy.claims,
                    it.responseUri,
                    it.responseEncryptionJwkThumbprint.copyOf(),
                ),
            )
        }
        if (artifact != null) store.createSession(artifact)
        sessions[requestId] = Active(request, binding, responseBinding)
        return request
    }

    private fun startFull(intent: PresentationIntent): PortalPresentation {
        val lanes = fullLanes ?: refuse(RefusalCode.UNSUPPORTED_ROUTE)
        purgeExpired()
        if (sessions.size >= 4096) refuse(RefusalCode.REQUEST_TERMINAL)
        val lane = lanes.start(runId, intent, validator)
        val artifact = lane.artifact
        val id = artifact.requestId
        check(id !in sessions && requestKey(id) !in terminated)
        val engagement = if (intent.routeId == BROWSER_INTERMEDIARY_ROUTE) artifact.requestUri else nativeEngagement(artifact)
        val request = PortalPresentation(id, intent.routeId, artifact.expiresAt, engagement)
        store.createSession(artifact)
        sessions[id] = Active(request, lane.registrations.first(), full = lane)
        return request
    }

    private fun nativeEngagement(artifact: RequestArtifact): String =
        "openid4vp://?client_id=${URLEncoder.encode(artifact.clientId, UTF_8)}&request_uri=${URLEncoder.encode(artifact.requestUri, UTF_8)}"

    @Synchronized
    fun session(requestId: String): PortalPresentation = active(requestId).request

    @Synchronized
    fun fetch(requestId: String): FetchResponse {
        purgeExpired()
        // Preserve the same fixed GONE reply for unknown, revoked, expired and terminal requests.
        sessions[requestId]?.let { if (!registered(it)) terminalize(it, RefusalCode.RP_REVOKED) }
        return store.fetch("GET", requestId)
    }

    fun submit(requestId: String, encrypted: ByteArray, browserOrigin: String? = null) {
        val (session, slot) = synchronized(this) {
            val current = active(requestId, submitting = true)
            if (store.hasReceivedResponse(requestId)) refuse(RefusalCode.RESPONSE_REPLAY)
            if (current.full?.responseOrigin != browserOrigin) {
                terminalize(current, RefusalCode.BROWSER_ORIGIN_MISMATCH)
                refuse(RefusalCode.BROWSER_ORIGIN_MISMATCH)
            }
            if (current.online == null && current.full == null) refuse(RefusalCode.UNSUPPORTED_ROUTE)
            current to finishOrRefuse(current) {
                store.receiveRaw(requestId, sha256Hex(encrypted), encrypted)
                if (current.online != null && portalOwns(requestId)) persistPortalState()
                store.claimRaw(requestId)
            }
        }
        val validation = try {
            Result.success(store.validateRaw(slot) { plaintext ->
                val lane = session.full
                if (lane == null) verifyResponse(plaintext, checkNotNull(session.online))
                else verifyFullResponse(plaintext, lane)
            })
        } catch (failure: Exception) {
            Result.failure(failure)
        }
        synchronized(this) {
            if (sessions[requestId] !== session) {
                val reason = terminated[requestKey(requestId)]?.code
                    ?: if (!clock.instant().isBefore(session.request.expiresAt)) RefusalCode.REQUEST_EXPIRED else RefusalCode.REQUEST_TERMINAL
                refuse(reason)
            }
            active(requestId, submitting = true)
            val committed = finishOrRefuse(session) {
                val verified = validation.getOrThrow()
                store.commitVerified(requestId, slot, verified) { session.full?.onCommit?.invoke(verified) }
            }
            val key = requestKey(requestId)
            portalSessions.sessions.values.forEach { portalSession ->
                if (key in portalSession.requests) portalSession.requests[key] = committed.expiresAt
            }
            if (session.online != null && portalOwns(requestId)) persistPortalState()
        }
    }

    private inline fun <T> finishOrRefuse(session: Active, operation: () -> T): T = try {
        operation()
    } catch (failure: VerifierRefusal) {
        terminalize(session, failure.code)
        throw failure
    } catch (_: Exception) {
        terminalize(session, RefusalCode.REQUEST_TERMINAL)
        refuse(RefusalCode.REQUEST_TERMINAL)
    }

    @Synchronized
    fun allowsBrowserOrigin(requestId: String, origin: String): Boolean =
        sessions[requestId]?.full?.responseOrigin == origin

    @Synchronized
    fun responseBodyLimit(requestId: String): Int =
        if (sessions[requestId]?.request?.channel == AGE_PROOF_ROUTE) 1_048_576 else 65_536

    private fun verifyFullResponse(plaintext: ByteArray, lane: FullPresentationLanes.Lane): VerifiedPresentation {
        val response = try { StrictJson.objectValue(plaintext) } catch (_: Exception) {
            return finding(ValidationObservation.SYNTAX_INVALID)
        }
        if (response["state"] != lane.artifact.state) {
            return finding(ValidationObservation.BINDING_INVALID)
        }
        return lane.process(response)
    }

    @Synchronized
    fun takeResult(requestId: String): MinimizedResult? {
        val session = active(requestId)
        if (!store.hasResult(requestId)) return null
        val result = store.deliver(requestId)
        terminalize(session, RefusalCode.RESULT_ALREADY_DELIVERED, result.expiresAt)
        return result
    }

    @Synchronized
    fun cancel(requestId: String) = terminalize(active(requestId), RefusalCode.REQUEST_TERMINAL)

    @Synchronized
    internal fun pendingResultExpiresAt(requestId: String): Instant? = store.pendingResult(requestId)?.expiresAt

    @Synchronized
    fun purgeExpired() {
        requirePortalState()
        val now = clock.instant()
        val sessionExpired = portalSessions.purgeExpired(now)
        sessions.values.filter { !store.hasResult(it.request.requestId) && !now.isBefore(it.request.expiresAt) }
            .forEach { terminalize(it, RefusalCode.REQUEST_EXPIRED) }
        val expiredResults = sessions.values.filter { session ->
            store.pendingResult(session.request.requestId)?.let { !now.isBefore(it.expiresAt) } == true
        }
        expiredResults.forEach { terminalize(it, RefusalCode.RESULT_EXPIRED) }
        val terminalExpired = terminated.entries.removeIf { !now.isBefore(it.value.expiresAt) }
        store.purgeExpired()
        if (sessionExpired || terminalExpired) persistPortalState()
        fullLanes?.purgeExpired()
    }

    private fun active(requestId: String, submitting: Boolean = false): Active {
        val now = clock.instant()
        val current = sessions[requestId]
        val pendingResult = store.pendingResult(requestId)
        val requestExpired = current?.takeIf { pendingResult == null && !now.isBefore(it.request.expiresAt) }
        val resultExpired = current?.takeIf { pendingResult != null && !now.isBefore(pendingResult.expiresAt) }
        purgeExpired()
        if (requestExpired?.request?.channel == PAYMENT_SCA_ROUTE && submitting) refuse(RefusalCode.EXPIRED_CONSENT)
        if (requestExpired?.full != null) refuse(RefusalCode.REQUEST_EXPIRED)
        if (resultExpired?.full != null) refuse(RefusalCode.RESULT_EXPIRED)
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

    private fun registered(session: Active): Boolean = session.full?.let {
        checkNotNull(fullLanes).isCurrent(runId, it)
    } ?: (registry.registeredBinding(runId, session.binding.rpId) == session.binding)

    private fun terminalize(session: Active, reason: RefusalCode, deliveredResultExpiry: Instant? = null) {
        val id = session.request.requestId
        val resultExpiry = deliveredResultExpiry ?: store.pendingResult(id)?.expiresAt
        store.cancel(id)
        if (reason != RefusalCode.RESULT_ALREADY_DELIVERED) session.full?.abort?.invoke()
        sessions.remove(id)
        val baseExpiry = maxOf(session.request.expiresAt, resultExpiry ?: session.request.expiresAt)
        val expiry = if (session.full == null) baseExpiry.plusSeconds(REPLAY_TTL_SECONDS) else baseExpiry
        val now = clock.instant()
        terminated.entries.removeIf { !now.isBefore(it.value.expiresAt) }
        val key = requestKey(id)
        if (key !in terminated && terminated.size >= MAX_TERMINATED_RECORDS) {
            terminated.keys.firstOrNull()?.let(terminated::remove)
        }
        terminated[key] = Terminal(reason, expiry)
        if (!stateWriteFailed && session.online != null && portalOwns(id)) persistPortalState()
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

private const val MAX_TERMINATED_RECORDS = 16_384

private val FULL_ROUTES = setOf(
    BROWSER_INTERMEDIARY_ROUTE,
    AGE_PROOF_ROUTE,
    PAYMENT_SCA_ROUTE,
    MDL_CAR_RENTAL_ROUTE,
    EHIC_HEALTH_ROUTE,
)
