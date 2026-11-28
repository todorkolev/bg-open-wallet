package bg.openwallet.synthetic.wallet.net

import bg.openwallet.androidwallet.*
import bg.openwallet.synthetic.wallet.AndroidHardwareKeyStore
import bg.openwallet.synthetic.wallet.WalletKeyPurpose
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.json
import bg.openwallet.synthetic.wallet.objectOf
import bg.openwallet.synthetic.wallet.reference
import bg.openwallet.synthetic.wallet.zkp.AgePredicateProver
import bg.openwallet.synthetic.wallet.zkp.PredicateProofDetails
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URI
import java.time.Clock
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.Base64
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Verified request/credential sessions are supplied by the wallet's live authorization flow. */
internal interface LiveMembershipAuthorization {
    /** Stable, opaque identifier of the authenticated wallet account. */
    suspend fun accountBinding(): String
    suspend fun authorize(offer: ByteArray, nonce: String, mode: MembershipMode, destination: URI): LiveMembershipProofs
    suspend fun deferred(transactionId: String, destination: URI): LiveMembershipHeaders
    suspend fun install(credentials: List<String>, catalogue: AdmittedCatalogueSnapshot)
    /** Commit by issuer/account/transaction identity. Repeating a committed install must succeed without duplication. */
    suspend fun installDeferred(pending: DeferredMembership, catalogue: AdmittedCatalogueSnapshot)
}

internal class LiveMembershipHeaders(val accessToken: String, val dpop: String)
internal class LiveMembershipProofs(
    val headers: LiveMembershipHeaders,
    val wia: String,
    val jwtProofs: List<String>,
    val tokenReceivedAt: Instant,
    /** The original token response's expires_in, in seconds. */
    val tokenExpiresInSeconds: Long? = null,
)

internal interface LivePresentationAuthorization {
    suspend fun requestReference(): String
    suspend fun admit(reference: String, requestObject: ByteArray): DisclosureRequest
    suspend fun encrypt(requestId: String, claims: Set<String>): DisclosureResult
    suspend fun deny(requestId: String)
}

/** Owns the Live interface. Missing operations refuse explicitly and this gateway holds no demo provider. */
internal class LiveSyntheticHttpGateway(
    settings: LiveSettings,
    private val transport: LiveTransportPolicy,
    checkpoints: CatalogueCheckpointStore,
    private val membershipAuthorization: LiveMembershipAuthorization? = null,
    private val presentationAuthorization: LivePresentationAuthorization? = null,
    private val clock: Clock = Clock.systemUTC(),
    private val deferredMembership: LiveDeferredMembership? = null,
    // Local security capabilities are supplied by the live factory and retained in the APK.
    internal val signingKeys: PhysicalAndroidKeyBridge? = null,
    internal val ageProver: AgePredicateProver? = null,
    private val physicalWalletKeys: AndroidHardwareKeyStore? = null,
) : WalletFlowGateway, FullFlowGateway {
    private val endpoints = if (settings.bases.values.all(String::isBlank)) emptyMap()
        else configuration { settings.endpoints(transport) }
    private val pinnedTls by lazy { configuration { transport.socketFactory(settings) } }
    private val catalogue by lazy {
        configuration {
            settings.releasePin()?.let { key ->
                CatalogueAdmission(settings.runId, key, clock, checkpoints,
                    membershipTrust = transport.catalogueMembershipTrust(endpoints[LiveService.MEMBERSHIP]))
            }
        }
    }
    private var activePresentation: String? = null
    // This lock keeps an in-flight key with the attempt until it commits or is destroyed.
    private val activationLock = Mutex()
    private var activation = ActivationProgress(WalletUnitActivationState.INSTALLED)
    private var pendingBootstrap: PhysicalBootstrap? = null

    override val full: FullFlowGateway get() = this

    // A live session starts empty. Demo credentials, activity and pending consent never cross the mode boundary.
    override suspend fun snapshot() = activationLock.withLock {
        WalletSnapshot(activation, emptyList(), emptyList(), null)
    }

    private suspend fun refreshCatalogue(): CatalogueAdmission {
        val admission = catalogue ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
        val body = exchange(LiveService.CATALOGUE, "/snapshots/current", limit = 2_500_000).body
        try {
            body.inputStream().use(admission::refreshFrom)
        } finally { body.fill(0) }
        return admission
    }

    override suspend fun issuerCatalogue(): List<FullIssuer> {
        val policy = membershipPolicy(refreshCatalogue()) ?: return emptyList()
        val issuer = policy.issuer()
        bindMembershipOrigin(issuer)
        return listOf(issuer.descriptor())
    }

    override suspend fun pendingMembership(issuer: FullIssuer): List<MembershipProgress> {
        val journal = deferredMembership ?: return emptyList()
        val authorizer = membershipAuthorization ?: return emptyList()
        val origin = requireMembershipIssuer(membershipPolicy(refreshCatalogue()), issuer)
        bindMembershipOrigin(origin)
        val account = authorizer.accountBinding().opaqueId()
        return journal.lock.withLock {
            journal.entries().filter { it.issuer == origin.toASCIIString() && it.account == account }.map { it.progress() }
        }
    }

    override suspend fun startMembership(issuer: FullIssuer, mode: MembershipMode): MembershipProgress {
        requireFull(issuer.country == "BG", FullIssue.CROSS_BORDER_ISSUANCE_BLOCKED)
        val admission = refreshCatalogue()
        val policy = membershipPolicy(admission) ?: throw FullRefusal(FullIssue.INVALID_ISSUANCE_MODE)
        val origin = requireMembershipIssuer(policy, issuer)
        val wireMode = if (mode == MembershipMode.REISSUE) "USER_REISSUANCE" else mode.name
        requireFull(wireMode in (policy["modes"] as? List<*>).orEmpty(), FullIssue.INVALID_ISSUANCE_MODE)
        val routes = membershipRoutes(origin, policy)
        val authorizer = membershipAuthorization ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        if (mode != MembershipMode.DEFERRED) return requestMembership(admission, policy, routes, mode, wireMode, authorizer)
        val journal = deferredMembership ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
        return journal.lock.withLock {
            val account = authorizer.accountBinding().opaqueId()
            val pending = journal.entries().firstOrNull { it.issuer == origin.toASCIIString() && it.account == account }
            pending?.progress() ?: requestMembership(admission, policy, routes, mode, wireMode, authorizer, account)
        }
    }

    private suspend fun requestMembership(
        admission: CatalogueAdmission,
        policy: Map<String, Any>,
        routes: MembershipRoutes,
        mode: MembershipMode,
        wireMode: String,
        authorizer: LiveMembershipAuthorization,
        account: String? = null,
    ): MembershipProgress {
        val offer = exchangeAt(routes.offer, "POST", json(mapOf("mode" to wireMode))).body
        val proofs = try {
            requireRefusal(parseObject(offer).string("credential_issuer") == routes.issuer.toASCIIString())
            val nonce = exchangeAt(routes.nonce, "POST", byteArrayOf()).body
            authorizer.authorize(offer, responseObject(nonce).string("c_nonce"), mode, routes.credential)
        } finally { offer.fill(0) }
        if (account != null) requireRefusal(authorizer.accountBinding() == account)
        require(proofs.jwtProofs.size in 1..2)
        val response = exchangeAt(routes.credential, "POST",
            json(mapOf("credential_configuration_id" to policy.string("profile_id"), "proofs" to mapOf("jwt" to proofs.jwtProofs))),
            headers = proofs.headers.wire(routes.credential) + ("OAuth-Client-Attestation" to proofs.wia), expected = setOf(200, 202),
        )
        val body = responseObject(response.body)
        if (response.code == 202) {
            val journal = deferredMembership ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            val binding = account ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            val interval = body.pollInterval()
            val lifetime = proofs.tokenExpiresInSeconds?.takeIf { it >= 0 }
                ?.coerceAtMost(MAX_MEMBERSHIP_TOKEN_SECONDS) ?: MAX_MEMBERSHIP_TOKEN_SECONDS
            val pending = DeferredMembership(body.string("transaction_id").opaqueId(), routes.issuer.toASCIIString(), binding,
                interval, nextPoll(interval), authorizationExpiresAt = proofs.tokenReceivedAt.plusSeconds(lifetime).toEpochMilli())
            journal.put(pending)
            return pending.progress()
        }
        val credentials = body.credentials()
        authorizer.install(credentials, admission.current())
        return MembershipProgress(reference(), pending = false, count = credentials.size)
    }

    override suspend fun finishMembership(reference: String): MembershipProgress {
        val journal = deferredMembership ?: throw FullRefusal(FullIssue.REQUEST_EXPIRED)
        val authorizer = membershipAuthorization ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        return journal.lock.withLock {
            val account = authorizer.accountBinding().opaqueId()
            var admission = refreshCatalogue()
            requireRefusal(authorizer.accountBinding() == account)
            val current = admission.current()
            val issuer = admittedMembership(current)?.issuer()?.toASCIIString()
            // Transaction IDs are scoped to the issuer and the wallet account.
            var pending = journal.entries().singleOrNull {
                it.reference == reference && it.account == account && (issuer == null || it.issuer == issuer)
            } ?: throw FullRefusal(FullIssue.REQUEST_EXPIRED)
            val policy = requireDeferredPolicy(current, pending, journal)
            if (pending.credentials.isEmpty()) {
                if (clock.millis() < pending.nextPollAt) return@withLock pending.progress()
                val destination = membershipRoutes(policy.issuer(), policy).deferred
                val headers = authorizer.deferred(reference, destination)
                requireRefusal(authorizer.accountBinding() == account)
                requireDeferredPolicy(admission.current(), pending, journal)
                // Older rows were last scheduled after token receipt. Fix the fallback before rescheduling.
                val authorizationExpiresAt = pending.authorizationExpiresAt
                    ?: pending.nextPollAt + (MAX_MEMBERSHIP_TOKEN_SECONDS - pending.intervalSeconds) * 1_000
                pending = pending.copy(nextPollAt = nextPoll(pending.intervalSeconds), authorizationExpiresAt = authorizationExpiresAt)
                journal.put(pending)
                val response = exchangeAt(destination, "POST", json(mapOf("transaction_id" to reference)),
                    headers = headers.wire(destination), expected = setOf(
                        200, 202, HttpURLConnection.HTTP_BAD_REQUEST, HttpURLConnection.HTTP_UNAUTHORIZED,
                    ))
                if (response.code >= 400) {
                    val expired = when (response.code) {
                        HttpURLConnection.HTTP_BAD_REQUEST -> responseObject(response.body)["error"] == "invalid_transaction_id"
                        HttpURLConnection.HTTP_UNAUTHORIZED -> clock.millis() >= authorizationExpiresAt
                        else -> false
                    }
                    if (!expired) throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
                    requireRefusal(authorizer.accountBinding() == account)
                    journal.remove(pending)
                    throw FullRefusal(FullIssue.REQUEST_EXPIRED)
                }
                val body = responseObject(response.body)
                if (response.code == 202) {
                    requireRefusal(body.string("transaction_id") == reference)
                    val interval = body.pollInterval()
                    pending = pending.copy(intervalSeconds = interval, nextPollAt = nextPoll(interval))
                    journal.put(pending)
                    return@withLock pending.progress()
                }
                pending = pending.copy(credentials = body.credentials())
                journal.put(pending)
                // The issuer policy can change while the poll is in flight.
                admission = refreshCatalogue()
            }
            requireRefusal(authorizer.accountBinding() == account)
            val snapshot = admission.current()
            requireDeferredPolicy(snapshot, pending, journal)
            authorizer.installDeferred(pending, snapshot)
            journal.remove(pending)
            MembershipProgress(reference, pending = false, count = pending.credentials.size)
        }
    }

    private fun requireDeferredPolicy(
        snapshot: AdmittedCatalogueSnapshot,
        pending: DeferredMembership,
        journal: LiveDeferredMembership,
    ): Map<String, Any> {
        val policy = admittedMembership(snapshot)
        if (policy == null || policy.issuer().toASCIIString() != pending.issuer ||
            MembershipMode.DEFERRED.name !in (policy["modes"] as? List<*>).orEmpty()
        ) {
            journal.remove(pending)
            throw FullRefusal(FullIssue.INVALID_ISSUANCE_MODE)
        }
        bindMembershipOrigin(policy.issuer())
        return policy
    }

    private fun DeferredMembership.progress() = MembershipProgress(reference, pending = true, count = 0)

    private fun nextPoll(interval: Long) = clock.millis() + interval * 1_000

    private fun Map<String, Any>.pollInterval() = (this["interval"] as? Long)?.takeIf { it in 1..86_400 }
        ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)

    private data class MembershipRoutes(val issuer: URI, val offer: URI, val nonce: URI, val credential: URI, val deferred: URI)

    private suspend fun membershipRoutes(issuer: URI, policy: Map<String, Any>): MembershipRoutes {
        val base = bindMembershipOrigin(issuer)
        val metadata = membershipMetadata()
        requireRefusal(metadata.string("credential_issuer") == issuer.toASCIIString())
        val profiles = metadata["credential_configurations_supported"] as? Map<*, *>
        val profile = profiles?.get(policy.string("profile_id")) as? Map<*, *>
        requireRefusal(profile != null && profile["vct"] == policy.string("vct"))
        fun route(value: String): URI {
            val destination = admittedUri(value)
            requireRefusal(destination.scheme == issuer.scheme && destination.rawAuthority == issuer.rawAuthority &&
                destination.path.startsWith(issuer.path.trimEnd('/') + "/"))
            return if (base == issuer) destination
            else URI(base.scheme, null, base.host, base.port, base.path + destination.path.removePrefix(issuer.path), null, null)
        }
        val offer = metadata["credential_offer_endpoint"] as? String ?: "${issuer.toASCIIString().trimEnd('/')}/credential-offer"
        return MembershipRoutes(issuer, route(offer), route(metadata.string("nonce_endpoint")),
            route(metadata.string("credential_endpoint")), route(metadata.string("deferred_credential_endpoint")))
    }

    private fun requireMembershipIssuer(policy: Map<String, Any>?, selected: FullIssuer): URI {
        val issuer = policy?.issuer() ?: throw FullRefusal(FullIssue.INVALID_ISSUANCE_MODE)
        requireFull(selected == issuer.descriptor(), FullIssue.INVALID_ISSUANCE_MODE)
        return issuer
    }

    private fun Map<String, Any>.issuer() = admittedUri(string("issuer")).also { requireRefusal(it.scheme == "https") }

    private fun URI.descriptor() = FullIssuer("membership", host, "BG", host, uiId = "membership_live")

    private fun bindMembershipOrigin(issuer: URI): URI {
        val base = endpoints[LiveService.MEMBERSHIP] ?: throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
        requireRefusal(base == issuer || transport.admitsIssuerDevelopmentProxy(base))
        return base
    }

    private fun admittedUri(value: String): URI {
        val uri = try { URI(value) } catch (_: java.net.URISyntaxException) { throw LiveRefusal(LiveIssue.REQUEST_REFUSED) }
        requireRefusal(uri.scheme == "https" && uri.host != null && uri.rawUserInfo == null &&
            uri.rawQuery == null && uri.rawFragment == null && (uri.port == -1 || uri.port in 1..65_535) &&
            (uri.rawPath.isEmpty() || uri.rawPath.matches(Regex("(/[a-zA-Z0-9_-]+){1,8}"))))
        return uri
    }

    private fun requireRefusal(allowed: Boolean) {
        if (!allowed) throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
    }

    override suspend fun requestDisclosure(scenario: RequestScenario): DisclosureRequest {
        if (scenario != RequestScenario.STANDARD) unavailable()
        val authorizer = presentationAuthorization ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        val ref = authorizer.requestReference().presentationId()
        val request = fetchPresentation(ref)
        val result = try { authorizer.admit(ref, request) } finally { request.fill(0) }
        activePresentation = ref.takeIf { result is DisclosureRequest.Consent }
        return result
    }

    override suspend fun allowDisclosure(requestId: String, claims: Set<String>): DisclosureResult {
        val ref = activePresentation ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        val authorizer = requireNotNull(presentationAuthorization)
        val response = authorizer.encrypt(requestId, claims)
        activePresentation = null
        try {
            submitPresentation(ref, response.compactJwe)
            return response
        } catch (failure: Exception) {
            response.compactJwe.fill(0)
            throw failure
        }
    }

    override suspend fun denyDisclosure(requestId: String) {
        activePresentation = null
        presentationAuthorization?.deny(requestId)
    }

    // The protected /v1/presentations API belongs to the RP. Wallets use these two public routes.
    internal suspend fun fetchPresentation(reference: String): ByteArray = exchange(
        LiveService.VERIFIER, "/oid4vp/request/${reference.presentationId()}",
        type = "application/oauth-authz-req+jwt", limit = 65_536,
    ).body

    internal suspend fun submitPresentation(reference: String, compact: ByteArray) {
        require(compact.size in 1..65_527 && compact.all { it.toInt().toChar() in compactCharacters })
        val form = "response=".toByteArray(Charsets.US_ASCII) + compact
        exchange(LiveService.VERIFIER, "/oid4vp/response/${reference.presentationId()}", "POST", form,
            requestType = "application/x-www-form-urlencoded")
    }

    internal suspend fun membershipMetadata() = responseObject(
        exchange(LiveService.MEMBERSHIP, "/.well-known/openid-credential-issuer").body,
    )

    internal suspend fun pidMetadata() = responseObject(
        exchange(LiveService.PID, "/.well-known/openid-credential-issuer").body,
    )

    internal suspend fun walletProviderReady() {
        exchange(LiveService.WALLET_PROVIDER, "/readyz", type = null)
    }

    /** The caller supplies the challenge from its authenticated Wallet Provider session. */
    internal suspend fun createPhysicalDeviceEvidence(
        unitId: String,
        purpose: WalletKeyPurpose,
        keyId: String,
        attestationChallenge: ByteArray,
    ): ByteArray = withNewPhysicalDeviceEvidence(unitId, purpose, keyId, attestationChallenge) { evidence ->
        json(mapOf("physical_device_evidence" to evidence))
    }

    private suspend fun <T> withNewPhysicalDeviceEvidence(
        unitId: String,
        purpose: WalletKeyPurpose,
        keyId: String,
        challenge: ByteArray,
        submit: suspend (Map<String, Any>) -> T,
    ): T {
        val keys = requirePhysicalWalletKeys()
        var created = false
        try {
            val evidence = withContext(Dispatchers.IO) {
                val attestation = keys.create(unitId, purpose, keyId, challenge)
                created = true
                val message = "bgow-physical-activate-v1\n$unitId\n".toByteArray(Charsets.UTF_8) + attestation.attestationChallenge
                val signature = keys.sign(unitId, purpose, keyId, message)
                val base64 = Base64.getEncoder()
                mapOf(
                    "platform" to "ANDROID_KEY_ATTESTATION",
                    "assurance_claim" to attestation.assuranceClaim.name,
                    "unit_handle" to unitId,
                    "key_id" to attestation.keyId,
                    "key_purpose" to purpose.name,
                    "public_key_spki_der" to base64.encodeToString(attestation.publicKeySpkiDer),
                    "certificate_chain" to attestation.certificateChainBase64,
                    "proof_signature" to base64.encodeToString(signature),
                    "user_control" to true,
                )
            }
            return submit(evidence)
        } catch (failure: Exception) {
            val refusal = when (failure) {
                is CancellationException, is LiveRefusal -> failure
                else -> LiveRefusal(LiveIssue.REQUEST_REFUSED)
            }
            if (created) withContext(NonCancellable + Dispatchers.IO) {
                try {
                    keys.destroy(unitId, purpose, keyId)
                } catch (cleanup: Exception) {
                    refusal.addSuppressed(cleanup)
                }
            }
            throw refusal
        }
    }

    /** Signs the supplied proof bytes, returning the DER ECDSA signature from Android Keystore. */
    internal suspend fun signPhysicalWalletProof(
        unitId: String,
        purpose: WalletKeyPurpose,
        keyId: String,
        payload: ByteArray,
    ): ByteArray = withContext(Dispatchers.IO) { requirePhysicalWalletKeys().sign(unitId, purpose, keyId, payload) }

    internal suspend fun destroyPhysicalWalletKey(unitId: String, purpose: WalletKeyPurpose, keyId: String) =
        withContext(Dispatchers.IO) { requirePhysicalWalletKeys().destroy(unitId, purpose, keyId) }

    internal suspend fun revokePhysicalUnitKeys(unitId: String) =
        withContext(Dispatchers.IO) { requirePhysicalWalletKeys().destroyUnit(unitId) }

    internal suspend fun resetPhysicalWalletKeys() =
        withContext(Dispatchers.IO) { requirePhysicalWalletKeys().reset() }

    private fun requirePhysicalWalletKeys(): AndroidHardwareKeyStore =
        physicalWalletKeys ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)

    private data class WireResponse(val code: Int, val body: ByteArray)

    private suspend fun exchange(
        service: LiveService,
        path: String,
        method: String = "GET",
        payload: ByteArray? = null,
        requestType: String = "application/json",
        headers: Map<String, String> = emptyMap(),
        expected: Set<Int> = setOf(200),
        type: String? = "application/json",
        limit: Int = 65_536,
    ): WireResponse {
        val base = endpoints[service] ?: throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
        val destination = URI(base.scheme, null, base.host, base.port, base.path + path, null, null)
        return exchangeAt(destination, method, payload, requestType, headers, expected, type, limit)
    }

    private suspend fun exchangeAt(
        origin: URI,
        method: String,
        payload: ByteArray?,
        requestType: String = "application/json",
        headers: Map<String, String> = emptyMap(),
        expected: Set<Int> = setOf(200),
        type: String? = "application/json",
        limit: Int = 65_536,
    ): WireResponse = withContext(Dispatchers.IO) {
        try {
            val factory = if (origin.scheme == "https") pinnedTls else null
            val connection = origin.toURL().openConnection(Proxy.NO_PROXY) as HttpURLConnection
            try {
                if (connection is HttpsURLConnection && factory != null) connection.sslSocketFactory = factory
                connection.instanceFollowRedirects = false
                connection.connectTimeout = 4_000
                connection.readTimeout = 5_000
                connection.useCaches = false
                connection.requestMethod = method
                connection.setRequestProperty("Cache-Control", "no-store")
                connection.setRequestProperty("User-Agent", transport.userAgent)
                type?.let { connection.setRequestProperty("Accept", it) }
                headers.forEach { (name, value) ->
                    require(value.length in 1..32_768 && value.all { it in ' '..'~' })
                    connection.setRequestProperty(name, value)
                }
                if (payload != null) {
                    require(payload.size <= 65_536)
                    connection.doOutput = true
                    connection.setRequestProperty("Content-Type", requestType)
                    connection.setFixedLengthStreamingMode(payload.size)
                    connection.outputStream.use { it.write(payload) }
                }
                val code = connection.responseCode
                if (code !in expected) throw LiveRefusal(
                    if (code in 500..599 || code == 429) LiveIssue.SERVICE_UNAVAILABLE else LiveIssue.REQUEST_REFUSED,
                )
                // HttpURLConnection can discard a 401 body when the POST uses fixed-length streaming.
                if (code == HttpURLConnection.HTTP_UNAUTHORIZED) return@withContext WireResponse(code, byteArrayOf())
                if (type != null && !type.equals(connection.contentType?.substringBefore(';')?.trim(), ignoreCase = true)) {
                    throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                }
                val badRequest = code == HttpURLConnection.HTTP_BAD_REQUEST
                val bodyLimit = if (badRequest) minOf(limit, 4_096) else limit
                if (connection.contentLengthLong > bodyLimit) throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                val stream = if (badRequest) connection.errorStream else connection.inputStream
                val body = stream?.use { it.boundedBody(bodyLimit) } ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                WireResponse(code, body)
            } finally {
                connection.disconnect()
            }
        } catch (_: SSLException) {
            throw LiveRefusal(LiveIssue.TLS_REJECTED)
        } catch (_: IOException) {
            throw LiveRefusal(LiveIssue.UNREACHABLE)
        } finally {
            payload?.fill(0)
        }
    }

    private fun membershipPolicy(admission: CatalogueAdmission) = admittedMembership(admission.current())

    private fun admittedMembership(snapshot: AdmittedCatalogueSnapshot) =
        WalletWireJson.admittedMembership(snapshot.document("definition"))

    private fun InputStream.boundedBody(limit: Int): ByteArray {
        val output = ByteArrayOutputStream()
        val chunk = ByteArray(8192)
        // A slow trickle must not extend the exchange indefinitely.
        val deadline = System.nanoTime() + 10_000_000_000L
        try {
            while (true) {
                val count = read(chunk)
                if (System.nanoTime() > deadline) throw LiveRefusal(LiveIssue.UNREACHABLE)
                if (count < 0) return output.toByteArray()
                if (output.size() + count > limit) throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                output.write(chunk, 0, count)
            }
        } finally { chunk.fill(0) }
    }

    private fun LiveMembershipHeaders.wire(destination: URI): Map<String, String> {
        val parts = dpop.split('.')
        requireRefusal(parts.size == 3 && dpop.length <= 32_768)
        val claims = try {
            responseObject(Base64.getUrlDecoder().decode(parts[1]))
        } catch (_: IllegalArgumentException) {
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        requireRefusal(claims["htu"] == destination.toASCIIString() && claims["htm"] == "POST")
        return mapOf("Authorization" to "DPoP $accessToken", "DPoP" to dpop)
    }

    private fun parseObject(bytes: ByteArray) = try {
        objectOf(bytes)
    } catch (_: Exception) {
        throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    }

    private fun responseObject(bytes: ByteArray) = try {
        parseObject(bytes)
    } finally {
        bytes.fill(0)
    }

    private fun Map<String, Any>.string(name: String) = (this[name] as? String)?.takeIf(String::isNotBlank)
        ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)

    private fun Map<String, Any>.credentials(): List<String> =
        (this["credentials"] as? List<*>)?.takeIf { it.size in 1..2 }?.map {
            val row = it as? Map<*, *> ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            (row["credential"] as? String)?.takeIf { value -> value.isNotBlank() }
                ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        } ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)

    private fun String.opaqueId() = takeIf { it.matches(Regex("[A-Za-z0-9_-]{1,96}")) }
        ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)

    private fun String.presentationId() = takeIf { it.matches(Regex("[A-Za-z0-9_-]{43}")) }
        ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED)

    private fun <T> configuration(block: () -> T): T = try {
        block()
    } catch (refusal: LiveRefusal) {
        throw refusal
    } catch (_: Exception) {
        throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
    }

    private fun unavailable(): Nothing = throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)

    private class PhysicalBootstrap(val attemptId: String, val bindingSecret: String, val progress: ActivationProgress)

    override suspend fun beginActivation(): ActivationProgress = activationLock.withLock {
        requirePhysicalWalletKeys()
        requireRefusal(activation.state != WalletUnitActivationState.OPERATIONAL)
        val body = bootstrapResponse("/v1/bootstrap", emptyMap())
        val bootstrap = PhysicalBootstrap(
            body.wireAscii("attempt_id", 1..96),
            body.wireAscii("binding_secret", 1..256),
            ActivationProgress(
                WalletUnitActivationState.INSTALLED,
                step = ActivationStep.COMPLETE,
                unitHandle = body.wireAscii("unit_handle", 1..96),
                accountHandle = body.wireAscii("account_handle", 1..96),
                deviceChallenge = body.wireAscii("device_challenge", 16..128),
                webAuthnChallenge = body.wireAscii("webauthn_challenge", 1..128),
                expiresAt = body.wireInstant("expires_at"),
            ),
        )
        pendingBootstrap = bootstrap
        activation = bootstrap.progress
        activation
    }

    override suspend fun confirmRecovery(): ActivationProgress = unavailable()

    override suspend fun finishActivation(failBootstrap: Boolean): ActivationProgress = activationLock.withLock {
        requirePhysicalWalletKeys()
        val bootstrap = pendingBootstrap ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        pendingBootstrap = null
        // The attempt is consumed locally even if the transport or provider refuses it.
        activation = ActivationProgress(WalletUnitActivationState.FAILED_NON_OPERATIONAL, issue = ActivationIssue.BOOTSTRAP_FAILED)
        if (failBootstrap) return@withLock activation

        val unitHandle = checkNotNull(bootstrap.progress.unitHandle)
        val accountHandle = checkNotNull(bootstrap.progress.accountHandle)
        val challenge = checkNotNull(bootstrap.progress.deviceChallenge).toByteArray(Charsets.US_ASCII)
        activation = withNewPhysicalDeviceEvidence(unitHandle, WalletKeyPurpose.UNIT_POP, "unit-pop-1", challenge) { evidence ->
            val body = bootstrapResponse("/v1/bootstrap/activate", mapOf(
                "attempt_id" to bootstrap.attemptId,
                "binding_secret" to bootstrap.bindingSecret,
                "physical_device_evidence" to evidence,
            ))
            if (body.string("state") != "OPERATIONAL" || body.wireAscii("unit_handle", 1..96) != unitHandle ||
                body.wireAscii("account_handle", 1..96) != accountHandle
            ) throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            ActivationProgress(
                WalletUnitActivationState.OPERATIONAL,
                step = ActivationStep.COMPLETE,
                unitHandle = unitHandle,
                accountHandle = accountHandle,
                sessionHandle = body["session_handle"]?.let { body.wireAscii("session_handle", 1..96) },
                sessionExpiresAt = body["session_expires_at"]?.let { body.wireInstant("session_expires_at") },
            )
        }
        activation
    }

    private suspend fun bootstrapResponse(path: String, request: Map<String, Any>): Map<String, Any> {
        val body = exchange(LiveService.WALLET_PROVIDER, path, "POST", json(request)).body
        return try {
            WalletWireJson.decodeResponseObject(body)
        } catch (_: Exception) {
            throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        } finally {
            body.fill(0)
        }
    }

    private fun Map<String, Any>.wireAscii(name: String, length: IntRange) = string(name)
        .takeIf { value -> value.length in length && value.all { it in '!'..'~' } }
        ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)

    private fun Map<String, Any>.wireInstant(name: String): Instant = try {
        Instant.parse(wireAscii(name, 1..64))
    } catch (_: DateTimeParseException) {
        throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    }

    override suspend fun rejectActivationReplay(): ActivationProgress = unavailable()
    override suspend fun cancelActivation() = activationLock.withLock {
        if (pendingBootstrap != null) {
            pendingBootstrap = null
            activation = ActivationProgress(WalletUnitActivationState.CANCELLED_NON_OPERATIONAL)
        }
        activation
    }
    override suspend fun beginPid(scenario: PidScenario): PidProgress {
        pidMetadata()
        throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
    }
    override suspend fun advancePid(): PidProgress = unavailable()
    override suspend fun cancelPid() = Unit
    override suspend fun issueProofOfAge(): ProofOfAgeResult = unavailable()
    override suspend fun removeCredential(kind: CredentialKind, id: String?) = unavailable()
    override suspend fun reviewSigning(): SigningReview = unavailable()
    override suspend fun sign(reviewId: String): SyntheticSigningReceipt = unavailable()
    override suspend fun cancelSigning() = Unit
    override suspend fun deleteHistory(id: String, warning: ConsequenceWarning): HistoryDeletionOutcome = unavailable()
    override suspend fun reauthenticateExport(scope: Set<String>): String = unavailable()
    override suspend fun exportHistory(authorization: String, passphrase: ByteArray): ExportResult {
        passphrase.fill(0)
        unavailable()
    }
    override suspend fun quarantineHistory(): QuarantineEvidence = unavailable()
    override suspend fun handoff(kind: HandoffKind): HandoffResult = unavailable()

    override suspend fun startPeerHolder(): WalletOwnedMdocEngagement = unavailable()
    override suspend fun authorizePeerHolder(qrUri: String, trust: PeerTrust, consent: Boolean): Boolean = unavailable()
    override suspend fun verifyPeer(envelope: ByteArray): Boolean {
        envelope.fill(0)
        unavailable()
    }
    override suspend fun startAgePredicate(): PredicateRequest = unavailable()
    override suspend fun finishAgePredicate(requestId: String, consent: Boolean): PredicateProofDetails? = unavailable()
    override suspend fun startPayment(type: PaymentType, scenario: PaymentScenario): PaymentReview = unavailable()
    override suspend fun authorizePayment(review: PaymentReview, possession: Boolean, pin: CharArray, unsignedConfirmed: Boolean): PaymentAuthorization {
        pin.fill('0')
        unavailable()
    }
    override suspend fun acceptPayment(response: PaymentAuthorization, status: PaymentStatus) = unavailable()
    override suspend fun cancelPayment(reviewId: String) = Unit
    override suspend fun beginSecondUnit(): String = unavailable()
    override suspend fun enrollSecondUnit(challenge: String, recoveryVerified: Boolean, clonedKeyId: String?) = unavailable()
    override suspend fun migrationDocuments(): List<MigrationDocument> = unavailable()
    override suspend fun authorizeMigration(choices: Map<String, MigrationChoice>): String = unavailable()
    override suspend fun exportMigration(token: String, passphrase: CharArray): MigrationPacket {
        passphrase.fill('0')
        unavailable()
    }
    override suspend fun importMigration(input: InputStream, ownerLock: MigrationOwnerLock, passphrase: CharArray): MigrationImportResult {
        passphrase.fill('0')
        unavailable()
    }
    override suspend fun clearFullSession() { activePresentation = null }

    private companion object {
        // The membership issuer accepts access tokens with a lifetime of at most 15 minutes.
        const val MAX_MEMBERSHIP_TOKEN_SECONDS = 900L
        const val compactCharacters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_."
    }
}
