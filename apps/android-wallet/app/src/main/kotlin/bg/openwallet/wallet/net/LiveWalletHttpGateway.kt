package bg.openwallet.wallet.net

import bg.openwallet.androidwallet.*
import bg.openwallet.wallet.AndroidHardwareKeyStore
import bg.openwallet.wallet.HardwareKeyAttestation
import bg.openwallet.wallet.WalletKeyPurpose
import bg.openwallet.wallet.gateway.*
import bg.openwallet.wallet.json
import bg.openwallet.wallet.objectOf
import bg.openwallet.wallet.reference
import bg.openwallet.wallet.zkp.AgePredicateProver
import bg.openwallet.wallet.zkp.PredicateProofDetails
import bg.openwallet.wallet.PidPairBinding
import bg.openwallet.wallet.SingleUsePidInstance
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.Base64
import java.security.cert.X509Certificate
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext

/** Verified request/credential sessions are supplied by the wallet's live authorization flow. */
internal interface LiveMembershipAuthorization {
    /** Stable, opaque identifier of the authenticated wallet account. */
    suspend fun accountBinding(): String
    suspend fun authorize(offer: ByteArray, nonce: String, mode: MembershipMode, destination: URI): LiveMembershipProofs
    suspend fun deferred(transactionId: String, destination: URI): LiveMembershipHeaders
    suspend fun deferred(pending: DeferredMembership, destination: URI): LiveMembershipHeaders = deferred(pending.reference, destination)
    suspend fun install(credentials: List<String>, catalogue: AdmittedCatalogueSnapshot)
    suspend fun install(credentials: List<String>, catalogue: AdmittedCatalogueSnapshot, reference: String) =
        install(credentials, catalogue)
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
    val dpopAlias: String? = null,
)

internal interface LivePresentationAuthorization {
    suspend fun requestReference(): String
    suspend fun admit(reference: String, requestObject: ByteArray): DisclosureRequest
    suspend fun encrypt(requestId: String, claims: Set<String>): DisclosureResult
    suspend fun deny(requestId: String)
}

/** Owns the Live interface. Missing operations refuse explicitly and this gateway holds no demo provider. */
internal class LiveWalletHttpGateway(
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
    private val recoveryRegistrar: LiveRecoveryRegistrar? = null,
    private val fullSelfCareOverlay: Boolean = false,
    private val activationStore: LiveActivationStateStore = InMemoryLiveActivationStateStore(),
    private val fullSelfCareRegistrar: LiveRecoveryRegistrar? = recoveryRegistrar,
    private val credentialAuthorization: LiveCredentialAuthorization? = null,
    private val credentialKeys: LiveCredentialKeys? = null,
    private val credentialVault: LiveIssuedCredentialVault? = null,
    private val pidActivationReceiptKey: ECPublicKey? = null,
    private val pidSdJwtRoots: List<X509Certificate> = emptyList(),
    private val pidSigningHistory: PidSigningHistory? = null,
    private val lostUnitReplacement: PidActivationLineage? = settings.pidReplacement,
    private val proofOfAge: LiveProofOfAgeTransport? = null,
    private val poaCover: LivePoaCoverClient? = null,
    private val poaIssuerTrust: PoaIssuerTrust? = null,
    private val trustedTime: (() -> Instant?)? = null,
    private val trustedTimeClient: WalletTrustedTime? = null,
    private val trustedTimeOrigin: URI? = null,
) : WalletFlowGateway, FullFlowGateway {
    private val settingsPlannedTeardown: Instant? = settings.plannedTeardown
    private val poaTrustedTime: () -> Instant? = {
        trustedTime?.invoke()
            ?: trustedTimeClient?.now()
            ?: if (clock == Clock.systemUTC()) null else clock.instant()
    }
    private val schedulerLock = Any()
    private var poaSchedulerJob: Job? = null
    private val runId = settings.runId
    private val pidStatusOrigin = settings.pidStatusOrigin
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
    private data class ActivePresentation(val ref: String, val requestId: String)
    private val presentationLock = Mutex()
    private var activePresentation: ActivePresentation? = null
    private var activePeerEngagement: WalletOwnedMdocEngagement? = null
    private var disclosureRevision: Long = 0L
    private val activationLock get() = activationStore.lock
    private var inactiveProgress = ActivationProgress(WalletUnitActivationState.INSTALLED)
    private val providerSession = LiveProviderSession()
    private val walletProvider by lazy {
        val base = endpoints[LiveService.WALLET_PROVIDER] ?: throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
        WalletProviderTransport(base, transport.userAgent) { pinnedTls }
    }

    override val full: FullFlowGateway get() = this

    // A live session starts empty. Demo credentials, activity and pending consent never cross the mode boundary;
    // only credentials issued, verified and stored through this live gateway are reported.
    override suspend fun snapshot() = activationLock.withLock {
        reconcilePoaRetirementBlockOnStartup()
        val memberships = (membershipAuthorization as? LiveFullMembershipAuthorization)?.installedCredentials().orEmpty()
        WalletSnapshot(activationState().progress(), credentialVault?.credentials().orEmpty() + memberships, emptyList(), null)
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

    internal fun completeMembershipBrowser(callback: URI): Boolean =
        (membershipAuthorization as? LiveFullMembershipAuthorization)?.completeBrowser(callback) ?: false

    override suspend fun pendingMembership(issuer: FullIssuer): List<MembershipProgress> {
        val journal = deferredMembership ?: return emptyList()
        val authorizer = membershipAuthorization ?: return emptyList()
        val origin = requireMembershipIssuer(membershipPolicy(refreshCatalogue()), issuer)
        bindMembershipOrigin(origin)
        val account = authorizer.accountBinding().opaqueId()
        return journal.lock.withLock {
            journal.recoverableEntries().filter { parseUri(it.issuer)?.hasSameIssuer(origin) == true && it.account == account }.map { it.progress() }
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
            val pending = journal.recoverableEntries().firstOrNull { parseUri(it.issuer)?.hasSameIssuer(origin) == true && it.account == account }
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
        val expectedCount = if (mode == MembershipMode.BATCH) 2 else 1
        requireRefusal(expectedCount <= routes.maxBatchProofs)
        val offer = exchangeAt(routes.offer, "POST", json(mapOf("mode" to wireMode))).body
        val proofs = try {
            // Parsing consumes its buffer, while authorization still needs the original offer.
            val offeredIssuer = parseResponseObject(offer.copyOf()).string("credential_issuer")
            requireRefusal(admittedIssuerUri(offeredIssuer).hasSameIssuer(routes.issuer) && offeredIssuer == routes.issuer.toASCIIString())
            val nonce = parseResponseObject(exchangeAt(routes.nonce, "POST", byteArrayOf()).body).credentialNonce()
            authorizer.authorize(offer, nonce, mode, routes.credential)
        } finally { offer.fill(0) }
        if (account != null) requireRefusal(authorizer.accountBinding() == account)
        requireRefusal(proofs.jwtProofs.size == expectedCount)
        val holderKeys = proofs.jwtProofs.map(LiveCredentialWire::membershipProofKey)
        requireRefusal(holderKeys.distinct().size == expectedCount)
        val response = exchangeAt(routes.credential, "POST",
            json(mapOf("credential_configuration_id" to policy.string("profile_id"), "proofs" to mapOf("jwt" to proofs.jwtProofs))),
            headers = proofs.headers.wire(routes.credential) + ("OAuth-Client-Attestation" to proofs.wia), expected = setOf(200, 202),
        )
        val body = parseResponseObject(response.body)
        if (response.code == 202) {
            requireRefusal(mode == MembershipMode.DEFERRED)
            val journal = deferredMembership ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            val binding = account ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            val interval = body.pollInterval()
            val lifetime = proofs.tokenExpiresInSeconds?.takeIf { it >= 0 }
                ?.coerceAtMost(MAX_MEMBERSHIP_TOKEN_SECONDS) ?: MAX_MEMBERSHIP_TOKEN_SECONDS
            val pending = DeferredMembership(body.string("transaction_id").opaqueId(), routes.issuer.toASCIIString(), binding,
                interval, nextPoll(interval), authorizationExpiresAt = proofs.tokenReceivedAt.plusSeconds(lifetime).toEpochMilli(), holderKey = holderKeys.single(),
                accessToken = proofs.headers.accessToken.takeIf { proofs.dpopAlias != null }, dpopAlias = proofs.dpopAlias,
                catalogueReference = admission.current().digest)
            journal.put(pending)
            return pending.progress()
        }
        val credentials = body.credentials()
        requireRefusal(mode != MembershipMode.DEFERRED && credentials.size == expectedCount)
        requireRefusal(credentials.map(LiveCredentialWire::membershipCredentialKey) == holderKeys)
        val publicReference = reference()
        authorizer.install(credentials, admission.current(), publicReference)
        return MembershipProgress(publicReference, pending = false, count = credentials.size)
    }

    override suspend fun finishMembership(reference: String): MembershipProgress {
        val journal = deferredMembership ?: throw FullRefusal(FullIssue.REQUEST_EXPIRED)
        val authorizer = membershipAuthorization ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        return journal.lock.withLock {
            val account = authorizer.accountBinding().opaqueId()
            var admission = refreshCatalogue()
            requireRefusal(authorizer.accountBinding() == account)
            val current = admission.current()
            val issuer = admittedMembership(current)?.issuer()
            // Transaction IDs are scoped to the issuer and the wallet account.
            var pending = journal.recoverableEntries().singleOrNull {
                it.reference == reference && it.account == account && (issuer == null || parseUri(it.issuer)?.hasSameIssuer(issuer) == true)
            } ?: throw FullRefusal(FullIssue.REQUEST_EXPIRED)
            val policy = requireDeferredPolicy(current, pending, journal)
            if (pending.credentials.isEmpty()) {
                // Enforce deferred membership expiry (<= 900s) BEFORE polling the server.
                val authorizationExpiresAt = pending.authorizationExpiresAt
                    ?: pending.nextPollAt + (MAX_MEMBERSHIP_TOKEN_SECONDS - pending.intervalSeconds) * 1_000
                if (clock.millis() >= authorizationExpiresAt) {
                    journal.remove(pending)
                    throw FullRefusal(FullIssue.REQUEST_EXPIRED)
                }
                if (clock.millis() < pending.nextPollAt) return@withLock pending.progress()
                val destination = membershipRoutes(policy.issuer(), policy).deferred
                val headers = authorizer.deferred(pending, destination)
                requireRefusal(authorizer.accountBinding() == account)
                requireDeferredPolicy(admission.current(), pending, journal)
                // Finding #21: re-check the 900s deferred deadline immediately BEFORE journaling/transmitting POST.
                if (clock.millis() >= authorizationExpiresAt) {
                    journal.remove(pending)
                    throw FullRefusal(FullIssue.REQUEST_EXPIRED)
                }
                pending = pending.copy(nextPollAt = nextPoll(pending.intervalSeconds), authorizationExpiresAt = authorizationExpiresAt)
                journal.put(pending)
                if (clock.millis() >= authorizationExpiresAt) {
                    journal.remove(pending)
                    throw FullRefusal(FullIssue.REQUEST_EXPIRED)
                }
                val response = exchangeAt(destination, "POST", json(mapOf("transaction_id" to reference)),
                    headers = headers.wire(destination), expected = setOf(
                        200, 202, HttpURLConnection.HTTP_BAD_REQUEST, HttpURLConnection.HTTP_UNAUTHORIZED,
                    ))
                if (response.code >= 400) {
                    val error = if (response.code == HttpURLConnection.HTTP_BAD_REQUEST) {
                        parseResponseObject(response.body)
                    } else emptyMap()
                    if (error["error"] == "issuance_pending") {
                        if ("interval" in error) {
                            val interval = error.pollInterval()
                            pending = pending.copy(intervalSeconds = interval, nextPollAt = nextPoll(interval))
                            journal.put(pending)
                        }
                        return@withLock pending.progress()
                    }
                    val expired = when (response.code) {
                        HttpURLConnection.HTTP_BAD_REQUEST -> error["error"] == "invalid_transaction_id"
                        HttpURLConnection.HTTP_UNAUTHORIZED -> clock.millis() >= authorizationExpiresAt
                        else -> false
                    }
                    if (!expired) throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
                    requireRefusal(authorizer.accountBinding() == account)
                    journal.remove(pending)
                    throw FullRefusal(FullIssue.REQUEST_EXPIRED)
                }
                val body = parseResponseObject(response.body)
                if (response.code == 202) {
                    requireRefusal(body.string("transaction_id") == reference)
                    val interval = body.pollInterval()
                    pending = pending.copy(intervalSeconds = interval, nextPollAt = nextPoll(interval))
                    journal.put(pending)
                    return@withLock pending.progress()
                }
                val credentials = body.credentials()
                requireRefusal(credentials.size == 1)
                requireRefusal(LiveCredentialWire.membershipCredentialKey(credentials.single()) == pending.holderKey)
                pending = pending.copy(credentials = credentials, accessToken = null, dpopAlias = null)
                journal.put(pending)
                // The issuer policy can change while the poll is in flight.
                admission = refreshCatalogue()
            }
            requireRefusal(authorizer.accountBinding() == account)
            val snapshot = admission.current()
            requireDeferredPolicy(snapshot, pending, journal)
            requireRefusal(pending.credentials.size == 1 &&
                LiveCredentialWire.membershipCredentialKey(pending.credentials.single()) == pending.holderKey)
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
        if (policy == null || parseUri(pending.issuer)?.hasSameIssuer(policy.issuer()) != true ||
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

    private fun Map<String, Any?>.pollInterval() = (this["interval"] as? Long)?.takeIf { it in 1..86_400 }
        ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)

    private data class MembershipRoutes(
        val issuer: URI,
        val offer: URI,
        val nonce: URI,
        val credential: URI,
        val deferred: URI,
        val maxBatchProofs: Int,
    )

    private suspend fun membershipRoutes(issuer: URI, policy: Map<String, Any>): MembershipRoutes {
        val base = bindMembershipOrigin(issuer)
        val metadata = membershipMetadata()
        val advertised = metadata.string("credential_issuer")
        requireRefusal(admittedIssuerUri(advertised).hasSameIssuer(issuer) && advertised == issuer.toASCIIString())
        val profiles = metadata["credential_configurations_supported"] as? Map<*, *>
        val profile = profiles?.get(policy.string("profile_id")) as? Map<*, *>
        requireRefusal(profile != null && profile["vct"] == policy.string("vct"))
        val maxBatchProofs = if ("batch_credential_issuance" in metadata) {
            val batch = metadata["batch_credential_issuance"] as? Map<*, *>
                ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            val size = (batch["batch_size"] as? Long)?.takeIf { it >= 2L }
                ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            minOf(2L, size).toInt()
        } else {
            1
        }
        fun route(value: String): URI {
            val destination = admittedUri(value, allowQuery = true)
            requireRefusal(destination.hasSameOrigin(issuer) &&
                destination.path.startsWith(issuer.path.trimEnd('/') + "/"))
            return if (base.hasSameIssuer(issuer)) destination
            else {
                val querySuffix = destination.rawQuery?.let { "?$it" }.orEmpty()
                val portSuffix = if (base.port == -1) "" else ":${base.port}"
                URI("${base.scheme}://${base.host}$portSuffix${base.rawPath.orEmpty().trimEnd('/')}${destination.rawPath.removePrefix(issuer.rawPath.orEmpty().trimEnd('/'))}$querySuffix")
            }
        }
        val offer = metadata["credential_offer_endpoint"] as? String ?: "${issuer.toASCIIString().trimEnd('/')}/credential-offer"
        return MembershipRoutes(issuer, route(offer), route(metadata.string("nonce_endpoint")),
            route(metadata.string("credential_endpoint")), route(metadata.string("deferred_credential_endpoint")),
            maxBatchProofs)
    }

    private fun requireMembershipIssuer(policy: Map<String, Any>?, selected: FullIssuer): URI {
        val issuer = policy?.issuer() ?: throw FullRefusal(FullIssue.INVALID_ISSUANCE_MODE)
        requireFull(selected == issuer.descriptor(), FullIssue.INVALID_ISSUANCE_MODE)
        return issuer
    }

    private fun Map<String, Any>.issuer() = admittedIssuerUri(string("issuer")).also { requireRefusal(it.scheme == "https") }

    private fun URI.descriptor() = FullIssuer("membership", host, "BG", host, uiId = "membership_live")

    private fun bindMembershipOrigin(issuer: URI): URI {
        val base = endpoints[LiveService.MEMBERSHIP] ?: throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
        requireRefusal(base.hasSameIssuer(issuer) || transport.admitsIssuerDevelopmentProxy(base))
        return base
    }

    private fun admittedIssuerUri(value: String): URI {
        val uri = parseUri(value) ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        requireRefusal(uri.scheme == "https" && uri.host != null && uri.rawUserInfo == null &&
            uri.rawQuery == null && uri.rawFragment == null && (uri.port == -1 || uri.port in 1..65_535) &&
            (uri.rawPath.isEmpty() || uri.rawPath == "/" || uri.rawPath.matches(Regex("(/[a-zA-Z0-9_-]+){1,8}/?"))))
        return uri
    }

    private fun admittedUri(value: String, allowQuery: Boolean = false): URI {
        val uri = parseUri(value)?.withoutDefaultHttpsPort() ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        requireRefusal(uri.scheme == "https" && uri.host != null && uri.rawUserInfo == null &&
            (allowQuery || uri.rawQuery == null) && uri.rawFragment == null && (uri.port == -1 || uri.port in 1..65_535) &&
            (uri.rawPath.isEmpty() || uri.rawPath.matches(Regex("(/[a-zA-Z0-9_-]+){1,8}"))))
        return uri
    }

    private fun requireRefusal(allowed: Boolean) {
        if (!allowed) throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
    }

    override suspend fun requestDisclosure(scenario: RequestScenario): DisclosureRequest {
        if (scenario != RequestScenario.STANDARD) unavailable()
        val authorizer = presentationAuthorization ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        val (epoch, previous) = presentationLock.withLock {
            val nextEpoch = ++disclosureRevision
            val prev = activePresentation
            activePresentation = null
            nextEpoch to prev
        }
        if (previous != null) {
            withContext(NonCancellable) {
                runCatching { authorizer.deny(previous.requestId) }
            }
        }
        val ref = authorizer.requestReference().presentationId()
        val request = fetchPresentation(ref)
        val result = try { authorizer.admit(ref, request) } finally { request.fill(0) }
        if (result is DisclosureRequest.Consent) {
            var denied = false
            try {
                val accepted = presentationLock.withLock {
                    if (disclosureRevision == epoch && currentCoroutineContext().isActive) {
                        activePresentation = ActivePresentation(ref, result.id)
                        true
                    } else {
                        false
                    }
                }
                if (!accepted) {
                    denied = true
                    withContext(NonCancellable) {
                        runCatching { authorizer.deny(result.id) }
                    }
                    currentCoroutineContext().ensureActive()
                    throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
                }
            } catch (cancelled: CancellationException) {
                if (!denied) {
                    withContext(NonCancellable) {
                        runCatching { authorizer.deny(result.id) }
                    }
                }
                throw cancelled
            }
        }
        return result
    }

    override suspend fun allowDisclosure(requestId: String, claims: Set<String>): DisclosureResult {
        val (current, epoch) = presentationLock.withLock {
            val active = activePresentation ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
            if (active.requestId != requestId) throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
            activePresentation = null
            active to disclosureRevision
        }
        val authorizer = requireNotNull(presentationAuthorization)
        val response = try {
            authorizer.encrypt(requestId, claims)
        } catch (failure: Exception) {
            withContext(NonCancellable) {
                runCatching { authorizer.deny(requestId) }
            }
            throw failure
        }
        try {
            val stillCurrent = presentationLock.withLock {
                disclosureRevision == epoch && currentCoroutineContext().isActive
            }
            if (!stillCurrent) {
                currentCoroutineContext().ensureActive()
                throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
            }
            submitPresentation(current.ref, response.compactJwe)
            return response
        } catch (failure: Throwable) {
            response.compactJwe.fill(0)
            throw failure
        }
    }

    override suspend fun denyDisclosure(requestId: String) {
        val previous = presentationLock.withLock {
            disclosureRevision++
            activePresentation.also { activePresentation = null }
        }
        val authorizer = presentationAuthorization ?: return
        if (previous != null && previous.requestId != requestId) {
            withContext(NonCancellable) {
                runCatching { authorizer.deny(previous.requestId) }
            }
        }
        authorizer.deny(requestId)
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

    internal suspend fun membershipMetadata() = parseResponseObject(
        exchangeWellKnown(LiveService.MEMBERSHIP, "openid-credential-issuer").body,
    )

    internal suspend fun pidMetadata() = parseResponseObject(
        exchangeWellKnown(LiveService.PID, "openid-credential-issuer").body,
    )

    private suspend fun exchangeWellKnown(service: LiveService, suffix: String): WireResponse {
        val base = endpoints[service] ?: throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
        return exchangeAt(base.wellKnownDiscoveryUri(suffix), "GET", null)
    }

    internal suspend fun walletProviderReady() {
        walletProvider.exchange("/readyz").requireSuccess()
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
                physicalDeviceEvidence(keys, unitId, purpose, attestation)
            }
            return submit(evidence)
        } catch (failure: Exception) {
            val refusal = when (failure) {
                is CancellationException, is LiveRefusal -> failure
                else -> LiveRefusal(LiveIssue.REQUEST_REFUSED)
            }
            if (created) withContext(NonCancellable + Dispatchers.IO) {
                try {
                    keys.destroy(unitId, purpose, keyId, includeLegacy = false)
                } catch (cleanup: Exception) {
                    refusal.addSuppressed(cleanup)
                }
            }
            throw refusal
        }
    }

    private fun physicalDeviceEvidence(
        keys: AndroidHardwareKeyStore,
        unitId: String,
        purpose: WalletKeyPurpose,
        attestation: HardwareKeyAttestation,
    ): Map<String, Any> {
        val message = "bgow-physical-activate-v1\n$unitId\n".toByteArray(Charsets.UTF_8) + attestation.attestationChallenge
        val signature = keys.sign(unitId, purpose, attestation.keyId, message)
        val base64 = Base64.getEncoder()
        return mapOf(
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

    /** Signs the supplied proof bytes, returning the DER ECDSA signature from Android Keystore. */
    internal suspend fun signPhysicalWalletProof(
        unitId: String,
        purpose: WalletKeyPurpose,
        keyId: String,
        payload: ByteArray,
    ): ByteArray = withContext(Dispatchers.IO) { requirePhysicalWalletKeys().sign(unitId, purpose, keyId, payload) }

    internal suspend fun destroyPhysicalWalletKey(
        unitId: String,
        purpose: WalletKeyPurpose,
        keyId: String,
        includeLegacy: Boolean = true,
    ) =
        withContext(Dispatchers.IO) { requirePhysicalWalletKeys().destroy(unitId, purpose, keyId, includeLegacy) }

    internal suspend fun revokePhysicalUnitKeys(unitId: String) =
        withContext(Dispatchers.IO) { requirePhysicalWalletKeys().destroyUnit(unitId) }

    internal suspend fun resetPhysicalWalletKeys() =
        withContext(Dispatchers.IO) { requirePhysicalWalletKeys().reset() }

    private fun requirePhysicalWalletKeys(): AndroidHardwareKeyStore =
        physicalWalletKeys ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)

    private data class WireResponse(val code: Int, val body: ByteArray, val issuanceTransactionId: String? = null)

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
        val destination = URI(base.scheme, null, base.host, base.port, base.rawPath.orEmpty().trimEnd('/') + path, null, null)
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
        credentialIssuance: Boolean = false,
        maxRequestBytes: Int = 65_536,
    ): WireResponse = withContext(Dispatchers.IO) {
        try {
            require(payload == null || payload.size <= maxRequestBytes)
            val factory = if (origin.scheme == "https") pinnedTls else null
            val connection = transport.openConnection(origin.withoutDefaultHttpsPort().toURL())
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
                if (payload != null) {
                    connection.doOutput = true
                    connection.setRequestProperty("Content-Type", requestType)
                }
                headers.forEach { (name, value) ->
                    require(value.length in 1..32_768 && value.all { it in ' '..'~' })
                    connection.setRequestProperty(name, value)
                }
                if (payload != null) {
                    connection.setFixedLengthStreamingMode(payload.size)
                    connection.outputStream.use { it.write(payload) }
                }
                val code = connection.responseCode
                if (code !in expected) {
                    if (credentialIssuance && code in 400..499 && code != 429 &&
                        connection.contentType?.substringBefore(';')?.trim().equals("application/json", ignoreCase = true) &&
                        connection.contentLengthLong <= 4_096
                    ) {
                        val error = runCatching {
                            connection.errorStream?.use { parseResponseObject(it.boundedBody(4_096)) }?.get("error")
                        }.getOrNull()
                        if (error == "INSUFFICIENT_KEY_ASSURANCE") throw LiveRefusal(LiveIssue.INSUFFICIENT_KEY_ASSURANCE)
                    }
                    throw LiveRefusal(
                        if (code in 500..599 || code == 429) LiveIssue.SERVICE_UNAVAILABLE else LiveIssue.REQUEST_REFUSED,
                    )
                }
                // HttpURLConnection can discard a 401 body when the POST uses fixed-length streaming.
                if (code in setOf(HttpURLConnection.HTTP_UNAUTHORIZED, HttpURLConnection.HTTP_NOT_FOUND)) {
                    return@withContext WireResponse(code, byteArrayOf())
                }
                if (type != null && !type.equals(connection.contentType?.substringBefore(';')?.trim(), ignoreCase = true)) {
                    throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                }
                val errorResponse = code >= 400
                val bodyLimit = if (errorResponse) minOf(limit, 4_096) else limit
                if (connection.contentLengthLong > bodyLimit) throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                val stream = if (errorResponse) connection.errorStream else connection.inputStream
                val body = stream?.use { it.boundedBody(bodyLimit) } ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                val ids = connection.headerFields.entries
                    .filter { it.key.equals(LiveCredentialWire.ISSUANCE_TRANSACTION_HEADER, ignoreCase = true) }
                    .flatMap { it.value }
                if (ids.size > 1) throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                WireResponse(code, body, ids.singleOrNull())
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
            val payload = Base64.getUrlDecoder().decode(parts[1])
            try {
                parseObject(payload)
            } finally {
                payload.fill(0)
            }
        } catch (_: IllegalArgumentException) {
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        requireRefusal(claims["htu"] == destination.dpopHtu() && claims["htm"] == "POST")
        return mapOf("Authorization" to "DPoP $accessToken", "DPoP" to dpop)
    }

    private fun parseObject(bytes: ByteArray) = try {
        objectOf(bytes)
    } catch (_: Exception) {
        throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    }

    private fun parseResponseObject(bytes: ByteArray): Map<String, Any?> = try {
        WalletWireJson.decodeResponseObject(bytes)
    } catch (_: Exception) {
        throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    } finally {
        bytes.fill(0)
    }

    private fun Map<String, Any?>.string(name: String) = (this[name] as? String)?.takeIf(String::isNotBlank)
        ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)

    private fun Map<String, Any?>.credentials(): List<String> =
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

    private suspend fun activationState(): LiveActivationState {
        val state = activationStore.load()
        val pending = state.pending?.takeIf { it.discard } ?: return state
        return discardActivation(pending, WalletUnitActivationState.FAILED_NON_OPERATIONAL, revoked = state.revoked)
    }

    private fun LiveActivationState.progress() = when {
        revoked -> ActivationProgress(WalletUnitActivationState.FAILED_NON_OPERATIONAL, issue = ActivationIssue.UNIT_REVOKED)
        else -> unit?.progress() ?: pending?.progress() ?: inactiveProgress
    }

    private fun PendingLiveActivation.progress() = ActivationProgress(
        WalletUnitActivationState.INSTALLED,
        step = if (recoveryConfirmed) ActivationStep.COMPLETE else ActivationStep.RECOVERY,
        unitHandle = unitHandle,
        accountHandle = accountHandle,
        deviceChallenge = deviceChallenge,
        webAuthnChallenge = webauthnChallenge,
        expiresAt = expiresAt,
        activationSubmitted = activationRequest != null,
    )

    private fun OperationalLiveUnit.progress() = ActivationProgress(
        WalletUnitActivationState.OPERATIONAL,
        step = ActivationStep.COMPLETE,
        unitHandle = unitHandle,
        accountHandle = accountHandle,
        sessionHandle = sessionHandle,
        sessionExpiresAt = sessionExpiresAt,
    )

    override suspend fun beginActivation(): ActivationProgress = activationLock.withLock {
        providerSession.requireOpen()
        requirePhysicalWalletKeys()
        val state = activationState()
        requireRefusal(state.unit == null)
        state.pending?.let {
            if (it.activationRequest != null || clock.instant().isBefore(it.expiresAt)) return@withLock it.progress()
            discardActivation(it, WalletUnitActivationState.FAILED_NON_OPERATIONAL)
        }
        val body = providerResponse(walletProvider.exchange("/v1/bootstrap", json(emptyMap<String, String>())))
        val pending = PendingLiveActivation(
            attemptId = body.wireAscii("attempt_id", 1..96),
            bindingSecret = body.wireAscii("binding_secret", 1..256),
            unitHandle = body.wireAscii("unit_handle", 1..96),
            accountHandle = body.wireAscii("account_handle", 1..96),
            deviceChallenge = body.wireAscii("device_challenge", 16..128),
            webauthnChallenge = body.wireAscii("webauthn_challenge", 1..128),
            expiresAt = body.wireInstant("expires_at"),
            fullSelfCareOverlay = fullSelfCareOverlay,
        )
        activationStore.save(LiveActivationState(pending = pending))
        pending.progress()
    }

    override suspend fun confirmRecovery(): ActivationProgress = activationLock.withLock {
        providerSession.requireOpen()
        val pending = activationState().pending ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        if (pending.recoveryConfirmed) return@withLock pending.progress()
        if (!clock.instant().isBefore(pending.expiresAt)) throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
        val registrar = (if (pending.fullSelfCareOverlay) fullSelfCareRegistrar else recoveryRegistrar)
            ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        val enrollment = try {
            registrar.enroll(
                pending.attemptId, pending.accountHandle, pending.bindingSecret, pending.unitHandle, pending.webauthnChallenge,
            )
        } catch (failure: CancellationException) {
            throw failure
        } catch (failure: Exception) {
            val issue = (failure as? LiveRefusal)?.issue
            throw LiveRefusal(if (issue == LiveIssue.AUTHORIZATION_REQUIRED) issue else LiveIssue.FLOW_UNAVAILABLE)
        }

        val confirmed = when (enrollment) {
            is LiveRecoveryEnrollment.FullSelfCareConfirmed -> {
                requireRecovery(pending.fullSelfCareOverlay && enrollment.attemptId == pending.attemptId)
                pending.copy(recoveryConfirmed = true)
            }
            is LiveRecoveryEnrollment.WebAuthn -> {
                val client = enrollment.clientDataJson
                val attestation = enrollment.attestationObject
                try {
                    requireRecovery(!pending.fullSelfCareOverlay && client.size in 1..16_384 && attestation.size in 1..32_768)
                    val clientData = try {
                        WalletWireJson.decodeResponseObject(client)
                    } catch (_: Exception) {
                        throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
                    }
                    requireRecovery(clientData["type"] == "webauthn.create" && clientData["challenge"] == pending.webauthnChallenge)
                    val base64 = Base64.getUrlEncoder().withoutPadding()
                    pending.copy(
                        recoveryConfirmed = true,
                        clientDataJsonBase64Url = base64.encodeToString(client),
                        attestationObjectBase64Url = base64.encodeToString(attestation),
                    )
                } finally {
                    client.fill(0)
                    attestation.fill(0)
                }
            }
        }
        requireRecovery(clock.instant().isBefore(pending.expiresAt))
        activationStore.save(LiveActivationState(pending = confirmed))
        confirmed.progress()
    }

    private fun requireRecovery(allowed: Boolean) {
        if (!allowed) throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
    }

    override suspend fun finishActivation(failBootstrap: Boolean): ActivationProgress = activationLock.withLock {
        providerSession.requireOpen()
        requirePhysicalWalletKeys()
        val state = activationState()
        // A previous finish may have reconciled the unit before session reauthentication failed.
        state.unit?.let {
            requireRefusal(!failBootstrap && !hasCurrentProviderSession(it))
            return@withLock ensureProviderSession(it).progress()
        }
        val pending = state.pending ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        requireRefusal(pending.recoveryConfirmed)
        if (failBootstrap) {
            requireRefusal(pending.activationRequest == null)
            return@withLock discardActivation(pending, WalletUnitActivationState.FAILED_NON_OPERATIONAL).progress()
        }
        if (pending.activationRequest == null && !clock.instant().isBefore(pending.expiresAt)) {
            discardActivation(pending, WalletUnitActivationState.FAILED_NON_OPERATIONAL)
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        val staged = if (pending.activationRequest == null) stageActivationRequest(pending) else pending
        val response = walletProvider.exchange("/v1/bootstrap/activate", checkNotNull(staged.activationRequest).copyOf())
        if (response.status in 400..499) {
            val parsedError = runCatching { if (response.body.isNotEmpty()) parseResponseObject(response.body) else null }.getOrNull()
            val errorCode = (parsedError?.get("code") as? String)?.takeIf(String::isNotBlank)
                ?: (parsedError?.get("error") as? String)?.takeIf(String::isNotBlank)
            val recognizedRejectionStatus = response.status in setOf(400, 401, 403, 409, 410, 422)
            if (errorCode == "WUA_AMBIGUOUS_RESULT" || !recognizedRejectionStatus || errorCode == null) {
                throw LiveRefusal(LiveIssue.SERVICE_UNAVAILABLE)
            }
            withContext(NonCancellable) {
                discardActivation(staged, WalletUnitActivationState.FAILED_NON_OPERATIONAL)
            }
        }
        val body = providerResponse(response)
        if (body["unit_handle"] != staged.unitHandle || body["account_handle"] != staged.accountHandle) {
            throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        }
        if (body["state"] == "REVOKED") {
            return@withLock withContext(NonCancellable) {
                discardActivation(staged, WalletUnitActivationState.FAILED_NON_OPERATIONAL, revoked = true).progress()
            }
        }
        if (body["state"] != "OPERATIONAL") throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)

        // Commit the unit and remove the pending attempt together before trying to obtain a bearer.
        val unit = OperationalLiveUnit(
            staged.unitHandle, staged.accountHandle, checkNotNull(staged.keyId),
            body["session_handle"]?.let { body.wireAscii("session_handle", 1..96) },
            body["session_expires_at"]?.let { body.wireInstant("session_expires_at") },
        )
        activationStore.save(LiveActivationState(unit = unit))
        retainProviderSession(body, unit)
        ensureProviderSession(unit).progress()
    }

    private suspend fun stageActivationRequest(pending: PendingLiveActivation): PendingLiveActivation {
        val keyId = pending.keyId ?: "unit-pop-1"
        val reserved = pending.copy(keyId = keyId)
        activationStore.save(LiveActivationState(pending = reserved))
        val payload = try {
            withContext(Dispatchers.IO) {
                val keys = requirePhysicalWalletKeys()
                val challenge = pending.deviceChallenge.toByteArray(Charsets.US_ASCII)
                val attestation = keys.stageUnitActivation(pending.unitHandle, keyId, challenge)
                json(buildMap {
                    put("attempt_id", pending.attemptId)
                    put("binding_secret", pending.bindingSecret)
                    put("physical_device_evidence", physicalDeviceEvidence(keys, pending.unitHandle, WalletKeyPurpose.UNIT_POP, attestation))
                    if (!pending.fullSelfCareOverlay) {
                        put("client_data_json", checkNotNull(pending.clientDataJsonBase64Url))
                        put("attestation_object", checkNotNull(pending.attestationObjectBase64Url))
                    }
                }).also { require(it.size <= 65_536) }
            }
        } catch (cancelled: CancellationException) {
            // The reserved alias can be inspected and reused when the next attempt resumes.
            throw cancelled
        } catch (_: Exception) {
            discardActivation(reserved, WalletUnitActivationState.FAILED_NON_OPERATIONAL)
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        return reserved.copy(activationRequest = payload).also { activationStore.save(LiveActivationState(pending = it)) }
    }

    private suspend fun discardActivation(
        pending: PendingLiveActivation,
        state: WalletUnitActivationState,
        revoked: Boolean = false,
    ): LiveActivationState {
        // A durable discard marker makes deleting the key and clearing the journal restartable.
        pending.activationRequest?.fill(0)
        if (!pending.discard && pending.keyId != null) {
            activationStore.save(LiveActivationState(pending = pending.copy(activationRequest = null, discard = true), revoked = revoked))
        }
        pending.keyId?.let { destroyPhysicalWalletKey(pending.unitHandle, WalletKeyPurpose.UNIT_POP, it, includeLegacy = false) }
        inactiveProgress = ActivationProgress(
            state, issue = ActivationIssue.BOOTSTRAP_FAILED.takeIf { state == WalletUnitActivationState.FAILED_NON_OPERATIONAL },
        )
        return LiveActivationState(revoked = revoked).also(activationStore::save)
    }

    /** Authenticated JSON requests are sent only to the configured Wallet Provider. */
    internal suspend fun authenticatedWalletProviderRequest(
        path: String, request: Map<String, Any>, maxResponseBytes: Int = WalletProviderTransport.MAX_BODY_BYTES,
    ): Map<String, Any?> =
        activationLock.withLock {
            providerSession.requireOpen()
            val unit = activationState().unit ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
            val session = ensureProviderSession(unit)
            sendWalletProviderRequest(session, path, maxResponseBytes) { request }
        }

    private suspend fun sendWalletProviderRequest(
        session: OperationalLiveUnit, path: String, maxResponseBytes: Int = WalletProviderTransport.MAX_BODY_BYTES,
        request: suspend (CharArray) -> Map<String, Any>,
    ): Map<String, Any?> {
        val bearer = providerSession.copyBearer(session.sessionHandle) ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        val response = try {
            walletProvider.exchange(path, json(request(bearer)), bearer, maxResponseBytes)
        } finally {
            bearer.fill('\u0000')
        }
        if (response.status == HttpURLConnection.HTTP_UNAUTHORIZED) providerSession.clear()
        return providerResponse(response)
    }

    private suspend fun ensureProviderSession(unit: OperationalLiveUnit): OperationalLiveUnit {
        if (hasCurrentProviderSession(unit)) return unit
        providerSession.clear()
        val challenge = providerResponse(walletProvider.exchange(
            "/v1/unit/session/challenge", json(mapOf("unit_handle" to unit.unitHandle)),
        ))
        val challengeId = challenge.wireAscii("challenge_id", 1..96)
        val value = challenge.wireAscii("challenge", 1..256)
        if (!clock.instant().isBefore(challenge.wireInstant("expires_at"))) throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        val transcript = "bgow-unit-session-v1\n${unit.unitHandle}\n$challengeId\n$value".toByteArray(Charsets.UTF_8)
        val signature = try {
            signPhysicalWalletProof(unit.unitHandle, WalletKeyPurpose.UNIT_POP, unit.keyId, transcript)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        } finally {
            transcript.fill(0)
        }
        val request = try {
            json(mapOf(
                "unit_handle" to unit.unitHandle,
                "challenge_id" to challengeId,
                "key_id" to unit.keyId,
                "proof_signature" to Base64.getEncoder().encodeToString(signature),
            ))
        } finally {
            signature.fill(0)
        }
        val body = providerResponse(walletProvider.exchange("/v1/unit/session/reauthenticate", request))
        val handle = body.wireAscii("session_handle", 1..96)
        val expiry = body.wireInstant("session_expires_at")
        val token = body.wireSessionToken()
        if (!clock.instant().isBefore(expiry)) throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        val renewed = unit.copy(sessionHandle = handle, sessionExpiresAt = expiry)
        activationStore.save(LiveActivationState(unit = renewed))
        providerSession.retain(handle, token)
        return renewed
    }

    private fun retainProviderSession(body: Map<String, Any?>, unit: OperationalLiveUnit) {
        if (body["session_token"] != null) {
            val token = body.wireSessionToken()
            val expiry = unit.sessionExpiresAt ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            val handle = unit.sessionHandle ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            if (clock.instant().isBefore(expiry)) providerSession.retain(handle, token)
        }
    }

    private fun hasCurrentProviderSession(unit: OperationalLiveUnit) =
        unit.sessionExpiresAt?.let { clock.instant().isBefore(it) } == true && providerSession.hasBearer(unit.sessionHandle)

    private fun Map<String, Any?>.wireSessionToken(): String =
        wireAscii("session_token", 1..16_384).takeIf { it.matches(Regex("[A-Za-z0-9._~+/-]+=*")) }
            ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)

    internal suspend fun clearSession() = activationLock.withLock { providerSession.clear() }

    override fun close() {
        synchronized(schedulerLock) {
            poaSchedulerJob?.cancel()
            poaSchedulerJob = null
        }
        providerSession.close()
    }

    private fun providerResponse(response: WalletProviderTransport.Response): Map<String, Any?> {
        if (response.status != HttpURLConnection.HTTP_OK) response.body.fill(0)
        response.requireSuccess()
        return parseResponseObject(response.body)
    }

    private fun Map<String, Any?>.wireAscii(name: String, length: IntRange) = string(name)
        .takeIf { value -> value.length in length && value.all { it in '!'..'~' } }
        ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)

    private fun Map<String, Any?>.wireInstant(name: String): Instant = try {
        Instant.parse(wireAscii(name, 1..64))
    } catch (_: DateTimeParseException) {
        throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    }

    override suspend fun rejectActivationReplay(): ActivationProgress = unavailable()
    override suspend fun cancelActivation() = activationLock.withLock {
        val state = activationState()
        val pending = state.pending ?: return@withLock state.progress()
        requireRefusal(pending.activationRequest == null)
        discardActivation(pending, WalletUnitActivationState.CANCELLED_NON_OPERATIONAL).progress()
    }
    override suspend fun beginPid(scenario: PidScenario): PidProgress {
        if (scenario != PidScenario.STANDARD || credentialAuthorization == null) {
            pidMetadata()
            throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        }
        issuePidBatch(lostUnitReplacement = lostUnitReplacement)
        return PidProgress(null)
    }
    override suspend fun advancePid(): PidProgress = unavailable()
    override suspend fun cancelPid() = pidIssuanceLock.withLock {
        val vault = credentialVault ?: return@withLock
        val keys = credentialKeys ?: return@withLock
        val pending = vault.pendingPidPair() ?: return@withLock
        if (vault.pidPairAlreadyCommitted(pending.issuanceId)) vault.savePendingPidPair(null)
        else if (pending.submission == null) discardPendingPidPair(pending, vault, keys)
    }
    override suspend fun issueDrivingLicence(): WalletCredential = issueExtended(CredentialKind.MDL)
    override suspend fun issueHealthCard(): WalletCredential = issueExtended(CredentialKind.EHIC)

    private val pidIssuanceLock = Mutex()

    internal suspend fun hasPendingPidActivation(): Boolean = credentialVault?.pendingPidPair() != null

    /** PID pairs are issued in two ordered, single-credential requests. */
    internal suspend fun issuePidBatch(
        count: Int = DEFAULT_PID_BATCH,
        lostUnitReplacement: PidActivationLineage? = null,
    ): Int = pidIssuanceLock.withLock {
        require(count in 1..MAX_PID_BATCH)
        val keys = credentialKeys ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
        val vault = credentialVault ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
        val receiptKey = pidActivationReceiptKey ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
        vault.pendingPidPair()?.let { return@withLock completePidActivation(it, receiptKey, keys, vault) }

        val authorizer = credentialAuthorization ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        authorizer.requireAuthorized(LiveCredentialWire.PID_MDOC_CONFIGURATION)
        val tokenIssuanceId = authorizer.pidIssuanceTransactionId()
        require(lostUnitReplacement == null || lostUnitReplacement.kind == PidActivationLineage.Kind.LOST_UNIT_REPLACEMENT)
        val lineage = vault.predecessorPairReference()?.let {
            PidActivationLineage(PidActivationLineage.Kind.ORDINARY_REISSUANCE, it)
        } ?: lostUnitReplacement ?: PidActivationLineage.initial
        val signingHistory = pidSigningHistory?.takeIf { it.runId == runId }
            ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
        val pidRoots = vault.pidIssuerRoots()
        if (pidRoots.isEmpty() || pidSdJwtRoots.isEmpty() || pidSdJwtRoots.any(pidRoots::contains)) {
            throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
        }
        val metadata = pidMetadata()
        val issuer = metadata.string("credential_issuer")
        val base = endpoints[LiveService.PID] ?: throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
        requireRefusal(base.scheme == "https")
        val advertisedIssuer = parseUri(issuer) ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        requireRefusal(advertisedIssuer.hasSameIssuer(base) && issuer == base.toASCIIString())
        val nonceMember = listOf("signed_nonce_endpoint", "mobile_nonce_endpoint").firstOrNull(metadata::containsKey)
        val nonceEndpoint = admittedSameOrigin(base, metadata.string(nonceMember ?: "nonce_endpoint"), allowQuery = false)
        val destination = admittedSameOrigin(base, metadata.string("credential_endpoint"), allowQuery = false)
        val activationEndpoint = pidRoute("/openid4vci/${runId.opaqueId()}/pid-pair-activation")

        val mdocAlias = AndroidKeystoreCredentialKeys.ALIAS_PREFIX + "pid.attested." + reference()
        val sdJwtAlias = AndroidKeystoreCredentialKeys.ALIAS_PREFIX + "pid.attested." + reference()
        var staged = false
        try {
            val (mdoc, mdocKey, mdocIssuanceId) = issueSinglePidCredential(
                LiveCredentialWire.PID_MDOC_CONFIGURATION, mdocAlias, issuer, nonceEndpoint, nonceMember != null, destination, keys, authorizer,
            )
            val mdocBytes = runCatching { Base64.getUrlDecoder().decode(mdoc) }
                .getOrElse { throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE) }
            requireRefusal(Base64.getUrlEncoder().withoutPadding().encodeToString(mdocBytes) == mdoc)
            val pidVerifyNow = clock.instant()
            val effectivePidTeardown = signingHistory.plannedTeardown ?: settingsPlannedTeardown
            val preVerifiedMdoc = try {
                MdocIssuerSignedVerifier.verify(
                    mdocBytes, pidRoots, mdocKey,
                    setOf(MdocIssuerSignedVerifier.PID_DOC_TYPE), pidVerifyNow,
                )
            } catch (_: IllegalArgumentException) {
                throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            } catch (_: java.security.GeneralSecurityException) {
                throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            }
            requireRefusal(!preVerifiedMdoc.issuerSigningKey.encoded.contentEquals(receiptKey.encoded))
            val pidSignerRow = signingHistory.requireAuthorizedRow(
                runId, PidSigningHistory.MDOC, preVerifiedMdoc.issuerSigningCertificate, preVerifiedMdoc.validFrom,
            )
            // Finding #12: enforce deterministic MSO validity (expectedActivation = signing_not_before and plannedTeardown).
            val verifiedMdoc = try {
                MdocIssuerSignedVerifier.verify(
                    mdocBytes, pidRoots, mdocKey,
                    setOf(MdocIssuerSignedVerifier.PID_DOC_TYPE), pidVerifyNow,
                    expectedActivation = pidSignerRow.signingNotBefore,
                    plannedTeardown = effectivePidTeardown,
                )
            } catch (_: IllegalArgumentException) {
                throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            } catch (_: java.security.GeneralSecurityException) {
                throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            }
            val index = verifiedMdoc.statusIndex ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            val statusUri = LiveCredentialWire.pidStatusReference(
                verifiedMdoc.statusUri ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED), index, "pid-mdoc", runId, pidStatusOrigin,
            )

            val (sdJwt, sdJwtKey, sdJwtIssuanceId) = issueSinglePidCredential(
                LiveCredentialWire.PID_SD_JWT_CONFIGURATION, sdJwtAlias, issuer, nonceEndpoint, nonceMember != null, destination, keys, authorizer,
            )
            val ids = listOfNotNull(tokenIssuanceId, mdocIssuanceId, sdJwtIssuanceId).distinct()
            val issuanceId = ids.singleOrNull() ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            LiveCredentialWire.canonicalBase64url(issuanceId, 16)
            requireRefusal(mdocKey != sdJwtKey)
            HolderSdJwtVerifier.verify(sdJwt, LiveCredentialWire.PID_SD_JWT_VCT, issuer, sdJwtKey, pidSdJwtRoots,
                clock.instant(), forbidSubAndJti = true, excludedSigner = verifiedMdoc.issuerSigningKey,
                pidRunId = runId, receiptSigner = receiptKey, pidSigningHistory = signingHistory, pidStatusOrigin = pidStatusOrigin)
            val digest = LivePidPairActivation.orderedPairDigest(mdocBytes, mdocKey, sdJwt.toByteArray(Charsets.US_ASCII), sdJwtKey)
            val mdocInstance = SingleUsePidInstance(issuanceId, mdocAlias, index.toInt(), mdocBytes, verifiedMdoc.validUntil, statusUri)
            val pending = PendingLivePidPair(runId, issuer, activationEndpoint, issuanceId, digest, null, mdocInstance, sdJwt, sdJwtAlias, lineage)
            withContext(NonCancellable) {
                vault.savePendingPidPair(pending)
                staged = true
            }
            completePidActivation(pending, receiptKey, keys, vault)
        } finally {
            if (!staged) {
                runCatching { if (keys.publicKey(mdocAlias) != null) keys.destroy(mdocAlias) }
                runCatching { if (keys.publicKey(sdJwtAlias) != null) keys.destroy(sdJwtAlias) }
            }
        }
    }

    private suspend fun issueSinglePidCredential(
        configuration: String,
        alias: String,
        issuer: String,
        nonceEndpoint: URI,
        signedNonce: Boolean,
        destination: URI,
        keys: LiveCredentialKeys,
        authorizer: LiveCredentialAuthorization,
    ): Triple<String, ECPublicKey, String?> {
        suspend fun freshNonce(): String = credentialNonce(nonceEndpoint).also {
            requireRefusal(!signedNonce || LiveWalletCredentialAuthorization.isCompactJws(it))
        }
        var nonce = freshNonce()
        val holder = runInterruptible(Dispatchers.IO) { keys.generateHolder(alias, nonce) }
        val key = holder.publicKey as? ECPublicKey ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        repeat(2) { attempt ->
            val evidence = if (attempt == 0) holder else LiveHolderKey(alias, key, emptyList())
            val attestation = authorizer.keyAttestation(listOf(evidence), nonce)
            val proof = runInterruptible(Dispatchers.IO) {
                LiveCredentialProofs.proof(keys, alias, attestation, issuer, nonce, clock.instant())
            }
            val response = exchangeAt(
                destination, "POST", json(mapOf("credential_configuration_id" to configuration, "proofs" to mapOf("jwt" to listOf(proof)))),
                headers = authorizer.headers(LiveCredentialWire.PID_MDOC_CONFIGURATION, destination).wire(destination),
                expected = setOf(200, 400), limit = MAX_BATCH_RESPONSE_BYTES, credentialIssuance = true,
            )
            val fields = parseResponseObject(response.body)
            if (response.code == 200) {
                return Triple(LiveCredentialWire.singlePidCredential(fields), key, response.issuanceTransactionId)
            }
            if (fields["error"] == "INSUFFICIENT_KEY_ASSURANCE") throw LiveRefusal(LiveIssue.INSUFFICIENT_KEY_ASSURANCE)
            requireRefusal(attempt == 0 && fields["error"] in setOf("invalid_nonce", "INVALID_NONCE"))
            val replacement = freshNonce()
            requireRefusal(replacement != nonce)
            nonce = replacement
        }
        throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
    }

    private suspend fun preparePidActivation(
        pending: PendingLivePidPair,
        mdocKey: ECPublicKey,
        sdJwtKey: ECPublicKey,
        keys: LiveCredentialKeys,
        vault: LiveIssuedCredentialVault,
    ): LivePidActivationSubmission {
        val challengeUri = appendPathSegment(pending.endpoint, pending.issuanceId)
        val response = exchangeAt(challengeUri, "GET", null, expected = setOf(200, 400))
        val fields = parseResponseObject(response.body)
        if (response.code == 400 && fields["error"] == "EXPIRED") discardPendingPidPair(pending, vault, keys)
        requireRefusal(response.code == 200)
        val requestId = fields.wireAscii("activation_request_id", 1..128)
        val challenge = fields.wireAscii("activation_challenge", 1..256)
        LiveCredentialWire.canonicalBase64url(challenge, 32)
        val expiresAt = fields.wireInstant("expires_at")
        if (!clock.instant().isBefore(expiresAt)) {
            discardPendingPidPair(pending, vault, keys)
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        requireRefusal(fields["ordered_pair_digest"] == pending.orderedPairDigest)
        val payload = LivePidPairActivation.activationPayloadBytes(runId, pending.issuanceId, requestId, challenge, pending.orderedPairDigest, pending.lineage)
        val proofs = runInterruptible(Dispatchers.IO) {
            listOf(
                LivePidPairActivation.signProof(keys, pending.mdoc.keyAlias, mdocKey, payload),
                LivePidPairActivation.signProof(keys, pending.sdJwtAlias, sdJwtKey, payload),
            )
        }
        val idempotencyKey = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(payload),
        )
        val body = json(mapOf("idempotency_key" to idempotencyKey, "issuance_transaction_id" to pending.issuanceId, "proofs" to proofs))
        val submission = LivePidActivationSubmission(requestId, challenge,
            proofs.map { LivePidPairActivation.sha256Hex(it.toByteArray(Charsets.US_ASCII)) }, body, expiresAt)
        withContext(NonCancellable) { vault.savePendingPidPair(pending.copy(submission = submission)) }
        return submission
    }

    private suspend fun completePidActivation(
        pending: PendingLivePidPair,
        receiptKey: ECPublicKey,
        keys: LiveCredentialKeys,
        vault: LiveIssuedCredentialVault,
    ): Int {
        if (vault.pidPairAlreadyCommitted(pending.issuanceId)) {
            vault.retryKeyDeletions()
            retirePredecessorFamily(pending)
            vault.savePendingPidPair(null)
            return 1
        }
        if (pending.discarding) {
            discardPendingPidPair(pending, vault, keys)
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        val mdocKey = keys.publicKey(pending.mdoc.keyAlias) as? ECPublicKey ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        val sdJwtKey = keys.publicKey(pending.sdJwtAlias) as? ECPublicKey ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        requireRefusal(pending.runId == runId && pending.endpoint == pidRoute("/openid4vci/${runId.opaqueId()}/pid-pair-activation"))
        requireRefusal(pending.orderedPairDigest == LivePidPairActivation.orderedPairDigest(
            pending.mdoc.encodedCredential, mdocKey, pending.sdJwt.toByteArray(Charsets.US_ASCII), sdJwtKey,
        ))
        val submission = pending.submission ?: preparePidActivation(pending, mdocKey, sdJwtKey, keys, vault)
        LiveCredentialWire.canonicalBase64url(submission.challenge, 32)
        // The provider consults its idempotency record before the challenge expiry.
        val response = exchangeAt(pending.endpoint, "POST", submission.requestBody.copyOf(), expected = setOf(200, 400, 404, 409))
        if (response.code == 404) {
            discardPendingPidPair(pending, vault, keys)
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        val fields = parseResponseObject(response.body)
        if (response.code == 409) {
            if (fields["error"] == "CONFLICT") discardPendingPidPair(pending, vault, keys)
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        if (response.code == 400) {
            if (fields["error"] in setOf("EXPIRED", "CONFLICT", "WRONG_KEY", "WRONG_HEADER", "WRONG_BODY", "WRONG_RUN", "PARTIAL_ACTIVATION")) {
                discardPendingPidPair(pending, vault, keys)
            }
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        val activatedAt = fields.wireInstant("activatedAt")
        requireRefusal(fields["idempotent"] is Boolean)
        val receiptDigest = LivePidPairActivation.verifyReceipt(
            receiptCompactJws = fields.wireAscii("receipt", 1..32_768),
            expectedRunId = pending.runId,
            expectedIssuanceId = pending.issuanceId,
            expectedRequestId = submission.requestId,
            expectedChallenge = submission.challenge,
            expectedOrderedPairDigest = pending.orderedPairDigest,
            expectedProofDigests = submission.proofDigests,
            expectedActivatedAt = activatedAt,
            expectedExpiresAt = fields.wireInstant("expiresAt"),
            pinnedReceiptKey = receiptKey,
            now = clock.instant(),
            lineage = pending.lineage,
        )
        (pidSigningHistory ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)).requireReceiptSigner(pending.runId, receiptKey, activatedAt)
        val pair = PidPairBinding(pending.issuanceId, receiptDigest, pending.orderedPairDigest, pending.mdoc.instanceId,
            pending.mdoc.keyAlias, LivePidPairActivation.sha256Hex(pending.mdoc.encodedCredential), pending.sdJwt, pending.sdJwtAlias)
        val admitted = vault.admitActivatedPair(pair, pending.mdoc, pending.issuer, activatedAt,
            supersedePid = pending.lineage.kind == PidActivationLineage.Kind.ORDINARY_REISSUANCE)
        retirePredecessorFamily(pending)
        vault.savePendingPidPair(null)
        autoBootstrapProofOfAgeAfterPidActivation(pending.runId, pending.issuanceId)
        return admitted
    }

    private suspend fun autoBootstrapProofOfAgeAfterPidActivation(runId: String, issuanceId: String) {
        val authorization = credentialAuthorization as? LiveWalletCredentialAuthorization ?: return
        val grant = authorization.replenishmentGrant(runId, issuanceId) ?: return
        if (poaTrustedTime() == null) {
            runCatching { refreshTrustedTime() }
        }
        armInitialPoaBootstrap(authorization, grant, clock, armOfflineSlot = false, trustedTime = poaTrustedTime)
        val hasLane = proofOfAge != null || poaCover != null
        val trust = poaIssuerTrust
        if (!hasLane || trust == null) return
        try {
            issueProofOfAgeLocked()
        } catch (_: Exception) {
            // If offline before first attempt, arm never-sent initial bootstrap for the next UTC 5-minute boundary.
            armInitialPoaBootstrap(authorization, grant, clock, armOfflineSlot = true, trustedTime = poaTrustedTime)
        }
    }

    /** Refreshes `synthetic-trusted-time-v1` anchor chain + challenge-bound proof over TLS. */
    internal suspend fun refreshTrustedTime(): Instant? {
        val client = trustedTimeClient ?: return poaTrustedTime()
        val origin = trustedTimeOrigin ?: return client.now()
        val anchorLinks = fetchSignedChain(
            origin = origin,
            prefix = "trusted-time",
            targetRunId = client.runId,
            artifactId = "TRUSTED_TIME_SIGNED_ANCHOR",
            acceptedHead = client.acceptedHead(),
        )
        client.captureChain(anchorLinks)
        val requestBody = client.begin()
        val normalizedOrigin = origin.toASCIIString().trimEnd('/')
        val refreshEndpoint = URI("$normalizedOrigin/trusted-time/${client.runId.opaqueId()}/refresh")
        val proofResp = exchangeAt(
            origin = refreshEndpoint,
            method = "POST",
            payload = requestBody,
            requestType = WalletTrustedTime.REFRESH_REQUEST_MEDIA_TYPE,
            headers = mapOf("Cache-Control" to "no-store"),
            type = WalletTrustedTime.REFRESH_PROOF_MEDIA_TYPE,
            limit = 16_384,
        )
        client.accept(proofResp.body.toString(Charsets.US_ASCII))
        return client.now()
    }

    /**
     * Refreshes the canonical `PROJECTION_RP_REGISTRY` monotonic chain (and updated access-certificate
     * CRL when rotated) from the trust origin, verifying every link against the pinned genesis/checkpoint
     * and persisting the latest verified projection into [trustStore].
     */
    internal suspend fun refreshRpRegistryProjection(
        trustStore: bg.openwallet.wallet.trust.WalletTrustStore,
        expectedRunId: String? = runId.takeIf(String::isNotBlank),
        expectedGenesisDigest: String? = null,
    ): String? {
        val origin = trustedTimeOrigin ?: return null
        val acceptedNow = poaTrustedTime() ?: runCatching { refreshTrustedTime() }.getOrNull() ?: return null
        val policy = trustStore.proximityReaderAccessPolicy(expectedRunId, expectedGenesisDigest)
        if (policy.trustedProjectionSigners.isEmpty()) return null
        val resolvedRunId = resolveRpProjectionRunId(expectedRunId, policy) ?: return null
        val prior = trustStore.currentRpProjectionCheckpoint(resolvedRunId, policy.expectedProfileId)
        val chain = fetchSignedChain(
            origin = origin,
            prefix = "rp-registry",
            targetRunId = resolvedRunId,
            artifactId = "PROJECTION_RP_REGISTRY",
            acceptedHead = prior?.let { it.sequence to it.compactDigest },
        )
        val verified = MdocDeviceRequestVerifier.verifyRpProjectionChain(
            chain = chain,
            policy = policy,
            now = acceptedNow,
            commitCheckpoint = false,
        )
        var crlDer: ByteArray? = policy.accessCertificateCrlDer.takeIf(ByteArray::isNotEmpty)
        val expectedCrlSha = verified.expectedCrlSha256
        val currentCrlSha = crlDer?.let { bytes ->
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        }
        if (expectedCrlSha != null && currentCrlSha != expectedCrlSha) {
            val dp = verified.crlDistributionPoint ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
            val crlUri = parseUri(dp) ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
            requireRefusal(
                crlUri.scheme.equals(origin.scheme, ignoreCase = true) &&
                    crlUri.host.equals(origin.host, ignoreCase = true) &&
                    crlUri.withoutDefaultHttpsPort().port == origin.withoutDefaultHttpsPort().port &&
                    crlUri.rawQuery == null && crlUri.rawFragment == null,
            )
            val crlResp = exchangeAt(
                origin = crlUri,
                method = "GET",
                payload = null,
                type = null,
                headers = mapOf("Accept" to "application/pkix-crl"),
                limit = 262_144,
            )
            val fetchedSha = MessageDigest.getInstance("SHA-256").digest(crlResp.body).joinToString("") { "%02x".format(it) }
            requireRefusal(crlResp.body.isNotEmpty() && fetchedSha == expectedCrlSha)
            crlDer = crlResp.body
        }
        val imported = trustStore.importVerifiedRpRegistryProjectionChain(
            chain = chain,
            crlDer = crlDer,
            expectedRunId = resolvedRunId,
            expectedGenesisDigest = expectedGenesisDigest,
            now = acceptedNow,
        )
        return imported.headJws
    }

    private fun resolveRpProjectionRunId(explicitRunId: String?, policy: ProximityReaderAccessPolicy): String? {
        explicitRunId?.takeIf(String::isNotBlank)?.let { return it }
        trustedTimeClient?.runId?.takeIf(String::isNotBlank)?.let { return it }
        val parts = policy.rpRegistryProjectionJws.trim().split('.')
        if (parts.size == 3) {
            runCatching {
                val obj = WalletWireJson.decodeResponseObject(Base64.getUrlDecoder().decode(parts[1]))
                (obj["run_id"] as? String)?.takeIf(String::isNotBlank)
            }.getOrNull()?.let { return it }
        }
        return null
    }

    private suspend fun fetchSignedChain(
        origin: URI,
        prefix: String,
        targetRunId: String,
        artifactId: String,
        acceptedHead: Pair<Long, String>?,
    ): List<String> {
        val safeRunId = targetRunId.opaqueId()
        val normalizedOrigin = origin.toASCIIString().trimEnd('/')
        val currentResp = exchangeAt(
            origin = URI("$normalizedOrigin/$prefix/$safeRunId/current.jws"),
            method = "GET",
            payload = null,
            type = WalletTrustedTime.SIGNED_CHAIN_OBJECT_MEDIA_TYPE,
            limit = 262_144,
        )
        val currentCompact = currentResp.body.toString(Charsets.US_ASCII).trim()
        requireRefusal(currentCompact.isNotEmpty() && '\n' !in currentCompact && '\r' !in currentCompact)
        val currentParts = currentCompact.split('.')
        requireRefusal(currentParts.size == 3)
        val currentPayload = parseResponseObject(Base64.getUrlDecoder().decode(currentParts[1]))
        requireRefusal(
            currentPayload["profile_id"] == WalletTrustedTime.PROFILE &&
                currentPayload["run_id"] == targetRunId,
        )
        val targetSequence = (currentPayload["sequence"] as? Number)?.toLong()
            ?.takeIf { it >= 0L } ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        val targetDigest = MessageDigest.getInstance("SHA-256")
            .digest(currentCompact.toByteArray(Charsets.US_ASCII))
            .joinToString("") { "%02x".format(it) }

        if (acceptedHead != null) {
            val (acceptedSeq, acceptedDigest) = acceptedHead
            requireRefusal(targetSequence >= acceptedSeq)
            if (targetSequence == acceptedSeq) {
                requireRefusal(targetDigest == acceptedDigest)
                return listOf(currentCompact)
            }
        }

        val expectedPageFields = setOf(
            "schema_version", "artifact_id", "profile_id", "run_id",
            "first_sequence", "last_sequence", "target_head_sequence",
            "target_head_digest", "has_more", "objects",
        )
        var expectedFirst = acceptedHead?.let { it.first + 1L } ?: 0L
        var firstPage = true
        val assembled = ArrayList<String>()
        for (pageIndex in 0 until 32) {
            val pagePath = if (firstPage && acceptedHead != null) {
                "/$prefix/$safeRunId/successors-after/${acceptedHead.first}/through/$targetSequence.json"
            } else {
                "/$prefix/$safeRunId/chain-page/$expectedFirst/through/$targetSequence.json"
            }
            firstPage = false
            val pageResp = exchangeAt(
                origin = URI("$normalizedOrigin$pagePath"),
                method = "GET",
                payload = null,
                type = WalletTrustedTime.SIGNED_CHAIN_MEDIA_TYPE,
                limit = 33_554_432,
            )
            val page = parseResponseObject(pageResp.body)
            val objects = (page["objects"] as? List<*>)?.map { item ->
                (item as? String)?.trim()?.takeIf { it.isNotEmpty() && it.length <= 262_144 }
                    ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            } ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            val schemaVersion = (page["schema_version"] as? Number)?.toLong()
            val firstSeq = (page["first_sequence"] as? Number)?.toLong()
            val lastSeq = (page["last_sequence"] as? Number)?.toLong()
                ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            val pageTargetSeq = (page["target_head_sequence"] as? Number)?.toLong()
            val hasMore = page["has_more"] as? Boolean ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            requireRefusal(
                page.keys == expectedPageFields &&
                    schemaVersion == 1L &&
                    page["artifact_id"] == artifactId &&
                    page["profile_id"] == WalletTrustedTime.PROFILE &&
                    page["run_id"] == targetRunId &&
                    firstSeq == expectedFirst &&
                    pageTargetSeq == targetSequence &&
                    page["target_head_digest"] == targetDigest &&
                    objects.size in 1..120 &&
                    lastSeq == expectedFirst + objects.size - 1L &&
                    lastSeq <= targetSequence &&
                    hasMore == (lastSeq < targetSequence) &&
                    assembled.size + objects.size <= 3_000,
            )
            assembled.addAll(objects)
            if (!hasMore) {
                val finalDigest = MessageDigest.getInstance("SHA-256")
                    .digest(assembled.last().toByteArray(Charsets.US_ASCII))
                    .joinToString("") { "%02x".format(it) }
                requireRefusal(lastSeq == targetSequence && assembled.last() == currentCompact && finalDigest == targetDigest)
                return assembled
            }
            expectedFirst = lastSeq + 1L
        }
        throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    }

    /** Reconciles startup retirement-recovery block from any unresolved journaled retirement attempt. */
    internal suspend fun reconcilePoaRetirementBlockOnStartup() {
        val authorization = credentialAuthorization as? LiveWalletCredentialAuthorization ?: return
        val vault = credentialVault ?: return
        val pair = vault.predecessorPairReference() ?: return
        val grant = authorization.replenishmentGrant(runId, pair) ?: return
        enforcePoaRetirementBlockIfPending(authorization, grant, vault)
    }

    /** Returns the next scheduled PoA epoch or leg-recovery slot (UTC epoch seconds), or `null`. */
    internal fun nextScheduledPoaEpochSecond(): Long? {
        val authorization = credentialAuthorization as? LiveWalletCredentialAuthorization ?: return null
        val vault = credentialVault ?: return null
        val pair = vault.predecessorPairReference() ?: return null
        val grant = authorization.replenishmentGrant(runId, pair) ?: return null
        val now = poaTrustedTime() ?: return null
        val effectiveTeardown = settingsPlannedTeardown ?: poaIssuerTrust?.plannedTeardown ?: pidSigningHistory?.plannedTeardown
        return nextPoaScheduledEpochSecond(authorization, grant, now, effectiveTeardown)
    }

    /**
     * Drives a due bootstrap, fixed daily, or durable recovery PoA slot automatically from the
     * persisted schedule (independent of pool consumption or UI activity). Returns `true` when
     * a scheduled slot was due and attempted.
     */
    internal suspend fun runScheduledPoaSlotIfDue(): Boolean {
        reconcilePoaRetirementBlockOnStartup()
        if (poaTrustedTime() == null) {
            runCatching { refreshTrustedTime() }
        }
        val now = poaTrustedTime() ?: return false
        val dueAt = nextScheduledPoaEpochSecond() ?: return false
        if (now.epochSecond < dueAt) return false
        runCatching { issueProofOfAge() }
        return true
    }

    /**
     * Starts the background PoA replenishment scheduler that wakes at persisted fixed UTC slots
     * (daily offset, armed never-sent initial 5-minute boundary, or 1/5-minute recovery slots)
     * without requiring UI interaction or credential consumption.
     */
    internal fun startPoaReplenishmentScheduler(scope: CoroutineScope, pollIntervalMillis: Long = 15_000L): Job {
        synchronized(schedulerLock) {
            poaSchedulerJob?.takeIf { it.isActive }?.let { return it }
            val job = scope.launch(Dispatchers.IO) {
                reconcilePoaRetirementBlockOnStartup()
                while (isActive) {
                    val now = poaTrustedTime() ?: runCatching { refreshTrustedTime() }.getOrNull() ?: poaTrustedTime()
                    val nextSlot = if (now != null) nextScheduledPoaEpochSecond() else null
                    val sleepMs = when {
                        now != null && nextSlot != null && now.epochSecond >= nextSlot -> {
                            runScheduledPoaSlotIfDue()
                            pollIntervalMillis
                        }
                        now != null && nextSlot != null -> {
                            ((nextSlot - now.epochSecond) * 1_000L).coerceIn(1_000L, pollIntervalMillis)
                        }
                        else -> pollIntervalMillis
                    }
                    delay(sleepMs)
                }
            }
            poaSchedulerJob = job
            return job
        }
    }

    private fun retirePredecessorFamily(pending: PendingLivePidPair) {
        if (pending.lineage.kind == PidActivationLineage.Kind.ORDINARY_REISSUANCE) {
            requireRefusal(pending.lineage.predecessor != pending.issuanceId)
            (credentialAuthorization as? LiveWalletCredentialAuthorization)
                ?.retirePoaFamily(pending.runId, pending.lineage.predecessor)
        }
    }

    private suspend fun discardPendingPidPair(pending: PendingLivePidPair, vault: LiveIssuedCredentialVault, keys: LiveCredentialKeys) {
        withContext(NonCancellable) {
            if (!pending.discarding) vault.savePendingPidPair(pending.copy(submission = null, discarding = true))
            keys.destroy(pending.mdoc.keyAlias)
            keys.destroy(pending.sdJwtAlias)
            vault.savePendingPidPair(null)
        }
    }

    private suspend fun issueExtended(kind: CredentialKind): WalletCredential {
        val authorizer = credentialAuthorization ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        val keys = credentialKeys ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
        val vault = credentialVault ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
        val configurationId = if (kind == CredentialKind.MDL) LiveCredentialWire.MDL_CONFIGURATION else LiveCredentialWire.EHIC_CONFIGURATION
        authorizer.requireAuthorized(configurationId)
        val roots = vault.eaaIssuerRoots()
        if (roots.isEmpty()) throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
        val issuer = authorizer.extendedIssuer()
        requireRefusal(issuer.scheme == "https" && issuer.rawUserInfo == null && issuer.rawQuery == null && issuer.rawFragment == null && issuer.host != null)
        requireRefusal(transport.admits(issuer.withoutDefaultHttpsPort(), issuer.host.lowercase(java.util.Locale.ROOT)))
        val metadata = parseResponseObject(
            exchangeAt(sameOrigin(issuer, "/openid4vci/${runId.opaqueId()}/extended-credential-configurations"), "GET", null).body,
        )
        val issuerId = metadata.string("credential_issuer")
        val advertisedIssuer = parseUri(issuerId) ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        requireRefusal(advertisedIssuer.hasSameIssuer(issuer) && issuerId == issuer.toASCIIString())
        requireRefusal((metadata["credential_configurations_supported"] as? Map<*, *>)?.containsKey(configurationId) == true)
        val endpoint = admittedSameOrigin(issuer, metadata.string(if (kind == CredentialKind.MDL) "mdl_credential_endpoint" else "ehic_credential_endpoint"), allowQuery = true)
        // The extended profile may advertise a different nonce endpoint from the issuer's default profile.
        val nonceMetadata = if ("nonce_endpoint" in metadata) metadata else parseResponseObject(
            exchangeAt(issuer.wellKnownDiscoveryUri("openid-credential-issuer"), "GET", null).body,
        )
        val nonceIssuerId = nonceMetadata.string("credential_issuer")
        val nonceIssuer = parseUri(nonceIssuerId) ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        requireRefusal(nonceIssuer.hasSameIssuer(advertisedIssuer) && nonceIssuerId == issuerId)
        val nonceEndpoint = admittedSameOrigin(issuer, nonceMetadata.string("nonce_endpoint"), allowQuery = true)
        val nonce = credentialNonce(nonceEndpoint)
        val alias = AndroidKeystoreCredentialKeys.ALIAS_PREFIX + kind.name.lowercase(java.util.Locale.ROOT) + ".attested." + reference()
        var stored = false
        try {
            val holder = withContext(Dispatchers.IO) { keys.generateHolder(alias, nonce) }
            val publicKey = holder.publicKey
            val attestation = authorizer.keyAttestation(listOf(holder), nonce)
            val now = clock.instant()
            val proof = runInterruptible(Dispatchers.IO) {
                LiveCredentialProofs.proof(keys, alias, attestation, issuerId, nonce, now)
            }
            val response = exchangeAt(
                endpoint, "POST",
                json(mapOf("credential_configuration_id" to configurationId, "proofs" to mapOf("jwt" to listOf(proof)))),
                headers = authorizer.headers(configurationId, endpoint).wire(endpoint) +
                    clientAttestationHeaders(authorizer, configurationId, issuerId),
                limit = MAX_BATCH_RESPONSE_BYTES,
                credentialIssuance = true,
            )
            val body = parseResponseObject(response.body)
            val credential = if (kind == CredentialKind.MDL) {
                LiveCredentialWire.mdl(body, issuerId, alias, publicKey, roots, now)
            } else {
                LiveCredentialWire.ehic(body, issuerId, alias, publicKey, roots, now)
            }
            val replacedAliases = vault.storeExtended(credential)
            stored = true
            replacedAliases.forEach { oldAlias ->
                if (oldAlias != alias) runCatching { keys.destroy(oldAlias) }
            }
            return WalletCredential(
                kind = kind, issuer = issuerId, validFrom = credential.validFrom.epochSecond,
                validUntil = credential.validUntil.epochSecond, claims = emptyMap(), id = "${kind.name}-$alias",
            )
        } finally {
            if (!stored) runCatching { keys.destroy(alias) }
        }
    }

    private suspend fun credentialNonce(endpoint: URI): String {
        requireRefusal(endpoint.rawPath.isNotEmpty())
        return parseResponseObject(exchangeAt(endpoint, "POST", null).body).credentialNonce()
    }

    private fun Map<String, Any?>.credentialNonce() = wireAscii("c_nonce", 1..LiveCredentialWire.MAX_NONCE_BYTES)

    private suspend fun clientAttestationHeaders(authorizer: LiveCredentialAuthorization, scope: String, audience: String) = mapOf(
        "OAuth-Client-Attestation" to authorizer.clientAttestation(scope),
        "OAuth-Client-Attestation-PoP" to authorizer.clientAttestationPop(scope, audience),
    )

    /**
     * Starts the OpenID4VCI authorization for [kind] at the PID provider, which is the authorization
     * server for PID and for the extended (mDL/EHIC) scopes redeemed at the attestation provider, and returns the authorization URL the user opens in the browser.
     */
    internal suspend fun beginCredentialAuthorization(kind: CredentialKind): URI {
        val authorizer = credentialAuthorization as? LiveWalletCredentialAuthorization
            ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
        val scope = when (kind) {
            CredentialKind.PID -> LiveCredentialWire.PID_MDOC_CONFIGURATION
            CredentialKind.MDL -> LiveCredentialWire.MDL_CONFIGURATION
            CredentialKind.EHIC -> LiveCredentialWire.EHIC_CONFIGURATION
            else -> unavailable()
        }
        return authorizer.begin(endpoints[LiveService.PID] ?: throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION), setOf(scope), runId)
    }

    /** Completes the authorization redirect; returns the granted credential configuration scopes. */
    internal suspend fun completeCredentialAuthorization(callback: URI): Set<String> =
        (credentialAuthorization as? LiveWalletCredentialAuthorization ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE))
            .complete(callback)

    /**
     * Session handoff: the Wallet Provider session token delivered by an authenticated flow for the
     * stored unit's current session handle. A mismatched or expired handle is refused.
     */
    internal suspend fun acceptProviderSessionHandoff(sessionHandle: String, sessionToken: String) = activationLock.withLock {
        providerSession.requireOpen()
        val unit = activationState().unit ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        requireRefusal(unit.sessionHandle == sessionHandle)
        val expiry = unit.sessionExpiresAt ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        if (!clock.instant().isBefore(expiry)) throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        requireRefusal(sessionToken.length in 1..16_384 && sessionToken.matches(Regex("[A-Za-z0-9._~+/-]+=*")))
        providerSession.retain(sessionHandle, sessionToken)
    }

    /**
     * Signed ETSI LoTE trust list served to this wallet unit over the session-authenticated,
     * pinned-TLS Wallet Provider channel. The caller re-verifies it against the build-pinned
     * operator anchors before use (see `WalletTrustStore.import`).
     */
    internal suspend fun fetchSignedTrustList(): String {
        val body = authenticatedWalletProviderRequest(TRUST_LIST_PATH, emptyMap(), maxResponseBytes = 1_048_576)
        val jws = (body["trust_list"] as? String) ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        val parts = jws.split('.')
        requireRefusal(jws.length <= MAX_TRUST_LIST_CHARS && parts.size == 3 &&
            parts.all { it.isNotEmpty() && it.matches(Regex("[A-Za-z0-9_-]+")) })
        return jws
    }

    /**
     * Fetches the signed trust list and hands it to [import] (which verifies and persists it).
     * With [silent] (startup) it only proceeds when a current provider session already exists, so
     * a background refresh never triggers a physical-key prompt; it returns null otherwise.
     */
    internal suspend fun <T> refreshTrustList(silent: Boolean = false, import: (String) -> T): T? {
        if (silent) {
            val unit = activationStore.load().unit ?: return null
            if (!hasCurrentProviderSession(unit)) return null
        }
        return import(fetchSignedTrustList())
    }

    private val authorizationChannel = object : LiveCredentialAuthorizationChannel {
        override suspend fun getJson(destination: URI): Map<String, Any?> =
            parseResponseObject(exchangeAt(destination, "GET", null).body)

        override suspend fun postForm(destination: URI, form: Map<String, String>, headers: Map<String, String>): LiveAuthorizationResponse {
            val response = exchangeAt(
                destination, "POST", LiveWalletCredentialAuthorization.form(form).toByteArray(Charsets.US_ASCII),
                requestType = "application/x-www-form-urlencoded", headers = headers, expected = setOf(200, 201),
            )
            return LiveAuthorizationResponse(parseResponseObject(response.body), response.issuanceTransactionId)
        }

        override suspend fun walletInstanceAttestation(): Pair<LiveUnitPopKey, Map<String, Any?>> = activationLock.withLock {
            providerSession.requireOpen()
            val unit = activationState().unit ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
            val publicKey = withContext(Dispatchers.IO) {
                try {
                    val spki = requirePhysicalWalletKeys().unitPublicKey(unit.unitHandle, unit.keyId)
                    KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki)) as ECPublicKey
                } catch (_: Exception) {
                    throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
                }
            }
            val session = ensureProviderSession(unit)
            val reply = sendWalletProviderRequest(
                session, LiveWalletCredentialAuthorization.WALLET_INSTANCE_ATTESTATION_PATH,
            ) { mapOf("jwk" to LiveCredentialProofs.jwk(publicKey)) }
            LiveUnitPopKey(unit.unitHandle, unit.keyId, publicKey) to reply
        }

        override suspend fun signUnitPop(key: LiveUnitPopKey, payload: ByteArray): ByteArray = activationLock.withLock {
            providerSession.requireOpen()
            val unit = activationState().unit ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
            if (unit.unitHandle != key.unitHandle || unit.keyId != key.keyId) throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
            signPhysicalWalletProof(unit.unitHandle, WalletKeyPurpose.UNIT_POP, unit.keyId, payload)
        }

        override suspend fun holderKeyAttestation(request: suspend (String) -> Map<String, Any>): Map<String, Any?> =
            activationLock.withLock {
                providerSession.requireOpen()
                val unit = activationState().unit ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
                val session = ensureProviderSession(unit)
                sendWalletProviderRequest(session, LiveWalletCredentialAuthorization.KEY_ATTESTATION_PATH) { bearer ->
                    val tokenBytes = ByteArray(bearer.size) { bearer[it].code.toByte() }
                    val hash = try {
                        Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(tokenBytes))
                    } finally {
                        tokenBytes.fill(0)
                    }
                    request(hash)
                }
            }

        override suspend fun membershipAccount(): String = activationLock.withLock {
            activationState().unit?.accountHandle ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        }

        override fun admits(destination: URI): Boolean {
            val host = destination.host?.lowercase(java.util.Locale.ROOT) ?: return false
            return runCatching { transport.admits(destination, host) }.getOrDefault(false)
        }
    }

    init {
        (credentialAuthorization as? LiveWalletCredentialAuthorization)?.bind(authorizationChannel)
    }

    private fun pidRoute(path: String): URI {
        val base = endpoints[LiveService.PID] ?: throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
        return URI(base.scheme, null, base.host, base.port, base.rawPath.orEmpty().trimEnd('/') + path, null, null).withoutDefaultHttpsPort()
    }

    private fun sameOrigin(issuer: URI, path: String): URI =
        URI(issuer.scheme, null, issuer.host, issuer.port, issuer.rawPath.orEmpty().trimEnd('/') + path, null, null).withoutDefaultHttpsPort()

    private fun admittedSameOrigin(issuer: URI, value: String, allowQuery: Boolean = false): URI {
        val uri = try {
            URI(value)
        } catch (_: java.net.URISyntaxException) {
            throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        }
        requireRefusal(uri.hasSameOrigin(issuer))
        requireRefusal(uri.rawUserInfo == null && (allowQuery || uri.rawQuery == null) && uri.rawFragment == null)
        val rawSegments = uri.rawPath.orEmpty().split('/')
        requireRefusal(rawSegments.none { seg ->
            val decodedDots = seg.replace("%2e", ".", ignoreCase = true)
            seg == "." || seg == ".." || decodedDots == "." || decodedDots == ".."
        })
        return uri.withoutDefaultHttpsPort()
    }

    private fun appendPathSegment(base: URI, segment: String): URI {
        val cleanPath = base.rawPath.orEmpty().trimEnd('/') + "/" + segment
        val portSuffix = if (base.port == -1) "" else ":${base.port}"
        val querySuffix = base.rawQuery?.let { "?$it" }.orEmpty()
        return URI("${base.scheme}://${base.host}$portSuffix$cleanPath$querySuffix").withoutDefaultHttpsPort()
    }
    override suspend fun issueProofOfAge(): ProofOfAgeResult = pidIssuanceLock.withLock {
        issueProofOfAgeLocked()
    }

    private suspend fun issueProofOfAgeLocked(): ProofOfAgeResult {
        val authorization = credentialAuthorization as? LiveWalletCredentialAuthorization
            ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        val keys = credentialKeys ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
        val vault = credentialVault ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
        val pair = vault.predecessorPairReference() ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        val persisted = authorization.replenishmentGrant(runId, pair) ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        val pid = endpoints[LiveService.PID] ?: throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
        val lane = proofOfAge ?: poaCover?.let { configuredPoaLane(it, authorization) }
            ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
        val trust = poaIssuerTrust ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
        trust.requireSeparateRoots(vault.pidIssuerRoots())
        return issueLiveProofOfAge(
            lane = lane,
            authorization = authorization,
            keys = keys,
            vault = vault,
            persisted = persisted,
            pidIssuer = pid,
            statusOrigin = pidStatusOrigin,
            clock = clock,
            trust = trust,
            plannedTeardown = settingsPlannedTeardown ?: trust.plannedTeardown,
            refreshCrl = { targetRun -> refreshPoaDocumentSignerCrl(trust, targetRun) },
            trustedTime = poaTrustedTime,
        )
    }

    internal suspend fun refreshPoaDocumentSignerCrl(trust: PoaIssuerTrust, targetRun: String) {
        val endpoint = trust.crlEndpoint(targetRun) ?: return
        val response = exchangeAt(endpoint, "GET", null, limit = 1_048_576)
        trust.updateDocumentSignerCrl(response.body, targetRun, clock.instant())
    }

    private fun configuredPoaLane(client: LivePoaCoverClient, authorization: LiveWalletCredentialAuthorization) =
        object : LiveProofOfAgeTransport {
            override val issuer = client.issuer

            override suspend fun exchange(destination: URI, headers: Map<String, String>, paddedBody: ByteArray, responseSize: Int) =
                client.exchange(destination, headers, paddedBody, responseSize)

            override suspend fun prepareAttestBody(
                runId: String,
                nonce: String,
                processId: String,
                holders: List<LiveHolderKey>,
            ): ByteArray {
                requireRefusal(holders.size == 30 && holders.all { it.certificateChain.isNotEmpty() })
                val b64 = Base64.getEncoder()
                return json(
                    mapOf(
                        "c_nonce" to nonce,
                        "credential_format" to "PROOF_OF_AGE",
                        "issuance_process_id" to processId,
                        "ordered_target_public_keys" to holders.map { LiveCredentialProofs.jwk(it.publicKey as ECPublicKey) },
                        "profile_id" to LivePidPairActivation.PROFILE_ID,
                        "target_issuer" to issuer.toASCIIString(),
                        "device_evidence" to "",
                        "device_evidence_signature" to "",
                        "hardware_attestation" to mapOf(
                            "type" to "android_key_attestation",
                            "certificate_chains" to holders.map { it.certificateChain.map(b64::encodeToString) },
                        ),
                    ),
                )
            }

            override suspend fun sendAttest(
                runId: String,
                processId: String,
                paddedBody: ByteArray,
            ): Pair<LiveClientAttestation, String> = activationLock.withLock {
                val unit = activationState().unit ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
                val session = ensureProviderSession(unit)
                val bearer = providerSession.copyBearer(session.sessionHandle)
                    ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
                val token = ByteArray(bearer.size) { bearer[it].code.toByte() }
                bearer.fill(0.toChar())
                val ath = try {
                    LiveWalletCredentialAuthorization.b64url(LiveWalletCredentialAuthorization.sha256(token))
                } finally {
                    token.fill(0)
                }
                val publicKey = KeyFactory.getInstance("EC").generatePublic(
                    X509EncodedKeySpec(requirePhysicalWalletKeys().unitPublicKey(unit.unitHandle, unit.keyId)),
                ) as ECPublicKey
                val base = endpoints.getValue(LiveService.WALLET_PROVIDER)
                val endpoint = sameOrigin(base, "/proof-of-age/v1/$runId/wallet-attestations")
                val innerBody = bg.openwallet.androidwallet.BgowPadV1.decode(paddedBody, 65_536)
                val binding = try {
                    LivePidPairActivation.sha256Hex(innerBody)
                } finally {
                    innerBody.fill(0)
                }
                val now = clock.instant().epochSecond
                val proof = authorization.sign(
                    mapOf("alg" to "ES256", "typ" to "bgow-wallet-unit-authorization+jwt"),
                    mapOf(
                        "ath" to ath,
                        "body_sha256" to binding,
                        "htm" to "POST",
                        "htu" to endpoint.toASCIIString(),
                        "iat" to now,
                        "exp" to now + 60,
                        "jti" to reference(),
                    ),
                ) {
                    signPhysicalWalletProof(unit.unitHandle, WalletKeyPurpose.UNIT_POP, unit.keyId, it)
                }
                val result = send(
                    endpoint,
                    paddedBody,
                    65_536,
                    "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json",
                    "application/vnd.bg-open-wallet.wallet-attestation-response.v1+json",
                    linkedMapOf("Wallet-Unit-Authorization" to proof),
                )
                requireRefusal(
                    result.keys == setOf("issuance_process_id", "wia_compact_jwt", "ka_compact_jwt") &&
                        result["issuance_process_id"] == processId,
                )
                authorization.admitClientAttestation(LiveUnitPopKey(unit.unitHandle, unit.keyId, publicKey), result["wia_compact_jwt"]) to
                    result.wireAscii("ka_compact_jwt", 1..32_768)
            }

            override suspend fun attest(runId: String, nonce: String, holders: List<LiveHolderKey>): Pair<LiveClientAttestation, String> {
                val process = reference()
                val body = prepareAttestBody(runId, nonce, process, holders)
                return sendAttest(runId, process, padded(body, 65_536))
            }
        }

    override suspend fun removeCredential(kind: CredentialKind, id: String?) = pidIssuanceLock.withLock {
        val keys = credentialKeys ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
        val vault = credentialVault ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
        if (kind == CredentialKind.PID || kind == CredentialKind.AGE) {
            val authorization = credentialAuthorization as? LiveWalletCredentialAuthorization
            val pair = vault.predecessorPairReference()
            if (pair != null) authorization?.retirePoaFamily(runId, pair)
            if (kind == CredentialKind.PID) {
                val pending = vault.pendingPidPair()?.issuanceId
                if (pending != null) authorization?.retirePoaFamily(runId, pending)
                vault.remove(CredentialKind.AGE, null, keys::destroy)
            }
        }
        if (kind == CredentialKind.MEMBERSHIP) {
            val membership = membershipAuthorization as? LiveFullMembershipAuthorization
                ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
            val journal = deferredMembership
            if (journal == null) membership.remove(id, emptyList()) else journal.lock.withLock {
                val pending = journal.entries().filter { id == null || it.reference == id }
                membership.remove(id, pending.mapNotNull(DeferredMembership::holderKey))
                pending.forEach(journal::remove)
            }
        } else {
            vault.remove(kind, id, keys::destroy)
        }
    }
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

    override suspend fun startPeerHolder(): WalletOwnedMdocEngagement = presentationLock.withLock {
        val engagement = WalletOwnedMdocEngagement.start()
        activePeerEngagement = engagement
        engagement
    }
    override suspend fun authorizePeerHolder(qrUri: String, trust: PeerTrust, consent: Boolean): Boolean =
        presentationLock.withLock {
            val current = activePeerEngagement
            if (current == null || current.qrUri != qrUri) unavailable()
            activePeerEngagement = null
            if (!consent) return@withLock false
            unavailable()
        }
    override suspend fun verifyPeer(envelope: ByteArray): Boolean {
        envelope.fill(0)
        unavailable()
    }
    override suspend fun startAgePredicate(): PredicateRequest = unavailable()
    override suspend fun finishAgePredicate(requestId: String, consent: Boolean): PredicateProofDetails? = unavailable()
    override suspend fun startPayment(type: PaymentType, scenario: PaymentScenario): PaymentReview = unavailable()
    override suspend fun confirmPaymentWithDevice(review: PaymentReview, authKind: PaymentDeviceAuthKind, unsignedConfirmed: Boolean): PaymentAuthorization = unavailable()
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
    override suspend fun clearFullSession() {
        val previous = presentationLock.withLock {
            disclosureRevision++
            activePeerEngagement = null
            activePresentation.also { activePresentation = null }
        }
        if (previous != null) {
            withContext(NonCancellable) {
                runCatching { presentationAuthorization?.deny(previous.requestId) }
            }
        }
    }

    private companion object {
        // The membership issuer accepts access tokens with a lifetime of at most 15 minutes.
        const val MAX_MEMBERSHIP_TOKEN_SECONDS = 900L
        const val DEFAULT_PID_BATCH = 10
        const val MAX_PID_BATCH = 12
        const val MAX_BATCH_RESPONSE_BYTES = 4 * 1024 * 1024
        const val TRUST_LIST_PATH = "/v1/unit/trust-list"
        const val MAX_TRUST_LIST_CHARS = 1_000_000
        const val compactCharacters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_."
    }
}
