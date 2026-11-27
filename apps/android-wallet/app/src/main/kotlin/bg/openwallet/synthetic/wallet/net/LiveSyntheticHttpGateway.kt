package bg.openwallet.synthetic.wallet.net

import bg.openwallet.androidwallet.*
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.R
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
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Verified request/credential sessions are supplied by the wallet's live authorization flow. */
internal interface LiveMembershipAuthorization {
    suspend fun authorize(offer: ByteArray, nonce: String, mode: MembershipMode): LiveMembershipProofs
    suspend fun deferred(transactionId: String): LiveMembershipHeaders
    suspend fun install(credentials: List<String>, catalogue: AdmittedCatalogueSnapshot)
}

internal class LiveMembershipHeaders(val accessToken: String, val dpop: String)
internal class LiveMembershipProofs(val headers: LiveMembershipHeaders, val wia: String, val jwtProofs: List<String>)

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
    clock: Clock = Clock.systemUTC(),
    // Local security capabilities are supplied by the live factory and retained in the APK.
    internal val signingKeys: PhysicalAndroidKeyBridge? = null,
    internal val ageProver: AgePredicateProver? = null,
) : WalletFlowGateway, FullFlowGateway {
    private val endpoints = if (settings.bases.values.all(String::isBlank)) emptyMap()
        else configuration { settings.endpoints(transport) }
    private val pinnedTls by lazy { configuration { transport.socketFactory(settings) } }
    private val catalogue by lazy {
        configuration { settings.releasePin()?.let { CatalogueAdmission(settings.runId, it, clock, checkpoints) } }
    }
    private var activePresentation: String? = null
    private val deferredMembership = mutableSetOf<String>()

    override val full: FullFlowGateway get() = this

    // A live session starts empty. Demo credentials, activity and pending consent never cross the mode boundary.
    override suspend fun snapshot() = WalletSnapshot(
        ActivationProgress(WalletUnitActivationState.INSTALLED), emptyList(), emptyList(), null,
    )

    private suspend fun refreshCatalogue(): CatalogueAdmission {
        val admission = catalogue ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
        val body = exchange(LiveService.CATALOGUE, "/snapshots/current", limit = 2_500_000).body
        try {
            body.inputStream().use(admission::refreshFrom)
        } finally { body.fill(0) }
        return admission
    }

    override suspend fun issuerCatalogue(): List<FullIssuer> {
        val admission = refreshCatalogue()
        val membership = membershipPolicy(admission) ?: return emptyList()
        return listOf(LIVE_MEMBERSHIP_ISSUER).filter { membership["issuer"] == "https://${it.authority}" }
    }

    override suspend fun startMembership(issuer: FullIssuer, mode: MembershipMode): MembershipProgress {
        requireFull(issuer.country == "BG", FullIssue.CROSS_BORDER_ISSUANCE_BLOCKED)
        val admission = refreshCatalogue()
        val policy = membershipPolicy(admission)
        requireFull(issuer == LIVE_MEMBERSHIP_ISSUER && policy?.get("issuer") == MEMBERSHIP_ORIGIN,
            FullIssue.INVALID_ISSUANCE_MODE)
        val wireMode = if (mode == MembershipMode.REISSUE) "USER_REISSUANCE" else mode.name
        requireFull(wireMode in (policy?.get("modes") as? List<*>).orEmpty(), FullIssue.INVALID_ISSUANCE_MODE)
        val offer = exchange(LiveService.MEMBERSHIP, "/credential-offer", "POST", json(mapOf("mode" to wireMode))).body
        val authorizer = membershipAuthorization
        val proofs = try {
            if (authorizer == null) throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
            val nonce = exchange(LiveService.MEMBERSHIP, "/nonce", "POST", byteArrayOf()).body
            authorizer.authorize(offer, responseObject(nonce).string("c_nonce"), mode)
        } finally { offer.fill(0) }
        require(proofs.jwtProofs.size in 1..2)
        val response = exchange(LiveService.MEMBERSHIP, "/credential", "POST",
            json(mapOf("credential_configuration_id" to CATALOGUE_MEMBERSHIP_PROFILE, "proofs" to mapOf("jwt" to proofs.jwtProofs))),
            headers = proofs.headers.wire() + ("OAuth-Client-Attestation" to proofs.wia), expected = setOf(200, 202),
        )
        val body = responseObject(response.body)
        if (response.code == 202) {
            val reference = body.string("transaction_id").opaqueId()
            deferredMembership += reference
            return MembershipProgress(reference, pending = true, count = 0)
        }
        val credentials = body.credentials()
        authorizer.install(credentials, admission.current())
        return MembershipProgress(reference(), pending = false, count = credentials.size)
    }

    override suspend fun finishMembership(reference: String): MembershipProgress {
        requireFull(reference in deferredMembership, FullIssue.REQUEST_EXPIRED)
        val authorizer = membershipAuthorization ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        val snapshot = refreshCatalogue().current()
        val headers = authorizer.deferred(reference)
        val credentials = responseObject(exchange(LiveService.MEMBERSHIP, "/deferred_credential", "POST",
            json(mapOf("transaction_id" to reference)), headers = headers.wire()).body).credentials()
        deferredMembership -= reference
        authorizer.install(credentials, snapshot)
        return MembershipProgress(reference, pending = false, count = credentials.size)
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
    ): WireResponse = withContext(Dispatchers.IO) {
        try {
            val base = endpoints[service] ?: throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
            val origin = URI(base.scheme, null, base.host, base.port, base.path + path, null, null)
            val factory = if (base.scheme == "https") pinnedTls else null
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
                if (type != null && !type.equals(connection.contentType?.substringBefore(';')?.trim(), ignoreCase = true)) {
                    throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                }
                if (connection.contentLengthLong > limit) throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                val body = connection.inputStream.use { it.boundedBody(limit) }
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

    private fun membershipPolicy(admission: CatalogueAdmission) =
        WalletWireJson.admittedMembership(admission.currentDocument("definition"))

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

    private fun LiveMembershipHeaders.wire() = mapOf("Authorization" to "DPoP $accessToken", "DPoP" to dpop)

    private fun responseObject(bytes: ByteArray) = try {
        objectOf(bytes)
    } catch (_: Exception) {
        throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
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

    override suspend fun beginActivation(): ActivationProgress = unavailable()
    override suspend fun confirmRecovery(): ActivationProgress = unavailable()
    override suspend fun finishActivation(failBootstrap: Boolean): ActivationProgress = unavailable()
    override suspend fun rejectActivationReplay(): ActivationProgress = unavailable()
    override suspend fun cancelActivation() = snapshot().activation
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
        const val compactCharacters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_."
    }
}
internal const val MEMBERSHIP_ORIGIN = "https://membership.issuer.bg-open-wallet.test"
internal const val CATALOGUE_MEMBERSHIP_PROFILE = "synthetic-generic-attestation-v1"
internal val LIVE_MEMBERSHIP_ISSUER = FullIssuer(
    "membership", URI(MEMBERSHIP_ORIGIN).host, "BG", "Membership issuer", R.string.catalogue_live_issuer,
    uiId = "membership_a",
)
