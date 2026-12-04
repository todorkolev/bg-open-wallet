package bg.openwallet.wallet.net

import android.app.Application
import android.content.Intent
import android.net.Uri
import bg.openwallet.androidwallet.WalletWireJson
import bg.openwallet.wallet.BuildConfig
import bg.openwallet.wallet.json
import bg.openwallet.wallet.storage.EncryptedWalletStorage
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.util.Base64
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible

/**
 * Transport the live gateway lends to [LiveWalletCredentialAuthorization]: pinned-TLS JSON/form
 * exchanges with admitted origins, and session-authenticated Wallet Provider requests.
 */
internal interface LiveCredentialAuthorizationChannel {
    suspend fun getJson(destination: URI): Map<String, Any?>
    suspend fun postForm(destination: URI, form: Map<String, String>, headers: Map<String, String>): LiveAuthorizationResponse
    suspend fun walletInstanceAttestation(): Pair<LiveUnitPopKey, Map<String, Any?>>
    suspend fun signUnitPop(key: LiveUnitPopKey, payload: ByteArray): ByteArray
    suspend fun holderKeyAttestation(request: suspend (sessionHash: String) -> Map<String, Any>): Map<String, Any?>
    fun admits(destination: URI): Boolean
    suspend fun membershipAccount(): String
}

internal data class LiveAuthorizationResponse(val fields: Map<String, Any?>, val issuanceTransactionId: String? = null)

/** A DPoP-bound OpenID4VCI access token for one credential configuration (scope). */
internal class LiveCredentialToken(
    val accessToken: String,
    val expiresAt: Instant,
    val authorizationServer: String,
    /** The WIA the grant was pushed with; the issuer refuses the token next to any other one. */
    val attestation: LiveClientAttestation? = null,
    val issuanceTransactionId: String? = null,
    val pidKeys: PidOAuthKeys? = null,
)

internal class PidOAuthKeys(val ordinaryAlias: String, val replenishmentAlias: String, val runId: String)

internal data class PidReplenishmentGrant(
    val runId: String,
    val issuanceTransactionId: String,
    val refreshToken: String,
    val keyAlias: String,
)

/** Pending aliases and refresh grants share one encrypted, atomic journal. */
internal class PidOAuthJournal(storageFactory: () -> EncryptedWalletStorage? = { null }) {
    constructor(storage: EncryptedWalletStorage) : this({ storage })

    private val storage by lazy(storageFactory)
    private var memory = emptyMap<String, Map<String, String>>()

    @Synchronized
    fun stage(keys: PidOAuthKeys) = update { rows ->
        check(rows.put(keys.ordinaryAlias, mapOf("replenishment_alias" to keys.replenishmentAlias)) == null)
    }

    @Synchronized
    fun discard(keys: PidOAuthKeys, destroy: (String) -> Unit) = update { rows ->
        if (rows.containsKey(keys.ordinaryAlias)) {
            destroy(keys.ordinaryAlias)
            destroy(keys.replenishmentAlias)
            rows.remove(keys.ordinaryAlias)
        }
    }

    @Synchronized
    fun sweep(destroy: (String) -> Unit) = update { rows ->
        rows.entries.removeIf { (alias, row) ->
            if (alias.startsWith("poa:") || alias.startsWith("outcome:")) {
                false
            } else if (row.containsKey("refresh_token")) {
                row["ordinary_alias"]?.let(destroy)
                false
            } else {
                destroy(alias)
                destroy(row.getValue("replenishment_alias"))
                true
            }
        }
    }

    @Synchronized
    fun promote(keys: PidOAuthKeys, grant: PidReplenishmentGrant, destroy: (String) -> Unit) {
        var superseded: String? = null
        update { rows ->
            check(rows.remove(keys.ordinaryAlias)?.get("replenishment_alias") == grant.keyAlias)
            superseded = rows.entries.singleOrNull { (_, row) ->
                row["run_id"] == grant.runId && row["issuance_id"] == grant.issuanceTransactionId
            }?.key
            superseded?.let(rows::remove)
            rows[grant.keyAlias] = mapOf("run_id" to grant.runId, "issuance_id" to grant.issuanceTransactionId,
                "refresh_token" to grant.refreshToken, "ordinary_alias" to keys.ordinaryAlias)
        }
        superseded?.let(destroy)
    }

    @Synchronized
    fun grant(runId: String, issuanceId: String): PidReplenishmentGrant? =
        load().entries.singleOrNull { (_, row) -> row["run_id"] == runId && row["issuance_id"] == issuanceId }
            ?.let { (alias, row) -> PidReplenishmentGrant(runId, issuanceId, row.getValue("refresh_token"), alias) }

    @Synchronized
    fun poaFlow(issuanceId: String): Map<String, String> = load()["poa:$issuanceId"].orEmpty()

    @Synchronized
    fun savePoaFlow(grant: PidReplenishmentGrant, flow: Map<String, String>, rotatedToken: String?) = update { rows ->
        val family = rows[grant.keyAlias] ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        check(family["run_id"] == grant.runId && family["issuance_id"] == grant.issuanceTransactionId)
        if (rotatedToken != null) {
            check(family["refresh_token"] == grant.refreshToken)
            rows[grant.keyAlias] = family + ("refresh_token" to rotatedToken)
        }
        rows["poa:${grant.issuanceTransactionId}"] = flow
    }

    @Synchronized
    fun rotate(prior: PidReplenishmentGrant, refreshToken: String) = update { rows ->
        val row = checkNotNull(rows[prior.keyAlias])
        check(row["run_id"] == prior.runId && row["issuance_id"] == prior.issuanceTransactionId &&
            row["refresh_token"] == prior.refreshToken)
        rows[prior.keyAlias] = row + ("refresh_token" to refreshToken)
    }

    @Synchronized
    fun retire(
        runId: String,
        issuanceId: String,
        outcome: String?,
        destroy: (String) -> Unit,
        terminalRequestBinding: ByteArray? = null,
        expiresAt: Instant? = null,
        now: Instant = Instant.now(),
    ) {
        update { rows ->
            pruneExpiredReceipts(rows, now)
            val entry = rows.entries.singleOrNull { (_, row) -> row["run_id"] == runId && row["issuance_id"] == issuanceId }
            val epoch = rows.remove("poa:$issuanceId")
            val aliases = buildList {
                entry?.let { add(it.key) }
                addAll(epoch?.get("aliases").orEmpty().split(',').filter(String::isNotEmpty))
            }
            entry?.let { rows.remove(it.key) }
            val deletionKey = "delete:" + LivePidPairActivation.sha256Hex("$runId:$issuanceId".toByteArray(Charsets.UTF_8))
            if (aliases.isNotEmpty()) {
                rows[deletionKey] = mapOf("deletions" to aliases.joinToString(","))
            }
            if (outcome != null) {
                val bindingDigest = LivePidPairActivation.sha256Hex(
                    terminalRequestBinding ?: "$runId:$issuanceId".toByteArray(Charsets.UTF_8),
                )
                val boundedExpiry = (expiresAt ?: now.plusSeconds(86_400)).let { exp ->
                    val maxExp = now.plusSeconds(86_400)
                    if (exp.isAfter(maxExp)) maxExp else exp
                }
                if (now.isBefore(boundedExpiry)) {
                    rows["receipt:$bindingDigest"] = mapOf(
                        "binding_sha256" to bindingDigest,
                        "outcome" to outcome,
                        "expires_at" to boundedExpiry.epochSecond.toString(),
                    )
                }
            }
        }
        finishRetirements(destroy, now)
    }

    @Synchronized
    fun finishRetirements(destroy: (String) -> Unit, now: Instant = Instant.now()) {
        val current = load()
        val hasWork = current.any { (key, row) ->
            (key.startsWith("delete:") || (key.startsWith("outcome:") && "deletions" in row)) ||
                (key.startsWith("receipt:") && isReceiptExpired(row, now))
        }
        if (!hasWork) return
        update { rows ->
            for ((key, row) in rows.toMap()) {
                if (key.startsWith("delete:") || key.startsWith("outcome:")) {
                    row["deletions"]?.split(',')?.filter(String::isNotEmpty)?.forEach(destroy)
                    rows.remove(key)
                }
            }
            pruneExpiredReceipts(rows, now)
        }
    }

    @Synchronized
    fun terminalReceipts(now: Instant = Instant.now()): List<Map<String, String>> {
        val rows = load()
        return rows.entries
            .filter { (key, row) -> key.startsWith("receipt:") && !isReceiptExpired(row, now) }
            .map { it.value }
    }

    private fun isReceiptExpired(row: Map<String, String>, now: Instant): Boolean {
        val exp = row["expires_at"]?.toLongOrNull()?.let(Instant::ofEpochSecond) ?: return true
        return !now.isBefore(exp)
    }

    private fun pruneExpiredReceipts(rows: MutableMap<String, Map<String, String>>, now: Instant) {
        val expired = rows.entries
            .filter { (key, row) -> key.startsWith("receipt:") && isReceiptExpired(row, now) }
            .map { it.key }
        expired.forEach(rows::remove)
    }

    @Synchronized
    fun clear(destroy: (String) -> Unit) = update { rows ->
        for ((alias, row) in rows) {
            if (alias.startsWith("poa:")) {
                row["aliases"]?.split(',')?.filter(String::isNotEmpty)?.forEach(destroy)
                continue
            }
            if (alias.startsWith("outcome:") || alias.startsWith("delete:")) {
                row["deletions"]?.split(',')?.filter(String::isNotEmpty)?.forEach(destroy)
                continue
            }
            if (alias.startsWith("receipt:")) continue
            destroy(alias)
            row["replenishment_alias"]?.let(destroy)
            row["ordinary_alias"]?.let(destroy)
        }
        rows.clear()
    }

    private fun update(change: (MutableMap<String, Map<String, String>>) -> Unit) {
        val rows = load().toMutableMap()
        change(rows)
        val vault = storage
        if (vault == null) memory = rows else vault.write(vault.seal(json(rows), aad))
    }

    private fun load(): Map<String, Map<String, String>> {
        val vault = storage ?: return memory
        val encrypted = vault.read() ?: return emptyMap()
        val plain = vault.open(encrypted, aad)
        return try {
            bg.openwallet.androidwallet.WalletWireJson.decodeResponseObject(plain).mapValues { (_, value) ->
                (value as Map<*, *>).entries.associate { (field, item) -> field as String to item as String }
            }
        } finally {
            plain.fill(0)
        }
    }

    private companion object {
        val aad = "bg.openwallet.wallet.pid-oauth.v1".toByteArray(Charsets.US_ASCII)
    }
}

internal class LiveUnitPopKey(val unitHandle: String, val keyId: String, val publicKey: ECPublicKey)

internal class LiveClientAttestation(
    val jwt: String,
    val clientId: String,
    val expiresAt: Instant,
    val key: LiveUnitPopKey,
)

internal interface LiveCredentialTokenStore {
    fun load(scope: String): LiveCredentialToken?
    fun save(scope: String, token: LiveCredentialToken)
    fun clear()
}

/** Access tokens live only in process memory: they are short-lived and re-obtained after restart. */
internal class InMemoryLiveCredentialTokenStore : LiveCredentialTokenStore {
    private val tokens = LinkedHashMap<String, LiveCredentialToken>()

    @Synchronized override fun load(scope: String) = tokens[scope]

    @Synchronized override fun save(scope: String, token: LiveCredentialToken) {
        tokens[scope] = token
    }

    @Synchronized override fun clear() = tokens.clear()
}

/**
 * Production OpenID4VCI credential authorization:
 *
 * - **OAuth**: PKCE (S256) authorization code flow started with a Pushed Authorization Request
 *   (`attest_jwt_client_auth`, `dpop_jkt`), completed by validating `state`/`iss` on the redirect
 *   and exchanging the code at the token endpoint with a DPoP proof. Tokens are stored per scope
 *   until `expires_in`.
 * - **DPoP**: every credential request carries a fresh `dpop+jwt` (`htm`, `htu`, `iat`, `jti`,
 *   `ath`) signed by a non-exportable hardware key.
 * - **Client attestation**: the Wallet Instance Attestation is obtained from the Wallet Provider
 *   for the enrolled unit key and accompanied by an `OAuth-Client-Attestation-PoP` per request.
 * - **Key attestation**: fetched from the Wallet Provider for the fresh credential keys and nonce.
 *
 * Without a valid token for the requested scope, [headers] fails closed with
 * `AUTHORIZATION_REQUIRED` — the only state in which the user is genuinely not authorized.
 */
internal class LiveWalletCredentialAuthorization(
    private val keys: LiveCredentialKeys,
    private val extendedIssuerUri: URI?,
    private val redirectUri: URI,
    private val tokens: LiveCredentialTokenStore = InMemoryLiveCredentialTokenStore(),
    private val clock: Clock = Clock.systemUTC(),
    private val random: SecureRandom = SecureRandom(),
    private val pidOAuth: PidOAuthJournal = PidOAuthJournal(),
) : LiveCredentialAuthorization {
    @Volatile private var channel: LiveCredentialAuthorizationChannel? = null
    private var recoveredPendingKeys = false
    private val pending = LinkedHashMap<String, PendingAuthorization>()
    private var attestation: LiveClientAttestation? = null

    private class PendingAuthorization(
        val scopes: Set<String>,
        val verifier: String,
        val issuer: String,
        val tokenEndpoint: URI,
        val expiresAt: Instant,
        val attestation: LiveClientAttestation,
        val pidKeys: PidOAuthKeys?,
    )

    /** Called by the gateway that owns the pinned transport and the Wallet Provider session. */
    fun bind(channel: LiveCredentialAuthorizationChannel) {
        this.channel = channel
    }

    override suspend fun extendedIssuer(): URI = extendedIssuerUri ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)

    override fun pidIssuanceTransactionId(): String? =
        tokens.load(LiveCredentialWire.PID_MDOC_CONFIGURATION)
            ?.takeIf { clock.instant().isBefore(it.expiresAt) }?.issuanceTransactionId

    override suspend fun headers(scope: String, destination: URI): LiveMembershipHeaders {
        val token = tokens.load(scope)?.takeIf { clock.instant().isBefore(it.expiresAt) }
            ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        return LiveMembershipHeaders(token.accessToken, dpopProof("POST", destination, token.accessToken, token.pidKeys?.ordinaryAlias ?: DPOP_ALIAS))
    }

    fun deferredMembershipHeaders(accessToken: String, alias: String, destination: URI): LiveMembershipHeaders {
        if (keys.publicKey(alias) == null) throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        return LiveMembershipHeaders(accessToken, dpopProof("POST", destination, accessToken, alias))
    }

    override suspend fun clientAttestation(scope: String): String = attestationFor(scope).jwt

    override suspend fun clientAttestationPop(scope: String, audience: String): String = pop(attestationFor(scope), audience)

    private suspend fun attestationFor(scope: String): LiveClientAttestation =
        tokens.load(scope)?.attestation ?: currentAttestation()

    private suspend fun pop(attestation: LiveClientAttestation, audience: String): String = sign(
        mapOf("alg" to "ES256", "typ" to CLIENT_ATTESTATION_POP_TYP),
        // Exactly these claims: the authorization server refuses any additional member.
        mapOf("iss" to attestation.clientId, "aud" to audience, "jti" to nonce(), "iat" to clock.instant().epochSecond),
    ) { requireChannel().signUnitPop(attestation.key, it) }

    override suspend fun keyAttestation(holders: List<LiveHolderKey>, nonce: String): String {
        require(holders.isNotEmpty() && nonce.isNotBlank())
        val jwks = holders.map { LiveCredentialProofs.jwk(it.publicKey as? ECPublicKey ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)) }
        val body = requireChannel().holderKeyAttestation { sessionHash ->
            val proofs = runInterruptible(Dispatchers.IO) {
                holders.map { holder ->
                    val now = clock.instant().epochSecond
                    sign(
                        mapOf("alg" to "ES256", "typ" to "bgow-wallet-key-proof+jwt"),
                        mapOf("ath" to sessionHash, "iat" to now, "exp" to now + 60, "nonce" to nonce),
                    ) { keys.signDer(holder.alias, it) }
                }
            }
            val base64 = Base64.getEncoder()
            val fields = mutableMapOf<String, Any>("nonce" to nonce, "keys" to jwks, "key_proofs" to proofs)
            if (holders.any { it.certificateChain.isNotEmpty() }) {
                require(holders.all { it.certificateChain.isNotEmpty() })
                fields["hardware_attestation"] = mapOf(
                    "type" to "android_key_attestation",
                    "certificate_chains" to holders.map { holder -> holder.certificateChain.map(base64::encodeToString) },
                )
            }
            fields
        }
        return (body["key_attestation"] as? String)?.takeIf(::isCompactJws) ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    }

    /**
     * Starts an authorization for [scopes] at the OAuth server of [issuer]: PAR with PKCE, client
     * attestation and `dpop_jkt`, returning the `authorization_endpoint` URL to open in the browser.
     */
    suspend fun begin(
        issuer: URI, scopes: Set<String>, runId: String? = null,
        issuerState: String? = null, keyAttestations: List<String> = emptyList(),
    ): URI {
        synchronized(pending) {
            if (!recoveredPendingKeys) {
                pidOAuth.finishRetirements(keys::destroy)
                pidOAuth.sweep(keys::destroy)
                recoveredPendingKeys = true
            }
            pending.entries.removeIf {
                val expired = !clock.instant().isBefore(it.value.expiresAt)
                if (expired) discard(it.value.pidKeys)
                expired
            }
        }
        require(scopes.isNotEmpty() && scopes.all { it.matches(SCOPE) })
        val transport = requireChannel()
        val metadata = authorizationServer(transport, issuer)
        val par = metadata.endpoint(transport, issuer, "pushed_authorization_request_endpoint", allowQuery = true)
        val authorize = metadata.endpoint(transport, issuer, "authorization_endpoint", allowQuery = true)
        val tokenEndpoint = metadata.endpoint(transport, issuer, "token_endpoint", allowQuery = true)
        val verifier = nonce(32)
        val state = nonce(32)
        // A WIA is admitted for one pushed request only.
        val attestation = fetchAttestation()
        val issuerId = metadata.text("issuer")
        val pidKeys = if (scopes == setOf(LiveCredentialWire.PID_MDOC_CONFIGURATION)) {
            val run = runId ?: throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
            LiveCredentialWire.canonicalBase64url(run, 16)
            PidOAuthKeys("$DPOP_ALIAS.pid.$state", "$DPOP_ALIAS.poa.$state", run)
        } else null
        val requestUri = try {
            val ordinaryAlias = pidKeys?.ordinaryAlias ?: DPOP_ALIAS
            if (pidKeys != null) {
                pidOAuth.stage(pidKeys)
                keys.generate(pidKeys.ordinaryAlias)
                keys.generate(pidKeys.replenishmentAlias)
            }
            val fields = linkedMapOf(
                "response_type" to "code",
                "client_id" to attestation.clientId,
                "redirect_uri" to redirectUri.toASCIIString(),
                "scope" to if (pidKeys != null) PID_SCOPE else scopes.sorted().joinToString(" "),
                "state" to state,
                "code_challenge" to b64url(sha256(verifier.toByteArray(Charsets.US_ASCII))),
                "code_challenge_method" to "S256",
                "dpop_jkt" to thumbprint(dpopKey(ordinaryAlias)),
            )
            if (issuerState != null) {
                requireRefusal(scopes == setOf(LiveFullMembershipAuthorization.SCOPE) &&
                    issuerState.length in 1..16_384 && issuerState.all { it in '!'..'~' } &&
                    keyAttestations.size in 1..2 && keyAttestations.all(::isCompactJws))
                fields["issuer_state"] = issuerState
                fields["key_attestations"] = String(json(keyAttestations), Charsets.US_ASCII)
            }
            if (pidKeys != null) {
                fields[POA_JKT] = thumbprint(dpopKey(pidKeys.replenishmentAlias))
                fields[POA_PROOF] = replenishmentProof(pidKeys, issuerId, par, attestation.clientId)
            }
            val response = transport.postForm(par, fields, clientAuthentication(attestation, issuerId)).fields
            val uri = response.text("request_uri")
            if (!uri.startsWith(PAR_URI_PREFIX) || !PAR_URI_NSS.matches(uri.removePrefix(PAR_URI_PREFIX))) {
                throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            }
            val expiresIn = (response["expires_in"] as? Long)?.takeIf { it == 300L }
                ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            synchronized(pending) {
                pending[state] = PendingAuthorization(scopes, verifier, issuerId, tokenEndpoint, clock.instant().plusSeconds(expiresIn + 300), attestation, pidKeys)
            }
            uri
        } catch (failure: Exception) {
            discard(pidKeys)
            throw failure
        }
        val separator = when {
            authorize.rawQuery == null -> "?"
            authorize.rawQuery.isEmpty() -> ""
            else -> "&"
        }
        return URI(authorize.toASCIIString() + separator + form(mapOf("client_id" to attestation.clientId, "request_uri" to requestUri)))
    }

    /**
     * Completes the browser redirect: `state` must match a pending request and `iss` its server; the
     * code is exchanged (PKCE verifier, DPoP proof, client attestation) for a DPoP access token.
     */
    suspend fun complete(callback: URI): Set<String> {
        requireRefusal(isAuthorizationCallback(callback, redirectUri))
        val query = parseQuery(callback.rawQuery ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED))
        val state = query["state"] ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        val request = synchronized(pending) { pending.remove(state) } ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        val pidKeys = request.pidKeys
        try {
            if (!clock.instant().isBefore(request.expiresAt) || query["error"] != null) {
                throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
            }
            requireRefusal(query["iss"] == request.issuer)
            val code = query["code"] ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            LiveCredentialWire.canonicalBase64url(code, 32)
            val attestation = request.attestation
            val fields = linkedMapOf(
                "grant_type" to "authorization_code",
                "code" to code,
                "code_verifier" to request.verifier,
                "redirect_uri" to redirectUri.toASCIIString(),
                "client_id" to attestation.clientId,
            )
            if (pidKeys != null) {
                fields[POA_PROOF] = replenishmentProof(pidKeys, request.issuer, request.tokenEndpoint, attestation.clientId)
            }
            val http = requireChannel().postForm(
                request.tokenEndpoint, fields,
                clientAuthentication(attestation, request.issuer) +
                    ("DPoP" to dpopProof("POST", request.tokenEndpoint, null, pidKeys?.ordinaryAlias ?: DPOP_ALIAS)),
            )
            val response = http.fields
            requireRefusal((response["token_type"] as? String).equals("DPoP", ignoreCase = true))
            val token = response.text("access_token", MAX_ACCESS_TOKEN_CHARS)
            val expiresIn = (response["expires_in"] as? Long)?.takeIf { it in 1..86_400 }
                ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            val granted = if (pidKeys != null) {
                requireRefusal(response.keys == setOf("access_token", "expires_in", "refresh_token", "token_type") &&
                    response["token_type"] == "DPoP" && expiresIn == 900L)
                request.scopes
            } else if ("scope" in response) {
                val scopes = (response["scope"] as? String)?.split(' ')
                    ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                if (scopes.any { it.isEmpty() || it.any { char -> char != '!' && char !in '#'..'[' && char !in ']'..'~' } }) {
                    throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                }
                scopes.toSet()
            } else request.scopes
            requireRefusal(request.scopes.containsAll(granted))
            http.issuanceTransactionId?.let { LiveCredentialWire.canonicalBase64url(it, 16) }
            if (pidKeys != null) {
                val issuanceId = http.issuanceTransactionId ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
                val refreshToken = response.text("refresh_token", 43)
                LiveCredentialWire.canonicalBase64url(refreshToken, 32)
                pidOAuth.promote(pidKeys, PidReplenishmentGrant(
                    pidKeys.runId, issuanceId, refreshToken, pidKeys.replenishmentAlias,
                ), keys::destroy)
            }
            store(granted, token, expiresIn, request.issuer, attestation, http.issuanceTransactionId, pidKeys)
            return granted
        } catch (failure: Exception) {
            discard(pidKeys)
            throw failure
        }
    }

    /**
     * Clean handoff of an access token obtained by another authenticated wallet flow (for example a
     * pre-authorized code redeemed during onboarding). The token must already be DPoP-bound to this
     * wallet's hardware DPoP key; it is stored for [scopes] until it expires.
     */
    fun accept(scopes: Set<String>, accessToken: String, expiresInSeconds: Long, authorizationServer: String,
               issuanceTransactionId: String? = null) =
        store(scopes, accessToken, expiresInSeconds, authorizationServer, null, issuanceTransactionId)

    private fun store(
        scopes: Set<String>,
        accessToken: String,
        expiresInSeconds: Long,
        authorizationServer: String,
        attestation: LiveClientAttestation?,
        issuanceTransactionId: String?,
        pidKeys: PidOAuthKeys? = null,
    ) {
        requireRefusal(scopes.isNotEmpty() && accessToken.length in 1..MAX_ACCESS_TOKEN_CHARS && accessToken.all { it in '!'..'~' })
        requireRefusal(expiresInSeconds in 1..86_400)
        val token = LiveCredentialToken(accessToken, clock.instant().plusSeconds(expiresInSeconds), authorizationServer, attestation, issuanceTransactionId, pidKeys)
        scopes.forEach { scope ->
            val previous = tokens.load(scope)
            tokens.save(scope, token)
            previous?.pidKeys?.let { keys.destroy(it.ordinaryAlias) }
        }
    }

    override fun requireAuthorized(scope: String) {
        if (!isAuthorized(scope)) throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
    }

    fun isPendingMembershipCallback(callback: URI): Boolean {
        if (!isAuthorizationCallback(callback, redirectUri)) return false
        val state = runCatching { parseQuery(callback.rawQuery.orEmpty())["state"] }.getOrNull()
        return synchronized(pending) { pending[state]?.scopes == setOf(LiveFullMembershipAuthorization.SCOPE) }
    }

    suspend fun membershipAccount(): String = requireChannel().membershipAccount()

    fun membershipToken(): LiveCredentialToken =
        tokens.load(LiveFullMembershipAuthorization.SCOPE)?.takeIf { clock.instant() < it.expiresAt }
            ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)

    fun isAuthorized(scope: String): Boolean = tokens.load(scope)?.let { clock.instant().isBefore(it.expiresAt) } == true

    fun replenishmentGrant(runId: String, issuanceId: String): PidReplenishmentGrant? {
        pidOAuth.finishRetirements(keys::destroy)
        return pidOAuth.grant(runId, issuanceId)?.takeIf { keys.publicKey(it.keyAlias) != null }
    }

    fun signOut() {
        tokens.load(LiveCredentialWire.PID_MDOC_CONFIGURATION)?.pidKeys?.let { keys.destroy(it.ordinaryAlias) }
        tokens.clear()
        synchronized(pending) {
            pidOAuth.clear(keys::destroy)
            pending.clear()
        }
        synchronized(this) { attestation = null }
    }

    private suspend fun currentAttestation(): LiveClientAttestation =
        synchronized(this) { attestation }?.takeIf { clock.instant().plusSeconds(60).isBefore(it.expiresAt) }
            ?: fetchAttestation().also { synchronized(this) { attestation = it } }

    private suspend fun fetchAttestation(): LiveClientAttestation {
        val (key, body) = requireChannel().walletInstanceAttestation()
        return admitClientAttestation(key, body["wallet_instance_attestation"])
    }

    fun admitClientAttestation(key: LiveUnitPopKey, compact: Any?): LiveClientAttestation {
        val jwt = (compact as? String)?.takeIf(::isCompactJws)
            ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        val claims = try {
            WalletWireJson.decodeResponseObject(Base64.getUrlDecoder().decode(jwt.split('.')[1]))
        } catch (_: Exception) {
            throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        }
        val clientId = (claims["sub"] as? String)?.takeIf { it.length in 1..256 && it.all { c -> c in '!'..'~' } }
            ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        val expiresAt = (claims["exp"] as? Number)?.toLong()?.let(Instant::ofEpochSecond)
            ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        // The attestation must confirm exactly this wallet's hardware instance key.
        requireRefusal(((claims["cnf"] as? Map<*, *>)?.get("jwk") as? Map<*, *>)?.let { cnf ->
            val expected = LiveCredentialProofs.jwk(key.publicKey)
            expected.all { (name, value) -> cnf[name] == value }
        } == true)
        if (!clock.instant().isBefore(expiresAt)) throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        return LiveClientAttestation(jwt, clientId, expiresAt, key)
    }

    suspend fun poaRefreshHeaders(
        grant: PidReplenishmentGrant, attestation: LiveClientAttestation, issuer: URI, destination: URI,
    ): Map<String, String> = linkedMapOf("DPoP" to dpopProof("POST", destination, null, grant.keyAlias)) +
        clientAuthentication(attestation, issuer.toASCIIString())

    fun poaHeaders(grant: PidReplenishmentGrant, accessToken: String, destination: URI): Map<String, String> =
        linkedMapOf("Authorization" to "DPoP $accessToken", "DPoP" to dpopProof("POST", destination, accessToken, grant.keyAlias))

    fun poaFlow(grant: PidReplenishmentGrant) = pidOAuth.poaFlow(grant.issuanceTransactionId)

    fun savePoaFlow(grant: PidReplenishmentGrant, flow: Map<String, String>, rotatedToken: String? = null) {
        if (rotatedToken != null) {
            LiveCredentialWire.canonicalBase64url(rotatedToken, 32)
            requireRefusal(rotatedToken != grant.refreshToken)
        }
        pidOAuth.savePoaFlow(grant, flow, rotatedToken)
    }

    fun retirePoaFamily(
        runId: String,
        issuanceId: String,
        outcome: String? = null,
        terminalRequestBinding: ByteArray? = null,
        plannedTeardown: Instant? = null,
    ) {
        val now = clock.instant()
        val expiresAt = plannedTeardown?.let { minOf(now.plusSeconds(86_400), it) } ?: now.plusSeconds(86_400)
        pidOAuth.retire(runId, issuanceId, outcome, keys::destroy, terminalRequestBinding, expiresAt, now)
    }

    fun terminalNonEnrolledReceipts(): List<Map<String, String>> = pidOAuth.terminalReceipts(clock.instant())

    fun rotatePoaRefreshToken(grant: PidReplenishmentGrant, token: String) {
        LiveCredentialWire.canonicalBase64url(token, 32)
        requireRefusal(token != grant.refreshToken)
        pidOAuth.rotate(grant, token)
    }

    private suspend fun clientAuthentication(attestation: LiveClientAttestation, audience: String): Map<String, String> =
        mapOf("OAuth-Client-Attestation" to attestation.jwt, "OAuth-Client-Attestation-PoP" to pop(attestation, audience))

    private fun dpopProof(method: String, destination: URI, accessToken: String?, alias: String): String {
        val claims = linkedMapOf<String, Any>(
            "jti" to nonce(),
            "htm" to method,
            "htu" to destination.dpopHtu(),
            "iat" to clock.instant().epochSecond,
        )
        accessToken?.let { claims["ath"] = b64url(sha256(it.toByteArray(Charsets.US_ASCII))) }
        return sign(mapOf("typ" to DPOP_TYP, "alg" to "ES256", "jwk" to LiveCredentialProofs.jwk(dpopKey(alias))), claims) {
            keys.signDer(alias, it)
        }
    }

    internal inline fun sign(header: Map<String, Any>, claims: Map<String, Any>, signDer: (ByteArray) -> ByteArray): String {
        val input = b64url(json(header)) + "." + b64url(json(claims))
        val signature = try {
            LiveCredentialProofs.derToP1363(signDer(input.toByteArray(Charsets.US_ASCII)))
        } catch (refusal: LiveRefusal) {
            throw refusal
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        }
        return input + "." + b64url(signature)
    }

    private fun replenishmentProof(material: PidOAuthKeys, issuer: String, destination: URI, clientId: String): String {
        val key = dpopKey(material.replenishmentAlias)
        return sign(
            mapOf("alg" to "ES256", "jwk" to LiveCredentialProofs.jwk(key),
                "typ" to "application/vnd.bg-open-wallet.proof-of-age-replenishment-dpop-proof+jwt"),
            mapOf("aud" to issuer, "client_id" to clientId, "htm" to "POST", "htu" to destination.toASCIIString(),
                "iat" to clock.instant().epochSecond, "jti" to nonce(),
                "ordinary_transaction_dpop_jkt" to thumbprint(dpopKey(material.ordinaryAlias)),
                "profile_id" to LivePidPairActivation.PROFILE_ID, POA_JKT to thumbprint(key),
                "run_id" to material.runId, "scope" to "proof_of_age_replenishment"),
        ) { keys.signDer(material.replenishmentAlias, it) }
    }

    private fun dpopKey(alias: String): ECPublicKey = if (alias == DPOP_ALIAS) hardwareKey(alias)
        else keys.publicKey(alias) as? ECPublicKey ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)

    private fun discard(material: PidOAuthKeys?) {
        if (material != null) pidOAuth.discard(material, keys::destroy)
    }

    private fun hardwareKey(alias: String): ECPublicKey =
        (keys.publicKey(alias) ?: keys.generate(alias)) as? ECPublicKey ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)

    private suspend fun authorizationServer(transport: LiveCredentialAuthorizationChannel, issuer: URI): Map<String, Any?> {
        requireRefusal(issuer.rawUserInfo == null && issuer.rawQuery == null && issuer.rawFragment == null && issuer.host != null)
        requireRefusal(transport.admits(issuer.withoutDefaultHttpsPort()))
        val metadata = transport.getJson(issuer.wellKnownDiscoveryUri("oauth-authorization-server"))
        val advertised = metadata.text("issuer")
        requireRefusal(metadata.uri("issuer").hasSameIssuer(issuer) && advertised == issuer.toASCIIString())
        requireRefusal((metadata["code_challenge_methods_supported"] as? List<*>)?.contains("S256") != false)
        return metadata
    }

    private fun Map<String, Any?>.endpoint(
        transport: LiveCredentialAuthorizationChannel,
        issuer: URI,
        name: String,
        allowQuery: Boolean = false,
    ): URI {
        val uri = uri(name)
        requireRefusal(uri.hasSameOrigin(issuer))
        requireRefusal(uri.rawUserInfo == null && (allowQuery || uri.rawQuery == null) && uri.rawFragment == null && transport.admits(uri.withoutDefaultHttpsPort()))
        return uri.withoutDefaultHttpsPort()
    }

    private fun Map<String, Any?>.uri(name: String): URI = try {
        URI(text(name))
    } catch (_: java.net.URISyntaxException) {
        throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    }

    private fun Map<String, Any?>.text(name: String, maxLength: Int = 2_048): String =
        (this[name] as? String)?.takeIf { it.isNotBlank() && it.length <= maxLength } ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)

    private fun requireChannel() = channel ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)

    private fun nonce(size: Int = 16): String = ByteArray(size).also(random::nextBytes).let(::b64url)

    private fun requireRefusal(condition: Boolean) {
        if (!condition) throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
    }

    internal companion object {
        const val PID_SCOPE = "pid_mdoc pid_sd_jwt_vc proof_of_age_replenishment"
        private const val POA_JKT = "proof_of_age_replenishment_dpop_jkt"
        private const val POA_PROOF = "proof_of_age_replenishment_dpop_proof"
        const val DPOP_TYP = "dpop+jwt"
        const val CLIENT_ATTESTATION_POP_TYP = "oauth-client-attestation-pop+jwt"
        const val WALLET_INSTANCE_ATTESTATION_PATH = "/v1/unit/credential-attestations/wallet-instance"
        const val KEY_ATTESTATION_PATH = "/v1/unit/credential-attestations/key"
        const val MAX_ACCESS_TOKEN_CHARS = 16_384
        val DPOP_ALIAS = AndroidKeystoreCredentialKeys.ALIAS_PREFIX + "dpop"
        private const val PAR_URI_PREFIX = "urn:ietf:params:oauth:request_uri:"
        private val PAR_URI_NSS = Regex("(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[A-Fa-f0-9]{2})+")
        private val SCOPE = Regex("[A-Za-z0-9._:-]{1,128}")
        private val url = Base64.getUrlEncoder().withoutPadding()

        fun b64url(bytes: ByteArray): String = url.encodeToString(bytes)

        fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

        /** RFC 7638 JWK SHA-256 thumbprint (members in lexicographic order). */
        fun thumbprint(key: ECPublicKey): String {
            val jwk = LiveCredentialProofs.jwk(key)
            val canonical = "{\"crv\":\"${jwk["crv"]}\",\"kty\":\"${jwk["kty"]}\",\"x\":\"${jwk["x"]}\",\"y\":\"${jwk["y"]}\"}"
            return b64url(sha256(canonical.toByteArray(Charsets.US_ASCII)))
        }

        fun isCompactJws(value: String): Boolean = value.length <= 32_768 &&
            value.split('.').let { parts -> parts.size == 3 && parts.all { it.isNotEmpty() && it.matches(Regex("[A-Za-z0-9_-]+")) } }

        /** Fields in name order: the token endpoint admits exactly that order. */
        fun form(values: Map<String, String>): String =
            values.toSortedMap().entries.joinToString("&") { (k, v) -> URLEncoder.encode(k, "UTF-8") + "=" + URLEncoder.encode(v, "UTF-8") }

        fun parseQuery(raw: String): Map<String, String> {
            val result = LinkedHashMap<String, String>()
            raw.split('&').filter(String::isNotEmpty).forEach { pair ->
                val name = URLDecoder.decode(pair.substringBefore('='), "UTF-8")
                val value = URLDecoder.decode(pair.substringAfter('=', ""), "UTF-8")
                if (result.put(name, value) != null) throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            }
            return result
        }
    }
}

/** The one place both product flavours build their production credential authorizer. */
internal object LiveCredentialWiring {
    /** Claimed HTTPS redirect (App Link) for the OpenID4VCI authorization code. */
    val REDIRECT_URI: URI = URI("https", BuildConfig.WALLET_DOMAIN, "/oauth2/android/callback", null)

    fun receiptKey(encoded: String): ECPublicKey? = runCatching {
        val der = Base64.getDecoder().decode(encoded)
        java.security.KeyFactory.getInstance("EC")
            .generatePublic(java.security.spec.X509EncodedKeySpec(der)) as ECPublicKey
    }.getOrNull()

    fun issuerRoots(encoded: String): List<java.security.cert.X509Certificate> {
        if (encoded.isEmpty()) return emptyList()
        return runCatching {
            val factory = java.security.cert.CertificateFactory.getInstance("X.509")
            encoded.split(',').map { item ->
                factory.generateCertificate(Base64.getDecoder().decode(item).inputStream()) as java.security.cert.X509Certificate
            }
        }.getOrDefault(emptyList())
    }

    fun authorization(
        keys: LiveCredentialKeys,
        settings: LiveSettings,
        transport: LiveTransportPolicy,
        clock: Clock = Clock.systemUTC(),
        pidOAuth: PidOAuthJournal = PidOAuthJournal(),
    ): LiveWalletCredentialAuthorization =
        LiveWalletCredentialAuthorization(keys, extendedIssuer(settings, transport), REDIRECT_URI, clock = clock, pidOAuth = pidOAuth)

    fun fullMembership(
        application: Application, keys: LiveCredentialKeys, settings: LiveSettings, transport: LiveTransportPolicy,
        authorization: LiveWalletCredentialAuthorization, roots: () -> List<X509Certificate>,
        storageFor: (String) -> EncryptedWalletStorage = { id ->
            EncryptedWalletStorage.android(application, "live-membership-credentials-$id", "bgow.wallet.membership.credentials.v1")
        },
    ): LiveFullMembershipAuthorization? {
        val configured = settings.membershipAuthorizationServer.takeIf(String::isNotBlank) ?: return null
        if (settings.releasePin() == null) return null
        val server = URI(configured)
        require(server.scheme == "https" && server.host != null && server.rawUserInfo == null &&
            server.rawQuery == null && server.rawFragment == null && transport.admits(server, server.host))
        val id = LiveCredentialHooks.storageId(settings.runId + "\n" + configured)
        return LiveFullMembershipAuthorization(authorization, keys, server, storageFor(id), roots, openBrowser = { url ->
            application.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url.toASCIIString()))
                .addCategory(Intent.CATEGORY_BROWSABLE).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }, runId = settings.runId, statusOrigin = settings.pidStatusOrigin)
    }

    /**
     * The extended (mDL / EHIC) issuer is the attestation provider next to the PID provider:
     * `…/pid` → `…/attest` on the same origin, or `pid.<domain>` → `attest.<domain>`.
     */
    fun extendedIssuer(settings: LiveSettings, transport: LiveTransportPolicy): URI? = runCatching {
        val pid = settings.endpoints(transport).getValue(LiveService.PID)
        val path = pid.rawPath.orEmpty()
        when {
            path.endsWith("/pid") -> URI(pid.scheme, null, pid.host, pid.port, path.removeSuffix("/pid") + "/attest", null, null)
            path.endsWith("/pid/") -> URI(pid.scheme, null, pid.host, pid.port, path.removeSuffix("/pid/") + "/attest/", null, null)
            pid.host.startsWith("pid.") -> URI(pid.scheme, null, "attest." + pid.host.removePrefix("pid."), pid.port, path, null, null)
            else -> null
        }?.takeIf { transport.admits(it.withoutDefaultHttpsPort(), it.host.lowercase(java.util.Locale.ROOT)) }
    }.getOrNull()
}


/** Compare the registered redirect verbatim before reading any response parameters. */
internal fun isAuthorizationCallback(callback: URI, redirect: URI = LiveCredentialWiring.REDIRECT_URI): Boolean =
    callback.rawFragment == null && callback.rawQuery != null &&
        callback.toASCIIString().substringBefore('?') == redirect.toASCIIString()
