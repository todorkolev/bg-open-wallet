package bg.openwallet.wallet.net

import bg.openwallet.androidwallet.AdmittedCatalogueSnapshot
import bg.openwallet.androidwallet.WalletWireJson
import bg.openwallet.wallet.gateway.CredentialKind
import bg.openwallet.wallet.gateway.MembershipMode
import bg.openwallet.wallet.gateway.WalletCredential
import bg.openwallet.wallet.json
import bg.openwallet.wallet.reference
import bg.openwallet.wallet.storage.EncryptedWalletStorage
import java.net.URI
import java.security.interfaces.ECPublicKey
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout

/** Live FULL membership authorization. The authorization server is pinned by the wallet configuration. */
internal class LiveFullMembershipAuthorization(
    private val authorization: LiveWalletCredentialAuthorization,
    private val keys: LiveCredentialKeys,
    private val authorizationServer: URI,
    private val storage: EncryptedWalletStorage,
    private val roots: () -> List<X509Certificate>,
    private val openBrowser: (URI) -> Unit,
    private val clock: Clock = Clock.systemUTC(),
    private val runId: String? = null,
    private val statusOrigin: URI = defaultPidStatusOrigin,
    private val plannedTeardown: Instant? = null,
) : LiveMembershipAuthorization {
    private val lock = Mutex()
    @Volatile private var browser: CompletableDeferred<URI>? = null

    override suspend fun accountBinding(): String = authorization.membershipAccount()

    fun completeBrowser(callback: URI): Boolean {
        if (!authorization.isPendingMembershipCallback(callback)) return false
        return browser?.complete(callback) == true
    }

    override suspend fun authorize(offer: ByteArray, nonce: String, mode: MembershipMode, destination: URI): LiveMembershipProofs = lock.withLock {
        val fields = WalletWireJson.decodeResponseObject(offer)
        val issuer = fields["credential_issuer"] as? String ?: refuse()
        val issuerUri = URI(issuer)
        val granted = (fields["grants"] as? Map<*, *>)?.get("authorization_code") as? Map<*, *> ?: refuse()
        val issuerState = granted["issuer_state"] as? String ?: refuse()
        if (fields["credential_configuration_ids"] != listOf(SCOPE) || !issuerUri.hasSameOrigin(destination) ||
            granted["authorization_server"] != authorizationServer.toASCIIString()) refuse()

        val aliases = List(if (mode == MembershipMode.BATCH) 2 else 1) {
            AndroidKeystoreCredentialKeys.ALIAS_PREFIX + "membership.attested." + reference()
        }
        var issued = false
        try {
            val holders = aliases.map { keys.generateHolder(it, nonce) }
            val attestations = holders.map { authorization.keyAttestation(listOf(it), nonce) }
            val authorize = authorization.begin(authorizationServer, setOf(SCOPE), issuerState = issuerState, keyAttestations = attestations)
            val callback = CompletableDeferred<URI>()
            browser = callback
            openBrowser(authorize)
            if (authorization.complete(withTimeout(300_000) { callback.await() }) != setOf(SCOPE)) refuse()
            val token = authorization.membershipToken()
            val now = clock.instant()
            val proofs = holders.zip(attestations).map { (holder, attestation) ->
                LiveCredentialProofs.proof(keys, holder.alias, attestation, issuer, nonce, now)
            }
            val holderAliases = proofs.zip(aliases).associate { (proof, alias) -> LiveCredentialWire.membershipProofKey(proof) to alias }
            write(load() + holderAliases.mapValues { (_, alias) -> mapOf("alias" to alias) })
            issued = true
            LiveMembershipProofs(authorization.headers(SCOPE, destination), authorization.clientAttestation(SCOPE), proofs, now,
                Duration.between(now, token.expiresAt).seconds, token.pidKeys?.ordinaryAlias ?: LiveWalletCredentialAuthorization.DPOP_ALIAS)
        } finally {
            browser = null
            if (!issued) aliases.forEach { alias -> runCatching { keys.destroy(alias) } }
        }
    }

    override suspend fun deferred(transactionId: String, destination: URI): LiveMembershipHeaders =
        authorization.headers(SCOPE, destination)

    override suspend fun deferred(pending: DeferredMembership, destination: URI): LiveMembershipHeaders {
        val token = pending.accessToken ?: refuse()
        val alias = pending.dpopAlias ?: refuse()
        return authorization.deferredMembershipHeaders(token, alias, destination)
    }

    override suspend fun install(credentials: List<String>, catalogue: AdmittedCatalogueSnapshot) =
        installChecked(credentials, catalogue, null)

    override suspend fun install(credentials: List<String>, catalogue: AdmittedCatalogueSnapshot, reference: String) =
        installChecked(credentials, catalogue, reference)

    override suspend fun installDeferred(pending: DeferredMembership, catalogue: AdmittedCatalogueSnapshot) =
        installChecked(pending.credentials, catalogue, pending.reference, pending.catalogueReference ?: catalogue.digest)

    private suspend fun installChecked(
        credentials: List<String>, catalogue: AdmittedCatalogueSnapshot, reference: String?, catalogueReference: String = catalogue.digest,
    ) = lock.withLock {
        val definitionDocument = catalogue.document("definition")
        val definition = WalletWireJson.decodeResponseObject(definitionDocument)
        val policy = WalletWireJson.admittedMembership(definitionDocument) ?: refuse()
        val issuer = policy["issuer"] as? String ?: refuse()
        val vct = policy["vct"] as? String ?: refuse()
        val keyID = policy["issuer_key_id"] as? String ?: refuse()
        val teardown = listOfNotNull(
            plannedTeardown,
            parseTeardown(policy["planned_teardown"]),
            parseTeardown(definition["planned_teardown"]),
        ).minOrNull() ?: refuse()
        val now = clock.instant()
        if (!now.isBefore(teardown)) refuse()
        val rows = load().toMutableMap()
        val publicRef = reference ?: reference()
        for (credential in credentials) {
            val binding = LiveCredentialWire.membershipCredentialKey(credential)
            val row = rows[binding] ?: refuse()
            val alias = row["alias"] ?: refuse()
            val key = keys.publicKey(alias) as? ECPublicKey ?: refuse()
            val checked = HolderSdJwtVerifier.verify(credential, vct, issuer, key, roots(), now, pinnedSignerKeyID = keyID,
                membershipPolicy = policy, catalogueReference = catalogueReference, membershipRunId = runId, membershipStatusOrigin = statusOrigin)
            if (checked.claims != setOf("member") ||
                Duration.between(checked.validFrom, checked.validUntil) > Duration.ofHours(24) ||
                checked.validUntil.isAfter(teardown)
            ) refuse()
            rows[binding] = row + buildMap {
                put("credential", credential)
                put("transaction", publicRef)
                put("issuer", issuer)
                put("valid_from", checked.validFrom.epochSecond.toString())
                put("valid_until", checked.validUntil.epochSecond.toString())
            }
        }
        write(rows)
    }

    suspend fun installedCredentials(): List<WalletCredential> = lock.withLock {
        val grouped = load().entries
            .filter { (_, row) -> row["credential"] != null }
            .groupBy({ (binding, row) -> displayReference(binding, row) }, { it.value })
        grouped.entries.map { (ref, group) ->
            val issuer = group.firstNotNullOfOrNull { it["issuer"] }.orEmpty()
            val validFrom = group.mapNotNull { it["valid_from"]?.toLongOrNull() }.minOrNull() ?: clock.instant().epochSecond
            val validUntil = group.mapNotNull { it["valid_until"]?.toLongOrNull() }.minOrNull() ?: validFrom
            WalletCredential(
                kind = CredentialKind.MEMBERSHIP,
                issuer = issuer,
                validFrom = validFrom,
                validUntil = validUntil,
                claims = emptyMap(),
                id = ref,
                batchCount = group.size,
                remainingCount = group.size,
            )
        }
    }

    private fun parseTeardown(raw: Any?): Instant? = when (raw) {
        is Long -> Instant.ofEpochSecond(raw)
        is String -> runCatching { Instant.parse(raw) }.getOrNull()
        else -> null
    }

    suspend fun remove(id: String?, pendingKeys: List<String>) = lock.withLock {
        val rows = load()
        val removed = rows.filter { (binding, row) ->
            binding in pendingKeys || id == null || id == binding || id == row["transaction"] || id == displayReference(binding, row)
        }
        removed.values.mapNotNull { it["alias"] }.distinct().forEach(keys::destroy)
        write(rows - removed.keys)
    }

    /** The id a membership is shown and deleted by: its transaction reference, else its holder key alias. */
    private fun displayReference(binding: String, row: Map<String, String>) =
        row["transaction"] ?: "MEMBERSHIP-${row["alias"] ?: binding}"

    private fun load(): Map<String, Map<String, String>> {
        val encrypted = storage.read() ?: return emptyMap()
        val clear = storage.open(encrypted, AAD)
        return try {
            WalletWireJson.decodeResponseObject(clear).mapValues { (_, row) ->
                (row as Map<*, *>).entries.associate { (field, value) -> field as String to value as String }
            }
        } finally { clear.fill(0) }
    }

    private fun write(rows: Map<String, Map<String, String>>) {
        val clear = json(rows)
        try { storage.write(storage.seal(clear, AAD)) } finally { clear.fill(0) }
    }

    private fun refuse(): Nothing = throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)

    companion object {
        const val SCOPE = "synthetic-generic-attestation-v1"
        private val AAD = "bg.openwallet.live-membership-credentials.v1".toByteArray(Charsets.US_ASCII)
    }
}
