package bg.openwallet.wallet.net

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import bg.openwallet.androidwallet.MdocIssuerSignedVerifier
import bg.openwallet.androidwallet.PidClaimValue
import bg.openwallet.androidwallet.WalletWireJson
import bg.openwallet.wallet.AndroidHardwareKeyBackend
import bg.openwallet.wallet.PidBatchMetadata
import bg.openwallet.wallet.EncryptedPidBatchPoolStore
import bg.openwallet.wallet.PidPairBinding
import bg.openwallet.wallet.PlatformSigningPrompt
import bg.openwallet.wallet.SingleUsePidInstance
import bg.openwallet.wallet.generateHardwareKey
import bg.openwallet.wallet.gateway.CredentialKind
import bg.openwallet.wallet.gateway.WalletCredential
import bg.openwallet.wallet.json
import bg.openwallet.wallet.objectOf
import bg.openwallet.wallet.storage.EncryptedWalletStorage
import java.math.BigInteger
import java.net.URI
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.util.Base64
import java.util.Date
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** Authorization material for OpenID4VCI credential requests, supplied by the live authorization flow. */
internal interface LiveCredentialAuthorization {
    /** Origin of the extended (mDL / EHIC) credential issuer bound to the current extended-scope grant. */
    suspend fun extendedIssuer(): URI

    /** DPoP-bound access token and a fresh DPoP proof (`htm=POST`, `htu=[destination]`) for [scope]. */
    suspend fun headers(scope: String, destination: URI): LiveMembershipHeaders

    /** Wallet Instance Attestation sent as `OAuth-Client-Attestation`. */
    suspend fun clientAttestation(scope: String): String

    /** `OAuth-Client-Attestation-PoP` JWT for [audience], signed by the attested instance key. */
    suspend fun clientAttestationPop(scope: String, audience: String): String

    /** Wallet-Provider key attestation JWT covering exactly [holders], bound to [nonce]. */
    suspend fun keyAttestation(holders: List<LiveHolderKey>, nonce: String): String

    /**
     * Fails with `AUTHORIZATION_REQUIRED` before any key is generated or attested when no current
     * grant exists for [scope]; [headers] remains the authoritative check.
     */
    fun pidIssuanceTransactionId(): String? = null

    fun requireAuthorized(scope: String) = Unit
}

internal class LiveHolderKey(val alias: String, val publicKey: PublicKey, val certificateChain: List<ByteArray>)

/** Non-exportable holder keys: one fresh key per issued credential instance. */
internal interface LiveCredentialKeys {
    fun generate(alias: String): PublicKey
    fun generateHolder(alias: String, nonce: String): LiveHolderKey
    fun publicKey(alias: String): PublicKey?
    fun certificateChain(alias: String): List<ByteArray> = emptyList()
    fun signDer(alias: String, payload: ByteArray): ByteArray
    fun destroy(alias: String)
}

/** Holder-side storage of verified issued credentials. */
internal interface LiveIssuedCredentialVault {
    /** Verifies and pools a single-use mdoc PID batch; returns the number admitted. */
    suspend fun admitPidBatch(
        instances: List<SingleUsePidInstance>,
        issuer: String,
        batchId: String? = null,
        receiptDigest: String? = null,
    ): Int

    suspend fun admitPoaBatch(
        instances: List<SingleUsePidInstance>,
        epochId: String,
        retired: Boolean,
        cutoverAt: Instant? = null,
    ): Int = throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)

    suspend fun poaCutoverAt(epochId: String): Instant? = null

    suspend fun markPoaRetirementBlocked(blocked: Boolean) = Unit

    suspend fun finishPoaRetirement(epochId: String): Unit = throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)

    suspend fun retryKeyDeletions() = Unit

    suspend fun pendingPidPair(): PendingLivePidPair? = null
    suspend fun savePendingPidPair(pair: PendingLivePidPair?): Unit = throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
    suspend fun admitActivatedPair(pair: PidPairBinding, mdoc: SingleUsePidInstance, issuer: String, activatedAt: Instant, supersedePid: Boolean): Int =
        throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
    fun pidPairAlreadyCommitted(issuanceId: String): Boolean = false
    fun predecessorPairReference(): String? = null

    /**
     * Persists [credential], replacing any prior credential of the same kind.
     * Returns replaced hardware key aliases (distinct from [credential.keyAlias]) only after
     * the new credential is durably stored.
     */
    suspend fun storeExtended(credential: StoredLiveCredential): List<String>

    suspend fun remove(kind: CredentialKind, id: String?, destroy: (String) -> Unit): Unit =
        throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)

    suspend fun credentials(): List<WalletCredential>

    /** Trusted PID issuer CA roots from the signed trust list. */
    fun pidIssuerRoots(): List<X509Certificate>

    /** Trusted EAA (mDL / EHIC) issuer CA roots from the signed trust list. */
    fun eaaIssuerRoots(): List<X509Certificate>
}

internal data class PendingLivePidPair(
    val runId: String,
    val issuer: String,
    val endpoint: URI,
    val issuanceId: String,
    val orderedPairDigest: String,
    val submission: LivePidActivationSubmission?,
    val mdoc: SingleUsePidInstance,
    val sdJwt: String,
    val sdJwtAlias: String,
    val lineage: PidActivationLineage = PidActivationLineage.initial,
    val discarding: Boolean = false,
)

internal data class PidActivationLineage(
    val kind: Kind,
    val predecessor: String,
    val lostUnitStatusCommit: String? = null,
) {
    enum class Kind { INITIAL, ORDINARY_REISSUANCE, LOST_UNIT_REPLACEMENT }

    init {
        when (kind) {
            Kind.INITIAL -> require(predecessor == "NONE_INITIAL" && lostUnitStatusCommit == null)
            Kind.ORDINARY_REISSUANCE -> {
                LiveCredentialWire.canonicalBase64url(predecessor, 16)
                require(lostUnitStatusCommit == null)
            }
            Kind.LOST_UNIT_REPLACEMENT -> {
                LiveCredentialWire.canonicalBase64url(predecessor, 16)
                LiveCredentialWire.canonicalBase64url(requireNotNull(lostUnitStatusCommit), 16)
            }
        }
    }

    val disposition: String get() = if (kind == Kind.INITIAL) "NOT_APPLICABLE" else "INVALID_BOTH_FORMATS"

    fun requireStatusCommit(value: Any?) {
        val commit = value as? String ?: throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        when (kind) {
            Kind.INITIAL -> require(commit == "NONE_INITIAL")
            Kind.ORDINARY_REISSUANCE -> LiveCredentialWire.canonicalBase64url(commit, 16)
            Kind.LOST_UNIT_REPLACEMENT -> require(commit == lostUnitStatusCommit)
        }
    }

    companion object {
        val initial = PidActivationLineage(Kind.INITIAL, "NONE_INITIAL")
    }
}

internal data class LivePidActivationSubmission(
    val requestId: String,
    val challenge: String,
    val proofDigests: List<String>,
    val requestBody: ByteArray,
    val expiresAt: Instant?,
)

internal data class StoredLiveCredential(
    val kind: CredentialKind,
    val issuer: String,
    val validFrom: Instant,
    val validUntil: Instant,
    val keyAlias: String,
    val format: String,
    val credential: String,
    val statusIndex: Long?,
    val statusUri: String?,
)

/** `openid4vci-proof+jwt` key proofs signed by the hardware key they present. */
internal object LiveCredentialProofs {
    const val PROOF_TYP = "openid4vci-proof+jwt"
    private val P256_N = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val P256_HALF_N = P256_N.shiftRight(1)
    private val url = Base64.getUrlEncoder().withoutPadding()

    fun proof(keys: LiveCredentialKeys, alias: String, keyAttestation: String, audience: String, nonce: String, issuedAt: Instant): String {
        val key = keys.publicKey(alias) as? ECPublicKey ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        val header = json(
            mapOf(
                "alg" to "ES256",
                "typ" to PROOF_TYP,
                "jwk" to jwk(key),
                "key_attestation" to keyAttestation,
            ),
        )
        val payload = json(mapOf("aud" to audience, "iat" to issuedAt.epochSecond, "nonce" to nonce))
        val input = url.encodeToString(header) + "." + url.encodeToString(payload)
        val signature = derToP1363(keys.signDer(alias, input.toByteArray(Charsets.US_ASCII)))
        return input + "." + url.encodeToString(signature)
    }

    fun jwk(key: ECPublicKey): Map<String, Any> = mapOf(
        "kty" to "EC",
        "crv" to "P-256",
        "x" to url.encodeToString(fixed32(key.w.affineX)),
        "y" to url.encodeToString(fixed32(key.w.affineY)),
    )

    internal fun fixed32(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size == 33 && raw[0].toInt() == 0 -> raw.copyOfRange(1, 33)
            raw.size < 32 -> ByteArray(32 - raw.size) + raw
            else -> throw IllegalArgumentException("coordinate exceeds 32 bytes")
        }
    }

    internal fun derToP1363(der: ByteArray): ByteArray {
        require(der.size in 8..72 && der[0].toInt() == 0x30 && der[1].toInt() == der.size - 2) {
            "ECDSA signature is not P-256 DER"
        }
        var pos = 2
        fun next(): BigInteger {
            require(pos + 2 <= der.size && der[pos++].toInt() == 0x02)
            val length = der[pos++].toInt()
            require(length in 1..33 && pos + length <= der.size)
            require(length == 1 || der[pos].toInt() != 0 || der[pos + 1] < 0)
            val value = BigInteger(der.copyOfRange(pos, pos + length))
            pos += length
            require(value.signum() > 0 && value < P256_N) { "ECDSA signature scalar is out of range" }
            return value
        }
        val r = next()
        val s = next()
        require(pos == der.size)
        return fixed32(r) + fixed32(if (s > P256_HALF_N) P256_N.subtract(s) else s)
    }

    internal fun p1363ToDer(signature: ByteArray): ByteArray {
        require(signature.size == 64) { "ES256 signature must be 64 bytes" }
        fun integer(bytes: ByteArray): ByteArray {
            val value = BigInteger(1, bytes).toByteArray()
            return byteArrayOf(0x02, value.size.toByte()) + value
        }
        val body = integer(signature.copyOfRange(0, 32)) + integer(signature.copyOfRange(32, 64))
        return byteArrayOf(0x30, body.size.toByte()) + body
    }
}

/** Parses and verifies OpenID4VCI credential responses before anything is stored. */
internal object LiveCredentialWire {
    const val PID_MDOC_CONFIGURATION = "pid_mdoc_v1"
    const val PID_SD_JWT_CONFIGURATION = "pid_sd_jwt_vc_v1"
    const val PID_SD_JWT_VCT = "urn:eudi:pid:1"
    const val MAX_PID_BATCH_REQUEST_BYTES = 131_072
    const val MAX_NONCE_BYTES = 1_024
    const val ISSUANCE_TRANSACTION_HEADER = "BGOW-Issuance-Transaction-Id"

    fun canonicalBase64url(value: String, byteCount: Int): ByteArray {
        val decoded = runCatching { Base64.getUrlDecoder().decode(value) }
            .getOrElse { throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE) }
        refuseUnless(decoded.size == byteCount && Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) == value)
        return decoded
    }

    fun pidStatusReference(
        uri: String, index: Long, format: String, runId: String, origin: URI = defaultPidStatusOrigin,
    ): String {
        val status = URI(httpsUri(uri))
        refuseUnless(status.hasSameOrigin(origin) && status.rawQuery == null && status.rawPath.matches(
            Regex("/${Regex.escape(format)}/v1/${Regex.escape(runId)}/list-[1-9][0-9]*"),
        ) && index in 0L..16_383L)
        return uri
    }
    const val MDL_CONFIGURATION = MdocIssuerSignedVerifier.MDL_DOC_TYPE
    const val EHIC_CONFIGURATION = "eu.europa.ec.eudi.ehic.1"
    const val EHIC_FORMAT = "dc+sd-jwt"
    private const val MAX_CREDENTIAL_CHARS = 512 * 1024

    data class ParsedPidBatch(val batchId: String, val instances: List<SingleUsePidInstance>)
    data class VerifiedPidSdJwt(
        val batchId: String,
        val instanceId: String,
        val credential: String,
        val statusIndex: Long,
        val statusUri: String,
        val validFrom: Instant,
        val validUntil: Instant,
    )

    fun singlePidCredential(body: Map<String, Any?>): String {
        refuseUnless(body.keys == setOf("credentials"))
        val row = (body["credentials"] as? List<*>)?.singleOrNull() as? Map<*, *>
            ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        refuseUnless(row.keys == setOf("credential"))
        return (row["credential"] as? String)?.takeIf { it.length in 1..MAX_CREDENTIAL_CHARS }
            ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    }

    fun membershipProofKey(proof: String): String {
        val header = compactObject(proof, 0)
        refuseUnless(header["alg"] == "ES256" && header["typ"] == LiveCredentialProofs.PROOF_TYP)
        return holderKeyBinding(header["jwk"])
    }

    fun membershipCredentialKey(credential: String): String {
        val claims = compactObject(credential.substringBefore('~'), 1)
        return holderKeyBinding((claims["cnf"] as? Map<*, *>)?.get("jwk"))
    }

    private fun compactObject(compact: String, segment: Int): Map<String, Any?> {
        val parts = compact.split('.')
        refuseUnless(parts.size == 3 && parts.all { it.isNotEmpty() })
        return runCatching {
            bg.openwallet.androidwallet.WalletWireJson.decodeResponseObject(Base64.getUrlDecoder().decode(parts[segment]))
        }.getOrElse { throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE) }
    }

    private fun holderKeyBinding(value: Any?): String {
        val jwk = value as? Map<*, *> ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        refuseUnless(jwk.keys == setOf("kty", "crv", "x", "y") && jwk["kty"] == "EC" && jwk["crv"] == "P-256")
        val coords = listOf("x", "y").map { name ->
            val encoded = jwk[name] as? String ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            val bytes = runCatching { Base64.getUrlDecoder().decode(encoded) }.getOrNull()
                ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            refuseUnless(bytes.size == 32 && Base64.getUrlEncoder().withoutPadding().encodeToString(bytes) == encoded)
            encoded
        }
        return coords.joinToString(".")
    }

    /** `{batch_id, format, single_use, issued_count, credentials:[{instance_id, max_uses, credential, status_index, status_uri}]}`. */
    fun pidBatch(body: Map<String, Any?>, keyAliases: List<String>, now: Instant): List<SingleUsePidInstance> =
        pidBatchParsed(body, keyAliases, now).instances

    fun pidBatchParsed(body: Map<String, Any?>, keyAliases: List<String>, now: Instant): ParsedPidBatch {
        refuseUnless(body.keys == setOf("batch_id", "format", "single_use", "issued_count", "credentials"))
        val batchId = (body["batch_id"] as? String)?.takeIf { it.matches(Regex("[A-Za-z0-9_.:-]{1,128}")) }
            ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        refuseUnless(body["format"] == "mso_mdoc" && body["single_use"] == true)
        val credentials = (body["credentials"] as? List<*>) ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        refuseUnless(credentials.size == keyAliases.size && (body["issued_count"] as? Long) == keyAliases.size.toLong())
        val instances = credentials.mapIndexed { index, entry ->
            val item = entry as? Map<*, *> ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            refuseUnless(item.keys == setOf("instance_id", "max_uses", "credential", "status_index", "status_uri"))
            refuseUnless(item["max_uses"] == 1L)
            val instanceId = (item["instance_id"] as? String)?.takeIf { it.matches(Regex("[A-Za-z0-9_.:-]{1,128}")) }
                ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            val statusIndex = (item["status_index"] as? Long)?.takeIf { it in 0..Int.MAX_VALUE }
                ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            val statusUri = httpsUri(item["status_uri"])
            SingleUsePidInstance(
                instanceId = instanceId,
                keyAlias = keyAliases[index],
                statusIndex = statusIndex.toInt(),
                encodedCredential = decodeBase64(item["credential"]),
                validUntil = now.plusSeconds(MAX_INSTANCE_SECONDS),
                statusUri = statusUri,
            )
        }
        return ParsedPidBatch(batchId, instances)
    }

    /** Companion single-use PID SD-JWT VC response, verified against [roots] and [deviceKey] before pair activation. */
    fun pidSdJwtBatch(
        body: Map<String, Any?>,
        issuer: String,
        deviceKey: PublicKey,
        roots: List<X509Certificate>,
        now: Instant,
    ): VerifiedPidSdJwt {
        refuseUnless(body.keys == setOf("batch_id", "format", "single_use", "issued_count", "credentials"))
        val batchId = (body["batch_id"] as? String)?.takeIf { it.matches(Regex("[A-Za-z0-9_.:-]{1,128}")) }
            ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        refuseUnless(body["format"] == EHIC_FORMAT && body["single_use"] == true)
        val credentials = (body["credentials"] as? List<*>) ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        refuseUnless(credentials.size == 1 && (body["issued_count"] as? Long) == 1L)
        val item = credentials.single() as? Map<*, *> ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        refuseUnless(item.keys == setOf("instance_id", "max_uses", "credential", "status_index", "status_uri"))
        refuseUnless(item["max_uses"] == 1L)
        val instanceId = (item["instance_id"] as? String)?.takeIf { it.matches(Regex("[A-Za-z0-9_.:-]{1,128}")) }
            ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        val statusIndex = (item["status_index"] as? Long)?.takeIf { it in 0..Int.MAX_VALUE }
            ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        val statusUri = httpsUri(item["status_uri"])
        val sdJwt = (item["credential"] as? String)?.takeIf { it.length in 1..MAX_CREDENTIAL_CHARS }
            ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        val verified = HolderSdJwtVerifier.verify(
            sdJwt = sdJwt,
            expectedVct = PID_SD_JWT_VCT,
            expectedIssuer = issuer,
            deviceKey = deviceKey,
            roots = roots,
            now = now,
            forbidSubAndJti = true,
        )
        if (verified.statusIndex != statusIndex || verified.statusUri != statusUri) {
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        return VerifiedPidSdJwt(batchId, instanceId, sdJwt, statusIndex, statusUri, verified.validFrom, verified.validUntil)
    }

    /** mDL: `{format: mso_mdoc, doctype, credential, status:{idx, uri}}`, verified against [roots] and [deviceKey]. */
    fun mdl(body: Map<String, Any?>, issuer: String, keyAlias: String, deviceKey: PublicKey, roots: List<X509Certificate>, now: Instant): StoredLiveCredential {
        refuseUnless(body.keys == setOf("format", "doctype", "credential", "status"))
        refuseUnless(body["format"] == "mso_mdoc" && body["doctype"] == MDL_CONFIGURATION)
        val (index, uri) = status(body["status"])
        val encoded = decodeBase64(body["credential"])
        val verified = try {
            MdocIssuerSignedVerifier.verify(encoded, roots, deviceKey, setOf(MDL_CONFIGURATION), now)
        } catch (_: IllegalArgumentException) {
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        } catch (_: java.security.GeneralSecurityException) {
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        refuseUnless(verified.statusIndex == index && verified.statusUri == uri)
        return StoredLiveCredential(
            CredentialKind.MDL, issuer, verified.validFrom, verified.validUntil, keyAlias, "mso_mdoc",
            Base64.getEncoder().encodeToString(encoded), index, uri,
        ).also { encoded.fill(0) }
    }

    /** EHIC: `{format: dc+sd-jwt, vct, credential, status:{idx, uri}}`, verified as an issuer-signed SD-JWT VC. */
    fun ehic(body: Map<String, Any?>, issuer: String, keyAlias: String, deviceKey: PublicKey, roots: List<X509Certificate>, now: Instant): StoredLiveCredential {
        refuseUnless(body.keys == setOf("format", "vct", "credential", "status"))
        refuseUnless(body["format"] == EHIC_FORMAT && body["vct"] == EHIC_CONFIGURATION)
        val (index, uri) = status(body["status"])
        val sdJwt = (body["credential"] as? String)?.takeIf { it.length <= MAX_CREDENTIAL_CHARS } ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        val verified = HolderSdJwtVerifier.verify(sdJwt, EHIC_CONFIGURATION, issuer, deviceKey, roots, now)
        refuseUnless(verified.statusIndex == index && verified.statusUri == uri)
        return StoredLiveCredential(CredentialKind.EHIC, issuer, verified.validFrom, verified.validUntil, keyAlias, EHIC_FORMAT, sdJwt, index, uri)
    }

    private fun status(value: Any?): Pair<Long, String> {
        val status = value as? Map<*, *> ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        refuseUnless(status.keys == setOf("idx", "uri"))
        val index = (status["idx"] as? Long)?.takeIf { it >= 0 } ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        return index to httpsUri(status["uri"])
    }

    internal fun httpsUri(value: Any?): String {
        val text = (value as? String)?.takeIf { it.length in 1..2_048 } ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        val uri = try {
            URI(text)
        } catch (_: java.net.URISyntaxException) {
            throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        }
        refuseUnless(uri.scheme == "https" && !uri.host.isNullOrBlank() && uri.rawUserInfo == null && uri.rawFragment == null)
        return text
    }

    internal fun decodeBase64(value: Any?): ByteArray {
        val text = (value as? String)?.takeIf { it.isNotEmpty() && it.length <= MAX_CREDENTIAL_CHARS } ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        return try {
            if ('-' in text || '_' in text) Base64.getUrlDecoder().decode(text) else Base64.getDecoder().decode(text)
        } catch (_: IllegalArgumentException) {
            throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        }
    }

    internal fun refuseUnless(condition: Boolean) {
        if (!condition) throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    }

    /** Upper bound before the MSO validity clamps it during admission. */
    private const val MAX_INSTANCE_SECONDS = 400L * 86_400
}

/** PID signer rows supplied by the release build for the configured run. */
internal data class PidSigningHistory(
    val runId: String,
    val rows: List<Row>,
    val plannedTeardown: Instant? = null,
) {
    data class Row(
        val logicalKeyId: String,
        val keyVersionId: String,
        val certificateDigest: String,
        val spkiDigest: String,
        val state: String,
        val signingNotBefore: Instant,
        val signingNotAfter: Instant,
    )

    fun requireAuthorizedRow(runId: String, logicalKeyId: String, leaf: X509Certificate, issuedAt: Instant): Row =
        requireAuthorizedRow(runId, logicalKeyId, leaf.publicKey.encoded, issuedAt, LivePidPairActivation.sha256Hex(leaf.encoded))

    fun requireAuthorized(runId: String, logicalKeyId: String, leaf: X509Certificate, issuedAt: Instant) {
        requireAuthorizedRow(runId, logicalKeyId, leaf, issuedAt)
    }

    fun requirePoaStatusSigner(runId: String, key: ECPublicKey, issuedAt: Instant) {
        requireAuthorizedRow(runId, POA_STATUS, key.encoded, issuedAt, null)
    }

    fun requireReceiptSigner(runId: String, key: ECPublicKey, activatedAt: Instant) {
        requireAuthorizedRow(runId, RECEIPT, key.encoded, activatedAt, null)
    }

    private fun requireAuthorizedRow(
        runId: String, logicalKeyId: String, spki: ByteArray, issuedAt: Instant, certificateDigest: String?,
    ): Row {
        val spkiDigest = LivePidPairActivation.sha256Hex(spki)
        val keyId = logicalKeyId + "." + LiveWalletCredentialAuthorization.b64url(LiveWalletCredentialAuthorization.sha256(spki))
        if (this.runId != runId) throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
        return rows.singleOrNull {
            it.logicalKeyId == logicalKeyId && it.keyVersionId == keyId &&
                (certificateDigest == null || it.certificateDigest == certificateDigest) && it.spkiDigest == spkiDigest &&
                it.state in setOf("CURRENT", "RETIRED_VALIDATION_ONLY") &&
                !issuedAt.isBefore(it.signingNotBefore) && issuedAt.isBefore(it.signingNotAfter)
        } ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
    }

    companion object {
        const val MDOC = "pid-mdoc-document-signer"
        const val POA_MDOC = "poa-mdoc-document-signer"
        const val POA_STATUS = "poa-status-signer"
        const val SD_JWT = "pid-sd-jwt-signer"
        const val RECEIPT = "pid-activation-receipt-signer"

        fun fromRelease(encoded: String): PidSigningHistory? = if (encoded.isEmpty()) null else runCatching {
            val fields = WalletWireJson.decodeResponseObject(Base64.getDecoder().decode(encoded))
            val runId = fields.getValue("run_id") as String
            LiveCredentialWire.canonicalBase64url(runId, 16)
            val teardown = (fields["planned_teardown"] as? String)?.takeIf(String::isNotBlank)?.let(Instant::parse)
            val rows = (fields.getValue("key_history") as List<*>).mapNotNull { item ->
                val row = item as Map<*, *>
                val logical = row["logical_key_id"] as String
                if (logical !in setOf(MDOC, SD_JWT, RECEIPT, POA_MDOC, POA_STATUS)) return@mapNotNull null
                val from = Instant.parse(row["signing_not_before"] as String)
                val until = Instant.parse(row["signing_not_after"] as String)
                require(from.isBefore(until))
                Row(logical, row["key_version_id"] as String, row["certificate_der_sha256"] as String,
                    row["spki_sha256"] as String, row["state"] as String, from, until)
            }
            require(rows.map { it.keyVersionId }.distinct().size == rows.size)
            PidSigningHistory(runId, rows, teardown)
        }.getOrNull()
    }
}

/** Holder-side verification of an issuer-signed SD-JWT VC (`dc+sd-jwt`, ES256, `x5c`) before storage. */
internal object HolderSdJwtVerifier {
    data class Verified(val validFrom: Instant, val validUntil: Instant, val claims: Set<String>, val statusIndex: Long?, val statusUri: String?)

    private const val MAX_DISCLOSURES = 128
    private const val MAX_NESTING_DEPTH = 16

    private sealed interface ParsedDisclosure {
        data class ObjectClaim(val name: String, val value: Any?) : ParsedDisclosure
        data class ArrayElement(val value: Any?) : ParsedDisclosure
    }

    private val pidClaims = setOf("family_name", "given_name", "birthdate", "place_of_birth", "nationalities",
        "issuing_authority", "issuing_country", "personal_administrative_number")
    private val pidClearClaims = setOf("iss", "iat", "nbf", "exp", "vct", "cnf", "status", "_sd_alg", "_sd")

    private fun validPidDisclosure(name: String, value: Any?): Boolean = when (name) {
        "birthdate" -> value is String && value.matches(Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}")) &&
            runCatching { java.time.LocalDate.parse(value) }.isSuccess
        "nationalities" -> value is List<*> && value.isNotEmpty() &&
            value.all { it is String && PidClaimValue.isCountryCode(it) }
        "issuing_country" -> value is String && PidClaimValue.isCountryCode(value)
        "place_of_birth" -> value is Map<*, *> && value.isNotEmpty() &&
            value.keys.all { it in setOf("country", "region", "locality") } &&
            value.values.all { it is String && it.isNotBlank() }
        "picture" -> value is String && value.startsWith("data:image/jpeg;base64,") &&
            runCatching { PidClaimValue.isJpeg(Base64.getDecoder().decode(value.substringAfter(','))) }.getOrDefault(false)
        in pidClaims -> value is String && value.isNotBlank()
        else -> false
    }

    fun verify(
        sdJwt: String,
        expectedVct: String,
        expectedIssuer: String,
        deviceKey: PublicKey,
        roots: List<X509Certificate>,
        now: Instant,
        forbidSubAndJti: Boolean = false,
        excludedSigner: PublicKey? = null,
        pidRunId: String? = null,
        receiptSigner: PublicKey? = null,
        pidSigningHistory: PidSigningHistory? = null,
        pidStatusOrigin: URI = defaultPidStatusOrigin,
        pinnedSignerKeyID: String? = null,
        membershipPolicy: Map<String, Any>? = null,
        catalogueReference: String? = null,
        membershipRunId: String? = null,
        membershipStatusOrigin: URI = defaultPidStatusOrigin,
    ): Verified {
        fun refuse(): Nothing = throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        if (roots.isEmpty()) throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
        val isPid = expectedVct == LiveCredentialWire.PID_SD_JWT_VCT
        if (!sdJwt.endsWith("~")) refuse()
        val parts = sdJwt.split('~')
        val jws = parts.first().split('.')
        val disclosures = parts.subList(1, parts.size - 1)
        if (jws.size != 3 || disclosures.size > MAX_DISCLOSURES || disclosures.any(String::isEmpty)) refuse()
        val decoder = Base64.getUrlDecoder()
        val header = runCatching { bg.openwallet.androidwallet.WalletWireJson.decodeResponseObject(decoder.decode(jws[0])) }.getOrElse { refuse() }
        val payload = runCatching { bg.openwallet.androidwallet.WalletWireJson.decodeResponseObject(decoder.decode(jws[1])) }.getOrElse { refuse() }
        if (header["alg"] != "ES256" || header["typ"] != LiveCredentialWire.EHIC_FORMAT) refuse()
        val chain = (header["x5c"] as? List<*>)?.takeIf { it.size in 1..4 }?.map { encoded ->
            runCatching {
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(Base64.getDecoder().decode(encoded as String).inputStream()) as X509Certificate
            }.getOrElse { refuse() }
        } ?: refuse()
        if (listOfNotNull(excludedSigner, receiptSigner).any { it.encoded.contentEquals(chain.first().publicKey.encoded) } ||
            !chainsToRoot(chain, roots, now)) refuse()
        if (!matchesIssuerSan(chain.first(), expectedIssuer)) refuse()
        if (pinnedSignerKeyID != null) {
            val fingerprint = LiveWalletCredentialAuthorization.b64url(
                LiveWalletCredentialAuthorization.sha256(chain.first().publicKey.encoded),
            )
            if (header["kid"] != pinnedSignerKeyID || pinnedSignerKeyID != "membership-credential-signer.$fingerprint") refuse()
        }
        if (isPid) {
            val spkiDigest = MessageDigest.getInstance("SHA-256").digest(chain.first().publicKey.encoded)
            val kid = "pid-sd-jwt-signer." + Base64.getUrlEncoder().withoutPadding().encodeToString(spkiDigest)
            if (header.keys != setOf("alg", "typ", "kid", "x5c") || header["kid"] != kid ||
                payload.keys != pidClearClaims || payload["_sd_alg"] != "sha-256" ||
                payload["iat"] !is Long || payload["nbf"] != payload["iat"] ||
                roots.any { root -> chain.any { it == root } }
            ) refuse()
        }
        val signatureOk = runCatching {
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(chain.first().publicKey)
                update("${jws[0]}.${jws[1]}".toByteArray(Charsets.US_ASCII))
                verify(LiveCredentialProofs.p1363ToDer(decoder.decode(jws[2])))
            }
        }.getOrDefault(false)
        if (!signatureOk) refuse()
        if (payload["vct"] != expectedVct || payload["iss"] != expectedIssuer) refuse()
        if (forbidSubAndJti && ("sub" in payload || "jti" in payload)) refuse()
        // RFC 9901 §4.1.1: when _sd_alg is omitted, the default hash algorithm is "sha-256".
        if ("_sd_alg" in payload && payload["_sd_alg"] != "sha-256") refuse()
        val notBefore = Instant.ofEpochSecond((payload["nbf"] ?: payload["iat"]) as? Long ?: refuse())
        val expiry = Instant.ofEpochSecond(payload["exp"] as? Long ?: refuse())
        if (now.isBefore(notBefore) || !now.isBefore(expiry)) refuse()
        val jwk = ((payload["cnf"] as? Map<*, *>)?.get("jwk") as? Map<*, *>) ?: refuse()
        val expected = LiveCredentialProofs.jwk(deviceKey as? ECPublicKey ?: refuse())
        if (jwk["kty"] != "EC" || jwk["crv"] != "P-256" || jwk["x"] != expected["x"] || jwk["y"] != expected["y"]) refuse()
        if (isPid) {
            val cnf = payload["cnf"] as Map<*, *>
            val status = payload["status"] as? Map<*, *> ?: refuse()
            val list = status["status_list"] as? Map<*, *> ?: refuse()
            if (cnf.keys != setOf("jwk") || jwk != expected || status.keys != setOf("status_list") ||
                list.keys != setOf("idx", "uri") || (list["idx"] as? Long)?.let { it in 0L..16_383L } != true
            ) refuse()
            val uri = LiveCredentialWire.httpsUri(list["uri"])
            if (pidRunId != null) {
                LiveCredentialWire.pidStatusReference(uri, list["idx"] as Long, "pid-sd-jwt", pidRunId, pidStatusOrigin)
                (pidSigningHistory ?: throw LiveRefusal(LiveIssue.TRUST_REQUIRED)).requireAuthorized(
                    pidRunId, PidSigningHistory.SD_JWT, chain.first(), notBefore,
                )
            }
        }


        val encoder = Base64.getUrlEncoder().withoutPadding()
        val disclosuresByDigest = LinkedHashMap<String, ParsedDisclosure>(disclosures.size)
        for (disclosure in disclosures) {
            val digest = encoder.encodeToString(MessageDigest.getInstance("SHA-256").digest(disclosure.toByteArray(Charsets.US_ASCII)))
            val array = runCatching { bg.openwallet.androidwallet.WalletWireJson.decodeResponseArray(decoder.decode(disclosure)) }.getOrElse { refuse() }
            if (array.size != 2 && array.size != 3) refuse()
            val salt = array[0] as? String
            if (salt.isNullOrEmpty()) refuse()
            if (isPid) {
                val saltBytes = runCatching { decoder.decode(salt) }.getOrElse { refuse() }
                if (array.size != 3 || saltBytes.size != 16 || encoder.encodeToString(saltBytes) != salt ||
                    !validPidDisclosure(array[1] as? String ?: refuse(), array[2])
                ) refuse()
            }
            val parsed = if (array.size == 3) {
                val name = array[1] as? String ?: refuse()
                if (name == "_sd" || name == "..." || name == "_sd_alg") refuse()
                if (forbidSubAndJti && (name == "sub" || name == "jti")) refuse()
                ParsedDisclosure.ObjectClaim(name, array[2])
            } else {
                ParsedDisclosure.ArrayElement(array[1])
            }
            if (disclosuresByDigest.put(digest, parsed) != null) refuse()
        }

        val seenDigests = HashSet<String>()
        val usedDigests = HashSet<String>(disclosuresByDigest.size)
        val claims = HashSet<String>(disclosuresByDigest.size)

        val resolver = object {
            fun resolveObjectNode(raw: Map<*, *>, depth: Int, pathPrefix: String): Map<String, Any?> {
                if (depth > MAX_NESTING_DEPTH) refuse()
                // RFC 9901 §4.1.1: _sd_alg is permitted only at the top level of the SD-JWT payload.
                if (depth > 0 && "_sd_alg" in raw) refuse()
                val result = LinkedHashMap<String, Any?>()
                for ((rawKey, value) in raw) {
                    val key = rawKey as? String ?: refuse()
                    if (key == "_sd") continue
                    val childPath = if (pathPrefix.isEmpty()) key else "$pathPrefix.$key"
                    result[key] = resolveNode(value, depth + 1, childPath)
                }
                if ("_sd" in raw) {
                    val sdEntries = raw["_sd"] as? List<*> ?: refuse()
                    for (entry in sdEntries) {
                        val digest = entry as? String ?: refuse()
                        if (!seenDigests.add(digest)) refuse()
                        val disclosure = disclosuresByDigest[digest] ?: continue
                        if (disclosure !is ParsedDisclosure.ObjectClaim) refuse()
                        if (!usedDigests.add(digest)) refuse()
                        if (disclosure.name == "_sd" || disclosure.name == "..." || disclosure.name == "_sd_alg" || disclosure.name in result) refuse()
                        val childPath = if (pathPrefix.isEmpty()) disclosure.name else "$pathPrefix.${disclosure.name}"
                        claims.add(childPath)
                        result[disclosure.name] = resolveNode(disclosure.value, depth + 1, childPath)
                    }
                }
                return result
            }

            fun resolveArrayNode(raw: List<*>, depth: Int, pathPrefix: String): List<Any?> {
                if (depth > MAX_NESTING_DEPTH) refuse()
                val result = ArrayList<Any?>(raw.size)
                for (element in raw) {
                    if (element is Map<*, *> && "..." in element) {
                        if (element.size != 1) refuse()
                        val digest = element["..."] as? String ?: refuse()
                        if (!seenDigests.add(digest)) refuse()
                        val disclosure = disclosuresByDigest[digest] ?: continue
                        if (disclosure !is ParsedDisclosure.ArrayElement) refuse()
                        if (!usedDigests.add(digest)) refuse()
                        val elemPath = if (pathPrefix.isEmpty()) "[${result.size}]" else "$pathPrefix[${result.size}]"
                        claims.add(elemPath)
                        result.add(resolveNode(disclosure.value, depth + 1, elemPath))
                    } else {
                        val elemPath = if (pathPrefix.isEmpty()) "[${result.size}]" else "$pathPrefix[${result.size}]"
                        result.add(resolveNode(element, depth + 1, elemPath))
                    }
                }
                return result
            }

            fun resolveNode(value: Any?, depth: Int, pathPrefix: String): Any? = when (value) {
                is Map<*, *> -> resolveObjectNode(value, depth, pathPrefix)
                is List<*> -> resolveArrayNode(value, depth, pathPrefix)
                else -> value
            }
        }

        val disclosed = resolver.resolveObjectNode(payload, 0, "")
        if (usedDigests.size != disclosuresByDigest.size) refuse()
        if (isPid && (claims != pidClaims && claims != pidClaims + "picture" ||
                (payload["_sd"] as? List<*>)?.size != disclosures.size)) refuse()


        val statusList = ((payload["status"] as? Map<*, *>)?.get("status_list") as? Map<*, *>)
        if (membershipPolicy != null) {
            val status = payload["status"] as? Map<*, *> ?: refuse()
            val list = statusList ?: refuse()
            val uri = URI(LiveCredentialWire.httpsUri(list["uri"]))
            val runPath = membershipRunId?.let(Regex::escape) ?: "[A-Za-z0-9_-]{1,64}"
            val embedded = payload["disclosure_policy"] as? Map<*, *> ?: refuse()
            if (payload.keys != setOf("iss", "vct", "iat", "nbf", "exp", "_sd_alg", "_sd", "cnf", "status", "disclosure_policy") ||
                payload["iat"] !is Long || payload["nbf"] != payload["iat"] || payload["_sd_alg"] != "sha-256" ||
                claims != setOf("member") || disclosed["member"] != true ||
                status.keys != setOf("status_list") || list.keys != setOf("idx", "uri") ||
                (list["idx"] as? Long)?.let { it in 0L until 16_384L } != true ||
                uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null ||
                !uri.hasSameOrigin(membershipStatusOrigin) ||
                uri.rawPath?.matches(Regex("/membership/$runPath/[A-Za-z0-9_-]{1,96}")) != true ||
                embedded != mapOf("rulebook" to membershipPolicy["rulebook"], "standard_pin" to membershipPolicy["standard_pin"],
                    "catalogue_reference" to catalogueReference, "claims" to listOf("member")) ||
                (membershipPolicy["disclosure_claims"] as? List<*>)?.contains("member") != true
            ) refuse()
        }
        return Verified(notBefore, expiry, claims, statusList?.get("idx") as? Long, statusList?.get("uri") as? String)
    }

    private val SUPPORTED_CA_CRITICAL_EXTENSIONS = setOf(
        "2.5.29.19", // BasicConstraints
        "2.5.29.15", // KeyUsage
        "2.5.29.14", // SubjectKeyIdentifier
        "2.5.29.35", // AuthorityKeyIdentifier
    )
    private val SUPPORTED_LEAF_CRITICAL_EXTENSIONS = setOf(
        "2.5.29.19", // BasicConstraints
        "2.5.29.15", // KeyUsage
        "2.5.29.37", // ExtendedKeyUsage
        "2.5.29.17", // SubjectAlternativeName
        "2.5.29.14", // SubjectKeyIdentifier
        "2.5.29.35", // AuthorityKeyIdentifier
    )
    private val PERMITTED_CREDENTIAL_SIGNER_EKUS = setOf(
        MdocIssuerSignedVerifier.DS_EKU_OID, // 1.0.18013.5.1.2 (mdoc/document signer)
        "2.5.29.37.0", // anyExtendedKeyUsage
    )

    internal fun verifyIssuerChain(
        chain: List<X509Certificate>,
        roots: List<X509Certificate>,
        expectedIssuer: String,
        now: Instant,
    ): Boolean = chainsToRoot(chain, roots, now) && matchesIssuerSan(chain.first(), expectedIssuer)

    private fun chainsToRoot(chain: List<X509Certificate>, roots: List<X509Certificate>, now: Instant): Boolean = runCatching {
        val at = Date.from(now)
        val leaf = chain.first()
        leaf.checkValidity(at)
        val hasEkuExtension = leaf.getExtensionValue("2.5.29.37") != null
        val ekus = leaf.extendedKeyUsage
        // RFC 5280 §4.2.1.12: a present EKU constrains permitted purposes regardless of criticality.
        val ekuPermitted = !hasEkuExtension || (ekus != null && ekus.isNotEmpty() && ekus.any { it in PERMITTED_CREDENTIAL_SIGNER_EKUS })
        require(
            leaf.basicConstraints < 0 &&
                leaf.keyUsage?.getOrNull(0) == true &&
                ekuPermitted &&
                !leaf.hasUnsupportedCriticalExtension() &&
                leaf.criticalExtensionOIDs.orEmpty().all { it in SUPPORTED_LEAF_CRITICAL_EXTENSIONS },
        )
        roots.any { root ->
            runCatching {
                root.checkValidity(at)
                require(root.basicConstraints >= 0 && root.keyUsage?.getOrNull(5) == true)
                val path = if (chain.size >= 2 && chain.last().encoded.contentEquals(root.encoded)) chain.dropLast(1) else chain
                for (i in 0 until path.lastIndex) {
                    val issuer = path[i + 1]
                    issuer.checkValidity(at)
                    require(
                        !issuer.hasUnsupportedCriticalExtension() &&
                            issuer.criticalExtensionOIDs.orEmpty().all { it in SUPPORTED_CA_CRITICAL_EXTENSIONS },
                    )
                    require(issuer.basicConstraints >= i && issuer.keyUsage?.getOrNull(5) == true)
                    require(path[i].issuerX500Principal == issuer.subjectX500Principal)
                    path[i].verify(issuer.publicKey)
                }
                val top = path.last()
                require(!top.encoded.contentEquals(root.encoded))
                require(root.basicConstraints >= path.size - 1)
                require(top.issuerX500Principal == root.subjectX500Principal)
                top.verify(root.publicKey)
                true
            }.getOrDefault(false)
        }
    }.getOrDefault(false)

    /**
     * RFC 9901 §7.1 / SD-JWT VC §3.5: the verified leaf certificate must bind the signing key to
     * [expectedIssuer] via a Subject Alternative Name `uniformResourceIdentifier` (tag 6, HTTPS
     * `:443` canonicalized) or exact case-insensitive `dNSName` (tag 2, no wildcards).
     */
    private fun matchesIssuerSan(leaf: X509Certificate, expectedIssuer: String): Boolean = runCatching {
        val expectedUri = parseUri(expectedIssuer)?.withoutDefaultHttpsPort() ?: return@runCatching false
        if (!expectedUri.scheme.equals("https", ignoreCase = true) ||
            expectedUri.host.isNullOrBlank() ||
            expectedUri.rawUserInfo != null ||
            expectedUri.rawQuery != null ||
            expectedUri.rawFragment != null
        ) {
            return@runCatching false
        }
        val expectedHost = expectedUri.host.lowercase(java.util.Locale.ROOT)
        if ('*' in expectedHost) return@runCatching false
        val expectedCanonical = expectedUri.toASCIIString()
        val sans = leaf.subjectAlternativeNames ?: return@runCatching false
        sans.any { entry ->
            val type = entry.getOrNull(0) as? Int ?: return@any false
            val value = entry.getOrNull(1) as? String ?: return@any false
            when (type) {
                2 -> value.isNotEmpty() && '*' !in value && value.equals(expectedHost, ignoreCase = true)
                6 -> {
                    val sanUri = parseUri(value)?.withoutDefaultHttpsPort() ?: return@any false
                    sanUri.scheme.equals("https", ignoreCase = true) &&
                        !sanUri.host.isNullOrBlank() &&
                        sanUri.rawUserInfo == null &&
                        sanUri.rawQuery == null &&
                        sanUri.rawFragment == null &&
                        sanUri.toASCIIString() == expectedCanonical
                }
                else -> false
            }
        }
    }.getOrDefault(false)
}

/**
 * Atomic PID pair-activation proof builder and receipt verifier (WAL-003, WAL-017, CTR-002).
 */
internal object LivePidPairActivation {
    const val ACTIVATION_PROOF_TYP = "application/vnd.bg-open-wallet.pid-pair-activation-proof.v1+jws"
    const val ACTIVATION_RECEIPT_TYP = "application/vnd.bg-open-wallet.pid-pair-activation-receipt.v1+jws"
    const val ORDERED_PAIR_DOMAIN = "BGOW_PID_ORDERED_PAIR_V1"
    const val ACTIVATION_DOMAIN = "BGOW_PID_PAIR_ACTIVATION_V1"
    const val ACTIVATION_RECEIPT_DOMAIN = "BGOW_PID_PAIR_ACTIVATION_RECEIPT_V1"
    const val PROFILE_ID = "onboarding-synthetic-v1"
    const val INITIAL_ACTIVATION_KIND = "INITIAL"
    const val INITIAL_PREDECESSOR_REFERENCE = "NONE_INITIAL"
    const val INITIAL_PREDECESSOR_DISPOSITION = "NOT_APPLICABLE"
    const val RECEIPT_KEY_ID_PREFIX = "pid-activation-receipt-signer."
    private const val RECEIPT_LIFETIME_SECONDS = 86_400L
    private val P256_N = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val P256_HALF_N = P256_N.shiftRight(1)
    private val urlEncoder = Base64.getUrlEncoder().withoutPadding()
    private val urlDecoder = Base64.getUrlDecoder()

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    fun jwkThumbprint(key: ECPublicKey): String =
        urlEncoder.encodeToString(MessageDigest.getInstance("SHA-256").digest(json(LiveCredentialProofs.jwk(key))))

    fun keyVersionId(publicKey: PublicKey): String =
        RECEIPT_KEY_ID_PREFIX + urlEncoder.encodeToString(MessageDigest.getInstance("SHA-256").digest(publicKey.encoded))

    fun orderedPairDigest(
        mdocBytes: ByteArray,
        mdocKey: ECPublicKey,
        sdJwtBytes: ByteArray,
        sdJwtKey: ECPublicKey,
    ): String {
        val payload = linkedMapOf<String, Any>(
            "credentials" to listOf(
                linkedMapOf(
                    "credential_configuration" to "PID_MDOC",
                    "credential_digest" to sha256Hex(mdocBytes),
                    "wallet_key_thumbprint" to jwkThumbprint(mdocKey),
                ),
                linkedMapOf(
                    "credential_configuration" to "PID_SD_JWT_VC",
                    "credential_digest" to sha256Hex(sdJwtBytes),
                    "wallet_key_thumbprint" to jwkThumbprint(sdJwtKey),
                ),
            ),
            "domain" to ORDERED_PAIR_DOMAIN,
        )
        return sha256Hex(json(payload))
    }

    fun activationPayloadBytes(
        runId: String,
        issuanceTransactionId: String,
        activationRequestId: String,
        activationChallenge: String,
        orderedPairDigest: String,
        lineage: PidActivationLineage = PidActivationLineage.initial,
    ): ByteArray = json(
        linkedMapOf(
            "activation_challenge" to activationChallenge,
            "activation_kind" to lineage.kind.name,
            "activation_request_id" to activationRequestId,
            "domain" to ACTIVATION_DOMAIN,
            "issuance_transaction_id" to issuanceTransactionId,
            "ordered_pair_digest" to orderedPairDigest,
            "predecessor_pair_reference" to lineage.predecessor,
            "profile_id" to PROFILE_ID,
            "run_id" to runId,
        ),
    )

    fun signProof(
        keys: LiveCredentialKeys,
        alias: String,
        publicKey: ECPublicKey,
        payloadJcsBytes: ByteArray,
    ): String {
        val header = json(
            linkedMapOf(
                "alg" to "ES256",
                "kid" to jwkThumbprint(publicKey),
                "typ" to ACTIVATION_PROOF_TYP,
            ),
        )
        val input = urlEncoder.encodeToString(header) + "." + urlEncoder.encodeToString(payloadJcsBytes)
        val signature = LiveCredentialProofs.derToP1363(keys.signDer(alias, input.toByteArray(Charsets.US_ASCII)))
        return input + "." + urlEncoder.encodeToString(signature)
    }

    /**
     * Verifies the compact ES256 pair-activation receipt JWS per WAL-017 and returns its lowercase
     * SHA-256 hex digest. Fails closed on any missing/forged/non-canonical/high-S/mismatched receipt.
     */
    fun verifyReceipt(
        receiptCompactJws: String,
        expectedRunId: String,
        expectedIssuanceId: String,
        expectedRequestId: String,
        expectedChallenge: String,
        expectedOrderedPairDigest: String,
        expectedProofDigests: List<String>,
        expectedActivatedAt: Instant,
        expectedExpiresAt: Instant,
        pinnedReceiptKey: ECPublicKey?,
        now: Instant,
        lineage: PidActivationLineage = PidActivationLineage.initial,
    ): String {
        fun refuse(): Nothing = throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        if (expectedProofDigests.size != 2) refuse()
        val parts = receiptCompactJws.split('.')
        if (parts.size != 3 || parts.any { it.isEmpty() || '=' in it || !it.matches(Regex("[A-Za-z0-9_-]+")) }) refuse()
        val headerBytes = runCatching { urlDecoder.decode(parts[0]) }.getOrElse { refuse() }
        val payloadBytes = runCatching { urlDecoder.decode(parts[1]) }.getOrElse { refuse() }
        val signatureBytes = runCatching { urlDecoder.decode(parts[2]) }.getOrElse { refuse() }
        if (urlEncoder.encodeToString(headerBytes) != parts[0] ||
            urlEncoder.encodeToString(payloadBytes) != parts[1] ||
            urlEncoder.encodeToString(signatureBytes) != parts[2]
        ) refuse()

        // WAL-017: reject high-S signatures and out-of-range scalars.
        if (signatureBytes.size != 64) refuse()
        val r = BigInteger(1, signatureBytes.copyOfRange(0, 32))
        val s = BigInteger(1, signatureBytes.copyOfRange(32, 64))
        if (r.signum() <= 0 || r >= P256_N || s.signum() <= 0 || s > P256_HALF_N) refuse()

        val header = runCatching { bg.openwallet.androidwallet.WalletWireJson.decodeResponseObject(headerBytes) }.getOrElse { refuse() }
        val payload = runCatching { bg.openwallet.androidwallet.WalletWireJson.decodeResponseObject(payloadBytes) }.getOrElse { refuse() }
        if (header["alg"] != "ES256" || header["typ"] != ACTIVATION_RECEIPT_TYP) refuse()
        val kid = (header["kid"] as? String)?.takeIf { it.startsWith(RECEIPT_KEY_ID_PREFIX) } ?: refuse()

        val signerKey = pinnedReceiptKey ?: refuse()
        if (header.keys != setOf("alg", "kid", "typ") ||
            !json(header.mapValues { it.value!! }).contentEquals(headerBytes) ||
            kid != keyVersionId(signerKey)
        ) refuse()

        val signatureOk = runCatching {
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(signerKey)
                update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
                verify(LiveCredentialProofs.p1363ToDer(signatureBytes))
            }
        }.getOrDefault(false)
        if (!signatureOk) refuse()

        val expectedKeys = setOf(
            "domain",
            "profile_id",
            "run_id",
            "issuance_transaction_id",
            "activation_request_id",
            "activation_challenge",
            "activation_kind",
            "predecessor_pair_reference",
            "ordered_pair_digest",
            "ordered_proof_digests",
            "predecessor_disposition",
            "predecessor_status_outbox_commit_reference",
            "activated_at",
            "expires_at",
        )
        if (payload.keys != expectedKeys) refuse()
        if (payload.values.any { it == null }) refuse()
        if (!json(payload.mapValues { it.value!! }).contentEquals(payloadBytes)) refuse()

        val activatedAt = runCatching { Instant.parse(payload["activated_at"] as String) }.getOrElse { refuse() }
        val expiresAt = runCatching { Instant.parse(payload["expires_at"] as String) }.getOrElse { refuse() }
        if (activatedAt != expectedActivatedAt || expiresAt != expectedExpiresAt) refuse()
        if (activatedAt.isAfter(now.plusSeconds(5)) || !now.isBefore(expiresAt)) refuse()
        if (expiresAt != activatedAt.plusSeconds(RECEIPT_LIFETIME_SECONDS)) refuse()

        if (payload["domain"] != ACTIVATION_RECEIPT_DOMAIN ||
            payload["profile_id"] != PROFILE_ID ||
            payload["run_id"] != expectedRunId ||
            payload["issuance_transaction_id"] != expectedIssuanceId ||
            payload["activation_request_id"] != expectedRequestId ||
            payload["activation_challenge"] != expectedChallenge ||
            payload["activation_kind"] != lineage.kind.name ||
            payload["predecessor_pair_reference"] != lineage.predecessor ||
            payload["ordered_pair_digest"] != expectedOrderedPairDigest ||
            payload["ordered_proof_digests"] != expectedProofDigests ||
            payload["predecessor_disposition"] != lineage.disposition
        ) {
            refuse()
        }
        try {
            lineage.requireStatusCommit(payload["predecessor_status_outbox_commit_reference"])
        } catch (_: IllegalArgumentException) {
            refuse()
        }
        return sha256Hex(receiptCompactJws.toByteArray(Charsets.US_ASCII))
    }
}

/** Encrypted (AES-GCM, no-backup) vault for live mDL/EHIC credentials plus the PID batch summary. */
internal class EncryptedLiveCredentialVault(
    private val storage: EncryptedWalletStorage,
    private val admitPid: (List<SingleUsePidInstance>) -> Int,
    private val pidRemaining: (Instant) -> Int,
    private val pidRoots: () -> List<X509Certificate>,
    private val eaaRoots: () -> List<X509Certificate> = pidRoots,
    private val pidValidUntil: () -> Instant? = { null },
    private val pidIssuerFallback: () -> String = { "" },
    private val clock: Clock = Clock.systemUTC(),
    private val pidLastMetadata: () -> PidBatchMetadata? = { null },
    private val admitPidWithIssuer: ((List<SingleUsePidInstance>, String) -> Int)? = null,
    private val admitPidWithMetadata: ((List<SingleUsePidInstance>, String, String?, String?) -> Int)? = null,
    private val admitVerifiedPair: ((PidPairBinding, SingleUsePidInstance, String, Instant, Boolean) -> Int)? = null,
    private val hasActivatedPair: (String) -> Boolean = { false },
    private val admitPoa: ((List<SingleUsePidInstance>, String, Boolean, Instant?) -> Int)? = null,
    private val poaCutoverAtLookup: ((String) -> Instant?)? = null,
    private val markPoaBlocked: ((Boolean) -> Unit)? = null,
    private val finishPoa: ((String) -> Unit)? = null,
    private val removeFromPool: ((String) -> Unit)? = null,
    private val retryPoolKeyDeletions: (() -> Unit)? = null,
) : LiveIssuedCredentialVault {
    private val lock = Mutex()
    private var lastAdmittedPid: PidSummary? = null

    override suspend fun admitPoaBatch(
        instances: List<SingleUsePidInstance>,
        epochId: String,
        retired: Boolean,
        cutoverAt: Instant?,
    ): Int = lock.withLock {
        (admitPoa ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE))(instances, epochId, retired, cutoverAt)
    }

    override suspend fun poaCutoverAt(epochId: String): Instant? = lock.withLock {
        poaCutoverAtLookup?.invoke(epochId)
    }

    override suspend fun markPoaRetirementBlocked(blocked: Boolean) {
        lock.withLock {
            markPoaBlocked?.invoke(blocked)
        }
    }

    override suspend fun finishPoaRetirement(epochId: String) = lock.withLock {
        (finishPoa ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE))(epochId)
    }

    override suspend fun retryKeyDeletions() { retryPoolKeyDeletions?.invoke() }

    override suspend fun pendingPidPair(): PendingLivePidPair? = lock.withLock { load().pendingPair }

    override suspend fun savePendingPidPair(pair: PendingLivePidPair?) = lock.withLock {
        save(load().copy(pendingPair = pair))
    }

    override suspend fun admitActivatedPair(
        pair: PidPairBinding, mdoc: SingleUsePidInstance, issuer: String, activatedAt: Instant, supersedePid: Boolean,
    ): Int = lock.withLock {
        val admit = admitVerifiedPair ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
        admit(pair, mdoc, issuer, activatedAt, supersedePid)
    }

    override fun pidPairAlreadyCommitted(issuanceId: String): Boolean = hasActivatedPair(issuanceId)

    override fun predecessorPairReference(): String? =
        pidLastMetadata()?.takeIf { it.receiptDigest != null && it.batchId?.let(hasActivatedPair) == true }?.batchId

    override fun pidIssuerRoots(): List<X509Certificate> = pidRoots()

    override fun eaaIssuerRoots(): List<X509Certificate> = eaaRoots()

    override suspend fun admitPidBatch(
        instances: List<SingleUsePidInstance>,
        issuer: String,
        batchId: String?,
        receiptDigest: String?,
    ): Int = lock.withLock {
        val admitted = try {
            admitPidWithMetadata?.invoke(instances, issuer, batchId, receiptDigest)
                ?: admitPidWithIssuer?.invoke(instances, issuer)
                ?: admitPid(instances)
        } catch (_: IllegalArgumentException) {
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        } catch (_: java.security.GeneralSecurityException) {
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        val issuedAt = clock.instant().epochSecond
        val poolMeta = pidLastMetadata()
        val poolExpiry = pidValidUntil()?.takeIf { it != Instant.MAX }?.epochSecond
        val batchExpiry = instances.map { it.validUntil }.filter { it != Instant.MAX }.maxOrNull()?.epochSecond
        val generation = poolMeta?.batchGeneration ?: ((lastAdmittedPid?.batchGeneration ?: 0L) + 1L)
        val fallbackSummary = PidSummary(
            issuer = issuer,
            batchCount = maxOf(poolMeta?.batchCount ?: 0, (lastAdmittedPid?.batchCount ?: 0) + admitted),
            issuedAt = issuedAt,
            validUntil = poolExpiry ?: batchExpiry ?: poolMeta?.expiresAtEpochSeconds ?: lastAdmittedPid?.validUntil ?: issuedAt,
            batchGeneration = generation,
            batchId = batchId ?: poolMeta?.batchId,
            receiptDigest = receiptDigest ?: poolMeta?.receiptDigest ?: lastAdmittedPid?.receiptDigest,
        )
        lastAdmittedPid = fallbackSummary
        // The instances are pooled (and own their keys) from here on. The display summary is
        // best-effort: a storage failure must never make the caller destroy already-pooled keys.
        runCatching {
            val state = load()
            val validUntil = poolExpiry ?: batchExpiry ?: poolMeta?.expiresAtEpochSeconds ?: state.pid?.validUntil ?: issuedAt
            val summary = PidSummary(
                issuer = issuer,
                batchCount = maxOf(poolMeta?.batchCount ?: 0, (state.pid?.batchCount ?: 0) + admitted),
                issuedAt = issuedAt,
                validUntil = validUntil,
                batchGeneration = generation,
                batchId = batchId ?: poolMeta?.batchId ?: state.pid?.batchId,
                receiptDigest = receiptDigest ?: poolMeta?.receiptDigest ?: state.pid?.receiptDigest,
            )
            lastAdmittedPid = summary
            save(state.copy(pid = summary))
        }
        admitted
    }

    override suspend fun storeExtended(credential: StoredLiveCredential): List<String> = lock.withLock {
        val state = load()
        val replaced = state.extended.filter { it.kind == credential.kind }.map { it.keyAlias }
        save(state.copy(extended = state.extended.filterNot { it.kind == credential.kind } + credential))
        replaced.filter { it != credential.keyAlias }.distinct()
    }

    override suspend fun remove(kind: CredentialKind, id: String?, destroy: (String) -> Unit) = lock.withLock {
        val state = load()
        val clearPid = kind == CredentialKind.PID
        val docType = when (kind) {
            CredentialKind.PID -> MdocIssuerSignedVerifier.PID_DOC_TYPE
            CredentialKind.AGE -> MdocIssuerSignedVerifier.AGE_DOC_TYPE
            else -> null
        }
        val rows = state.extended.filter { it.kind == kind && (id == null || id == "${it.kind.name}-${it.keyAlias}") }
        val pending = state.pendingPair
        val pendingAliases = if (clearPid && pending != null) listOf(pending.mdoc.keyAlias, pending.sdJwtAlias) else emptyList()
        val deletions = state.keyDeletions + rows.map(StoredLiveCredential::keyAlias) + pendingAliases
        val next = state.copy(
            pid = state.pid.takeUnless { clearPid }, pendingPair = pending.takeUnless { clearPid },
            extended = state.extended - rows.toSet(), keyDeletions = deletions,
        )
        if (docType != null) (removeFromPool ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE))(docType)
        save(next)
        if (clearPid) lastAdmittedPid = null
        deletions.forEach(destroy)
        if (deletions.isNotEmpty()) save(next.copy(keyDeletions = emptySet()))
    }

    override suspend fun credentials(): List<WalletCredential> = lock.withLock {
        val state = load()
        val now = clock.instant()
        val remaining = pidRemaining(now)
        val poolExpiry = pidValidUntil()?.takeIf { it != Instant.MAX }?.epochSecond
        val poolMeta = pidLastMetadata()
        buildList {
            val pid = resolvePidSummary(state.pid, poolMeta, lastAdmittedPid, remaining, poolExpiry, now)
            pid?.let { summary ->
                val validUntil = poolExpiry ?: summary.validUntil ?: summary.issuedAt
                val validFrom = minOf(summary.issuedAt, validUntil)
                add(
                    WalletCredential(
                        kind = CredentialKind.PID,
                        issuer = summary.issuer,
                        validFrom = validFrom,
                        validUntil = validUntil,
                        claims = emptyMap(),
                        receiptDigest = summary.receiptDigest,
                        batchCount = maxOf(summary.batchCount, remaining),
                        remainingCount = remaining,
                    ),
                )
            }
            state.extended.forEach { stored ->
                add(
                    WalletCredential(
                        kind = stored.kind, issuer = stored.issuer, validFrom = stored.validFrom.epochSecond,
                        validUntil = stored.validUntil.epochSecond, claims = emptyMap(), id = "${stored.kind.name}-${stored.keyAlias}",
                    ),
                )
            }
        }
    }

    private fun resolvePidSummary(
        stored: PidSummary?,
        poolMeta: PidBatchMetadata?,
        inMemory: PidSummary?,
        remaining: Int,
        poolExpiry: Long?,
        now: Instant,
    ): PidSummary? {
        val poolSummary = poolMeta?.let { meta ->
            val validUntil = poolExpiry ?: meta.expiresAtEpochSeconds
            PidSummary(
                issuer = meta.issuer?.takeIf { it.isNotBlank() } ?: stored?.issuer ?: inMemory?.issuer ?: pidIssuerFallback(),
                batchCount = maxOf(meta.batchCount, remaining),
                issuedAt = meta.issuedAtEpochSeconds,
                validUntil = validUntil,
                batchGeneration = meta.batchGeneration.takeIf { it > 0L },
                batchId = meta.batchId,
                receiptDigest = meta.receiptDigest ?: stored?.receiptDigest ?: inMemory?.receiptDigest,
            )
        }
        val preferred = listOfNotNull(stored, poolSummary, inMemory).reduceOrNull { current, candidate ->
            if (isNewerSummary(candidate, current)) {
                candidate.copy(
                    issuer = candidate.issuer.ifBlank { current.issuer },
                    batchCount = maxOf(candidate.batchCount, current.batchCount),
                    receiptDigest = candidate.receiptDigest ?: current.receiptDigest,
                )
            } else {
                current.copy(
                    issuer = current.issuer.ifBlank { candidate.issuer },
                    batchCount = maxOf(current.batchCount, candidate.batchCount),
                    receiptDigest = current.receiptDigest ?: candidate.receiptDigest,
                )
            }
        }
        if (preferred != null) return preferred
        if (remaining > 0 || poolExpiry != null) {
            val validUntil = poolExpiry ?: now.epochSecond
            return PidSummary(
                issuer = pidIssuerFallback(),
                batchCount = remaining,
                issuedAt = minOf(now.epochSecond, validUntil),
                validUntil = validUntil,
            )
        }
        return null
    }

    private fun isNewerSummary(candidate: PidSummary, current: PidSummary): Boolean {
        val candidateGen = candidate.batchGeneration ?: 0L
        val currentGen = current.batchGeneration ?: 0L
        if (candidateGen != currentGen && (candidateGen > 0L || currentGen > 0L)) {
            return candidateGen > currentGen
        }
        if (candidate.issuedAt != current.issuedAt) return candidate.issuedAt > current.issuedAt
        val candidateExpiry = candidate.validUntil ?: Long.MIN_VALUE
        val currentExpiry = current.validUntil ?: Long.MIN_VALUE
        if (candidateExpiry != currentExpiry) return candidateExpiry > currentExpiry
        if (candidate.batchCount != current.batchCount) return candidate.batchCount > current.batchCount
        return candidate.batchId != null && current.batchId == null
    }

    private data class PidSummary(
        val issuer: String,
        val batchCount: Int,
        val issuedAt: Long,
        val validUntil: Long? = null,
        val batchGeneration: Long? = null,
        val batchId: String? = null,
        val receiptDigest: String? = null,
    )
    private data class State(
        val pid: PidSummary? = null,
        val extended: List<StoredLiveCredential> = emptyList(),
        val pendingPair: PendingLivePidPair? = null,
        val keyDeletions: Set<String> = emptySet(),
    )

    private fun load(): State {
        val sealed = storage.read() ?: return State()
        val plain = storage.open(sealed, AAD)
        return try {
            val root = objectOf(plain)
            val explicitSeconds = (root["v"] as? Long)?.let { it >= SCHEMA_VERSION } == true ||
                root["time_unit"] == TIME_UNIT_SECONDS
            val pid = (root["pid"] as? Map<*, *>)?.let {
                PidSummary(
                    issuer = it["issuer"] as String,
                    batchCount = (it["batch_count"] as Long).toInt(),
                    issuedAt = normalizeEpochSeconds(it["issued_at"] as Long, explicitSeconds),
                    validUntil = (it["valid_until"] as? Long)?.let { raw -> normalizeEpochSeconds(raw, explicitSeconds) },
                    batchGeneration = it["batch_generation"] as? Long,
                    batchId = it["batch_id"] as? String,
                    receiptDigest = it["receipt_digest"] as? String,
                )
            }
            val extended = (root["extended"] as? List<*>).orEmpty().map { entry ->
                val item = entry as Map<*, *>
                StoredLiveCredential(
                    kind = CredentialKind.valueOf(item["kind"] as String),
                    issuer = item["issuer"] as String,
                    validFrom = instantFromEpoch(item["valid_from"] as Long, explicitSeconds),
                    validUntil = instantFromEpoch(item["valid_until"] as Long, explicitSeconds),
                    keyAlias = item["key_alias"] as String,
                    format = item["format"] as String,
                    credential = item["credential"] as String,
                    statusIndex = item["status_idx"] as? Long,
                    statusUri = item["status_uri"] as? String,
                )
            }
            val pending = (root["pending_pid_pair"] as? Map<*, *>)?.let { row ->
                PendingLivePidPair(
                    row["run_id"] as String, row["issuer"] as String, URI(row["endpoint"] as String),
                    row["issuance_id"] as String, row["pair_digest"] as String,
                    (row["request_body"] as? String)?.let { body ->
                        LivePidActivationSubmission(
                            row["request_id"] as String, row["challenge"] as String,
                            (row["proof_digests"] as List<*>).map { it as String },
                            Base64.getDecoder().decode(body), (row["challenge_expires_at"] as? String)?.let(Instant::parse),
                        )
                    },
                    EncryptedPidBatchPoolStore.decodeInstance(row["mdoc"] as Map<*, *>),
                    row["sd_jwt"] as String, row["sd_jwt_alias"] as String,
                    (row["activation_kind"] as? String)?.let { kind ->
                        PidActivationLineage(PidActivationLineage.Kind.valueOf(kind), row["predecessor"] as String,
                            row["lost_unit_status_commit"] as? String)
                    } ?: PidActivationLineage.initial,
                    discarding = row["discarding"] == true,
                )
            }
            State(pid, extended, pending, (root["key_deletions"] as? List<*>).orEmpty().map { it as String }.toSet())
        } finally {
            plain.fill(0)
        }
    }

    private fun save(state: State) {
        val document = buildMap<String, Any> {
            put("v", SCHEMA_VERSION)
            put("time_unit", TIME_UNIT_SECONDS)
            put("key_deletions", state.keyDeletions.sorted())
            state.pendingPair?.let { pending ->
                put("pending_pid_pair", buildMap {
                    put("run_id", pending.runId)
                    put("activation_kind", pending.lineage.kind.name)
                    if (pending.discarding) put("discarding", true)
                    put("predecessor", pending.lineage.predecessor)
                    pending.lineage.lostUnitStatusCommit?.let { put("lost_unit_status_commit", it) }
                    put("issuer", pending.issuer)
                    put("endpoint", pending.endpoint.toASCIIString())
                    put("issuance_id", pending.issuanceId)
                    put("pair_digest", pending.orderedPairDigest)
                    put("mdoc", EncryptedPidBatchPoolStore.encodeInstance(pending.mdoc))
                    put("sd_jwt", pending.sdJwt)
                    put("sd_jwt_alias", pending.sdJwtAlias)
                    pending.submission?.let {
                        put("request_id", it.requestId)
                        put("challenge", it.challenge)
                        put("proof_digests", it.proofDigests)
                        put("request_body", Base64.getEncoder().encodeToString(it.requestBody))
                        it.expiresAt?.let { expiry -> put("challenge_expires_at", expiry.toString()) }
                    }
                })
            }
            state.pid?.let { pid ->
                put(
                    "pid",
                    buildMap<String, Any> {
                        put("issuer", pid.issuer)
                        put("batch_count", pid.batchCount.toLong())
                        put("issued_at", pid.issuedAt)
                        pid.validUntil?.let { put("valid_until", it) }
                        pid.batchGeneration?.let { put("batch_generation", it) }
                        pid.batchId?.let { put("batch_id", it) }
                        pid.receiptDigest?.let { put("receipt_digest", it) }
                    },
                )
            }
            put(
                "extended",
                state.extended.map { item ->
                    buildMap<String, Any> {
                        put("kind", item.kind.name)
                        put("issuer", item.issuer)
                        put("valid_from", item.validFrom.epochSecond)
                        put("valid_until", item.validUntil.epochSecond)
                        put("key_alias", item.keyAlias)
                        put("format", item.format)
                        put("credential", item.credential)
                        item.statusIndex?.let { put("status_idx", it) }
                        item.statusUri?.let { put("status_uri", it) }
                    }
                },
            )
        }
        storage.write(storage.seal(json(document), AAD))
    }

    private companion object {
        val AAD = "bg.openwallet.wallet.live.credentials.v1".toByteArray(Charsets.US_ASCII)
        private const val SCHEMA_VERSION = 2L
        private const val TIME_UNIT_SECONDS = "seconds"
        // Legacy v1 records without an explicit time_unit may contain modern epoch-millisecond
        // timestamps (>= 10^12 = 2001-09-09 in ms; 10^12 seconds is year 33,658).
        private const val LEGACY_EPOCH_MILLIS_THRESHOLD = 1_000_000_000_000L

        private fun normalizeEpochSeconds(raw: Long, explicitSeconds: Boolean): Long =
            if (!explicitSeconds && (raw >= LEGACY_EPOCH_MILLIS_THRESHOLD || raw <= -LEGACY_EPOCH_MILLIS_THRESHOLD)) {
                Math.floorDiv(raw, 1_000L)
            } else {
                raw
            }

        private fun instantFromEpoch(raw: Long, explicitSeconds: Boolean): Instant =
            if (!explicitSeconds && (raw >= LEGACY_EPOCH_MILLIS_THRESHOLD || raw <= -LEGACY_EPOCH_MILLIS_THRESHOLD)) {
                Instant.ofEpochMilli(raw)
            } else {
                Instant.ofEpochSecond(raw)
            }
    }
}

/** Android Keystore credential keys: P-256, StrongBox when available, otherwise TEE. */
internal class AndroidKeystoreCredentialKeys(context: Context, private val prompt: PlatformSigningPrompt) : LiveCredentialKeys {
    private val hardware by lazy { AndroidHardwareKeyBackend(context) }
    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    override fun generate(alias: String): PublicKey {
        require(alias.startsWith(ALIAS_PREFIX))
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        return try {
            generator.initialize(keySpec(alias, strongBox = true, Build.VERSION.SDK_INT))
            generator.generateKeyPair().public
        } catch (_: StrongBoxUnavailableException) {
            generator.initialize(keySpec(alias, strongBox = false, Build.VERSION.SDK_INT))
            generator.generateKeyPair().public
        }
    }

    override fun generateHolder(alias: String, nonce: String): LiveHolderKey {
        require(isAttestedHolder(alias))
        check(!hardware.contains(alias)) { "Duplicate credential holder key" }
        val challenge = attestationChallenge(nonce)
        return generateHardwareKey(hardware, alias, biometric = true, challenge) { _, _ ->
            val chain = hardware.certificateChain(alias)
            check(chain.size >= 2) { "Android holder key attestation chain unavailable" }
            LiveHolderKey(alias, checkNotNull(publicKey(alias)), chain)
        }
    }

    override fun publicKey(alias: String): PublicKey? = keyStore().getCertificate(alias)?.publicKey

    override fun certificateChain(alias: String): List<ByteArray> = runCatching {
        hardware.certificateChain(alias)
    }.getOrDefault(emptyList())

    override fun signDer(alias: String, payload: ByteArray): ByteArray {
        val key = keyStore().getKey(alias, null) as? PrivateKey ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        return Signature.getInstance("SHA256withECDSA").run {
            initSign(key)
            if (isAttestedHolder(alias)) prompt.authenticate(this)
            update(payload)
            sign()
        }
    }

    override fun destroy(alias: String) {
        keyStore().deleteEntry(alias)
    }

    companion object {
        const val ALIAS_PREFIX = "bgow.wallet.credential."
        private const val PID_AUTH_WINDOW_SECONDS = 60
        private val holderPrefixes = listOf("pid", "mdl", "ehic", "poa", "membership").map { ALIAS_PREFIX + it + ".attested." }

        fun isAttestedHolder(alias: String): Boolean = holderPrefixes.any(alias::startsWith)

        fun attestationChallenge(nonce: String): ByteArray {
            require(nonce.length in 1..LiveCredentialWire.MAX_NONCE_BYTES && nonce.matches(Regex("[A-Za-z0-9_.-]+")))
            return if ('.' in nonce) MessageDigest.getInstance("SHA-256").digest(nonce.toByteArray(Charsets.US_ASCII))
                else Base64.getUrlDecoder().decode(nonce).also { require(it.size == 32) }
        }

        internal data class KeyPolicy(val unlockedDeviceRequired: Boolean, val authWindowSeconds: Int)

        internal fun keyPolicy(alias: String): KeyPolicy =
            if (alias.startsWith(ALIAS_PREFIX + "pid.")) KeyPolicy(true, PID_AUTH_WINDOW_SECONDS)
            else KeyPolicy(false, 0)

        @Suppress("DEPRECATION")
        internal fun keySpec(alias: String, strongBox: Boolean, sdk: Int): KeyGenParameterSpec {
            val policy = keyPolicy(alias)
            return KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setIsStrongBoxBacked(strongBox)
                .setUnlockedDeviceRequired(policy.unlockedDeviceRequired)
                .setUserAuthenticationRequired(policy.authWindowSeconds > 0)
                .apply {
                    if (policy.authWindowSeconds > 0) {
                        if (sdk >= Build.VERSION_CODES.R) {
                            setUserAuthenticationParameters(
                                policy.authWindowSeconds,
                                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                            )
                        } else {
                            setUserAuthenticationValidityDurationSeconds(policy.authWindowSeconds)
                        }
                    }
                }
                .build()
        }
    }
}

/** Session-owned hooks the gateway factory uses to build the live credential vault. */
internal class LiveCredentialHooks {
    @Volatile var admitPid: (List<SingleUsePidInstance>) -> Int = { throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE) }
    @Volatile var retryPoolKeyDeletions: (() -> Unit)? = null
    @Volatile var removeFromPool: ((String) -> Unit)? = null
    @Volatile var admitPoa: ((List<SingleUsePidInstance>, String, Boolean, Instant?) -> Int)? = null
    @Volatile var poaCutoverAt: ((String) -> Instant?)? = null
    @Volatile var markPoaRetirementBlocked: ((Boolean) -> Unit)? = null
    @Volatile var finishPoa: ((String) -> Unit)? = null
    @Volatile var admitPidWithIssuer: ((List<SingleUsePidInstance>, String) -> Int)? = null
    @Volatile var admitPidWithMetadata: ((List<SingleUsePidInstance>, String, String?, String?) -> Int)? = null
    @Volatile var hasActivatedPair: (String) -> Boolean = { false }
    @Volatile var admitVerifiedPair: ((PidPairBinding, SingleUsePidInstance, String, Instant, Boolean) -> Int)? = null
    @Volatile var pidRemaining: (Instant) -> Int = { 0 }
    @Volatile var pidValidUntil: () -> Instant? = { null }
    @Volatile var pidLastMetadata: () -> PidBatchMetadata? = { null }
    @Volatile var pidIssuerRoots: () -> List<X509Certificate> = { emptyList() }
    @Volatile var eaaIssuerRoots: () -> List<X509Certificate> = { emptyList() }

    fun vault(storage: EncryptedWalletStorage, defaultPidIssuer: String = ""): LiveIssuedCredentialVault =
        EncryptedLiveCredentialVault(
            storage,
            { admitPid(it) },
            { now -> pidRemaining(now) },
            { pidIssuerRoots() },
            { eaaIssuerRoots() },
            { pidValidUntil() },
            { defaultPidIssuer },
            pidLastMetadata = { pidLastMetadata() },
            admitPidWithIssuer = { instances, issuer ->
                admitPidWithIssuer?.invoke(instances, issuer) ?: admitPid(instances)
            },
            hasActivatedPair = { hasActivatedPair(it) },
            retryPoolKeyDeletions = { retryPoolKeyDeletions?.invoke() },
            removeFromPool = { type -> (removeFromPool ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE))(type) },
            admitPoa = { instances, epoch, retire, cutoverAt ->
                admitPoa?.invoke(instances, epoch, retire, cutoverAt) ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
            },
            poaCutoverAtLookup = { epoch -> poaCutoverAt?.invoke(epoch) },
            markPoaBlocked = { blocked -> markPoaRetirementBlocked?.invoke(blocked) },
            finishPoa = { epoch -> (finishPoa ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE))(epoch) },
            admitVerifiedPair = { pair, mdoc, issuer, at, supersedePid ->
                admitVerifiedPair?.invoke(pair, mdoc, issuer, at, supersedePid) ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
            },
            admitPidWithMetadata = { instances, issuer, batchId, receiptDigest ->
                admitPidWithMetadata?.invoke(instances, issuer, batchId, receiptDigest)
                    ?: admitPidWithIssuer?.invoke(instances, issuer)
                    ?: admitPid(instances)
            },
        )

    companion object {
        fun storageId(scope: String): String = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(MessageDigest.getInstance("SHA-256").digest(scope.toByteArray(Charsets.UTF_8)))
    }
}
