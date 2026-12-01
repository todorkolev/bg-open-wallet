package bg.openwallet.validationservice

import bg.openwallet.infra.keys.JsonBoolean
import bg.openwallet.infra.keys.JsonObject
import java.nio.charset.StandardCharsets.US_ASCII
import java.time.Clock
import java.time.Duration
import java.time.Instant

private const val MEMBERSHIP_VCT = "urn:bg-open-wallet:synthetic:demo-membership:1"
private const val SCA_VCT = "urn:bg-open-wallet:synthetic:sca:1"

enum class FullCredentialType(val vct: String, val issuerOrigin: String, val maximumLifetime: Duration) {
    MEMBERSHIP(MEMBERSHIP_VCT, "https://membership.issuer.bg-open-wallet.test", Duration.ofHours(24)),
    PSP_SCA(SCA_VCT, "https://aspsp.bg-open-wallet.test", Duration.ofHours(24)),
}

/** Provided by the admitted release/provider projection and signed type-specific status cache.
 * Implementations consume only use-independently refreshed state.
 */
interface FullCredentialTrust {
    fun issuer(type: FullCredentialType, now: Instant): FullIssuerBinding?
    fun status(type: FullCredentialType, referenceUri: String, index: Int, now: Instant): LocalStatus
}

class FullIssuerBinding(
    val keyId: String,
    val leafSpkiSha256: String,
    val usableUntil: Instant,
    trustedRootDer: ByteArray,
) {
    private val root = trustedRootDer.copyOf()
    internal fun rootDer(): ByteArray = root.copyOf()
}

data class FullCredentialContext(val audience: String, val nonce: String)

data class ScaProofContext(
    val presentation: FullCredentialContext,
    val responseMode: String,
    val transactionHash: String,
    val consentExpiresAt: Instant,
)

enum class FullCredentialFinding {
    VALIDATED, MALFORMED_PRESENTATION, PROVIDER_NOT_ADMITTED, CREDENTIAL_INVALID, CREDENTIAL_EXPIRED,
    STATUS_UNAVAILABLE, CREDENTIAL_REVOKED, INVALID_HOLDER_BINDING, EXPIRED_CONSENT, TRANSACTION_MISMATCH,
    RESPONSE_MODE_MISMATCH, MISSING_FACTOR, DUPLICATE_FACTOR_CATEGORY, INVALID_FACTOR_METHOD, REPLAYED_JTI,
    REPLAY_CAPACITY_EXCEEDED,
}

/** No credential data, factor methods, identifiers or status references escape this boundary. */
class FullCredentialResult internal constructor(val finding: FullCredentialFinding) {
    val valid: Boolean get() = finding == FullCredentialFinding.VALIDATED
}

class FullSdJwtVerifier(private val clock: Clock, private val trust: FullCredentialTrust) {
    private val replay = mutableMapOf<String, Instant>()

    fun verifyMembership(token: String, context: FullCredentialContext): FullCredentialResult =
        verify(token, context, FullCredentialType.MEMBERSHIP, null)

    fun verifySca(token: String, context: ScaProofContext): FullCredentialResult =
        verify(token, context.presentation, FullCredentialType.PSP_SCA, context)

    private fun verify(
        token: String,
        context: FullCredentialContext,
        type: FullCredentialType,
        sca: ScaProofContext?,
    ): FullCredentialResult = try {
        verifyCredential(token, context, type, sca)
        FullCredentialResult(FullCredentialFinding.VALIDATED)
    } catch (failure: FullCredentialRefusal) {
        FullCredentialResult(failure.finding)
    } catch (failure: Refusal) {
        FullCredentialResult(when (failure.dimension) {
            FindingDimension.SYNTAX -> FullCredentialFinding.MALFORMED_PRESENTATION
            FindingDimension.TIME -> FullCredentialFinding.CREDENTIAL_EXPIRED
            FindingDimension.BINDING -> FullCredentialFinding.INVALID_HOLDER_BINDING
            else -> FullCredentialFinding.CREDENTIAL_INVALID
        })
    } catch (_: Exception) {
        FullCredentialResult(FullCredentialFinding.MALFORMED_PRESENTATION)
    }

    private fun verifyCredential(token: String, context: FullCredentialContext, type: FullCredentialType, sca: ScaProofContext?) {
        val now = clock.instant()
        val budget = Budget()
        requireFinding(sca == null || now < sca.consentExpiresAt, FullCredentialFinding.EXPIRED_CONSENT)
        requireFinding(token.length in 1..262_144 && token.all { it in '!'..'~' }, FullCredentialFinding.MALFORMED_PRESENTATION)
        val parts = token.split('~', limit = 65)
        requireFinding(parts.size in 2..64 && parts.first().isNotEmpty() && parts.last().isNotEmpty(),
            FullCredentialFinding.MALFORMED_PRESENTATION)
        val admitted = trust.issuer(type, now) ?: reject(FullCredentialFinding.PROVIDER_NOT_ADMITTED)
        requireFinding(now < admitted.usableUntil, FullCredentialFinding.PROVIDER_NOT_ADMITTED)
        val issuer = decodeJws(parts.first().toByteArray(US_ASCII))
        issuer.header.exact("alg", "kid", "typ", "x5c")
        requireFinding(issuer.header.string("alg") == "ES256" && issuer.header.string("typ") == "dc+sd-jwt" &&
            issuer.header.string("kid") == admitted.keyId, FullCredentialFinding.CREDENTIAL_INVALID)
        val root = parseCertificate(admitted.rootDer())
        val leaf = x5c(issuer.header, root, now).first()
        requireFinding(Digests.sha256Hex(leaf.publicKey.encoded) == admitted.leafSpkiSha256,
            FullCredentialFinding.PROVIDER_NOT_ADMITTED)
        verifyEs256(issuer, leaf.publicKey)
        val payload = issuer.payload
        when (type) {
            FullCredentialType.MEMBERSHIP -> {
                payload.exact("_sd", "_sd_alg", "cnf", "disclosure_policy", "exp", "iat", "iss", "nbf", "status", "vct")
                val disclosurePolicy = payload.obj("disclosure_policy")
                disclosurePolicy.exact("catalogue_reference", "claims", "rulebook", "standard_pin")
                requireFinding(
                    disclosurePolicy.string("rulebook").isNotBlank() &&
                        disclosurePolicy.string("catalogue_reference").isNotBlank() &&
                        disclosurePolicy.string("standard_pin").matches(Regex("[0-9a-f]{64}")) &&
                        disclosurePolicy.array("claims").strings() == listOf("member"),
                    FullCredentialFinding.CREDENTIAL_INVALID,
                )
            }
            FullCredentialType.PSP_SCA -> {
                payload.exact("_sd", "_sd_alg", "cnf", "exp", "iat", "iss", "nbf", "status", "vct")
            }
        }
        requireFinding(payload.string("vct") == type.vct && payload.string("iss") == type.issuerOrigin &&
            payload.string("_sd_alg") == "sha-256", FullCredentialFinding.CREDENTIAL_INVALID)
        val issued = epoch(payload.integer("iat"), "SD-JWT iat")
        val notBefore = epoch(payload.integer("nbf"), "SD-JWT nbf")
        val expires = epoch(payload.integer("exp"), "SD-JWT exp")
        requireFinding(issued == notBefore && issued <= now && now < expires && expires <= issued.plus(type.maximumLifetime) &&
            expires <= admitted.usableUntil && expires <= leaf.notAfter.toInstant(), FullCredentialFinding.CREDENTIAL_EXPIRED)

        val claims = SdJwtEngine.disclosures(payload, parts.subList(1, parts.lastIndex), budget)
        when (type) {
            FullCredentialType.MEMBERSHIP -> requireFinding(claims == mapOf("member" to JsonBoolean(true)),
                FullCredentialFinding.CREDENTIAL_INVALID)
            FullCredentialType.PSP_SCA -> requireFinding(claims.isEmpty(), FullCredentialFinding.CREDENTIAL_INVALID)
        }
        val additional = if (sca == null) emptyList() else SCA_KB_FIELDS
        val holder = try {
            SdJwtEngine.holderBinding(payload, token, parts.last(), context.audience, context.nonce, now, additional)
        } catch (failure: Refusal) {
            if (failure.dimension == FindingDimension.SYNTAX) throw failure
            reject(FullCredentialFinding.INVALID_HOLDER_BINDING)
        }
        validateStatus(payload.obj("status"), type, now)
        budget.check()
        if (sca != null) validateSca(holder, sca)
    }

    private fun validateStatus(status: JsonObject, type: FullCredentialType, now: Instant) {
        status.exact("status_list")
        val reference = status.obj("status_list")
        reference.exact("idx", "uri")
        val uri = reference.string("uri")
        val index = reference.integer("idx")
        requireFinding(uri.length in 1..512 && index in 0 until 16_384, FullCredentialFinding.STATUS_UNAVAILABLE)
        when (trust.status(type, uri, index.toInt(), now)) {
            LocalStatus.VALID -> Unit
            LocalStatus.UNKNOWN -> reject(FullCredentialFinding.STATUS_UNAVAILABLE)
            LocalStatus.INVALID, LocalStatus.SUSPENDED -> reject(FullCredentialFinding.CREDENTIAL_REVOKED)
        }
    }

    private fun validateSca(holder: JsonObject, context: ScaProofContext) {
        requireFinding(context.responseMode == "direct_post.jwt" && holder.string("response_mode") == context.responseMode,
            FullCredentialFinding.RESPONSE_MODE_MISMATCH)
        requireFinding(holder.string("transaction_data_hashes_alg") == "sha-256" &&
            holder.array("transaction_data_hashes").strings() == listOf(context.transactionHash) &&
            context.transactionHash.matches(Regex("[A-Za-z0-9_-]{43}")), FullCredentialFinding.TRANSACTION_MISMATCH)
        val factors = holder.array("amr").values
        if (factors.size < 2) reject(FullCredentialFinding.MISSING_FACTOR)
        val categories = mutableSetOf<String>()
        for (item in factors) {
            val factor = item as? JsonObject ?: reject(FullCredentialFinding.INVALID_FACTOR_METHOD)
            val category = factor.members.keys.singleOrNull() ?: reject(FullCredentialFinding.INVALID_FACTOR_METHOD)
            requireFinding(categories.add(category), FullCredentialFinding.DUPLICATE_FACTOR_CATEGORY)
            requireFinding(factor.string(category) in SCA_METHODS[category].orEmpty(), FullCredentialFinding.INVALID_FACTOR_METHOD)
        }
        requireFinding(categories == SCA_METHODS.keys, FullCredentialFinding.MISSING_FACTOR)
        val jti = holder.string("jti")
        requireFinding(jti.matches(Regex("[A-Za-z0-9_-]{22,128}")), FullCredentialFinding.INVALID_HOLDER_BINDING)
        claimJti(jti, context.consentExpiresAt)
    }

    @Synchronized
    private fun claimJti(jti: String, consentExpiresAt: Instant) {
        val now = clock.instant()
        requireFinding(now < consentExpiresAt, FullCredentialFinding.EXPIRED_CONSENT)
        replay.entries.removeIf { !now.isBefore(it.value) }
        val digest = Digests.sha256Hex("BGOW_TS12_KB_JTI_V1:$jti".toByteArray(US_ASCII))
        requireFinding(digest !in replay, FullCredentialFinding.REPLAYED_JTI)
        requireFinding(replay.size < 65_536, FullCredentialFinding.REPLAY_CAPACITY_EXCEEDED)
        replay[digest] = now.plusSeconds(86_400)
    }

    @Synchronized
    fun purgeExpired() { replay.entries.removeIf { !clock.instant().isBefore(it.value) } }

    @Synchronized
    internal fun replayEntries(): Int = replay.size

    private fun requireFinding(condition: Boolean, finding: FullCredentialFinding) { if (!condition) reject(finding) }
    private fun reject(finding: FullCredentialFinding): Nothing = throw FullCredentialRefusal(finding)

    private class FullCredentialRefusal(val finding: FullCredentialFinding) : RuntimeException()

    companion object {
        private val SCA_KB_FIELDS = listOf("amr", "jti", "response_mode", "transaction_data_hashes", "transaction_data_hashes_alg")
        private val SCA_METHODS = mapOf(
            "knowledge" to setOf("pin_less_than_6_digits", "pin_6_or_more_digits"),
            "possession" to setOf("other"),
        )
    }
}
