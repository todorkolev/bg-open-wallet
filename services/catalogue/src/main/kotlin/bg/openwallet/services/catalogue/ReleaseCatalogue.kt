package bg.openwallet.services.catalogue

import org.erdtman.jcs.JsonCanonicalizer
import tools.jackson.core.StreamReadFeature
import tools.jackson.core.json.JsonFactory
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.node.ObjectNode
import java.net.URI
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.Instant
import java.util.Base64

const val FULL_OVERLAY = "SYNTHETIC_FULL_V1"
const val MEMBERSHIP_PROFILE = "synthetic-generic-attestation-v1"
const val MEMBERSHIP_ISSUER = "https://membership.issuer.bg-open-wallet.test"
const val MEMBERSHIP_VCT = "urn:bg-open-wallet:synthetic:demo-membership:1"
const val CATALOGUE_NAMESPACE = "urn:bg-open-wallet:synthetic:catalogue:1"

enum class CatalogueReason {
    MISSING, UNSIGNED, RELEASE_SIGNATURE, DIGEST_MISMATCH, INVALID_DOCUMENT,
    NOT_YET_EFFECTIVE, EXPIRED, UNKNOWN, CONFLICT, ROLLBACK, SUPERSEDED, WITHDRAWN,
    SOURCE_NOT_ALLOWED, APPROVAL_REQUIRED, PROJECTION_UNAUTHORISED, PROFILE_BLOCKED,
}

class CatalogueRefusal(val reason: CatalogueReason) : IllegalStateException(reason.name)

internal fun refuse(reason: CatalogueReason): Nothing = throw CatalogueRefusal(reason)
internal val catalogueJson = ObjectMapper(JsonFactory.builder()
    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build())
internal val urlEncoder: Base64.Encoder = Base64.getUrlEncoder().withoutPadding()
internal val hexDigest = Regex("[a-f0-9]{64}")
internal val opaqueId = Regex("[A-Za-z0-9_-]{1,96}")
internal const val FIRST_SNAPSHOT = "NONE_INITIAL"

fun catalogueSha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
    .digest(bytes).joinToString("") { "%02x".format(it) }

internal fun decodeCatalogue(value: String): ByteArray = try {
    Base64.getUrlDecoder().decode(value).also { check(urlEncoder.encodeToString(it) == value) }
} catch (_: Exception) {
    refuse(CatalogueReason.INVALID_DOCUMENT)
}

internal fun exactCatalogueObject(bytes: ByteArray): ObjectNode {
    if (bytes.size !in 2..262_144) refuse(CatalogueReason.INVALID_DOCUMENT)
    return try {
        check(JsonCanonicalizer(bytes).encodedUTF8.contentEquals(bytes))
        catalogueJson.readTree(bytes) as ObjectNode
    } catch (_: Exception) {
        refuse(CatalogueReason.INVALID_DOCUMENT)
    }
}

internal fun ObjectNode.fields(vararg names: String): ObjectNode {
    if (propertyNames().toSet() != names.toSet()) refuse(CatalogueReason.INVALID_DOCUMENT)
    return this
}

internal fun JsonNode.string(name: String): String = get(name)?.takeIf { it.isString }?.asString()
    ?: refuse(CatalogueReason.INVALID_DOCUMENT)

internal fun JsonNode.instant(name: String): Instant = try {
    Instant.parse(string(name))
} catch (_: java.time.DateTimeException) {
    refuse(CatalogueReason.INVALID_DOCUMENT)
}

private fun JsonNode.positive(name: String): Long =
    get(name)?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()
        ?.takeIf { it in 1..9_007_199_254_740_991 } ?: refuse(CatalogueReason.INVALID_DOCUMENT)

private fun JsonNode.tokens(name: String, pattern: Regex): Set<String> {
    val rows = get(name)?.takeIf { it.isArray && it.size() <= 128 } ?: refuse(CatalogueReason.INVALID_DOCUMENT)
    val tokens = (0 until rows.size()).map { rows[it].takeIf { it.isString }?.asString()?.takeIf(pattern::matches)
        ?: refuse(CatalogueReason.INVALID_DOCUMENT) }
    if (tokens.size != tokens.distinct().size) refuse(CatalogueReason.CONFLICT)
    return java.util.Set.copyOf(tokens)
}

/** Signed release JWS, its bound profile index, and the three exact policy documents. */
class CatalogueEnvelope(
    val releaseManifest: String,
    profileIndex: ByteArray,
    definition: ByteArray,
    state: ByteArray,
    deployment: ByteArray,
    val proofProfile: ProofProfileDocuments? = null,
) {
    private val documents = listOf(profileIndex, definition, state, deployment).map(ByteArray::copyOf)
    fun profileIndex(): ByteArray = documents[0].copyOf()
    fun definition(): ByteArray = documents[1].copyOf()
    fun state(): ByteArray = documents[2].copyOf()
    fun deployment(): ByteArray = documents[3].copyOf()
}

enum class CatalogueState { APPROVED, WITHDRAWN }
enum class ProviderRole(val ts2Category: String?) {
    WRP_REGISTRAR("WRP registrar"), WALLET_PROVIDER("Wallet Provider/solution"),
    PID_PROVIDER("PID Provider"), RP_ACCESS_CA("RP Access-CA"), DEMO_MEMBERSHIP(null),
}

fun syntheticHttpsEndpoint(value: String): Boolean = try {
    val uri = URI(value)
    uri.scheme == "https" && uri.host?.endsWith(".bg-open-wallet.test") == true &&
        uri.userInfo == null && uri.port == -1 && uri.rawQuery == null && uri.rawFragment == null
} catch (_: java.net.URISyntaxException) {
    false
}

class MembershipPolicy internal constructor(
    val issuer: String,
    val issuerKeyId: String,
    val schema: String,
    val rulebook: String,
    val standardPin: String,
    val disclosureClaims: Set<String>,
    val modes: Set<String>,
)

class VerifiedCatalogue internal constructor(
    val version: Long,
    val reference: String,
    val previousReference: String,
    val state: CatalogueState,
    val effectiveFrom: Instant,
    val effectiveUntil: Instant,
    val releaseIssuedAt: Instant,
    val releaseExpiry: Instant,
    val definitionDigest: String,
    val membership: MembershipPolicy?,
    val providerRoles: Set<ProviderRole>,
    val sourceProfiles: Set<String>,
    internal val ageProof: VerifiedAgeProofProfile?,
) {
    fun requireCurrent(now: Instant): VerifiedCatalogue {
        if (now < effectiveFrom || now < releaseIssuedAt) refuse(CatalogueReason.NOT_YET_EFFECTIVE)
        if (now >= effectiveUntil || now >= releaseExpiry) refuse(CatalogueReason.EXPIRED)
        if (state == CatalogueState.WITHDRAWN) refuse(CatalogueReason.WITHDRAWN)
        return this
    }
}

/** Pins the existing release signer, the run, and locally admitted policy identifiers. */
class CatalogueVerifier(
    private val runId: String,
    private val releaseKeyId: String,
    private val releaseKey: ECPublicKey,
    private val acceptedRulebooks: Set<String>,
    private val acceptedStandardPins: Set<String>,
) {
    private val rulebooks = java.util.Set.copyOf(acceptedRulebooks)
    private val standardPins = java.util.Set.copyOf(acceptedStandardPins)

    init {
        require(opaqueId.matches(runId))
        val thumbprint = urlEncoder.encodeToString(MessageDigest.getInstance("SHA-256").digest(releaseKey.encoded))
        require(releaseKey.params.curve.field.fieldSize == 256 && releaseKeyId == "release-manifest-signer.$thumbprint")
        require(standardPins.all(hexDigest::matches))
    }

    fun verify(envelope: CatalogueEnvelope, now: Instant): VerifiedCatalogue =
        verifyStored(envelope).also {
            if (now < it.releaseIssuedAt) refuse(CatalogueReason.NOT_YET_EFFECTIVE)
            if (now >= it.releaseExpiry) refuse(CatalogueReason.EXPIRED)
        }

    internal fun verifyStored(envelope: CatalogueEnvelope): VerifiedCatalogue {
        val release = verifyRelease(envelope.releaseManifest)
        val releaseFrom = release.instant("issued_at")
        val releaseUntil = release.instant("expires_at")
        if (releaseFrom >= releaseUntil) refuse(CatalogueReason.INVALID_DOCUMENT)
        if (release.string("execution_overlay") != FULL_OVERLAY || release.string("run_id") != runId ||
            release.string("profile_id") != ComponentFoundation.PROFILE_ID) refuse(CatalogueReason.UNKNOWN)

        val indexBytes = envelope.profileIndex()
        requireCatalogueDigest(indexBytes, release.string("active_local_profile_manifest_digest"))
        val index = exactCatalogueObject(indexBytes)
        val indexFields = arrayOf("namespace", "snapshot_version", "previous_snapshot_reference",
            "definition_sha256", "state_sha256", "deployment_sha256")
        val proofBinding = index["proof_profile"]
        val optional = listOf("proof_profile", "migration_profile").filter(index::has)
        index.fields(*(indexFields + optional))
        if ((proofBinding == null) != (envelope.proofProfile == null)) refuse(CatalogueReason.MISSING)
        index["migration_profile"]?.let { row ->
            val policy = (row as? ObjectNode ?: refuse(CatalogueReason.INVALID_DOCUMENT))
                .fields("profile_id", "schema_sha256")
            if (policy.string("profile_id") != "synthetic-ts10-migration-v1" ||
                !hexDigest.matches(policy.string("schema_sha256"))) refuse(CatalogueReason.UNKNOWN)
        }
        if (index.string("namespace") != CATALOGUE_NAMESPACE) refuse(CatalogueReason.UNKNOWN)
        val version = index.positive("snapshot_version")
        val previous = index.string("previous_snapshot_reference")
        if (version == 1L && previous != FIRST_SNAPSHOT || version > 1L && !hexDigest.matches(previous)) {
            refuse(CatalogueReason.INVALID_DOCUMENT)
        }

        val definitionBytes = envelope.definition()
        val stateBytes = envelope.state()
        val deploymentBytes = envelope.deployment()
        val definitionDigest = index.string("definition_sha256")
        requireCatalogueDigest(definitionBytes, definitionDigest)
        requireCatalogueDigest(stateBytes, index.string("state_sha256"))
        requireCatalogueDigest(deploymentBytes, index.string("deployment_sha256"))
        val definition = exactCatalogueObject(definitionBytes).fields("membership", "provider_roles", "source_profiles")
        val state = exactCatalogueObject(stateBytes).fields("definition_sha256", "state", "effective_from", "effective_until")
        val deployment = exactCatalogueObject(deploymentBytes).fields("definition_sha256", "profile_id", "execution_overlay")
        if (state.string("definition_sha256") != definitionDigest || deployment.string("definition_sha256") != definitionDigest) {
            refuse(CatalogueReason.CONFLICT)
        }
        if (deployment.string("profile_id") != ComponentFoundation.PROFILE_ID ||
            deployment.string("execution_overlay") != FULL_OVERLAY) refuse(CatalogueReason.UNKNOWN)

        val from = state.instant("effective_from")
        val until = state.instant("effective_until")
        if (from >= until) refuse(CatalogueReason.INVALID_DOCUMENT)
        val lifecycle = CatalogueState.entries.firstOrNull { it.name == state.string("state") }
            ?: refuse(CatalogueReason.UNKNOWN)
        val roles = definition.tokens("provider_roles", opaqueId).map {
            ProviderRole.entries.firstOrNull { role -> role.name == it } ?: refuse(CatalogueReason.UNKNOWN)
        }
        val membership = definition["membership"].takeUnless { it.isNull }?.let(::membershipPolicy)
        return VerifiedCatalogue(version, catalogueSha256(indexBytes), previous, lifecycle, from, until,
            releaseFrom, releaseUntil, definitionDigest, membership, java.util.Set.copyOf(roles),
            definition.tokens("source_profiles", opaqueId), envelope.proofProfile?.let {
                ProofProfileRegistry.verify(proofBinding as? ObjectNode ?: refuse(CatalogueReason.INVALID_DOCUMENT), it)
            })
    }

    private fun membershipPolicy(node: JsonNode): MembershipPolicy {
        val row = (node as? ObjectNode ?: refuse(CatalogueReason.INVALID_DOCUMENT))
            .fields("issuer", "issuer_key_id", "profile_id", "vct", "rulebook", "schema", "standard_pin",
                "disclosure_claims", "modes")
        val rulebook = row.string("rulebook")
        val pin = row.string("standard_pin")
        val keyId = row.string("issuer_key_id")
        if (row.string("profile_id") != MEMBERSHIP_PROFILE || row.string("vct") != MEMBERSHIP_VCT ||
            row.string("issuer") != MEMBERSHIP_ISSUER || row.string("schema") != MEMBERSHIP_VCT ||
            !Regex("membership-credential-signer\\.[A-Za-z0-9_-]{43}").matches(keyId) ||
            rulebook !in rulebooks || pin !in standardPins) refuse(CatalogueReason.UNKNOWN)
        return MembershipPolicy(MEMBERSHIP_ISSUER, keyId, MEMBERSHIP_VCT, rulebook, pin,
            row.tokens("disclosure_claims", Regex("member")), row.tokens("modes", opaqueId))
    }

    private fun verifyRelease(compact: String): ObjectNode {
        if (compact.isBlank() || '.' !in compact) refuse(CatalogueReason.UNSIGNED)
        if (compact.length > 350_000) refuse(CatalogueReason.INVALID_DOCUMENT)
        val parts = compact.split('.')
        if (parts.size != 3 || parts[2].isBlank()) refuse(CatalogueReason.UNSIGNED)
        val signature = decodeCatalogue(parts[2])
        val valid = try {
            signature.size == 64 && Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(releaseKey)
                update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
                verify(signature)
            }
        } catch (_: java.security.GeneralSecurityException) {
            false
        }
        if (!valid) refuse(CatalogueReason.RELEASE_SIGNATURE)
        val header = exactCatalogueObject(decodeCatalogue(parts[0])).fields("alg", "typ", "kid")
        if (header.string("alg") != "ES256" || header.string("kid") != releaseKeyId ||
            header.string("typ") != "application/vnd.bg-open-wallet.release-manifest.v1+jws") {
            refuse(CatalogueReason.RELEASE_SIGNATURE)
        }
        return exactCatalogueObject(decodeCatalogue(parts[1]))
    }

}

internal fun requireCatalogueDigest(bytes: ByteArray, digest: String) {
    if (!hexDigest.matches(digest) || catalogueSha256(bytes) != digest) refuse(CatalogueReason.DIGEST_MISMATCH)
}

internal fun checkCatalogueSuccessor(
    prior: VerifiedCatalogue?,
    priorManifest: String?,
    next: VerifiedCatalogue,
    nextManifest: String,
    minimumVersion: Long,
): Boolean {
    if (next.version < minimumVersion || prior != null && next.version < prior.version) refuse(CatalogueReason.ROLLBACK)
    if (prior == null) {
        if (next.version == 1L && next.ageProof?.previousStateSha256 != null) refuse(CatalogueReason.CONFLICT)
        return false
    }
    if (next.releaseIssuedAt < prior.releaseIssuedAt) refuse(CatalogueReason.ROLLBACK)
    if (next.version == prior.version && next.reference != prior.reference ||
        next.version > prior.version && (next.version != prior.version + 1 ||
            next.previousReference != prior.reference)) refuse(CatalogueReason.CONFLICT)
    val previousProof = prior.ageProof
    val nextProof = next.ageProof
    if (previousProof != null) {
        if (nextProof == null || nextProof.definitionSha256 != previousProof.definitionSha256 ||
            nextProof.stateSha256 != previousProof.stateSha256 && nextProof.previousStateSha256 != previousProof.stateSha256) {
            refuse(CatalogueReason.CONFLICT)
        }
    } else if (nextProof?.previousStateSha256 != null) {
        refuse(CatalogueReason.CONFLICT)
    }
    if (next.version == prior.version) {
        if (priorManifest == nextManifest) return true
        if (next.releaseIssuedAt <= prior.releaseIssuedAt) refuse(CatalogueReason.CONFLICT)
    }
    return false
}

/** Process-local consumer state. Refresh is called by the composition or scheduler, never by a credential request. */
class CatalogueCache(
    private val verifier: CatalogueVerifier,
    private val clock: Clock,
    private val minimumVersion: Long,
) {
    private var highWater: VerifiedCatalogue? = null
    private var highWaterManifest: String? = null
    private var current: VerifiedCatalogue? = null
    private var refusal = CatalogueReason.MISSING

    init { require(minimumVersion > 0) }

    @Synchronized
    fun refresh(envelope: CatalogueEnvelope?): VerifiedCatalogue {
        current = null
        try {
            val now = clock.instant()
            val candidate = envelope ?: refuse(CatalogueReason.MISSING)
            val next = verifier.verify(candidate, now)
            checkCatalogueSuccessor(highWater, highWaterManifest, next, candidate.releaseManifest, minimumVersion)
            if (now < next.effectiveFrom) refuse(CatalogueReason.NOT_YET_EFFECTIVE)
            if (now >= next.effectiveUntil) refuse(CatalogueReason.EXPIRED)
            highWater = next
            highWaterManifest = candidate.releaseManifest
            next.requireCurrent(now)
            current = next
            return next
        } catch (failure: CatalogueRefusal) {
            refusal = failure.reason
            throw failure
        }
    }

    @Synchronized
    fun current(): VerifiedCatalogue = current?.requireCurrent(clock.instant()) ?: refuse(refusal)

    @Synchronized
    fun ageProof(selection: AgeProofSelection): VerifiedAgeProofProfile {
        val now = clock.instant()
        val catalogue = current?.requireCurrent(now) ?: refuse(refusal)
        return (catalogue.ageProof ?: refuse(CatalogueReason.MISSING)).requireUse(now, selection)
    }
}
