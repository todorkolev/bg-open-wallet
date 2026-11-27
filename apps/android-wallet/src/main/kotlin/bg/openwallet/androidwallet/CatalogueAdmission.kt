package bg.openwallet.androidwallet

import java.io.InputStream
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.Instant

enum class CatalogueAdmissionReason {
    MISSING, INVALID_SIGNATURE, DIGEST_MISMATCH, MALFORMED, NOT_YET_EFFECTIVE, EXPIRED,
    UNKNOWN, CONFLICT, ROLLBACK, WITHDRAWN, STORE_UNAVAILABLE, PROOF_BLOCKED,
}

class CatalogueAdmissionFailure(val reason: CatalogueAdmissionReason) : IllegalStateException(reason.name)

class CatalogueSnapshotInput(
    val releaseManifest: String,
    profileIndex: ByteArray,
    documents: Map<String, ByteArray>,
) {
    internal val index = profileIndex.copyOf()
    internal val documents = documents.mapValues { it.value.copyOf() }

    companion object {
        internal fun read(input: InputStream): CatalogueSnapshotInput {
            val bytes = Encoding.readBounded(input, 2_500_000, "catalogue envelope")
            val outer = CanonicalJson.parseCanonical(bytes, "catalogue envelope").objectFields()
            val names = setOf("definition", "state", "deployment")
            require(outer.keys - "proof_profile" == names + setOf("release_manifest", "profile_index"))
            val documents = names.associateWith { Encoding.decodeBase64Url(outer.text(it), it) }.toMutableMap()
            outer["proof_profile"]?.let { proof ->
                val fields = proof.objectFields()
                require(fields.keys == names)
                names.forEach { documents["proof_$it"] = Encoding.decodeBase64Url(fields.text(it), "proof $it") }
            }
            return CatalogueSnapshotInput(outer.text("release_manifest"),
                Encoding.decodeBase64Url(outer.text("profile_index"), "profile index"), documents)
        }
    }
}

data class CatalogueCheckpoint(
    val version: Long, val digest: String, val releaseIssuedAt: Instant, val releaseDigest: String,
)

/** Stores the accepted checkpoint atomically in the wallet's local store. */
interface CatalogueCheckpointStore {
    fun read(): CatalogueCheckpoint?
    fun commit(expected: CatalogueCheckpoint?, checkpoint: CatalogueCheckpoint): Boolean
}

class AdmittedCatalogueSnapshot internal constructor(
    val version: Long,
    val digest: String,
    internal val checkpoint: CatalogueCheckpoint,
    internal val validFrom: Instant,
    internal val validUntil: Instant,
    internal val previousDigest: String,
    internal val withdrawn: Boolean,
    internal val documents: Map<String, ByteArray>,
    internal val migrationSchemaDigest: String?,
) {
    internal fun document(name: String): ByteArray = (documents[name]
        ?: throw CatalogueAdmissionFailure(CatalogueAdmissionReason.UNKNOWN)).copyOf()
}

/** Supplies the membership policy pin for the wallet's deployment. */
fun interface CatalogueMembershipTrust {
    fun accepts(issuer: String, profile: String, credentialType: String): Boolean
}

/** Owns only snapshot admission. Startup and the independent refresh scheduler supply the input. */
class CatalogueAdmission(
    private val runId: String,
    private val releaseKey: ECPublicKey,
    private val clock: Clock,
    private val checkpoints: CatalogueCheckpointStore,
    private val minimumVersion: Long = 1,
    private val membershipTrust: CatalogueMembershipTrust,
) {
    constructor(
        runId: String,
        releaseKey: ECPublicKey,
        clock: Clock,
        checkpoints: CatalogueCheckpointStore,
        minimumVersion: Long = 1,
    ) : this(runId, releaseKey, clock, checkpoints, minimumVersion, CatalogueMembershipTrust { _, _, _ -> false })

    private val releaseKeyId = "release-manifest-signer." + Encoding.base64Url(Encoding.sha256(releaseKey.encoded))
    private var current: AdmittedCatalogueSnapshot? = null
    private var failure = CatalogueAdmissionReason.MISSING

    init {
        require(runId.matches(Regex("[A-Za-z0-9_-]{1,96}")) && minimumVersion > 0)
        EcdsaP1363.requireP256PublicKey(releaseKey)
    }

    @Synchronized
    fun refresh(input: CatalogueSnapshotInput?): AdmittedCatalogueSnapshot = refreshSnapshot {
        input ?: reject(CatalogueAdmissionReason.MISSING)
    }

    @Synchronized
    fun refreshFrom(input: InputStream): AdmittedCatalogueSnapshot = refreshSnapshot {
        CatalogueSnapshotInput.read(input)
    }

    private fun refreshSnapshot(read: () -> CatalogueSnapshotInput): AdmittedCatalogueSnapshot {
        current = null
        failure = CatalogueAdmissionReason.MALFORMED
        try {
            val prior = checkpoints.read()
            val next = admit(read(), clock.instant())
            checkSuccessor(prior, next.checkpoint, next.previousDigest)
            if (!checkpoints.commit(prior, next.checkpoint)) reject(CatalogueAdmissionReason.CONFLICT)
            if (next.withdrawn) reject(CatalogueAdmissionReason.WITHDRAWN)
            current = next
            return next
        } catch (rejection: CatalogueAdmissionFailure) {
            failure = rejection.reason
            throw rejection
        } catch (_: IllegalArgumentException) {
            reject(CatalogueAdmissionReason.MALFORMED)
        } catch (_: java.time.DateTimeException) {
            reject(CatalogueAdmissionReason.MALFORMED)
        } catch (_: IOException) {
            failure = CatalogueAdmissionReason.STORE_UNAVAILABLE
            reject(failure)
        }
    }

    private fun checkSuccessor(prior: CatalogueCheckpoint?, next: CatalogueCheckpoint, previous: String) {
        if (next.version < minimumVersion) reject(CatalogueAdmissionReason.ROLLBACK)
        if (prior == null) return
        if (next.version < prior.version || next.releaseIssuedAt < prior.releaseIssuedAt) {
            reject(CatalogueAdmissionReason.ROLLBACK)
        }
        if (next.version == prior.version && next.digest != prior.digest ||
            next.version > prior.version && (next.version != prior.version + 1L || previous != prior.digest) ||
            next.releaseIssuedAt == prior.releaseIssuedAt && next.releaseDigest != prior.releaseDigest &&
                next.version == prior.version
        ) reject(CatalogueAdmissionReason.CONFLICT)
    }

    @Synchronized
    fun current(): AdmittedCatalogueSnapshot {
        val snapshot = current ?: reject(failure)
        if (clock.instant() < snapshot.validFrom) reject(CatalogueAdmissionReason.NOT_YET_EFFECTIVE)
        if (clock.instant() >= snapshot.validUntil) reject(CatalogueAdmissionReason.EXPIRED)
        return snapshot
    }

    fun currentDocument(name: String): ByteArray = current().document(name)

    /** Evaluates the loaded proof artifact and local device against the current admitted policy. */
    internal fun requireRemoteAgeProof(build: RemoteAgeProofBuild): Int {
        val snapshot = current()
        fun proof(name: String) = documentObject(snapshot.documents["proof_$name"]
            ?: reject(CatalogueAdmissionReason.MISSING))
        val definition = proof("definition")
        val state = proof("state")
        val deployment = proof("deployment")
        val now = clock.instant()
        requireCurrent(state.time("effective_from"), state.time("effective_until"), now)
        if (state.text("lifecycle") !in setOf("EXPERIMENTAL", "REVIEWED", "APPROVED") ||
            deployment.text("mode") !in setOf("ZKP_PREFERRED", "ZKP_REQUIRED")) {
            reject(CatalogueAdmissionReason.PROOF_BLOCKED)
        }
        val crypto = requireNotNull(definition["cryptography"]).objectFields()
        if (crypto.text("circuit_sha256") != build.circuitSha256 ||
            crypto.text("proof_system_version") != build.proofSystemVersion ||
            crypto.text("parameter_set") != build.parameterSet) reject(CatalogueAdmissionReason.UNKNOWN)
        val allowed = deployment["allowed_builds"] as? JsonArray ?: reject(CatalogueAdmissionReason.MALFORMED)
        if (allowed.values.none { row ->
            val platform = row.objectFields()
            platform["platform"] == JsonString("ANDROID") && platform["build_sha256"] == JsonString(build.buildSha256) &&
                platform["sdk"] == JsonNumber(build.sdk.toLong()) && platform["abi"] == JsonString(build.abi)
        }) reject(CatalogueAdmissionReason.UNKNOWN)
        val limits = requireNotNull(deployment["limits"]).objectFields()
        return (limits["max_proof_bytes"] as? JsonNumber)?.value?.takeIf { it in 1..1_048_576 }?.toInt()
            ?: reject(CatalogueAdmissionReason.MALFORMED)
    }

    private fun admit(input: CatalogueSnapshotInput, now: Instant): AdmittedCatalogueSnapshot {
        val release = verifiedRelease(input.releaseManifest)
        if (release.text("run_id") != runId || release.text("profile_id") != "synthetic-full-v1" ||
            release.text("execution_overlay") != "SYNTHETIC_FULL_V1") reject(CatalogueAdmissionReason.UNKNOWN)
        val issuedAt = release.time("issued_at")
        val expiry = release.time("expires_at")
        require(issuedAt < expiry)
        requireCurrent(issuedAt, expiry, now)

        checkDigest(input.index, release.text("active_local_profile_manifest_digest"))
        val index = documentObject(input.index)
        if (index.text("namespace") != "urn:bg-open-wallet:synthetic:catalogue:1") reject(CatalogueAdmissionReason.UNKNOWN)
        val required = setOf("definition", "state", "deployment")
        val indexFields = required.map { "${it}_sha256" }.toSet() +
            setOf("namespace", "snapshot_version", "previous_snapshot_reference")
        val digests = required.associateWith { index.text("${it}_sha256") }.toMutableMap()
        if ("proof_profile" in index) {
            val proof = index.getValue("proof_profile").objectFields()
            require(proof.keys == required.map { "${it}_sha256" }.toSet())
            required.forEach { digests["proof_$it"] = proof.text("${it}_sha256") }
        }
        require(index.keys - setOf("proof_profile", "migration_profile") == indexFields)
        if (!input.documents.keys.containsAll(digests.keys)) reject(CatalogueAdmissionReason.MISSING)
        if (input.documents.keys != digests.keys) reject(CatalogueAdmissionReason.UNKNOWN)
        digests.forEach { (name, digest) -> checkDigest(input.documents.getValue(name), digest) }

        val documents = input.documents.mapValues { documentObject(it.value) }
        if ("proof_profile" in index) {
            checkProofDocuments(documents, digests)
        }
        val version = (index["snapshot_version"] as? JsonNumber)?.value ?: reject(CatalogueAdmissionReason.MALFORMED)
        val previous = index.text("previous_snapshot_reference")
        require(version in 1..9_007_199_254_740_991 && if (version == 1L) previous == "NONE_INITIAL" else isDigest(previous))
        val digest = digest(input.index)

        validateDefinition(documents.getValue("definition"))
        val state = documents.getValue("state")
        val deployment = documents.getValue("deployment")
        require(state.keys == setOf("definition_sha256", "state", "effective_from", "effective_until"))
        require(deployment.keys == setOf("definition_sha256", "profile_id", "execution_overlay"))
        if (state.text("definition_sha256") != digests["definition"] ||
            deployment.text("definition_sha256") != digests["definition"]) reject(CatalogueAdmissionReason.CONFLICT)
        if (deployment.text("profile_id") != "synthetic-full-v1" ||
            deployment.text("execution_overlay") != "SYNTHETIC_FULL_V1") reject(CatalogueAdmissionReason.UNKNOWN)

        val from = state.time("effective_from")
        val until = state.time("effective_until")
        require(from < until)
        requireCurrent(from, until, now)
        val withdrawn = when (state.text("state")) {
            "APPROVED" -> false
            "WITHDRAWN" -> true
            else -> reject(CatalogueAdmissionReason.UNKNOWN)
        }
        val schemaDigest = index["migration_profile"]?.let { row ->
            val profile = row.objectFields().exact("profile_id", "schema_sha256")
            if (profile.text("profile_id") != TS10_MIGRATION_PROFILE) reject(CatalogueAdmissionReason.UNKNOWN)
            profile.text("schema_sha256").also { require(isDigest(it)) }
        }
        val releaseDigest = digest(input.releaseManifest.substringBeforeLast('.').toByteArray(Charsets.US_ASCII))
        val checkpoint = CatalogueCheckpoint(version, digest, issuedAt, releaseDigest)
        return AdmittedCatalogueSnapshot(version, digest, checkpoint, maxOf(issuedAt, from), minOf(expiry, until),
            previous, withdrawn, input.documents, schemaDigest)
    }

    private fun validateDefinition(definition: Map<String, JsonValue>) {
        definition.exact("membership", "provider_roles", "source_profiles")
        val roles = definition.tokens("provider_roles")
        val supportedRoles = setOf("WRP_REGISTRAR", "WALLET_PROVIDER", "PID_PROVIDER", "RP_ACCESS_CA", "DEMO_MEMBERSHIP")
        if (!supportedRoles.containsAll(roles)) reject(CatalogueAdmissionReason.UNKNOWN)
        definition.tokens("source_profiles")
        val membership = definition.getValue("membership")
        if (membership == JsonNull) return
        val policy = membership.objectFields().exact("issuer", "issuer_key_id", "profile_id", "vct", "rulebook",
            "schema", "standard_pin", "disclosure_claims", "modes")
        val issuer = policy.text("issuer")
        val profile = policy.text("profile_id")
        val credentialType = policy.text("vct")
        Encoding.requireVisibleAscii(credentialType, 1, 256, "membership credential type")
        if (!profile.matches(Regex("[A-Za-z0-9_-]{1,96}")) ||
            !membershipTrust.accepts(issuer, profile, credentialType) || policy.text("schema") != credentialType ||
            !policy.text("issuer_key_id").matches(Regex("membership-credential-signer[.][A-Za-z0-9_-]{43}")) ||
            !isDigest(policy.text("standard_pin")) || policy.text("rulebook").isBlank() ||
            !setOf("member").containsAll(policy.tokens("disclosure_claims"))
        ) reject(CatalogueAdmissionReason.UNKNOWN)
        policy.tokens("modes")
    }

    private fun Map<String, JsonValue>.tokens(name: String): Set<String> {
        val rows = (this[name] as? JsonArray)?.values ?: reject(CatalogueAdmissionReason.MALFORMED)
        require(rows.size <= 128)
        val values = rows.map { value ->
            requireNotNull((value as? JsonString)?.value).also { require(it.matches(Regex("[A-Za-z0-9_-]{1,96}"))) }
        }
        val unique = values.toSet()
        if (unique.size != values.size) reject(CatalogueAdmissionReason.CONFLICT)
        return unique
    }

    private fun checkProofDocuments(documents: Map<String, Map<String, JsonValue>>, digests: Map<String, String>) {
        val names = mapOf("definition" to "ProfileDefinition", "state" to "ProfileState",
            "deployment" to "ProfileDeploymentPolicy")
        names.forEach { (name, kind) ->
            val row = documents.getValue("proof_$name")
            if (row["kind"] != JsonString(kind) || row["profile_id"] != JsonString("bg.openwallet.zkp.age-over-18.mdoc") ||
                row["version"] != JsonNumber(1)) reject(CatalogueAdmissionReason.UNKNOWN)
        }
        val definition = documents.getValue("proof_definition")
        val state = documents.getValue("proof_state")
        val deployment = documents.getValue("proof_deployment")
        if (state.text("definition_sha256") != digests["proof_definition"] ||
            deployment.text("definition_sha256") != digests["proof_definition"] ||
            deployment.text("state_sha256") != digests["proof_state"]) reject(CatalogueAdmissionReason.CONFLICT)
        if (deployment.text("execution_overlay") != "SYNTHETIC_FULL_V1") reject(CatalogueAdmissionReason.UNKNOWN)
        require(state.time("effective_from") < state.time("effective_until"))
        val crypto = requireNotNull(definition["cryptography"]).objectFields()
        require(isDigest(crypto.text("circuit_sha256")))
        crypto.text("proof_system_version")
        crypto.text("parameter_set")
        val builds = (deployment["allowed_builds"] as? JsonArray)?.values ?: reject(CatalogueAdmissionReason.MALFORMED)
        require(builds.size <= 32)
        builds.forEach { build ->
            val context = build.objectFields().exact("platform", "build_sha256", "sdk", "abi")
            require(isDigest(context.text("build_sha256")) && !context.text("abi").isBlank())
            require(((context["sdk"] as? JsonNumber)?.value ?: 0) in 1..Int.MAX_VALUE.toLong())
            if (context.text("platform") !in setOf("ANDROID", "JVM")) reject(CatalogueAdmissionReason.UNKNOWN)
        }
        val limits = requireNotNull(deployment["limits"]).objectFields()
        require(((limits["max_proof_bytes"] as? JsonNumber)?.value ?: 0) in 1..1_048_576)
        state.text("lifecycle")
        deployment.text("mode")
    }

    private fun verifiedRelease(compact: String): Map<String, JsonValue> {
        if (compact.isBlank()) reject(CatalogueAdmissionReason.MISSING)
        require(compact.length <= 350_000)
        val parts = compact.split('.', limit = 4)
        if (parts.size != 3 || parts.any(String::isEmpty)) reject(CatalogueAdmissionReason.INVALID_SIGNATURE)
        val valid = try {
            EcdsaP1363.verify(releaseKey, "${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII),
                Encoding.decodeBase64Url(parts[2], "release signature"))
        } catch (_: GeneralSecurityException) {
            false
        } catch (_: IllegalArgumentException) {
            false
        }
        if (!valid) reject(CatalogueAdmissionReason.INVALID_SIGNATURE)
        val header = documentObject(Encoding.decodeBase64Url(parts[0], "release header"))
        if (header.keys != setOf("alg", "kid", "typ") || header.text("alg") != "ES256" ||
            header.text("kid") != releaseKeyId ||
            header.text("typ") != "application/vnd.bg-open-wallet.release-manifest.v1+jws"
        ) reject(CatalogueAdmissionReason.INVALID_SIGNATURE)
        return documentObject(Encoding.decodeBase64Url(parts[1], "release manifest"))
    }

    private fun requireCurrent(from: Instant, until: Instant, now: Instant) {
        if (now < from) reject(CatalogueAdmissionReason.NOT_YET_EFFECTIVE)
        if (now >= until) reject(CatalogueAdmissionReason.EXPIRED)
    }

    private fun checkDigest(bytes: ByteArray, expected: String) {
        require(bytes.size in 2..262_144)
        if (!isDigest(expected) || digest(bytes) != expected) reject(CatalogueAdmissionReason.DIGEST_MISMATCH)
    }

    private fun documentObject(bytes: ByteArray): Map<String, JsonValue> {
        require(bytes.size in 2..262_144)
        return CanonicalJson.parseCanonical(bytes, "catalogue document").objectFields()
    }

    private fun Map<String, JsonValue>.time(name: String): Instant = Instant.parse(text(name))
    private fun reject(reason: CatalogueAdmissionReason): Nothing = throw CatalogueAdmissionFailure(reason)
}

data class RemoteAgeProofBuild(
    val buildSha256: String,
    val sdk: Int,
    val abi: String,
    val circuitSha256: String,
    val proofSystemVersion: String,
    val parameterSet: String,
) {
    init { require(isDigest(buildSha256) && isDigest(circuitSha256) && sdk >= 29 && abi.isNotBlank()) }
}

internal fun digest(bytes: ByteArray): String = Encoding.lowercaseHex(Encoding.sha256(bytes))
internal fun isDigest(value: String): Boolean = value.length == 64 && value.all { it in 'a'..'f' || it in '0'..'9' }
internal fun JsonValue.objectFields(): Map<String, JsonValue> =
    requireNotNull((this as? JsonObject)?.values) { "expected JSON object" }
internal fun Map<String, JsonValue>.text(name: String): String =
    requireNotNull((this[name] as? JsonString)?.value) { "expected string field: $name" }
