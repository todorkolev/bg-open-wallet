package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.CatalogueAdmission
import bg.openwallet.androidwallet.CatalogueCheckpoint
import bg.openwallet.androidwallet.CatalogueCheckpointStore
import bg.openwallet.androidwallet.RemoteAgeProofBuild
import bg.openwallet.androidwallet.TS10_MIGRATION_PROFILE
import bg.openwallet.androidwallet.ts10MigrationSchemaDigest
import bg.openwallet.synthetic.wallet.b64
import bg.openwallet.synthetic.wallet.digest
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.json
import bg.openwallet.synthetic.wallet.net.CATALOGUE_MEMBERSHIP_PROFILE
import bg.openwallet.synthetic.wallet.net.CATALOGUE_MEMBERSHIP_TYPE
import bg.openwallet.synthetic.wallet.net.syntheticMembershipTrust
import bg.openwallet.synthetic.wallet.net.MEMBERSHIP_ORIGIN
import bg.openwallet.synthetic.wallet.sha
import bg.openwallet.synthetic.wallet.zkp.LongfellowAndroidProver
import java.security.KeyPair
import java.security.interfaces.ECPublicKey
import java.time.Clock

internal const val DEMO_CATALOGUE_RUN = "android-wallet-demo"

internal class DemoCatalogue(private val clock: Clock, sdk: Int = 37, abi: String = "x86_64") {
    private val key = p256()
    val build = RemoteAgeProofBuild(
        digest("android-wallet-demo".toByteArray()), sdk, abi,
        LongfellowAndroidProver.CIRCUIT_SHA256, LongfellowAndroidProver.VERSION, LongfellowAndroidProver.PARAMETERS,
    )
    val admission = CatalogueAdmission(DEMO_CATALOGUE_RUN, key.public as ECPublicKey, clock, MemoryCatalogueCheckpoint(),
        membershipTrust = syntheticMembershipTrust)

    fun refresh() {
        envelope().inputStream().use(admission::refreshFrom)
    }

    internal fun envelope(
        version: Long = 1,
        previous: String = "NONE_INITIAL",
        expiresAt: String = "2100-01-01T00:00:00Z",
        alterDocument: Boolean = false,
    ): ByteArray = demoCatalogueEnvelope(
        key, DEMO_CATALOGUE_RUN, build, version, previous, expiresAt, alterDocument, DemoMigrationIssuer.keyId,
    )
}

internal class MemoryCatalogueCheckpoint : CatalogueCheckpointStore {
    private var checkpoint: CatalogueCheckpoint? = null
    override fun read() = checkpoint
    override fun commit(expected: CatalogueCheckpoint?, checkpoint: CatalogueCheckpoint): Boolean {
        if (this.checkpoint != expected) return false
        this.checkpoint = checkpoint
        return true
    }
}

internal fun demoCatalogueEnvelope(
    key: KeyPair,
    run: String,
    build: RemoteAgeProofBuild,
    version: Long = 1,
    previous: String = "NONE_INITIAL",
    expiresAt: String = "2100-01-01T00:00:00Z",
    alterDocument: Boolean = false,
    membershipKeyId: String = "membership-credential-signer.${b64(sha(key.public.encoded))}",
): ByteArray {
    val from = "2020-01-01T00:00:00Z"
    val overlay = mapOf("profile_id" to "synthetic-full-v1", "execution_overlay" to FULL_PROFILE)
    val definition = json(mapOf(
        "membership" to mapOf(
            "issuer" to MEMBERSHIP_ORIGIN,
            "issuer_key_id" to membershipKeyId,
            "profile_id" to CATALOGUE_MEMBERSHIP_PROFILE, "vct" to CATALOGUE_MEMBERSHIP_TYPE,
            "rulebook" to "synthetic-membership-v1", "schema" to CATALOGUE_MEMBERSHIP_TYPE,
            "standard_pin" to digest("synthetic-membership-v1".toByteArray()),
            "disclosure_claims" to listOf("member"), "modes" to listOf("IMMEDIATE", "BATCH", "DEFERRED", "USER_REISSUANCE", "ISSUER_REISSUANCE"),
        ),
        "provider_roles" to listOf("DEMO_MEMBERSHIP"),
        "source_profiles" to listOf("DEMO_MEMBERSHIP", "MATCHING_SOURCE"),
    ))
    val interval = mapOf("effective_from" to from, "effective_until" to expiresAt)
    val definitionBinding = mapOf("definition_sha256" to digest(definition))
    val documents = mapOf(
        "definition" to definition,
        "state" to json(definitionBinding + interval + ("state" to "APPROVED")),
        "deployment" to json(definitionBinding + overlay),
    )

    fun proof(kind: String, fields: Map<String, Any>) = json(fields + mapOf(
        "kind" to kind, "profile_id" to AGE_PROFILE, "version" to 1,
    ))
    val proofDefinition = proof("ProfileDefinition", mapOf("cryptography" to mapOf(
        "circuit_sha256" to build.circuitSha256,
        "proof_system_version" to build.proofSystemVersion, "parameter_set" to build.parameterSet,
    )))
    val proofBinding = mapOf("definition_sha256" to digest(proofDefinition))
    val proofState = proof("ProfileState", proofBinding + interval + ("lifecycle" to "EXPERIMENTAL"))
    val proofDeployment = proof("ProfileDeploymentPolicy", proofBinding + mapOf(
        "state_sha256" to digest(proofState), "mode" to "ZKP_REQUIRED", "execution_overlay" to FULL_PROFILE,
        "allowed_builds" to listOf(mapOf(
            "platform" to "ANDROID", "build_sha256" to build.buildSha256, "sdk" to build.sdk, "abi" to build.abi,
        )),
        "limits" to mapOf("max_proof_bytes" to LongfellowAndroidProver.MAX_PROOF_BYTES),
    ))
    val proofDocuments = mapOf("definition" to proofDefinition, "state" to proofState, "deployment" to proofDeployment)
    fun Map<String, ByteArray>.digests() = entries.associate { (name, bytes) -> "${name}_sha256" to digest(bytes) }

    val index = json(documents.digests() + mapOf(
        "namespace" to "urn:bg-open-wallet:synthetic:catalogue:1",
        "snapshot_version" to version, "previous_snapshot_reference" to previous,
        "proof_profile" to proofDocuments.digests(),
        "migration_profile" to mapOf("profile_id" to TS10_MIGRATION_PROFILE, "schema_sha256" to ts10MigrationSchemaDigest),
    ))
    val release = jws(mapOf(
        "alg" to "ES256", "kid" to "release-manifest-signer.${b64(sha(key.public.encoded))}",
        "typ" to "application/vnd.bg-open-wallet.release-manifest.v1+jws",
    ), overlay + mapOf(
        "run_id" to run, "issued_at" to from, "expires_at" to expiresAt,
        "active_local_profile_manifest_digest" to digest(index),
    ), key.private)
    return json(documents.mapValues { (name, bytes) ->
        b64(if (name == "definition" && alterDocument) "{}".toByteArray() else bytes)
    } + mapOf(
        "release_manifest" to release, "profile_index" to b64(index), "proof_profile" to proofDocuments.mapValues { b64(it.value) },
    ))
}
