package bg.openwallet.validationservice

import bg.openwallet.infra.keys.CanonicalJson
import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.JsonValue
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.time.Instant
import java.util.Base64

internal object ReleaseEngine {
    private const val MANIFEST_TYPE = "application/vnd.bg-open-wallet.release-manifest.v1+jws"
    private const val CHECKPOINT_TYPE = "application/vnd.bg-open-wallet.release-transparency-checkpoint-binding.v1+jws"
    private const val WITNESS_TYPE = "application/vnd.bg-open-wallet.release-witness-binding.v1+jws"
    private const val BOOTSTRAP_TYPE = "application/vnd.bg-open-wallet.synthetic-run-trust-bootstrap.v1+jws"
    private const val PROJECTION_TYPE = "application/vnd.bg-open-wallet.trust-projection.v1+jws"
    private const val TRUSTED_TIME_PROOF_TYPE =
        "application/vnd.bg-open-wallet.trusted-time-refresh-proof.v1+jws"
    private const val HEAD_VALIDITY_SECONDS = 86_400L
    private const val CUT_RECORD_MAXIMUM_BYTES = 262_144
    private const val LOCK_INDEX_MAXIMUM_BYTES = 1_048_576
    private const val FEED_BUNDLE_MAXIMUM_BYTES = 33_554_432
    private const val FEED_ACQUISITION_WINDOW_SECONDS = 900L
    private const val FEED_GENERATION_DELAY_SECONDS = 300L
    private const val MAXIMUM_CLOSURE_OBJECTS = 1_000_000
    private val digestPattern = Regex("^[0-9a-f]{64}$")
    private val prefixedDigestPattern = Regex("^sha256:[0-9a-f]{64}$")
    private val lockKinds = setOf(
        "OWNER_IMPLEMENTATION_LOCK", "OWNER_LOCK_SCHEMA", "COMPONENT_MANIFEST_SCHEMA",
        "COMPONENT_MANIFEST", "NATIVE_LOCK",
    )
    private val domains = listOf("audit", "independent-review", "release-operator")
    private val feedIds = listOf("OSV", "TRIVY_DB", "TRIVY_JAVA_DB")
    private val feedSourceUris = mapOf(
        "OSV" to "https://storage.googleapis.com/osv-vulnerabilities/all.zip",
        "TRIVY_DB" to "oci://ghcr.io/aquasecurity/trivy-db:2",
        "TRIVY_JAVA_DB" to "oci://ghcr.io/aquasecurity/trivy-java-db:1",
    )
    private val releaseKeyIds = listOf(
        "release-manifest-signer", "transparency-log-c2sp-note-signer", "transparency-log-signer",
        "witness-audit", "witness-audit-c2sp", "witness-independent-review",
        "witness-independent-review-c2sp", "witness-release-operator", "witness-release-operator-c2sp",
    )

    private data class Manifest(
        val runId: String,
        val issuedAt: Instant,
        val expiresAt: Instant,
        val capsuleDigest: String,
        val bootstrapDigest: String,
        val initialProjectionDigest: String,
        val payload: JsonObject,
    )
    private data class Head(val origin: String, val size: Long, val root: ByteArray, val body: ByteArray)
    private data class CapsuleValidation(
        val value: JsonObject,
        val decision: JsonObject,
        val runStart: Instant,
        val runExpiresAt: Instant,
    )
    private data class FeedRow(val feedId: String, val fetchedAt: Instant, val timeProofDigest: String)
    private data class FeedBundle(
        val generatedAt: Instant,
        val generatedAtTimeProofDigest: String,
        val feeds: List<FeedRow>,
    )

    fun validate(request: ReleaseRequest, budget: Budget): List<ValidationFinding> {
        budget.check()
        requireRule(request.capsule.size in 1..Limits.CAPSULE, FindingDimension.POLICY,
            FindingCode.INPUT_OVERSIZE, ValidationObservation.POLICY_INVALID, "capsule exceeds 1 MiB")
        requireRule(request.transparencyBundle.size in 1..Limits.BUNDLE, FindingDimension.POLICY,
            FindingCode.INPUT_OVERSIZE, ValidationObservation.POLICY_INVALID, "transparency bundle exceeds bound")
        requireDigest(request.expectedBootstrapSignerSpkiSha256, "caller bootstrap pin")
        requireRule(Digests.matches(Digests.sha256Hex(request.bootstrapSignerSpki),
            request.expectedBootstrapSignerSpkiSha256), FindingDimension.CHAIN, FindingCode.BOOTSTRAP_PIN,
            ValidationObservation.TRUST_UNKNOWN, "caller bootstrap SPKI pin mismatch")
        validateReleaseKeySet(request.keys)

        val capsuleValidation = validateCapsule(request, budget)
        val capsule = capsuleValidation.value
        val manifest = validateManifest(request, request.manifestJws, capsuleValidation.decision, requireCurrent = true)
        validateClosure(request, manifest, capsuleValidation, budget)
        requireRule(manifest.capsuleDigest == Digests.sha256Hex(request.capsule), FindingDimension.BINDING,
            FindingCode.CAPSULE_BINDING, ValidationObservation.BINDING_INVALID, "manifest capsule digest mismatch")
        requireRule(capsule.string("created_at") == manifest.issuedAt.toString(), FindingDimension.TIME,
            FindingCode.TIME_ORDER, ValidationObservation.TIME_INVALID, "capsule created_at != manifest issued_at")
        requireRule(manifest.bootstrapDigest == Digests.sha256Hex(
            capsule.string("bootstrap_compact_jws").toByteArray(StandardCharsets.US_ASCII)) &&
            manifest.initialProjectionDigest == Digests.sha256Hex(
                capsule.string("initial_trust_projection_compact_jws").toByteArray(StandardCharsets.US_ASCII)),
            FindingDimension.BINDING, FindingCode.CAPSULE_BINDING, ValidationObservation.BINDING_INVALID,
            "manifest bootstrap/initial projection digest mismatch")
        validateBundle(request, request.manifestJws, request.transparencyBundle, manifest,
            capsuleValidation.decision, budget, request.durableAt)
        return successFindings("release manifest/closure/successor/capsule/projection chain/checkpoint/Rekor-v2 inclusion/C2SP/2-of-3 witness quorum")
    }

    private fun validateCapsule(request: ReleaseRequest, budget: Budget): CapsuleValidation {
        val capsule = exactJcs(request.capsule, Limits.CAPSULE)
        capsule.exact("bootstrap_compact_jws", "bootstrap_signer_spki_sha256", "created_at",
            "initial_trust_projection_compact_jws", "profile_id", "release_key_ids",
            "required_trust_head_compact_jws", "required_trust_head_digest",
            "required_trust_head_sequence", "run_id", "schema_version")
        requireRule(capsule.integer("schema_version") == 1L &&
            capsule.string("profile_id") == "synthetic-release-verification-trust-capsule-v1" &&
            capsule.string("bootstrap_signer_spki_sha256") == request.expectedBootstrapSignerSpkiSha256,
            FindingDimension.POLICY, FindingCode.CAPSULE_SCHEMA, ValidationObservation.POLICY_INVALID,
            "capsule profile/schema/pin mismatch")
        requireRule(capsule.array("release_key_ids").strings() == releaseKeyIds, FindingDimension.POLICY,
            FindingCode.CAPSULE_SCHEMA, ValidationObservation.POLICY_INVALID,
            "capsule nine UTF-8-ordered key IDs mismatch")
        instant(capsule.string("created_at"), "capsule created_at")
        requireRunId(capsule.string("run_id"))
        val bootstrapBytes = ascii(capsule.string("bootstrap_compact_jws"), Limits.PROJECTION, "bootstrap JWS")
        val bootstrap = decodeJws(bootstrapBytes, Limits.PROJECTION)
        bootstrap.header.exact("alg", "kid", "typ")
        val expectedBootstrapKid = "synthetic-run-bootstrap-signer.${Encoding.b64Url(Digests.sha256(request.bootstrapSignerSpki))}"
        requireRule(bootstrap.header.string("alg") == "ES256" && bootstrap.header.string("typ") == BOOTSTRAP_TYPE &&
            bootstrap.header.string("kid") == expectedBootstrapKid, FindingDimension.SIGNATURE,
            FindingCode.BOOTSTRAP_PIN, ValidationObservation.SIGNATURE_INVALID, "bootstrap header/pinned kid mismatch")
        verifyEs256(bootstrap, publicKey(request.bootstrapSignerSpki))
        bootstrap.payload.exact("bootstrap_signer_spki_sha256", "execution_overlay", "expires_at", "generated_at",
            "initial_monotonic_chain_genesis_digests", "initial_trust_projection_signer_key_version_id",
            "key_history", "profile_id", "run_id", "run_start", "schema_version", "trust_roots")
        requireRule(bootstrap.payload.integer("schema_version") == 1L &&
            bootstrap.payload.string("profile_id") == "synthetic-run-trust-bootstrap-v1" &&
            bootstrap.payload.string("execution_overlay") == "SYNTHETIC_E2E_V1" &&
            bootstrap.payload.string("run_id") == capsule.string("run_id") &&
            bootstrap.payload.string("bootstrap_signer_spki_sha256") == request.expectedBootstrapSignerSpkiSha256,
            FindingDimension.BINDING, FindingCode.BOOTSTRAP_PIN, ValidationObservation.BINDING_INVALID,
            "bootstrap profile/run/pin mismatch")
        val generated = instant(bootstrap.payload.string("generated_at"), "bootstrap generated_at")
        val runStart = instant(bootstrap.payload.string("run_start"), "bootstrap run_start")
        val expires = instant(bootstrap.payload.string("expires_at"), "bootstrap expires_at")
        requireRule(generated.isBefore(runStart) && runStart.isBefore(expires), FindingDimension.TIME,
            FindingCode.TIME_ORDER, ValidationObservation.TIME_INVALID, "bootstrap horizon invalid")

        val initial = ascii(capsule.string("initial_trust_projection_compact_jws"), Limits.PROJECTION, "initial projection")
        val head = ascii(capsule.string("required_trust_head_compact_jws"), Limits.PROJECTION, "required projection head")
        requireDigest(capsule.string("required_trust_head_digest"), "projection head digest")
        requireRule(Digests.sha256Hex(head) == capsule.string("required_trust_head_digest"), FindingDimension.BINDING,
            FindingCode.PROJECTION_CHAIN, ValidationObservation.BINDING_INVALID, "required projection digest mismatch")
        val chain = collectProjectionChain(initial, head, request.projectionHistory, budget)
        requireRule(chain.lastIndex.toLong() == capsule.integer("required_trust_head_sequence"),
            FindingDimension.BINDING, FindingCode.PROJECTION_CHAIN, ValidationObservation.BINDING_INVALID,
            "projection chain does not reach required sequence")
        var previous = "0".repeat(64)
        var acceptedDecision: JsonObject? = null
        chain.forEachIndexed { sequence, compact ->
            budget.check()
            val projection = decodeJws(compact, Limits.PROJECTION)
            projection.header.exact("alg", "kid", "typ")
            requireRule(projection.header.string("alg") == "ES256" && projection.header.string("typ") == PROJECTION_TYPE,
                FindingDimension.POLICY, FindingCode.PROJECTION_CHAIN, ValidationObservation.POLICY_INVALID,
                "projection header mismatch")
            val spki = request.keys.projectionSpkiByKid[projection.header.string("kid")]
                ?: refuse(FindingDimension.CHAIN, FindingCode.PROJECTION_CHAIN, ValidationObservation.TRUST_UNKNOWN,
                    "projection signer not resolved from accepted release key set")
            projection.payload.exact("expires_at", "issued_at", "payload", "payload_digest", "previous_digest",
                "profile_id", "run_id", "sequence")
            val issuedAt = instant(projection.payload.string("issued_at"), "projection issued_at")
            validateHistoryKey(bootstrap.payload, "trust-projection-signer",
                projection.header.string("kid"), spki, issuedAt, "ES256", allowNext = true)
            verifyEs256(projection, publicKey(spki))
            requireRule(projection.payload.integer("sequence") == sequence.toLong() &&
                projection.payload.string("previous_digest") == previous &&
                projection.payload.string("profile_id") == request.context.profileId &&
                projection.payload.string("run_id") == capsule.string("run_id"), FindingDimension.BINDING,
                FindingCode.PROJECTION_CHAIN, ValidationObservation.BINDING_INVALID, "projection link/profile/run mismatch")
            val payload = projection.payload.obj("payload")
            requireRule(Digests.sha256Hex(CanonicalJson.bytes(payload)) == projection.payload.string("payload_digest"),
                FindingDimension.BINDING, FindingCode.PROJECTION_CHAIN, ValidationObservation.BINDING_INVALID,
                "projection payload digest mismatch")
            val expiresAt = instant(projection.payload.string("expires_at"), "projection expires_at")
            requireRule(expiresAt == issuedAt.plusSeconds(HEAD_VALIDITY_SECONDS), FindingDimension.TIME,
                FindingCode.EXPIRED, ValidationObservation.TIME_INVALID,
                "projection head validity is not exactly 24 hours")
            previous = Digests.sha256Hex(compact)
            acceptedDecision = payload
        }
        val decision = acceptedDecision ?: refuse(FindingDimension.CHAIN, FindingCode.PROJECTION_CHAIN,
            ValidationObservation.TRUST_UNKNOWN, "accepted projection decision absent")
        validateDecision(decision, capsule, bootstrapBytes)
        return CapsuleValidation(capsule, decision, runStart, expires)
    }

    private fun collectProjectionChain(
        initial: ByteArray,
        head: ByteArray,
        history: Map<String, ByteArray>,
        budget: Budget,
    ): List<ByteArray> {
        val initialDigest = Digests.sha256Hex(initial)
        var current = head.copyOf()
        val reverse = mutableListOf<ByteArray>()
        val seen = linkedSetOf<String>()
        repeat(2_882) {
            budget.check()
            val digest = Digests.sha256Hex(current)
            requireRule(seen.add(digest), FindingDimension.BINDING, FindingCode.PROJECTION_CHAIN,
                ValidationObservation.BINDING_INVALID, "projection history cycle")
            reverse += current
            if (digest == initialDigest) return reverse.asReversed()
            val projection = decodeJws(current, Limits.PROJECTION)
            val previous = projection.payload.string("previous_digest")
            requireDigest(previous, "projection previous_digest")
            current = history[previous]?.copyOf() ?: refuse(FindingDimension.BINDING,
                FindingCode.PROJECTION_CHAIN, ValidationObservation.BINDING_INVALID,
                "missing content-addressed projection $previous")
            requireRule(current.size <= Limits.PROJECTION && Digests.sha256Hex(current) == previous,
                FindingDimension.BINDING, FindingCode.PROJECTION_CHAIN, ValidationObservation.BINDING_INVALID,
                "projection object digest/size mismatch")
        }
        refuse(FindingDimension.POLICY, FindingCode.PROJECTION_CHAIN, ValidationObservation.POLICY_INVALID,
            "projection chain exceeds bound")
    }

    private fun validateManifest(
        request: ReleaseRequest,
        manifestBytes: ByteArray,
        decision: JsonObject,
        requireCurrent: Boolean,
    ): Manifest {
        val manifest = decodeJws(manifestBytes, Limits.PROJECTION)
        manifest.header.exact("alg", "kid", "typ")
        requireRule(manifest.header.string("alg") == "ES256" && manifest.header.string("typ") == MANIFEST_TYPE &&
            manifest.header.string("kid") == request.keys.manifestKid, FindingDimension.SIGNATURE,
            FindingCode.MANIFEST_BINDING, ValidationObservation.SIGNATURE_INVALID, "manifest protected header mismatch")
        manifest.payload.exact("active_local_profile_manifest_digest", "artifact_set_digest", "blocked_versions",
            "build_id", "candidate_cut_record_digest", "compatible_rollback_versions", "device_signing_lane",
            "execution_overlay", "expires_at", "implementation_lock_index_digest", "issued_at",
            "minimum_supported_version", "previous_digest", "profile_id", "release_profile_id",
            "release_verification_trust_capsule_digest", "run_id", "schema_version", "sequence",
            "source_commit", "trust_bootstrap_digest", "initial_trust_projection_digest", "version")
        requireRule(manifest.payload.integer("schema_version") == 1L &&
            manifest.payload.string("profile_id") == request.context.profileId &&
            manifest.payload.string("release_profile_id") == "V1-A_SYNTHETIC_SIGNING_ONLY" &&
            manifest.payload.string("execution_overlay") == "SYNTHETIC_E2E_V1" &&
            manifest.payload.string("device_signing_lane") in setOf("PHYSICAL_DEVICE", "SYNTHETIC_ADAPTER"),
            FindingDimension.POLICY, FindingCode.WRONG_PROFILE, ValidationObservation.POLICY_INVALID,
            "manifest active profile/overlay/lane mismatch")
        val runId = manifest.payload.string("run_id").also(::requireRunId)
        val issued = instant(manifest.payload.string("issued_at"), "manifest issued_at")
        val expires = instant(manifest.payload.string("expires_at"), "manifest expires_at")
        validateHistoryKey(decision, "release-manifest-signer", request.keys.manifestKid,
            request.keys.manifestSpki, issued, "ES256")
        verifyEs256(manifest, publicKey(request.keys.manifestSpki))
        requireRule(expires == issued.plusSeconds(HEAD_VALIDITY_SECONDS) &&
            (!requireCurrent || (!request.context.validatedAt.isBefore(issued) &&
                request.context.validatedAt.isBefore(expires))), FindingDimension.TIME, FindingCode.EXPIRED,
            ValidationObservation.TIME_INVALID, "release manifest validity is not exactly 24 hours or is not current")
        listOf("active_local_profile_manifest_digest", "artifact_set_digest", "candidate_cut_record_digest",
            "implementation_lock_index_digest", "previous_digest", "release_verification_trust_capsule_digest",
            "trust_bootstrap_digest", "initial_trust_projection_digest").forEach {
            requireDigest(manifest.payload.string(it), "manifest $it")
        }
        requireCommit(manifest.payload.string("source_commit"), "manifest source_commit")
        semanticVersion(manifest.payload.string("version"))
        semanticVersion(manifest.payload.string("minimum_supported_version"))
        buildId(manifest.payload.string("build_id"))
        return Manifest(
            runId, issued, expires,
            manifest.payload.string("release_verification_trust_capsule_digest"),
            manifest.payload.string("trust_bootstrap_digest"),
            manifest.payload.string("initial_trust_projection_digest"),
            manifest.payload,
        )
    }

    private fun validateClosure(
        request: ReleaseRequest,
        manifest: Manifest,
        capsule: CapsuleValidation,
        budget: Budget,
    ) {
        requireRule(request.candidateCutRecord.size in 1..CUT_RECORD_MAXIMUM_BYTES,
            FindingDimension.POLICY, FindingCode.INPUT_OVERSIZE, ValidationObservation.POLICY_INVALID,
            "candidate cut record exceeds 262144 stored octets")
        requireRule(Digests.sha256Hex(request.candidateCutRecord) ==
            manifest.payload.string("candidate_cut_record_digest"), FindingDimension.BINDING,
            FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
            "candidate cut record digest does not match manifest")
        val cut = exactJcs(request.candidateCutRecord, CUT_RECORD_MAXIMUM_BYTES)
        cut.exact("schema_version", "profile_id", "execution_overlay", "run_id", "source_commit",
            "release_run_context_lock_sha256", "implementation_lock_index_digest",
            "vulnerability_feed_bundle_digest", "candidate_cut_at", "candidate_cut_time_proof_jws_sha256")
        requireRule(cut.integer("schema_version") == 1L &&
            cut.string("profile_id") == request.context.profileId &&
            cut.string("execution_overlay") == "SYNTHETIC_E2E_V1" &&
            cut.string("run_id") == manifest.runId, FindingDimension.BINDING,
            FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
            "candidate cut record schema/profile/overlay/run mismatch")
        requireCommit(cut.string("source_commit"), "cut record source_commit")
        requireDigest(cut.string("release_run_context_lock_sha256"), "cut record release context lock")
        requireDigest(cut.string("implementation_lock_index_digest"), "cut record implementation lock index")
        requirePrefixedDigest(cut.string("vulnerability_feed_bundle_digest"), "cut record feed bundle")
        requireDigest(cut.string("candidate_cut_time_proof_jws_sha256"), "cut record time proof")
        requireRule(cut.string("source_commit") == manifest.payload.string("source_commit") &&
            cut.string("implementation_lock_index_digest") ==
                manifest.payload.string("implementation_lock_index_digest"), FindingDimension.BINDING,
            FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
            "cut-record source_commit or implementation_lock_index_digest differs from manifest")
        requireRule(request.candidateCutTimeProofJws.size in 1..Limits.PROJECTION &&
            Digests.sha256Hex(request.candidateCutTimeProofJws) ==
            cut.string("candidate_cut_time_proof_jws_sha256"), FindingDimension.BINDING,
            FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
            "candidate-cut trusted-time proof digest mismatch")

        val cutAt = exactUtcInstant(cut.string("candidate_cut_at"), "candidate_cut_at")
        requireRule(inRunHorizon(cutAt, capsule) && inRunHorizon(manifest.issuedAt, capsule),
            FindingDimension.TIME, FindingCode.TIME_ORDER, ValidationObservation.TIME_INVALID,
            "candidate cut or manifest issued_at is outside the run horizon")
        val cutProofTime = validateTrustedTimeProof(
            request.candidateCutTimeProofJws, manifest.runId, capsule.decision,
        )
        requireRule(cutProofTime == cutAt, FindingDimension.TIME, FindingCode.TIME_ORDER,
            ValidationObservation.TIME_INVALID,
            "candidate-cut trusted-time proof server_time does not equal candidate_cut_at")

        requireRule(Digests.sha256Hex(request.implementationLockIndex) ==
            manifest.payload.string("implementation_lock_index_digest"), FindingDimension.BINDING,
            FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
            "implementation lock index digest does not match manifest")
        val lockIndex = exactJcs(request.implementationLockIndex, LOCK_INDEX_MAXIMUM_BYTES)
        lockIndex.exact("schema_version", "profile_id", "execution_overlay", "versions_lock_sha256", "locks")
        requireRule(lockIndex.integer("schema_version") == 1L &&
            lockIndex.string("profile_id") == request.context.profileId &&
            lockIndex.string("execution_overlay") == "SYNTHETIC_E2E_V1",
            FindingDimension.POLICY, FindingCode.MANIFEST_BINDING, ValidationObservation.POLICY_INVALID,
            "implementation lock index schema/profile/overlay mismatch")
        requireDigest(lockIndex.string("versions_lock_sha256"), "lock index versions_lock_sha256")
        requireRule(lockIndex.string("versions_lock_sha256") == Digests.sha256Hex(request.baseline),
            FindingDimension.BINDING, FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
            "lock index versions_lock_sha256 does not bind supplied baseline")

        requireRule(request.closureObjects.size <= MAXIMUM_CLOSURE_OBJECTS,
            FindingDimension.POLICY, FindingCode.INPUT_OVERSIZE, ValidationObservation.POLICY_INVALID,
            "release closure object count exceeds bound")
        request.closureObjects.forEach { (digest, bytes) ->
            budget.check()
            requireDigest(digest, "closure object key")
            val maximum = if (digest == cut.string("vulnerability_feed_bundle_digest").removePrefix("sha256:")) {
                FEED_BUNDLE_MAXIMUM_BYTES
            } else {
                Limits.BUNDLE
            }
            requireRule(bytes.isNotEmpty() && bytes.size <= maximum && Digests.sha256Hex(bytes) == digest,
                FindingDimension.BINDING, FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
                "closure object $digest has changed or exceeds the object bound")
        }
        val feedBundleDigest = cut.string("vulnerability_feed_bundle_digest").removePrefix("sha256:")
        val feedBundleBytes = request.closureObjects[feedBundleDigest] ?: refuse(
            FindingDimension.BINDING, FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
            "missing content-addressed vulnerability feed bundle $feedBundleDigest",
        )
        val feedBundle = validateFeedBundle(feedBundleBytes)
        feedBundle.feeds.forEach { row ->
            val proofBytes = request.closureObjects[row.timeProofDigest] ?: refuse(
                FindingDimension.BINDING, FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
                "missing ${row.feedId} fetched_at trusted-time proof ${row.timeProofDigest}",
            )
            val proofTime = validateTrustedTimeProof(proofBytes, manifest.runId, capsule.decision)
            requireRule(proofTime == row.fetchedAt, FindingDimension.TIME, FindingCode.TIME_ORDER,
                ValidationObservation.TIME_INVALID,
                "${row.feedId} trusted-time proof server_time does not equal fetched_at")
        }
        val generatedProofBytes = request.closureObjects[feedBundle.generatedAtTimeProofDigest] ?: refuse(
            FindingDimension.BINDING, FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
            "missing feed generated_at trusted-time proof ${feedBundle.generatedAtTimeProofDigest}",
        )
        val generatedProofTime = validateTrustedTimeProof(
            generatedProofBytes, manifest.runId, capsule.decision,
        )
        requireRule(generatedProofTime == feedBundle.generatedAt, FindingDimension.TIME,
            FindingCode.TIME_ORDER, ValidationObservation.TIME_INVALID,
            "feed generated_at trusted-time proof server_time does not equal generated_at")
        val fetchedAt = feedBundle.feeds.map(FeedRow::fetchedAt)
        requireRule(fetchedAt.all { fetched ->
            !cutAt.isBefore(fetched) && cutAt.isBefore(fetched.plusSeconds(HEAD_VALIDITY_SECONDS))
        } && !cutAt.isBefore(fetchedAt.max()), FindingDimension.TIME, FindingCode.EXPIRED,
            ValidationObservation.TIME_INVALID,
            "candidate cut is not strictly within 24 hours of all three derived feed fetches")
        val required = linkedSetOf(
            cut.string("release_run_context_lock_sha256"),
            cut.string("vulnerability_feed_bundle_digest").removePrefix("sha256:"),
        )
        val paths = mutableListOf<String>()
        lockIndex.array("locks").values.forEachIndexed { index, value ->
            val row = value as? JsonObject ?: refuse(FindingDimension.SYNTAX,
                FindingCode.MANIFEST_BINDING, ValidationObservation.SYNTAX_INVALID,
                "lock index row $index is not an object")
            row.exact("path", "sha256", "lock_kind")
            val path = row.string("path")
            requireRule(path.isNotEmpty() && !path.startsWith('/') && ".." !in path.split('/') &&
                row.string("lock_kind") in lockKinds, FindingDimension.POLICY,
                FindingCode.MANIFEST_BINDING, ValidationObservation.POLICY_INVALID,
                "lock index row $index path/kind is invalid")
            requireDigest(row.string("sha256"), "lock index row $index sha256")
            paths += path
            required += row.string("sha256")
        }
        requireRule(paths.isNotEmpty() && paths == paths.sorted() && paths.distinct() == paths,
            FindingDimension.POLICY, FindingCode.MANIFEST_BINDING, ValidationObservation.POLICY_INVALID,
            "implementation lock index rows are empty, unordered or duplicated")
        validateDigestClosure(request, required, feedBundleDigest, budget)
        validateSuccessor(request, manifest, capsule.decision)
        validateRollbackOrigin(request, manifest, capsule.decision, budget)
    }

    private fun validateDigestClosure(
        request: ReleaseRequest,
        initial: Set<String>,
        feedBundleDigest: String,
        budget: Budget,
    ) {
        val standalone = setOf(
            Digests.sha256Hex(request.candidateCutRecord),
            Digests.sha256Hex(request.candidateCutTimeProofJws),
            Digests.sha256Hex(request.implementationLockIndex),
            Digests.sha256Hex(request.baseline),
        )
        val pending = ArrayDeque(initial)
        val visited = linkedSetOf<String>()
        while (pending.isNotEmpty()) {
            budget.check()
            val digest = pending.removeFirst()
            if (!visited.add(digest) || digest in standalone) continue
            val bytes = request.closureObjects[digest] ?: refuse(FindingDimension.BINDING,
                FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
                "missing content-addressed release closure object $digest")
            if (bytes.firstOrNull() == '{'.code.toByte()) {
                val maximum = if (digest == feedBundleDigest) FEED_BUNDLE_MAXIMUM_BYTES else Limits.BUNDLE
                collectDigestMembers(exactJcs(bytes, maximum)).forEach { pending.addLast(it) }
            }
        }
        requireRule(request.closureObjects.keys.all { it in visited }, FindingDimension.BINDING,
            FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
            "closureObjects contains an object outside the transitive digest closure")
    }

    private fun validateTrustedTimeProof(
        proofBytes: ByteArray,
        runId: String,
        decision: JsonObject,
    ): Instant {
        val proof = decodeJws(proofBytes, Limits.PROJECTION)
        proof.header.exact("alg", "kid", "typ")
        requireRule(proof.header.string("alg") == "ES256" &&
            proof.header.string("typ") == TRUSTED_TIME_PROOF_TYPE,
            FindingDimension.SIGNATURE, FindingCode.WRONG_TYPE,
            ValidationObservation.SIGNATURE_INVALID,
            "trusted-time proof protected header algorithm/type mismatch")
        val kid = proof.header.string("kid")
        val row = historyRows(decision).singleOrNull {
            it.string("logical_key_id") == "trusted-time-signer" && it.string("key_version_id") == kid
        } ?: refuse(FindingDimension.CHAIN, FindingCode.WRONG_KEY,
            ValidationObservation.TRUST_UNKNOWN,
            "trusted-time-signer key version absent from accepted trust history")
        requireRule(row.string("purpose") == "TRUSTED_TIME_ANCHOR_AND_LIVE_REFRESH_PROOF_SIGNING",
            FindingDimension.CHAIN, FindingCode.WRONG_KEY, ValidationObservation.CHAIN_INVALID,
            "trusted-time-signer key purpose mismatch")
        val spki = publicJwk(row.obj("public_jwk")).encoded
        requireRule(kid == keyVersionId("trusted-time-signer", spki), FindingDimension.SIGNATURE,
            FindingCode.WRONG_KEY_ID, ValidationObservation.SIGNATURE_INVALID,
            "trusted-time proof kid does not bind the trusted-time-signer SPKI")

        proof.payload.exact("profile_id", "run_id", "client_challenge", "anchor_sequence",
            "anchor_digest", "server_time", "expires_at")
        requireRule(proof.payload.string("profile_id") == "synthetic-trusted-time-v1" &&
            proof.payload.string("run_id") == runId, FindingDimension.BINDING,
            FindingCode.BINDING_FAILED, ValidationObservation.BINDING_INVALID,
            "trusted-time proof profile_id/run_id mismatch")
        requireRule(Encoding.decodeB64Url(proof.payload.string("client_challenge"), 32).size == 32,
            FindingDimension.BINDING, FindingCode.NONCE_MISMATCH,
            ValidationObservation.BINDING_INVALID,
            "trusted-time proof client_challenge is not exactly 32 octets")
        requireRule(proof.payload.integer("anchor_sequence") >= 0, FindingDimension.BINDING,
            FindingCode.BINDING_FAILED, ValidationObservation.BINDING_INVALID,
            "trusted-time proof anchor_sequence is negative")
        requireDigest(proof.payload.string("anchor_digest"), "trusted-time proof anchor_digest")
        val serverTime = exactUtcInstant(proof.payload.string("server_time"), "trusted-time proof server_time")
        val expiresAt = exactUtcInstant(proof.payload.string("expires_at"), "trusted-time proof expires_at")
        requireRule(expiresAt == serverTime.plusSeconds(60), FindingDimension.TIME,
            FindingCode.EXPIRED, ValidationObservation.TIME_INVALID,
            "trusted-time proof expires_at is not exactly server_time plus 60 seconds")
        validateHistoryKey(decision, "trusted-time-signer", kid, spki, serverTime, "ES256")
        verifyEs256(proof, publicKey(spki))
        return serverTime
    }

    private fun validateFeedBundle(bytes: ByteArray): FeedBundle {
        val bundle = exactJcs(bytes, FEED_BUNDLE_MAXIMUM_BYTES)
        bundle.exact("schema_version", "generated_at", "generated_at_time_proof_jws_sha256", "feeds")
        requireRule(bundle.integer("schema_version") == 1L, FindingDimension.POLICY,
            FindingCode.MANIFEST_BINDING, ValidationObservation.POLICY_INVALID,
            "vulnerability feed bundle schema_version mismatch")
        val generatedAt = exactUtcInstant(bundle.string("generated_at"), "feed bundle generated_at")
        val generatedProofDigest = bundle.string("generated_at_time_proof_jws_sha256")
        requireDigest(generatedProofDigest, "feed bundle generated_at proof digest")
        val rows = bundle.array("feeds").values
        requireRule(rows.size == feedIds.size, FindingDimension.POLICY,
            FindingCode.MANIFEST_BINDING, ValidationObservation.POLICY_INVALID,
            "vulnerability feed bundle does not contain exactly three ordered rows")
        val feeds = rows.mapIndexed { index, value ->
            val row = value as? JsonObject ?: refuse(FindingDimension.SYNTAX,
                FindingCode.MANIFEST_BINDING, ValidationObservation.SYNTAX_INVALID,
                "vulnerability feed row $index is not an object")
            row.exact("feed_id", "source_uri", "fetched_at", "fetched_at_time_proof_jws_sha256",
                "object_sha256")
            val feedId = row.string("feed_id")
            requireRule(feedId == feedIds[index], FindingDimension.POLICY,
                FindingCode.MANIFEST_BINDING, ValidationObservation.POLICY_INVALID,
                "vulnerability feed rows are not in exact OSV/TRIVY_DB/TRIVY_JAVA_DB order")
            requireRule(row.string("source_uri") == feedSourceUris.getValue(feedId),
                FindingDimension.POLICY, FindingCode.MANIFEST_BINDING,
                ValidationObservation.POLICY_INVALID,
                "vulnerability feed $feedId source_uri mismatch")
            requireDigest(row.string("object_sha256"), "vulnerability feed $feedId object_sha256")
            val proofDigest = row.string("fetched_at_time_proof_jws_sha256")
            requireDigest(proofDigest, "vulnerability feed $feedId fetched_at proof digest")
            FeedRow(feedId, exactUtcInstant(row.string("fetched_at"),
                "vulnerability feed $feedId fetched_at"), proofDigest)
        }
        val fetchedAt = feeds.map(FeedRow::fetchedAt)
        requireRule(fetchedAt.max().epochSecond - fetchedAt.min().epochSecond <=
            FEED_ACQUISITION_WINDOW_SECONDS, FindingDimension.TIME, FindingCode.TIME_ORDER,
            ValidationObservation.TIME_INVALID,
            "vulnerability feed acquisition window exceeds 900 seconds")
        val generationDelay = generatedAt.epochSecond - fetchedAt.max().epochSecond
        requireRule(generationDelay in 0..FEED_GENERATION_DELAY_SECONDS, FindingDimension.TIME,
            FindingCode.TIME_ORDER, ValidationObservation.TIME_INVALID,
            "vulnerability feed generated_at is outside the latest-fetch to plus-300-second window")
        return FeedBundle(generatedAt, generatedProofDigest, feeds)
    }

    private fun exactUtcInstant(value: String, member: String): Instant {
        val parsed = instant(value, member)
        requireRule(parsed.toString() == value, FindingDimension.TIME, FindingCode.TIME_ORDER,
            ValidationObservation.TIME_INVALID, "$member is not RFC3339 UTC seconds")
        return parsed
    }

    private fun collectDigestMembers(value: JsonValue): Set<String> {
        val result = linkedSetOf<String>()
        fun visit(candidate: JsonValue) {
            when (candidate) {
                is JsonObject -> candidate.members.values.forEach(::visit)
                is JsonArray -> candidate.values.forEach(::visit)
                is JsonString -> when {
                    digestPattern.matches(candidate.value) -> result += candidate.value
                    prefixedDigestPattern.matches(candidate.value) -> result += candidate.value.removePrefix("sha256:")
                }
                else -> Unit
            }
        }
        visit(value)
        return result
    }

    private fun validateSuccessor(request: ReleaseRequest, candidate: Manifest, decision: JsonObject) {
        val predecessorBytes = request.predecessorManifestJws ?: return
        val predecessor = validateManifest(request, predecessorBytes, decision, requireCurrent = false)
        requireRule(candidate.runId == predecessor.runId &&
            candidate.payload.integer("sequence") == predecessor.payload.integer("sequence") + 1 &&
            candidate.payload.string("previous_digest") == Digests.sha256Hex(predecessorBytes) &&
            !candidate.issuedAt.isBefore(predecessor.issuedAt), FindingDimension.BINDING,
            FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
            "release successor run/sequence/previous_digest/time link is invalid")
        classifySuccessor(predecessor, candidate)
    }

    private fun classifySuccessor(predecessor: Manifest, candidate: Manifest): Boolean {
        val before = releaseTuple(predecessor)
        val after = releaseTuple(candidate)
        if (before == after) return false
        requireRule(before[3] != after[3] &&
            versionGreater(semanticVersion(after[0]), semanticVersion(before[0])) &&
            buildId(after[1]) > buildId(before[1]), FindingDimension.POLICY,
            FindingCode.MANIFEST_BINDING, ValidationObservation.POLICY_INVALID,
            "release successor partially changed the six-field identity tuple")
        return true
    }

    private fun validateRollbackOrigin(
        request: ReleaseRequest,
        candidate: Manifest,
        decision: JsonObject,
        budget: Budget,
    ) {
        val supplied = request.rollbackOrigin ?: return
        val origin = validateManifest(request, supplied.manifestJws, decision, requireCurrent = false)
        requireRule(releaseTuple(origin) == releaseTuple(candidate) &&
            origin.runId == candidate.runId &&
            origin.payload.integer("sequence") <= candidate.payload.integer("sequence") &&
            !origin.issuedAt.isAfter(candidate.issuedAt), FindingDimension.BINDING,
            FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
            "caller-supplied rollback origin does not bind the candidate six-field tuple")
        val genesis = origin.payload.integer("sequence") == 0L &&
            origin.payload.string("previous_digest") == "0".repeat(64)
        val artifactChanging = if (genesis) false else {
            val predecessorBytes = supplied.predecessorManifestJws ?: refuse(FindingDimension.BINDING,
                FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
                "non-genesis rollback origin lacks its immediate predecessor proof")
            val predecessor = validateManifest(request, predecessorBytes, decision, requireCurrent = false)
            requireRule(origin.payload.integer("sequence") == predecessor.payload.integer("sequence") + 1 &&
                origin.payload.string("previous_digest") == Digests.sha256Hex(predecessorBytes) &&
                origin.runId == predecessor.runId, FindingDimension.BINDING,
                FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
                "rollback origin predecessor link is invalid")
            classifySuccessor(predecessor, origin)
        }
        requireRule(genesis || artifactChanging, FindingDimension.POLICY,
            FindingCode.MANIFEST_BINDING, ValidationObservation.POLICY_INVALID,
            "caller-supplied rollback origin is a later same-tuple policy heartbeat")
        // SVC-VAL is stateless: it re-verifies this bounded caller-supplied origin and proof.
        // Autonomous resolution of the earliest accepted origin needs OPS-PLATFORM head/CAS state (CTR-021).
        validateBundle(request, supplied.manifestJws, supplied.transparencyBundle, origin,
            decision, budget, durableAt = null)
    }

    private fun releaseTuple(manifest: Manifest): List<String> = listOf(
        manifest.payload.string("version"), manifest.payload.string("build_id"),
        manifest.payload.string("source_commit"), manifest.payload.string("artifact_set_digest"),
        manifest.payload.string("implementation_lock_index_digest"),
        manifest.payload.string("candidate_cut_record_digest"),
    )

    private fun semanticVersion(value: String): Triple<Int, Int, Int> {
        val match = Regex("^(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})$")
            .matchEntire(value) ?: refuse(FindingDimension.POLICY, FindingCode.MANIFEST_BINDING,
                ValidationObservation.POLICY_INVALID, "release version is not canonical x.y.z")
        return Triple(match.groupValues[1].toInt(), match.groupValues[2].toInt(), match.groupValues[3].toInt())
    }

    private fun versionGreater(left: Triple<Int, Int, Int>, right: Triple<Int, Int, Int>): Boolean =
        left.first > right.first || (left.first == right.first && (left.second > right.second ||
            (left.second == right.second && left.third > right.third)))

    private fun buildId(value: String): Long {
        val parsed = canonicalLong(value, "manifest build_id")
        requireRule(parsed in 1..2_100_000_000, FindingDimension.POLICY, FindingCode.MANIFEST_BINDING,
            ValidationObservation.POLICY_INVALID, "manifest build_id is outside the canonical range")
        return parsed
    }

    private fun inRunHorizon(value: Instant, capsule: CapsuleValidation): Boolean =
        !value.isBefore(capsule.runStart) && value.isBefore(capsule.runExpiresAt)

    private fun validateBundle(
        request: ReleaseRequest,
        manifestBytes: ByteArray,
        bundleBytes: ByteArray,
        manifest: Manifest,
        decision: JsonObject,
        budget: Budget,
        durableAt: Instant?,
    ) {
        val bundle = exactJcs(bundleBytes, Limits.BUNDLE)
        requireRule(request.keys.logKeyName ==
            "bg-open-wallet.test/release-transparency/${manifest.runId}/checkpoint" &&
            domains.all { request.keys.witnessExternalNames[it] ==
                "bg-open-wallet.test/release-transparency/${manifest.runId}/witness/$it" },
            FindingDimension.POLICY, FindingCode.CHECKPOINT_NOTE, ValidationObservation.POLICY_INVALID,
            "C2SP log/witness key names do not match the run-bound canonical templates")
        bundle.exact("checkpoint_binding_jws", "checkpoint_note_base64url", "inclusion_proof_jcs_base64url",
            "profile_id", "release_manifest_digest", "release_verification_trust_capsule_digest",
            "run_id", "schema_version", "witnesses")
        requireRule(bundle.integer("schema_version") == 1L && bundle.string("profile_id") == request.context.profileId &&
            bundle.string("run_id") == manifest.runId &&
            bundle.string("release_manifest_digest") == Digests.sha256Hex(manifestBytes) &&
            bundle.string("release_verification_trust_capsule_digest") == manifest.capsuleDigest,
            FindingDimension.BINDING, FindingCode.TRANSPARENCY_BUNDLE, ValidationObservation.BINDING_INVALID,
            "bundle manifest/capsule/profile/run binding mismatch")
        val note = Encoding.decodeB64Url(bundle.string("checkpoint_note_base64url"), 1_048_576)
        val proofBytes = Encoding.decodeB64Url(bundle.string("inclusion_proof_jcs_base64url"), 1_048_576)
        val checkpointCompact = ascii(bundle.string("checkpoint_binding_jws"), Limits.PROJECTION, "checkpoint JWS")
        val checkpoint = decodeJws(checkpointCompact)
        checkpoint.header.exact("alg", "kid", "typ")
        requireRule(checkpoint.header.string("alg") == "ES256" && checkpoint.header.string("typ") == CHECKPOINT_TYPE &&
            checkpoint.header.string("kid") == request.keys.checkpointKid, FindingDimension.SIGNATURE,
            FindingCode.CHECKPOINT_NOTE, ValidationObservation.SIGNATURE_INVALID, "checkpoint JWS header mismatch")
        checkpoint.payload.exact("inclusion_proof_digest", "integrated_at", "log_origin", "note_digest",
            "profile_id", "release_manifest_digest", "root_hash", "run_id", "tree_size")
        val integratedAt = instant(checkpoint.payload.string("integrated_at"), "integrated_at")
        validateHistoryKey(decision, "transparency-log-signer", request.keys.checkpointKid,
            request.keys.checkpointSpki, integratedAt, "ES256")
        verifyEs256(checkpoint, publicKey(request.keys.checkpointSpki))
        requireRule(checkpoint.payload.string("profile_id") == request.context.profileId &&
            checkpoint.payload.string("run_id") == manifest.runId &&
            checkpoint.payload.string("release_manifest_digest") == Digests.sha256Hex(manifestBytes) &&
            checkpoint.payload.string("note_digest") == Digests.sha256Hex(note) &&
            checkpoint.payload.string("inclusion_proof_digest") == Digests.sha256Hex(proofBytes),
            FindingDimension.BINDING, FindingCode.CHECKPOINT_NOTE, ValidationObservation.BINDING_INVALID,
            "checkpoint exact-byte binding mismatch")
        requireRule(!integratedAt.isBefore(manifest.issuedAt) && !integratedAt.isAfter(manifest.expiresAt),
            FindingDimension.TIME, FindingCode.TIME_ORDER, ValidationObservation.TIME_INVALID,
            "integrated_at outside manifest interval")
        val head = verifyNote(note, checkpoint.payload, request.keys, decision, integratedAt)
        verifyInclusion(manifestBytes, proofBytes, head, budget)
        verifyWitnesses(bundle.array("witnesses"), note, checkpointCompact, integratedAt,
            manifest, request, decision, budget, durableAt)
    }

    private fun verifyNote(
        note: ByteArray,
        binding: JsonObject,
        keys: ReleaseKeySet,
        decision: JsonObject,
        integratedAt: Instant,
    ): Head {
        requireRule(note.isNotEmpty() && note.size <= 1_048_576 && note.none { it == '\r'.code.toByte() },
            FindingDimension.SYNTAX, FindingCode.CHECKPOINT_NOTE, ValidationObservation.SYNTAX_INVALID,
            "checkpoint note encoding invalid")
        val text = strictUtf8(note, "checkpoint note")
        val pieces = text.split("\n\n")
        requireRule(pieces.size == 2 && pieces[0].isNotEmpty() && pieces[1].endsWith("\n") &&
            pieces[1].count { it == '\n' } == 1, FindingDimension.SYNTAX, FindingCode.CHECKPOINT_NOTE,
            ValidationObservation.SYNTAX_INVALID, "checkpoint note framing invalid")
        val lines = pieces[0].split('\n')
        requireRule(lines.size >= 3 && lines.none(String::isEmpty), FindingDimension.SYNTAX,
            FindingCode.CHECKPOINT_NOTE, ValidationObservation.SYNTAX_INVALID, "checkpoint body invalid")
        val size = canonicalLong(lines[1], "checkpoint tree size")
        val root = try { Base64.getDecoder().decode(lines[2]).also {
            require(it.size == 32 && Base64.getEncoder().encodeToString(it) == lines[2])
        } } catch (_: Exception) { refuse(FindingDimension.SYNTAX, FindingCode.CHECKPOINT_NOTE,
            ValidationObservation.SYNTAX_INVALID, "checkpoint root is not padded base64 SHA-256") }
        val expectedOrigin = "bg-open-wallet.test/release-transparency/${binding.string("run_id")}"
        requireRule(lines[0] == expectedOrigin && lines[0] == binding.string("log_origin") &&
            size == binding.integer("tree_size") &&
            Digests.hex(root) == binding.string("root_hash"), FindingDimension.BINDING,
            FindingCode.CHECKPOINT_NOTE, ValidationObservation.BINDING_INVALID,
            "checkpoint parsed fields mismatch binding")
        val body = (pieces[0] + "\n").toByteArray(StandardCharsets.UTF_8)
        val (name, raw) = signatureLine((pieces[1]).toByteArray(StandardCharsets.UTF_8))
        requireRule(name == keys.logKeyName && raw.size > 4, FindingDimension.SIGNATURE,
            FindingCode.CHECKPOINT_NOTE, ValidationObservation.SIGNATURE_INVALID, "C2SP log key name mismatch")
        requireRule(raw.copyOfRange(0, 4).contentEquals(Digests.sha256(keys.logSpki).copyOf(4)),
            FindingDimension.SIGNATURE, FindingCode.WRONG_KEY_ID, ValidationObservation.SIGNATURE_INVALID,
            "C2SP P-256 type-0x02 key ID mismatch")
        val logKid = keyVersionId("transparency-log-c2sp-note-signer", keys.logSpki)
        validateHistoryKey(decision, "transparency-log-c2sp-note-signer", logKid,
            keys.logSpki, integratedAt, "ES256")
        verifyDerEcdsa(publicKey(keys.logSpki), body, raw.copyOfRange(4, raw.size))
        return Head(lines[0], size, root, body)
    }

    private fun verifyInclusion(manifest: ByteArray, proofBytes: ByteArray, head: Head, budget: Budget) {
        val proof = exactJcs(proofBytes, 1_048_576)
        proof.exact("hashes", "leaf_index", "tree_size")
        val index = proof.integer("leaf_index")
        val size = proof.integer("tree_size")
        requireRule(size == head.size && size > 0 && index in 0 until size, FindingDimension.BINDING,
            FindingCode.MERKLE_INCLUSION, ValidationObservation.BINDING_INVALID, "Merkle position/tree size invalid")
        val hashes = proof.array("hashes").strings().map { value ->
            requireDigest(value, "Merkle path hash")
            Hex.decode(value)
        }
        requireRule(hashes.size <= 64, FindingDimension.POLICY, FindingCode.MERKLE_INCLUSION,
            ValidationObservation.POLICY_INVALID, "Merkle proof exceeds bound")
        var fn = index
        var sn = size - 1
        var result = merkleLeaf(manifest)
        hashes.forEach { sibling ->
            budget.check()
            if ((fn and 1L) == 1L || fn == sn) {
                result = merkleNode(sibling, result)
                while ((fn and 1L) == 0L && fn != 0L) { fn = fn shr 1; sn = sn shr 1 }
            } else result = merkleNode(result, sibling)
            fn = fn shr 1
            sn = sn shr 1
        }
        requireRule(sn == 0L && result.contentEquals(head.root), FindingDimension.BINDING,
            FindingCode.MERKLE_INCLUSION, ValidationObservation.BINDING_INVALID,
            "Rekor-v2 inclusion proof does not reach checkpoint root")
    }

    private fun verifyWitnesses(
        rows: JsonArray,
        note: ByteArray,
        checkpointCompact: ByteArray,
        integratedAt: Instant,
        manifest: Manifest,
        request: ReleaseRequest,
        decision: JsonObject,
        budget: Budget,
        durableAt: Instant?,
    ) {
        requireRule(rows.values.size in 2..3, FindingDimension.POLICY, FindingCode.WITNESS_QUORUM,
            ValidationObservation.POLICY_INVALID, "witness quorum must have two or three rows")
        var prior = ""
        val accepted = mutableListOf<String>()
        rows.values.forEach { value ->
            budget.check()
            val row = value as? JsonObject ?: refuse(FindingDimension.SYNTAX, FindingCode.TRANSPARENCY_BUNDLE,
                ValidationObservation.SYNTAX_INVALID, "witness row is not object")
            row.exact("external_cosignature_base64url", "witness_binding_jws", "witness_domain")
            val domain = row.string("witness_domain")
            requireRule(domain in domains && domain > prior, FindingDimension.BINDING, FindingCode.WITNESS_QUORUM,
                ValidationObservation.BINDING_INVALID, "witness domains not ordered unique allowlist")
            prior = domain
            val compact = ascii(row.string("witness_binding_jws"), Limits.PROJECTION, "witness binding")
            val binding = decodeJws(compact)
            binding.header.exact("alg", "kid", "typ")
            requireRule(binding.header.string("alg") == "ES256" && binding.header.string("typ") == WITNESS_TYPE &&
                binding.header.string("kid") == request.keys.witnessProjectKids[domain], FindingDimension.SIGNATURE,
                FindingCode.WITNESS_SIGNATURE, ValidationObservation.SIGNATURE_INVALID,
                "witness project JWS header mismatch")
            val projectSpki = request.keys.witnessProjectSpki[domain]
                ?: refuse(FindingDimension.CHAIN, FindingCode.WITNESS_SIGNATURE,
                    ValidationObservation.TRUST_UNKNOWN, "witness project key missing")
            binding.payload.exact("checkpoint_binding_digest", "external_cosignature_digest", "note_digest",
                "profile_id", "run_id", "witness_domain", "witnessed_at")
            val line = Encoding.decodeB64Url(row.string("external_cosignature_base64url"), 65_536)
            val witnessed = instant(binding.payload.string("witnessed_at"), "witnessed_at")
            validateHistoryKey(decision, "witness-$domain", binding.header.string("kid"),
                projectSpki, witnessed, "ES256")
            verifyEs256(binding, publicKey(projectSpki))
            requireRule(binding.payload.string("checkpoint_binding_digest") == Digests.sha256Hex(checkpointCompact) &&
                binding.payload.string("external_cosignature_digest") == Digests.sha256Hex(line) &&
                binding.payload.string("note_digest") == Digests.sha256Hex(note) &&
                binding.payload.string("profile_id") == request.context.profileId &&
                binding.payload.string("run_id") == manifest.runId &&
                binding.payload.string("witness_domain") == domain, FindingDimension.BINDING,
                FindingCode.WITNESS_SIGNATURE, ValidationObservation.BINDING_INVALID,
                "witness exact-byte binding mismatch")
            requireRule(!witnessed.isBefore(integratedAt) && !witnessed.isAfter(manifest.expiresAt),
                FindingDimension.TIME, FindingCode.TIME_ORDER, ValidationObservation.TIME_INVALID,
                "witness time outside order")
            verifyCosignature(line, noteBody(note), witnessed, domain, request.keys, decision)
            accepted += domain
        }
        requireRule(accepted.distinct().size >= 2 && (durableAt == null ||
            (!durableAt.isBefore(manifest.issuedAt) &&
                !durableAt.isAfter(manifest.issuedAt.plusSeconds(900)) && durableAt.isBefore(manifest.expiresAt))),
            FindingDimension.TIME, FindingCode.WITNESS_QUORUM, ValidationObservation.TIME_INVALID,
            "durable distinct-domain quorum missed issued_at+15m")
    }

    private fun verifyCosignature(
        line: ByteArray,
        body: ByteArray,
        witnessedAt: Instant,
        domain: String,
        keys: ReleaseKeySet,
        decision: JsonObject,
    ) {
        val (name, raw) = signatureLine(line)
        val spki = keys.witnessExternalSpki[domain] ?: refuse(FindingDimension.CHAIN,
            FindingCode.WITNESS_SIGNATURE, ValidationObservation.TRUST_UNKNOWN, "external witness key missing")
        val expectedName = keys.witnessExternalNames[domain]
        requireRule(name == expectedName && raw.size == 76 && spki.size == 44 &&
            Digests.hex(spki.copyOf(12)) == "302a300506032b6570032100", FindingDimension.SIGNATURE,
            FindingCode.WITNESS_SIGNATURE, ValidationObservation.SIGNATURE_INVALID,
            "external Ed25519 witness profile mismatch")
        val rawKey = spki.copyOfRange(12, 44)
        val externalLogicalId = "witness-$domain-c2sp"
        validateHistoryKey(decision, externalLogicalId, keyVersionId(externalLogicalId, spki),
            spki, witnessedAt, "Ed25519")
        val idInput = name.toByteArray(StandardCharsets.UTF_8) + byteArrayOf('\n'.code.toByte(), 0x04) + rawKey
        requireRule(raw.copyOfRange(0, 4).contentEquals(Digests.sha256(idInput).copyOf(4)), FindingDimension.SIGNATURE,
            FindingCode.WRONG_KEY_ID, ValidationObservation.SIGNATURE_INVALID,
            "C2SP Ed25519 type-0x04 key ID mismatch")
        val seconds = ByteBuffer.wrap(raw, 4, 8).order(ByteOrder.BIG_ENDIAN).long
        requireRule(seconds >= 0 && seconds == witnessedAt.epochSecond, FindingDimension.TIME,
            FindingCode.TIME_ORDER, ValidationObservation.TIME_INVALID, "cosignature timestamp mismatch")
        val message = "cosignature/v1\ntime $seconds\n".toByteArray(StandardCharsets.UTF_8) + body
        val verifier = Signature.getInstance("Ed25519")
        verifier.initVerify(publicKey(spki, "Ed25519"))
        verifier.update(message)
        requireRule(verifier.verify(raw.copyOfRange(12, 76)), FindingDimension.SIGNATURE,
            FindingCode.WITNESS_SIGNATURE, ValidationObservation.SIGNATURE_INVALID,
            "Ed25519 witness cosignature failed")
    }

    private fun signatureLine(line: ByteArray): Pair<String, ByteArray> {
        val text = strictUtf8(line, "C2SP signature line")
        requireRule(text.startsWith("— ") && text.endsWith("\n") && text.drop(2).dropLast(1).count { it == ' ' } == 1,
            FindingDimension.SYNTAX, FindingCode.CHECKPOINT_NOTE, ValidationObservation.SYNTAX_INVALID,
            "signed-note line framing invalid")
        val fields = text.drop(2).dropLast(1).split(' ')
        requireRule(fields[0].isNotEmpty() && fields[0].none { it in "+\t\r\n" }, FindingDimension.SYNTAX,
            FindingCode.CHECKPOINT_NOTE, ValidationObservation.SYNTAX_INVALID, "C2SP key name invalid")
        val raw = try { Base64.getDecoder().decode(fields[1]).also {
            require(Base64.getEncoder().encodeToString(it) == fields[1])
        } } catch (_: Exception) { refuse(FindingDimension.SYNTAX, FindingCode.CHECKPOINT_NOTE,
            ValidationObservation.SYNTAX_INVALID, "C2SP signature is not padded base64") }
        return fields[0] to raw
    }

    private fun verifyDerEcdsa(key: java.security.PublicKey, body: ByteArray, der: ByteArray) {
        val sequence = try { ASN1Sequence.getInstance(der.copyOf()) } catch (_: Exception) {
            refuse(FindingDimension.SIGNATURE, FindingCode.CHECKPOINT_NOTE,
                ValidationObservation.SIGNATURE_INVALID, "C2SP ECDSA DER invalid")
        }
        requireRule(sequence.size() == 2 && sequence.encoded.contentEquals(der), FindingDimension.SIGNATURE,
            FindingCode.CHECKPOINT_NOTE, ValidationObservation.SIGNATURE_INVALID, "C2SP ECDSA DER non-canonical")
        val r = ASN1Integer.getInstance(sequence.getObjectAt(0)).positiveValue
        val s = ASN1Integer.getInstance(sequence.getObjectAt(1)).positiveValue
        val order = (key as? ECPublicKey)?.params?.order ?: BigInteger.ZERO
        requireRule(r.signum() > 0 && s.signum() > 0 && s <= order.shiftRight(1), FindingDimension.SIGNATURE,
            FindingCode.HIGH_S_SIGNATURE, ValidationObservation.SIGNATURE_INVALID, "C2SP ECDSA invalid/high-S")
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(key)
        verifier.update(body)
        requireRule(verifier.verify(der), FindingDimension.SIGNATURE, FindingCode.CHECKPOINT_NOTE,
            ValidationObservation.SIGNATURE_INVALID, "C2SP ECDSA signature failed")
    }

    private fun noteBody(note: ByteArray): ByteArray =
        (strictUtf8(note, "checkpoint note").substringBefore("\n\n") + "\n").toByteArray(StandardCharsets.UTF_8)

    private fun merkleLeaf(leaf: ByteArray): ByteArray = Digests.sha256(byteArrayOf(0) + leaf)
    private fun merkleNode(left: ByteArray, right: ByteArray): ByteArray = Digests.sha256(byteArrayOf(1) + left + right)

    private fun validateReleaseKeySet(keys: ReleaseKeySet) {
        requireRule(keys.witnessProjectSpki.keys == domains.toSet() &&
            keys.witnessProjectKids.keys == domains.toSet() &&
            keys.witnessExternalSpki.keys == domains.toSet() &&
            keys.witnessExternalNames.keys == domains.toSet(), FindingDimension.CHAIN,
            FindingCode.WRONG_KEY, ValidationObservation.TRUST_UNKNOWN,
            "release key set does not contain the exact three witness domains")
        val releaseKeys = listOf(keys.manifestSpki, keys.checkpointSpki, keys.logSpki) +
            domains.flatMap { listOf(keys.witnessProjectSpki.getValue(it), keys.witnessExternalSpki.getValue(it)) }
        requireRule(releaseKeys.map(Digests::sha256Hex).distinct().size == releaseKeyIds.size,
            FindingDimension.CHAIN, FindingCode.WRONG_KEY, ValidationObservation.CHAIN_INVALID,
            "project/external release keys are not nine distinct public keys")
    }

    private fun validateDecision(decision: JsonObject, capsule: JsonObject, bootstrap: ByteArray) {
        decision.exact("bootstrap_digest", "final_teardown_publication", "key_history", "profile_id",
            "run_id", "schema_version", "trust_domains")
        requireRule(decision.integer("schema_version") == 1L &&
            decision.string("profile_id") == "onboarding-synthetic-v1" &&
            decision.string("run_id") == capsule.string("run_id") &&
            decision.string("bootstrap_digest") == Digests.sha256Hex(bootstrap), FindingDimension.BINDING,
            FindingCode.PROJECTION_CHAIN, ValidationObservation.BINDING_INVALID,
            "accepted trust decision schema/profile/run/bootstrap mismatch")
        decision.array("trust_domains")
        val final = decision.members["final_teardown_publication"]
        requireRule(final is JsonString && final.value == "NONE", FindingDimension.POLICY,
            FindingCode.PROJECTION_CHAIN, ValidationObservation.POLICY_INVALID,
            "ordinary release projection must not be a final teardown object")
        val rows = historyRows(decision)
        val order = rows.map { it.string("logical_key_id") to it.integer("activation_sequence") }
        requireRule(order == order.sortedWith(compareBy<Pair<String, Long>>({ it.first }, { it.second })) &&
            order.distinct() == order, FindingDimension.CHAIN, FindingCode.PROJECTION_CHAIN,
            ValidationObservation.CHAIN_INVALID, "trust key history is not ordered unique")
    }

    private fun validateHistoryKey(
        authority: JsonObject,
        logicalKeyId: String,
        keyVersionId: String,
        spki: ByteArray,
        at: Instant,
        algorithm: String,
        allowNext: Boolean = false,
    ) {
        val row = historyRows(authority).singleOrNull {
            it.string("logical_key_id") == logicalKeyId && it.string("key_version_id") == keyVersionId
        } ?: refuse(FindingDimension.CHAIN, FindingCode.WRONG_KEY,
            ValidationObservation.TRUST_UNKNOWN, "key version absent from accepted trust history")
        val states = if (allowNext) setOf("CURRENT", "NEXT", "RETIRED_VALIDATION_ONLY")
            else setOf("CURRENT", "RETIRED_VALIDATION_ONLY")
        requireRule(row.string("state") in states && row.string("algorithm") == algorithm &&
            row.string("key_version_id") == keyVersionId(logicalKeyId, spki) &&
            row.string("spki_sha256") == Digests.sha256Hex(spki), FindingDimension.STATUS,
            FindingCode.WRONG_KEY, ValidationObservation.STATUS_INVALID,
            "release key state/algorithm/version/SPKI binding invalid")
        val validFrom = instant(row.string("valid_from"), "key valid_from")
        val validUntil = instant(row.string("valid_until"), "key valid_until")
        val signingFrom = instant(row.string("signing_not_before"), "key signing_not_before")
        val signingUntil = instant(row.string("signing_not_after"), "key signing_not_after")
        requireRule(!at.isBefore(validFrom) && at.isBefore(validUntil) &&
            !at.isBefore(signingFrom) && at.isBefore(signingUntil), FindingDimension.TIME,
            FindingCode.TIME_ORDER, ValidationObservation.TIME_INVALID,
            "signature time is outside accepted key-version interval")
        val jwk = row.obj("public_jwk")
        if (algorithm == "ES256") {
            requireRule(publicJwk(jwk).encoded.contentEquals(spki), FindingDimension.CHAIN,
                FindingCode.WRONG_KEY, ValidationObservation.CHAIN_INVALID,
                "P-256 key history JWK does not equal supplied SPKI")
        } else {
            jwk.exact("crv", "kty", "x")
            requireRule(jwk.string("kty") == "OKP" && jwk.string("crv") == "Ed25519" && spki.size == 44 &&
                Encoding.decodeB64Url(jwk.string("x"), 32).contentEquals(spki.copyOfRange(12, 44)),
                FindingDimension.CHAIN, FindingCode.WRONG_KEY, ValidationObservation.CHAIN_INVALID,
                "Ed25519 key history JWK does not equal supplied SPKI")
        }
    }

    private fun historyRows(authority: JsonObject): List<JsonObject> = authority.array("key_history").values.map {
        val row = it as? JsonObject ?: refuse(FindingDimension.SYNTAX, FindingCode.PROJECTION_CHAIN,
            ValidationObservation.SYNTAX_INVALID, "key history row is not an object")
        row.exact("activation_sequence", "algorithm", "artifact_ids", "certificate_der_sha256",
            "key_version_id", "logical_key_id", "public_jwk", "purpose", "signing_not_after",
            "signing_not_before", "spki_sha256", "state", "valid_from", "valid_until")
        requireRule(row.integer("activation_sequence") >= 0 && row.array("artifact_ids").strings().let {
            values -> values.isNotEmpty() && values == values.sorted() && values.distinct() == values
        }, FindingDimension.POLICY, FindingCode.PROJECTION_CHAIN, ValidationObservation.POLICY_INVALID,
            "key history activation/artifact binding invalid")
        row
    }

    private fun keyVersionId(logicalKeyId: String, spki: ByteArray): String =
        "$logicalKeyId.${Encoding.b64Url(Digests.sha256(spki))}"

    private fun requireDigest(value: String, member: String) {
        requireRule(digestPattern.matches(value), FindingDimension.BINDING,
            FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID, "$member is not lowercase SHA-256")
    }

    private fun requirePrefixedDigest(value: String, member: String) {
        requireRule(prefixedDigestPattern.matches(value), FindingDimension.BINDING,
            FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
            "$member is not a sha256-prefixed lowercase digest")
    }

    private fun requireCommit(value: String, member: String) {
        requireRule(value.matches(Regex("^[0-9a-f]{40}$")), FindingDimension.BINDING,
            FindingCode.MANIFEST_BINDING, ValidationObservation.BINDING_INVALID,
            "$member is not a lowercase Git object ID")
    }

    private fun requireRunId(value: String) {
        requireRule(Encoding.decodeB64Url(value, 16).size == 16, FindingDimension.BINDING,
            FindingCode.BINDING_FAILED, ValidationObservation.BINDING_INVALID,
            "run_id is not canonical base64url 16 octets")
    }

    private fun canonicalLong(value: String, member: String): Long {
        requireRule(value.matches(Regex("^(0|[1-9][0-9]*)$")), FindingDimension.SYNTAX,
            FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID, "$member is not canonical decimal")
        return value.toLongOrNull() ?: refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING,
            ValidationObservation.SYNTAX_INVALID, "$member overflows")
    }

    private fun ascii(value: String, maximum: Int, member: String): ByteArray {
        requireRule(value.isNotEmpty() && value.length <= maximum && value.all { it.code in 0..127 },
            FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
            "$member is not bounded ASCII")
        return value.toByteArray(StandardCharsets.US_ASCII)
    }

    private fun strictUtf8(value: ByteArray, member: String): String = try {
        StandardCharsets.UTF_8.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(value.copyOf())).toString()
    } catch (_: Exception) {
        refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING,
            ValidationObservation.SYNTAX_INVALID, "$member is not UTF-8")
    }

    private object Hex {
        fun decode(value: String): ByteArray = ByteArray(value.length / 2) { index ->
            value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }
}
