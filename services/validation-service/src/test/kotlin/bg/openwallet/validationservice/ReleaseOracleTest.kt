package bg.openwallet.validationservice

import bg.openwallet.infra.keys.CanonicalJson
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERSequence
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.Signature
import java.time.Instant
import java.util.Base64

internal fun releaseEngineKat() {
    val valid = releaseFixture()
    expect(ValidationService().validate(valid.request), ValidationOutcome.VALID)
    val attacked = releaseFixture(extraMerkleSibling = true)
    val red = ValidationService().validate(attacked.request)
    expect(red, ValidationOutcome.INVALID, FindingCode.MERKLE_INCLUSION)
    val revokedKey = ValidationService().validate(releaseFixture(revokedManifestKey = true).request)
    expect(revokedKey, ValidationOutcome.INVALID, FindingCode.WRONG_KEY)
    val wrongWindow = ValidationService().validate(releaseFixture(manifestValiditySeconds = 3_660).request)
    expect(wrongWindow, ValidationOutcome.INVALID, FindingCode.EXPIRED)
    val missingClosure = ValidationService().validate(releaseFixture(missingIndexedLock = true).request)
    expect(missingClosure, ValidationOutcome.INVALID, FindingCode.MANIFEST_BINDING)
    check(missingClosure.findings.single().detail.contains("missing content-addressed release closure object"))
    val wrongCutIndex = ValidationService().validate(releaseFixture(cutIndexMismatch = true).request)
    expect(wrongCutIndex, ValidationOutcome.INVALID, FindingCode.MANIFEST_BINDING)
    check(wrongCutIndex.findings.single().detail.contains("cut-record source_commit or implementation_lock_index_digest"))
    val opaqueCutProof = ValidationService().validate(releaseFixture(opaqueCutTimeProof = true).request)
    expect(opaqueCutProof, ValidationOutcome.INVALID, FindingCode.MALFORMED_ENCODING)
    val wrongTimeSigner = ValidationService().validate(releaseFixture(wrongCutTimeSigner = true).request)
    expect(wrongTimeSigner, ValidationOutcome.INVALID, FindingCode.SIGNATURE_FAILED)
    val cutTimeMismatch = ValidationService().validate(releaseFixture(cutTimeMismatch = true).request)
    expect(cutTimeMismatch, ValidationOutcome.INVALID, FindingCode.TIME_ORDER)
    check(cutTimeMismatch.findings.single().detail.contains("does not equal candidate_cut_at"))
    val wrongFeedOrder = ValidationService().validate(releaseFixture(wrongFeedOrder = true).request)
    expect(wrongFeedOrder, ValidationOutcome.INVALID, FindingCode.MANIFEST_BINDING)
    check(wrongFeedOrder.findings.single().detail.contains("exact OSV/TRIVY_DB/TRIVY_JAVA_DB order"))
    val feedTimeMismatch = ValidationService().validate(releaseFixture(feedTimeMismatch = true).request)
    expect(feedTimeMismatch, ValidationOutcome.INVALID, FindingCode.TIME_ORDER)
    check(feedTimeMismatch.findings.single().detail.contains("does not equal fetched_at"))
    val staleFeed = ValidationService().validate(releaseFixture(feedAtExclusiveBoundary = true).request)
    expect(staleFeed, ValidationOutcome.INVALID, FindingCode.EXPIRED)
    check(staleFeed.findings.single().detail.contains("derived feed fetches"))
    val partialSuccessor = ValidationService().validate(releaseFixture(policyOnlySourceChange = true).request)
    expect(partialSuccessor, ValidationOutcome.INVALID, FindingCode.MANIFEST_BINDING)
    check(partialSuccessor.findings.single().detail.contains("partially changed"))
    val wrongProjectionWindow = ValidationService().validate(releaseFixture(
        projectionValiditySeconds = 86_399,
    ).request)
    expect(wrongProjectionWindow, ValidationOutcome.INVALID, FindingCode.EXPIRED)
    expect(ValidationService().validate(releaseFixture(genesisRollbackOrigin = true).request),
        ValidationOutcome.VALID)
    expect(ValidationService().validate(releaseFixture(validArtifactChange = true).request),
        ValidationOutcome.VALID)
    val heartbeatOrigin = ValidationService().validate(releaseFixture(rollbackHeartbeatOrigin = true).request)
    expect(heartbeatOrigin, ValidationOutcome.INVALID, FindingCode.MANIFEST_BINDING)
    check(heartbeatOrigin.findings.single().detail.contains("later same-tuple policy heartbeat"))
    println("ATTACKED release/transparency red=${red.findings.single().code} " +
        "revoked_key=${revokedKey.findings.single().code} rekor_v2_path=true c2sp_ed25519_quorum=true")
    println("PROOF release policy honest=VALID wrong_window=${wrongWindow.findings.single().code} " +
        "missing_closure=${missingClosure.findings.single().detail} " +
        "cut_index=${wrongCutIndex.findings.single().detail} feed_boundary=${staleFeed.findings.single().code} " +
        "successor=${partialSuccessor.findings.single().detail} " +
        "projection_window=${wrongProjectionWindow.findings.single().code} " +
        "rollback_heartbeat=${heartbeatOrigin.findings.single().detail}")
    println("PROOF gap2 honest=VALID opaque_cut_proof=${opaqueCutProof.findings.single().code} " +
        "wrong_time_signer=${wrongTimeSigner.findings.single().code} " +
        "cut_time_mismatch=${cutTimeMismatch.findings.single().code} " +
        "wrong_feed_order=${wrongFeedOrder.findings.single().code} " +
        "feed_time_mismatch=${feedTimeMismatch.findings.single().code} " +
        "stale_derived_feed=${staleFeed.findings.single().code}")
}

private data class ReleaseFixture(val request: ReleaseRequest)

private fun releaseFixture(
    extraMerkleSibling: Boolean = false,
    revokedManifestKey: Boolean = false,
    manifestValiditySeconds: Long = 86_400,
    projectionValiditySeconds: Long = 86_400,
    missingIndexedLock: Boolean = false,
    cutIndexMismatch: Boolean = false,
    opaqueCutTimeProof: Boolean = false,
    wrongCutTimeSigner: Boolean = false,
    cutTimeMismatch: Boolean = false,
    wrongFeedOrder: Boolean = false,
    feedTimeMismatch: Boolean = false,
    feedAtExclusiveBoundary: Boolean = false,
    policyOnlySourceChange: Boolean = false,
    genesisRollbackOrigin: Boolean = false,
    rollbackHeartbeatOrigin: Boolean = false,
    validArtifactChange: Boolean = false,
): ReleaseFixture {
    val bootstrap = Oracle.p256()
    val projection = Oracle.p256()
    val trustedTime = Oracle.p256()
    val wrongTrustedTime = Oracle.p256()
    val manifestKey = Oracle.p256()
    val checkpointKey = Oracle.p256()
    val logKey = Oracle.p256()
    val witnessProject = domains.associateWith { Oracle.p256() }
    val witnessExternal = domains.associateWith { Oracle.ed25519() }
    val runId = Oracle.b64(ByteArray(16) { (it + 1).toByte() })
    val issuedAt = NOW.minusSeconds(60)
    val expiresAt = issuedAt.plusSeconds(manifestValiditySeconds)
    val bootstrapPin = Oracle.shaHex(bootstrap.public.encoded)
    val bootstrapKid = "synthetic-run-bootstrap-signer.${Oracle.b64(Oracle.sha(bootstrap.public.encoded))}"
    val projectionKid = "trust-projection-signer.${Oracle.b64(Oracle.sha(projection.public.encoded))}"
    val trustedTimeKid = "trusted-time-signer.${Oracle.b64(Oracle.sha(trustedTime.public.encoded))}"
    val manifestKid = "release-manifest-signer.${Oracle.b64(Oracle.sha(manifestKey.public.encoded))}"
    val checkpointKid = "transparency-log-signer.${Oracle.b64(Oracle.sha(checkpointKey.public.encoded))}"
    val witnessProjectKids = witnessProject.mapValues { (domain, pair) ->
        "witness-$domain.${Oracle.b64(Oracle.sha(pair.public.encoded))}"
    }
    val keyHistory = buildList {
        add(historyRow("trust-projection-signer", projection, "ES256"))
        add(historyRow("trusted-time-signer", trustedTime, "ES256",
            purpose = "TRUSTED_TIME_ANCHOR_AND_LIVE_REFRESH_PROOF_SIGNING",
            validFrom = NOW.minusSeconds(3L * 86_400)))
        add(historyRow("release-manifest-signer", manifestKey, "ES256",
            if (revokedManifestKey) "REVOKED" else "CURRENT"))
        add(historyRow("transparency-log-signer", checkpointKey, "ES256"))
        add(historyRow("transparency-log-c2sp-note-signer", logKey, "ES256"))
        domains.forEach { domain ->
            add(historyRow("witness-$domain", witnessProject.getValue(domain), "ES256"))
            add(historyRow("witness-$domain-c2sp", witnessExternal.getValue(domain), "Ed25519"))
        }
    }.sortedBy { it.getValue("logical_key_id") as String }

    val bootstrapPayload = linkedMapOf<String, Any?>(
        "bootstrap_signer_spki_sha256" to bootstrapPin,
        "execution_overlay" to "SYNTHETIC_E2E_V1",
        "expires_at" to NOW.plusSeconds(2L * 86_400).toString(),
        "generated_at" to NOW.minusSeconds(13L * 3_600).toString(),
        "initial_monotonic_chain_genesis_digests" to mapOf(
            "PROJECTION_RP_REGISTRY" to ZERO, "STATUS_PID_PAIR_SNAPSHOT" to ZERO,
            "TRUSTED_TIME_SIGNED_ANCHOR" to ZERO,
        ),
        "initial_trust_projection_signer_key_version_id" to projectionKid,
        "key_history" to keyHistory,
        "profile_id" to "synthetic-run-trust-bootstrap-v1",
        "run_id" to runId,
        "run_start" to NOW.minusSeconds(12L * 3_600).toString(),
        "schema_version" to 1,
        "trust_roots" to emptyList<Any>(),
    )
    val bootstrapJws = Oracle.jws(mapOf("alg" to "ES256", "kid" to bootstrapKid,
        "typ" to "application/vnd.bg-open-wallet.synthetic-run-trust-bootstrap.v1+jws"),
        bootstrapPayload, bootstrap)
    val innerProjection = Oracle.obj(mapOf(
        "bootstrap_digest" to Oracle.shaHex(bootstrapJws),
        "final_teardown_publication" to "NONE",
        "key_history" to keyHistory,
        "profile_id" to "onboarding-synthetic-v1",
        "run_id" to runId,
        "schema_version" to 1,
        "trust_domains" to emptyList<Any>(),
    ))
    val projectionPayload = linkedMapOf<String, Any?>(
        "expires_at" to issuedAt.plusSeconds(projectionValiditySeconds).toString(),
        "issued_at" to NOW.minusSeconds(60).toString(),
        "payload" to innerProjection,
        "payload_digest" to Oracle.shaHex(CanonicalJson.bytes(innerProjection)),
        "previous_digest" to ZERO,
        "profile_id" to "onboarding-synthetic-v1",
        "run_id" to runId,
        "sequence" to 0,
    )
    val initialProjection = Oracle.jws(mapOf("alg" to "ES256", "kid" to projectionKid,
        "typ" to "application/vnd.bg-open-wallet.trust-projection.v1+jws"), projectionPayload, projection)
    val capsule = CanonicalJson.bytes(Oracle.obj(linkedMapOf(
        "bootstrap_compact_jws" to bootstrapJws.toString(StandardCharsets.US_ASCII),
        "bootstrap_signer_spki_sha256" to bootstrapPin,
        "created_at" to issuedAt.toString(),
        "initial_trust_projection_compact_jws" to initialProjection.toString(StandardCharsets.US_ASCII),
        "profile_id" to "synthetic-release-verification-trust-capsule-v1",
        "release_key_ids" to releaseKeyIds,
        "required_trust_head_compact_jws" to initialProjection.toString(StandardCharsets.US_ASCII),
        "required_trust_head_digest" to Oracle.shaHex(initialProjection),
        "required_trust_head_sequence" to 0,
        "run_id" to runId,
        "schema_version" to 1,
    )))
    val baseline = "versions-lock-oracle\n".toByteArray(StandardCharsets.UTF_8)
    val indexedLock = CanonicalJson.bytes(Oracle.obj(mapOf("kind" to "indexed-lock")))
    val releaseContextLock = CanonicalJson.bytes(Oracle.obj(mapOf("kind" to "release-context")))
    val cutAt = issuedAt
    val fetchedAt = if (feedAtExclusiveBoundary) {
        List(3) { cutAt.minusSeconds(86_400) }
    } else {
        listOf(cutAt.minusSeconds(600), cutAt.minusSeconds(300), cutAt.minusSeconds(60))
    }
    val feedObjects = feedIds.mapIndexed { index, feedId ->
        "$feedId-oracle-object-$index".toByteArray(StandardCharsets.US_ASCII)
    }
    val feedProofs = fetchedAt.mapIndexed { index, fetched ->
        trustedTimeProof(
            trustedTime,
            trustedTimeKid,
            runId,
            if (feedTimeMismatch && index == 0) fetched.plusSeconds(1) else fetched,
            index + 1,
        )
    }
    val generatedAt = fetchedAt.max().plusSeconds(60)
    val generatedAtProof = trustedTimeProof(
        trustedTime, trustedTimeKid, runId, generatedAt, feedIds.size + 1,
    )
    val feedRows = feedIds.mapIndexed { index, feedId ->
        mapOf(
            "feed_id" to feedId,
            "source_uri" to feedSourceUris.getValue(feedId),
            "fetched_at" to fetchedAt[index].toString(),
            "fetched_at_time_proof_jws_sha256" to Oracle.shaHex(feedProofs[index]),
            "object_sha256" to Oracle.shaHex(feedObjects[index]),
        )
    }.let { rows -> if (wrongFeedOrder) listOf(rows[1], rows[0], rows[2]) else rows }
    val vulnerabilityFeedBundle = CanonicalJson.bytes(Oracle.obj(linkedMapOf(
        "schema_version" to 1,
        "generated_at" to generatedAt.toString(),
        "generated_at_time_proof_jws_sha256" to Oracle.shaHex(generatedAtProof),
        "feeds" to feedRows,
    )))
    val lockIndex = CanonicalJson.bytes(Oracle.obj(linkedMapOf(
        "schema_version" to 1,
        "profile_id" to "onboarding-synthetic-v1",
        "execution_overlay" to "SYNTHETIC_E2E_V1",
        "versions_lock_sha256" to Oracle.shaHex(baseline),
        "locks" to listOf(mapOf(
            "path" to "locks/oracle.json",
            "sha256" to Oracle.shaHex(indexedLock),
            "lock_kind" to "OWNER_IMPLEMENTATION_LOCK",
        )),
    )))
    val sourceCommit = if (policyOnlySourceChange) "2".repeat(40) else "1".repeat(40)
    val timeProof = if (opaqueCutTimeProof) {
        "trusted-time-proof-oracle".toByteArray(StandardCharsets.US_ASCII)
    } else {
        trustedTimeProof(
            if (wrongCutTimeSigner) wrongTrustedTime else trustedTime,
            trustedTimeKid,
            runId,
            if (cutTimeMismatch) cutAt.minusSeconds(1) else cutAt,
            0,
        )
    }
    val cutRecord = CanonicalJson.bytes(Oracle.obj(linkedMapOf(
        "schema_version" to 1,
        "profile_id" to "onboarding-synthetic-v1",
        "execution_overlay" to "SYNTHETIC_E2E_V1",
        "run_id" to runId,
        "source_commit" to sourceCommit,
        "release_run_context_lock_sha256" to Oracle.shaHex(releaseContextLock),
        "implementation_lock_index_digest" to
            if (cutIndexMismatch) digest(4) else Oracle.shaHex(lockIndex),
        "vulnerability_feed_bundle_digest" to "sha256:${Oracle.shaHex(vulnerabilityFeedBundle)}",
        "candidate_cut_at" to cutAt.toString(),
        "candidate_cut_time_proof_jws_sha256" to Oracle.shaHex(timeProof),
    )))
    val manifestPayload = linkedMapOf<String, Any?>(
        "active_local_profile_manifest_digest" to digest(1),
        "artifact_set_digest" to if (validArtifactChange) digest(9) else digest(2),
        "blocked_versions" to emptyList<String>(),
        "build_id" to if (validArtifactChange) "2" else "1",
        "candidate_cut_record_digest" to Oracle.shaHex(cutRecord),
        "compatible_rollback_versions" to emptyList<String>(),
        "device_signing_lane" to "SYNTHETIC_ADAPTER",
        "execution_overlay" to "SYNTHETIC_E2E_V1",
        "expires_at" to expiresAt.toString(),
        "implementation_lock_index_digest" to Oracle.shaHex(lockIndex),
        "initial_trust_projection_digest" to Oracle.shaHex(initialProjection),
        "issued_at" to issuedAt.toString(),
        "minimum_supported_version" to "1.0.0",
        "previous_digest" to ZERO,
        "profile_id" to "onboarding-synthetic-v1",
        "release_profile_id" to "V1-A_SYNTHETIC_SIGNING_ONLY",
        "release_verification_trust_capsule_digest" to Oracle.shaHex(capsule),
        "run_id" to runId,
        "schema_version" to 1,
        "sequence" to 0,
        "source_commit" to sourceCommit,
        "trust_bootstrap_digest" to Oracle.shaHex(bootstrapJws),
        "version" to if (validArtifactChange) "1.0.1" else "1.0.0",
    )
    val predecessor = if (policyOnlySourceChange || rollbackHeartbeatOrigin || validArtifactChange) {
        val predecessorPayload = LinkedHashMap(manifestPayload).also {
            it["expires_at"] = issuedAt.minusSeconds(60).plusSeconds(86_400).toString()
            it["issued_at"] = issuedAt.minusSeconds(60).toString()
            if (policyOnlySourceChange) {
                it["candidate_cut_record_digest"] = digest(3)
                it["source_commit"] = "1".repeat(40)
            }
            if (validArtifactChange) {
                it["artifact_set_digest"] = digest(2)
                it["build_id"] = "1"
                it["version"] = "1.0.0"
            }
        }
        Oracle.jws(mapOf("alg" to "ES256", "kid" to manifestKid,
            "typ" to "application/vnd.bg-open-wallet.release-manifest.v1+jws"), predecessorPayload, manifestKey)
    } else null
    if (predecessor != null) {
        manifestPayload["previous_digest"] = Oracle.shaHex(predecessor)
        manifestPayload["sequence"] = 1
    }
    val manifest = Oracle.jws(mapOf("alg" to "ES256", "kid" to manifestKid,
        "typ" to "application/vnd.bg-open-wallet.release-manifest.v1+jws"), manifestPayload, manifestKey)
    val leafRoot = Oracle.sha(byteArrayOf(0) + manifest)
    val origin = "bg-open-wallet.test/release-transparency/$runId"
    val logName = "$origin/checkpoint"
    val noteBody = "$origin\n1\n${Base64.getEncoder().encodeToString(leafRoot)}\n"
        .toByteArray(StandardCharsets.UTF_8)
    val noteSignature = signDerLowS(logKey, noteBody)
    val noteRaw = Oracle.sha(logKey.public.encoded).copyOf(4) + noteSignature
    val noteLine = "— $logName ${Base64.getEncoder().encodeToString(noteRaw)}\n"
        .toByteArray(StandardCharsets.UTF_8)
    val note = noteBody + byteArrayOf('\n'.code.toByte()) + noteLine
    val hashes = if (extraMerkleSibling) listOf(digest(9)) else emptyList()
    val proof = CanonicalJson.bytes(Oracle.obj(mapOf("hashes" to hashes, "leaf_index" to 0, "tree_size" to 1)))
    val checkpointPayload = linkedMapOf<String, Any?>(
        "inclusion_proof_digest" to Oracle.shaHex(proof),
        "integrated_at" to NOW.minusSeconds(30).toString(),
        "log_origin" to origin,
        "note_digest" to Oracle.shaHex(note),
        "profile_id" to "onboarding-synthetic-v1",
        "release_manifest_digest" to Oracle.shaHex(manifest),
        "root_hash" to Oracle.shaHex(byteArrayOf(0) + manifest),
        "run_id" to runId,
        "tree_size" to 1,
    )
    val checkpoint = Oracle.jws(mapOf("alg" to "ES256", "kid" to checkpointKid,
        "typ" to "application/vnd.bg-open-wallet.release-transparency-checkpoint-binding.v1+jws"),
        checkpointPayload, checkpointKey)
    val witnessRows = domains.map { domain ->
        val witnessedAt = NOW.minusSeconds(10)
        val externalName = "$origin/witness/$domain"
        val externalPair = witnessExternal.getValue(domain)
        val rawPublic = externalPair.public.encoded.copyOfRange(12, 44)
        val id = Oracle.sha(externalName.toByteArray(StandardCharsets.UTF_8) +
            byteArrayOf('\n'.code.toByte(), 0x04) + rawPublic).copyOf(4)
        val seconds = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(witnessedAt.epochSecond).array()
        val message = "cosignature/v1\ntime ${witnessedAt.epochSecond}\n".toByteArray(StandardCharsets.UTF_8) + noteBody
        val edSigner = Signature.getInstance("Ed25519").also { it.initSign(externalPair.private); it.update(message) }
        val externalRaw = id + seconds + edSigner.sign()
        val externalLine = "— $externalName ${Base64.getEncoder().encodeToString(externalRaw)}\n"
            .toByteArray(StandardCharsets.UTF_8)
        val projectPair = witnessProject.getValue(domain)
        val projectKid = witnessProjectKids.getValue(domain)
        val bindingPayload = linkedMapOf<String, Any?>(
            "checkpoint_binding_digest" to Oracle.shaHex(checkpoint),
            "external_cosignature_digest" to Oracle.shaHex(externalLine),
            "note_digest" to Oracle.shaHex(note),
            "profile_id" to "onboarding-synthetic-v1",
            "run_id" to runId,
            "witness_domain" to domain,
            "witnessed_at" to witnessedAt.toString(),
        )
        val binding = Oracle.jws(mapOf("alg" to "ES256", "kid" to projectKid,
            "typ" to "application/vnd.bg-open-wallet.release-witness-binding.v1+jws"), bindingPayload, projectPair)
        mapOf("external_cosignature_base64url" to Oracle.b64(externalLine),
            "witness_binding_jws" to binding.toString(StandardCharsets.US_ASCII), "witness_domain" to domain)
    }
    val bundle = CanonicalJson.bytes(Oracle.obj(linkedMapOf(
        "checkpoint_binding_jws" to checkpoint.toString(StandardCharsets.US_ASCII),
        "checkpoint_note_base64url" to Oracle.b64(note),
        "inclusion_proof_jcs_base64url" to Oracle.b64(proof),
        "profile_id" to "onboarding-synthetic-v1",
        "release_manifest_digest" to Oracle.shaHex(manifest),
        "release_verification_trust_capsule_digest" to Oracle.shaHex(capsule),
        "run_id" to runId,
        "schema_version" to 1,
        "witnesses" to witnessRows,
    )))
    val keySet = ReleaseKeySet(
        manifestKid, manifestKey.public.encoded, checkpointKid, checkpointKey.public.encoded,
        logName, logKey.public.encoded,
        witnessProject.mapValues { it.value.public.encoded },
        witnessProjectKids,
        witnessExternal.mapValues { it.value.public.encoded },
        witnessExternal.mapValues { (domain, _) -> "$origin/witness/$domain" },
        mapOf(projectionKid to projection.public.encoded),
    )
    val closure = linkedMapOf(
        Oracle.shaHex(releaseContextLock) to releaseContextLock,
        Oracle.shaHex(vulnerabilityFeedBundle) to vulnerabilityFeedBundle,
    ).also {
        if (!missingIndexedLock) it[Oracle.shaHex(indexedLock)] = indexedLock
        feedObjects.forEach { bytes -> it[Oracle.shaHex(bytes)] = bytes }
        feedProofs.forEach { bytes -> it[Oracle.shaHex(bytes)] = bytes }
        it[Oracle.shaHex(generatedAtProof)] = generatedAtProof
    }
    val rollbackOrigin = when {
        genesisRollbackOrigin -> ReleaseOrigin(manifest, bundle)
        rollbackHeartbeatOrigin -> ReleaseOrigin(manifest, bundle, predecessor)
        else -> null
    }
    return ReleaseFixture(ReleaseRequest(
        context("release-evidence-v1"), manifest, capsule, bundle, emptyMap(), cutRecord, timeProof,
        lockIndex, baseline, closure, predecessor, rollbackOrigin, bootstrap.public.encoded, bootstrapPin,
        keySet, NOW,
    ))
}

private fun trustedTimeProof(
    pair: KeyPair,
    kid: String,
    runId: String,
    serverTime: Instant,
    challengeSeed: Int,
): ByteArray = Oracle.jws(
    mapOf(
        "alg" to "ES256",
        "kid" to kid,
        "typ" to "application/vnd.bg-open-wallet.trusted-time-refresh-proof.v1+jws",
    ),
    linkedMapOf(
        "profile_id" to "synthetic-trusted-time-v1",
        "run_id" to runId,
        "client_challenge" to Oracle.b64(ByteArray(32) { (it + challengeSeed).toByte() }),
        "anchor_sequence" to 0,
        "anchor_digest" to digest(7),
        "server_time" to serverTime.toString(),
        "expires_at" to serverTime.plusSeconds(60).toString(),
    ),
    pair,
)

private fun historyRow(
    logicalKeyId: String,
    pair: KeyPair,
    algorithm: String,
    state: String = "CURRENT",
    purpose: String = "TEST_${logicalKeyId.uppercase().replace('-', '_')}",
    validFrom: Instant = NOW.minusSeconds(12L * 3_600),
): Map<String, Any?> {
    val spki = pair.public.encoded
    val publicJwk = if (algorithm == "ES256") Oracle.jwk(pair) else mapOf(
        "crv" to "Ed25519", "kty" to "OKP", "x" to Oracle.b64(spki.copyOfRange(12, 44)),
    )
    return mapOf(
        "activation_sequence" to 0,
        "algorithm" to algorithm,
        "artifact_ids" to listOf("TEST_${logicalKeyId.uppercase().replace('-', '_')}"),
        "certificate_der_sha256" to "NONE",
        "key_version_id" to "$logicalKeyId.${Oracle.b64(Oracle.sha(spki))}",
        "logical_key_id" to logicalKeyId,
        "public_jwk" to publicJwk,
        "purpose" to purpose,
        "signing_not_after" to NOW.plusSeconds(12L * 3_600).toString(),
        "signing_not_before" to validFrom.toString(),
        "spki_sha256" to Oracle.shaHex(spki),
        "state" to state,
        "valid_from" to validFrom.toString(),
        "valid_until" to NOW.plusSeconds(12L * 3_600).toString(),
    )
}

private fun signDerLowS(pair: KeyPair, message: ByteArray): ByteArray {
    val signer = Signature.getInstance("SHA256withECDSA")
    signer.initSign(pair.private)
    signer.update(message)
    val sequence = ASN1Sequence.getInstance(signer.sign())
    val r = ASN1Integer.getInstance(sequence.getObjectAt(0)).positiveValue
    var s = ASN1Integer.getInstance(sequence.getObjectAt(1)).positiveValue
    val order = (pair.public as java.security.interfaces.ECPublicKey).params.order
    if (s > order.shiftRight(1)) s = order.subtract(s)
    return DERSequence(arrayOf(ASN1Integer(r), ASN1Integer(s))).encoded
}

private fun digest(value: Int): String = value.toString(16).padStart(64, '0')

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
private const val ZERO = "0000000000000000000000000000000000000000000000000000000000000000"
