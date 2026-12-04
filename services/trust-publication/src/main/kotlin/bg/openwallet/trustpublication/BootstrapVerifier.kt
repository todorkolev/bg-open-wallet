package bg.openwallet.trustpublication

import bg.openwallet.infra.keys.KeyCatalogue
import bg.openwallet.infra.keys.KeySelection
import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.security.PublicKey
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.X509EncodedKeySpec
import java.math.BigInteger
import java.time.Duration
import java.time.Instant

private val P256_SPEC: ECParameterSpec = AlgorithmParameters.getInstance("EC")
    .also { it.init(ECGenParameterSpec("secp256r1")) }
    .getParameterSpec(ECParameterSpec::class.java)

private fun sameEcParameterSpec(left: ECParameterSpec, right: ECParameterSpec): Boolean =
    left.curve == right.curve &&
        left.generator == right.generator &&
        left.order == right.order &&
        left.cofactor == right.cofactor

private fun isValidOnCurvePoint(point: ECPoint, spec: ECParameterSpec): Boolean {
    if (point == ECPoint.POINT_INFINITY) return false
    val field = spec.curve.field as? ECFieldFp ?: return false
    val p = field.p
    val x = point.affineX
    val y = point.affineY
    if (x.signum() < 0 || x >= p || y.signum() < 0 || y >= p) return false
    val lhs = y.multiply(y).mod(p)
    val rhs = x.multiply(x).mod(p).multiply(x).add(spec.curve.a.multiply(x)).add(spec.curve.b).mod(p)
    return lhs == rhs
}

class BootstrapVerifier(private val profile: CanonicalTrustProfile) {
    fun verify(compact: ByteArray, expectedSignerSpkiSha256: String, signerPublicKey: PublicKey): VerifiedBootstrap {
        val expectedKid = "${profile.bootstrapLogicalKeyId}.${B64.encodeToString(sha256(signerPublicKey.encoded))}"
        if (expectedSignerSpkiSha256 != sha256Hex(signerPublicKey.encoded)) invalid()
        val (payload, kid) = verifyCompact(
            compact, profile.jwsHeaderFields.toSet(), profile.bootstrapPayloadFields.toSet(), profile.jwsAlgorithm,
            profile.bootstrapTyp, mapOf(expectedKid to signerPublicKey), RefusalCode.BOOTSTRAP_INVALID,
        )
        if (kid != expectedKid || payload.text("bootstrap_signer_spki_sha256") != expectedSignerSpkiSha256) invalid()
        if (payload["schema_version"]?.takeIf(JsonNode::isIntegralNumber)?.asLong() != 1L ||
            payload.text("profile_id") != profile.profileId || payload.text("execution_overlay") != profile.executionOverlay
        ) invalid()
        val runId = payload.text("run_id")
        val runBytes = runCatching { decodeB64(runId) }.getOrNull()
        if (runBytes?.size != profile.runIdOctets) invalid()
        val generatedAt = payload.instant("generated_at")
        val runStart = payload.instant("run_start")
        val teardown = payload.instant("expires_at")
        val preparation = Duration.between(generatedAt, runStart)
        val duration = Duration.between(runStart, teardown)
        if (!generatedAt.isBefore(runStart) || !runStart.isBefore(teardown) || preparation > Duration.ofMinutes(profile.preparationGapMinutes) ||
            duration <= Duration.ofHours(profile.runDurationMinimumExclusiveHours) || duration > Duration.ofDays(profile.runDurationMaximumDays)
        ) invalid()
        val roots = payload["trust_roots"] as? ArrayNode ?: invalid()
        val verifiedRoots = verifyRoots(roots)
        val history = payload["key_history"] as? ArrayNode ?: invalid()
        verifyKeyHistory(history, verifiedRoots, payload.text("initial_trust_projection_signer_key_version_id"), expectedKid)
        val genesis = payload["initial_monotonic_chain_genesis_digests"] as? ObjectNode ?: invalid()
        if (genesis.propertyNames().toSet() != profile.genesisDigestFields.toSet() ||
            profile.genesisDigestFields.any { !genesis.text(it).matches(Regex("^[0-9a-f]{64}$")) }
        ) invalid()
        return VerifiedBootstrap(
            RunContext(profile.profileId, runId, runStart, teardown), sha256Hex(compact), ExactBytes(Jcs.encode(payload)),
            ExactBytes(Jcs.encode(roots)), ExactBytes(Jcs.encode(history)),
            profile.genesisDigestFields.associateWith(genesis::text), payload.text("initial_trust_projection_signer_key_version_id"),
        )
    }

    private fun verifyRoots(roots: ArrayNode): Map<String, ObjectNode> {
        if (roots.size() != profile.rootCardinality) invalid()
        val byRootLogicalKeyId = LinkedHashMap<String, ObjectNode>(roots.size())
        val ids = (0 until roots.size()).map { index ->
            val row = roots[index] as? ObjectNode ?: invalid()
            if (row.propertyNames().toSet() != profile.trustRootFields.toSet()) invalid()
            val domainId = row.text("trust_domain_id")
            val template = profile.trustRootTemplates[domainId] ?: invalid()
            val rootLogicalKeyId = row.text("root_logical_key_id")
            if (row.text("root_artifact_id") != template.rootArtifactId ||
                rootLogicalKeyId != template.rootLogicalKeyId
            ) invalid()
            listOf("root_der_sha256", "root_spki_sha256").forEach { if (!row.text(it).matches(Regex("^[0-9a-f]{64}$"))) invalid() }
            val expectedRootVersion = "$rootLogicalKeyId.${B64.encodeToString(hexToBytes(row.text("root_spki_sha256")))}"
            if (row.text("root_key_version_id") != expectedRootVersion) invalid()
            if (row.text("status") != "CURRENT" || !row.instant("valid_from").isBefore(row.instant("valid_until"))) invalid()
            val purposes = row["purposes"] as? ArrayNode ?: invalid()
            val values = (0 until purposes.size()).map { purposes[it].takeIf(JsonNode::isString)?.asString() ?: invalid() }
            if (values != template.purposes) invalid()
            if (byRootLogicalKeyId.put(rootLogicalKeyId, row) != null) invalid()
            domainId
        }
        if (ids != profile.activeTrustDomainIds) invalid()
        return byRootLogicalKeyId
    }

    private fun verifyKeyHistory(
        history: ArrayNode,
        verifiedRoots: Map<String, ObjectNode>,
        initialProjectionVersion: String,
        bootstrapVersion: String,
    ) {
        if (history.isEmpty) invalid()
        var lastLogical = ""
        val seen = LinkedHashMap<String, ObjectNode>(history.size())
        val rows = (0 until history.size()).map { index ->
            val row = history[index] as? ObjectNode ?: invalid()
            if (row.propertyNames().toSet() != profile.keyHistoryFields.toSet()) invalid()
            if (row.text("state") != "CURRENT") invalid()
            val logical = row.text("logical_key_id")
            if (logical <= lastLogical || seen.put(logical, row) != null) invalid()
            lastLogical = logical
            val sequence = row["activation_sequence"]?.takeIf(JsonNode::isIntegralNumber)?.asLong() ?: invalid()
            if (sequence != 1L) invalid()
            val artifacts = row["artifact_ids"] as? ArrayNode ?: invalid()
            val artifactValues = (0 until artifacts.size()).map { artifacts[it].takeIf(JsonNode::isString)?.asString() ?: invalid() }
            val expectedArtifacts = profile.expectedKeyArtifactIds(logical) ?: invalid()
            if (artifactValues.isEmpty() || artifactValues != artifactValues.sorted() ||
                artifactValues.size != artifactValues.toSet().size || artifactValues != expectedArtifacts
            ) invalid()
            val jwk = row["public_jwk"] as? ObjectNode ?: invalid()
            val expectedKty = if (logical in profile.ed25519KeyHistoryIds) "OKP" else "EC"
            if (jwk.text("kty") != expectedKty) invalid()
            val jwkSpki = verifyJwk(jwk)
            val validFrom = row.instant("valid_from")
            val validUntil = row.instant("valid_until")
            val signingNotBefore = row.instant("signing_not_before")
            val signingNotAfter = row.instant("signing_not_after")
            if (!row.text("spki_sha256").matches(Regex("^[0-9a-f]{64}$")) ||
                row.text("spki_sha256") != sha256Hex(jwkSpki) ||
                row.text("certificate_der_sha256") != "NONE" && !row.text("certificate_der_sha256").matches(Regex("^[0-9a-f]{64}$")) ||
                !validFrom.isBefore(validUntil) ||
                signingNotBefore != validFrom ||
                signingNotAfter != validUntil
            ) invalid()
            row
        }
        val expectedCatalogue = if (profile.executionOverlay == KeySelection.SYNTHETIC_FULL_V1.executionOverlay) {
            profile.requiredKeyHistoryIds + KeyCatalogue.REQUIRED_FULL_KEY_ADDITIONS
        } else {
            profile.requiredKeyHistoryIds
        }
        if (seen.keys != expectedCatalogue) invalid()
        for ((rootLogicalKeyId, rootRow) in verifiedRoots) {
            val keyRow = seen[rootLogicalKeyId] ?: invalid()
            if (keyRow.text("key_version_id") != rootRow.text("root_key_version_id") ||
                keyRow.text("spki_sha256") != rootRow.text("root_spki_sha256") ||
                keyRow.text("certificate_der_sha256") != rootRow.text("root_der_sha256") ||
                keyRow.text("valid_from") != rootRow.text("valid_from") ||
                keyRow.text("valid_until") != rootRow.text("valid_until")
            ) invalid()
        }
        val projectionRow = seen[profile.projection.logicalKeyId] ?: invalid()
        if (projectionRow.text("key_version_id") != initialProjectionVersion) invalid()
        val bootstrapRow = seen[profile.bootstrapLogicalKeyId] ?: invalid()
        if (bootstrapRow.text("key_version_id") != bootstrapVersion) invalid()
        rows.forEach { row ->
            val expected = "${row.text("logical_key_id")}.${B64.encodeToString(hexToBytes(row.text("spki_sha256")))}"
            if (row.text("key_version_id") != expected) invalid()
        }
    }

    internal fun verifyJwk(jwk: ObjectNode): ByteArray {
        val fields = jwk.propertyNames().toSet()
        return when (jwk.text("kty")) {
            "EC" -> {
                if (fields != setOf("kty", "crv", "x", "y") || jwk.text("crv") != "P-256") invalid()
                val xBytes = try { decodeB64(jwk.text("x")) } catch (_: TrustRefusal) { invalid() }
                val yBytes = try { decodeB64(jwk.text("y")) } catch (_: TrustRefusal) { invalid() }
                if (xBytes.size != 32 || yBytes.size != 32) invalid()
                val point = ECPoint(BigInteger(1, xBytes), BigInteger(1, yBytes))
                if (!isValidOnCurvePoint(point, P256_SPEC)) invalid()
                val generated = try {
                    KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, P256_SPEC))
                } catch (_: GeneralSecurityException) {
                    invalid()
                }
                val ec = generated as? ECPublicKey ?: invalid()
                if (!sameEcParameterSpec(ec.params, P256_SPEC) || !isValidOnCurvePoint(ec.w, P256_SPEC)) invalid()
                ec.encoded
            }
            "OKP" -> {
                if (fields != setOf("kty", "crv", "x") || jwk.text("crv") != "Ed25519") invalid()
                val xBytes = try { decodeB64(jwk.text("x")) } catch (_: TrustRefusal) { invalid() }
                if (xBytes.size != 32) invalid()
                val prefix = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)
                try {
                    KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(prefix + xBytes)).encoded
                } catch (_: GeneralSecurityException) {
                    invalid()
                }
            }
            else -> invalid()
        }
    }

    private fun hexToBytes(value: String): ByteArray {
        if (!value.matches(Regex("^[0-9a-f]{64}$"))) invalid()
        return ByteArray(32) { index -> value.substring(index * 2, index * 2 + 2).toInt(16).toByte() }
    }

    private fun invalid(): Nothing = throw TrustRefusal(RefusalCode.BOOTSTRAP_INVALID)
}

internal fun ObjectNode.text(name: String): String = this[name]?.takeIf(JsonNode::isString)?.asString()
    ?: throw TrustRefusal(RefusalCode.WRONG_BODY)

internal fun ObjectNode.instant(name: String): Instant = try {
    Instant.parse(text(name)).also { value -> if (value.nano != 0 || !text(name).endsWith("Z")) throw IllegalArgumentException() }
} catch (failure: Exception) {
    throw TrustRefusal(RefusalCode.WRONG_BODY, failure)
}
