package bg.openwallet.statusservice

import bg.openwallet.infra.keys.RunHorizon
import org.springframework.r2dbc.core.DatabaseClient
import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ObjectNode
import java.nio.file.Files
import java.nio.file.Path
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Clock
import java.time.Instant
import java.util.Base64

internal fun statusSigningPurpose(logicalKeyId: String): String = when (logicalKeyId) {
    "pid-status-signer" -> "PID_PAIR_STATUS_LIST_SIGNING"
    "wia-status-signer" -> "WIA_CLIENT_STATUS_LIST_SIGNING"
    "ka-status-signer" -> "KA_KEY_STORAGE_STATUS_LIST_SIGNING"
    "poa-status-signer" -> "PROOF_OF_AGE_STATUS_LIST_SIGNING"
    else -> error("Unknown status signer: $logicalKeyId")
}

internal class VerifiedStatusBootstrap private constructor(
    val horizon: RunHorizon,
    val digest: String,
    val history: JsonNode,
    val initialProjectionKid: String,
    val statusRoot: JsonNode,
) {
    companion object {
        private const val LOGICAL_ID = "synthetic-run-bootstrap-signer"
        private const val TYPE = "application/vnd.bg-open-wallet.synthetic-run-trust-bootstrap.v1+jws"
        private val fields = setOf("schema_version", "profile_id", "execution_overlay", "run_id", "generated_at",
            "run_start", "expires_at", "bootstrap_signer_spki_sha256", "initial_trust_projection_signer_key_version_id",
            "trust_roots", "key_history", "initial_monotonic_chain_genesis_digests")

        fun verify(
            compact: ByteArray, pinnedSpki: ByteArray, expectedDigest: String, profile: String, run: String,
            configuredStart: Instant?, configuredTeardown: Instant?,
        ): VerifiedStatusBootstrap {
            require(sha256Hex(pinnedSpki) == expectedDigest) { "Status bootstrap signer pin mismatch" }
            val key = TrustVerificationKey(LOGICAL_ID, pinnedSpki)
            val claims = CompactJwsCodec(key).verify(compact, TYPE, fields, statusHeader = false)
            val horizon = RunHorizon(claims.text("profile_id"), claims.text("execution_overlay"), claims.text("run_id"),
                claims.second("generated_at"), claims.second("run_start"), claims.second("expires_at"))
            horizon.validate()
            require(decodeB64(horizon.runId).size == 16 && claims["schema_version"]?.isIntegralNumber == true &&
                claims["schema_version"].asLong() == 1L && claims.text("bootstrap_signer_spki_sha256") == expectedDigest &&
                horizon.profileId == profile && horizon.runId == run) { "Status bootstrap namespace mismatch" }
            require(configuredStart == null || configuredStart == horizon.runStart) { "Status run start disagrees with signed bootstrap" }
            require(configuredTeardown == null || configuredTeardown == horizon.expiresAt) {
                "Status planned teardown disagrees with signed bootstrap expires_at"
            }
            val history = claims.array("key_history")
            val bootstrapSigner = history.single { it.text("logical_key_id") == LOGICAL_ID }
            require(bootstrapSigner.text("state") == "CURRENT" && bootstrapSigner.text("key_version_id") == key.keyVersionId &&
                bootstrapSigner.text("spki_sha256") == expectedDigest)
            val projectionKid = claims.text("initial_trust_projection_signer_key_version_id")
            require(history.single { it.text("key_version_id") == projectionKid }.text("state") == "CURRENT")
            val root = claims.array("trust_roots").single { it.text("trust_domain_id") == "TOKEN_STATUS_LISTS" }
            return VerifiedStatusBootstrap(horizon, sha256Hex(compact), history, projectionKid, root)
        }
    }

    fun signingInterval(signer: ProjectionSigner): SigningInterval {
        val row = history.single { it.text("key_version_id") == signer.keyVersionId }
        require(row.text("logical_key_id") == signer.logicalKeyId && row.text("state") == "CURRENT" &&
            row.text("purpose") == statusSigningPurpose(signer.logicalKeyId) &&
            row.text("spki_sha256") == sha256Hex(signer.publicKeySpki()) &&
            row.text("certificate_der_sha256") == sha256Hex(signer.leafCertificateDer()))
        return SigningInterval(signer.logicalKeyId, row.second("signing_not_before"), row.second("signing_not_after"))
    }

    fun requireStatusRoot(root: X509Certificate) {
        require(statusRoot.text("root_artifact_id") == "ROOT_TOKEN_STATUS_LIST_CA_CERTIFICATE" &&
            statusRoot.text("root_logical_key_id") == "status-root-ca" && statusRoot.text("status") == "CURRENT" &&
            statusRoot.text("root_der_sha256") == sha256Hex(root.encoded) &&
            statusRoot.text("root_spki_sha256") == sha256Hex(root.publicKey.encoded) &&
            statusRoot.second("valid_from") == root.notBefore.toInstant() &&
            statusRoot.second("valid_until") == root.notAfter.toInstant() &&
            root.basicConstraints >= 0 && root.keyUsage?.getOrNull(5) == true)
    }
}

internal fun interface UpstreamSigningAuthority {
    fun permits(type: StatusListType, signer: ProjectionSigner, issuedAt: Instant): Boolean
}

internal class StatusSignerHistory(
    private val domain: JsonNode,
    private val history: JsonNode,
) : UpstreamSigningAuthority {
    override fun permits(type: StatusListType, signer: ProjectionSigner, issuedAt: Instant): Boolean = runCatching {
        val (artifact, verificationPurpose) = when (type) {
            StatusListType.WIA_CLIENT_STATUS -> "STATUS_WIA_TOKEN_STATUS_LIST_JWT" to "VERIFY_WIA_STATUS_LIST_JWT"
            StatusListType.KA_KEY_STORAGE_STATUS -> "STATUS_KA_TOKEN_STATUS_LIST_JWT" to "VERIFY_KA_STATUS_LIST_JWT"
            else -> return false
        }
        val version = signer.keyVersionId
        val row = history.single { it.text("key_version_id") == version }
        val current = row.text("state") == "CURRENT"
        val leaf = if (current) domain.array("leaf_records").single {
            it.text("artifact_id") == artifact && it.text("key_version_id") == version
        } else null
        val spkiDigest = sha256Hex(signer.publicKeySpki())
        val certDigest = sha256Hex(signer.leafCertificateDer())
        row.text("logical_key_id") == type.logicalSigner &&
            row.text("purpose") == statusSigningPurpose(type.logicalSigner) &&
            row.text("algorithm") == "ES256" && row.array("artifact_ids").any { it.asString() == artifact } &&
            row.text("state") in setOf("CURRENT", "RETIRED_VALIDATION_ONLY") &&
            row.text("spki_sha256") == spkiDigest && row.text("certificate_der_sha256") == certDigest &&
            issuedAt in row.second("signing_not_before")..row.second("signing_not_after") &&
            issuedAt in row.second("valid_from")..row.second("valid_until") &&
            (leaf == null || leaf.text("logical_key_id") == type.logicalSigner && leaf.text("purpose") == verificationPurpose &&
                leaf.text("leaf_der_sha256") == certDigest && leaf.text("leaf_spki_sha256") == spkiDigest &&
                leaf.text("issuer_root_der_sha256") == domain.text("root_der_sha256") && leaf.text("status") == "CURRENT" &&
                issuedAt in leaf.second("not_before")..leaf.second("not_after"))
    }.getOrDefault(false)
}

/** The local trust feed supplies complete, signed SVC-TRUST chain archives. */
internal class StatusTrustProjectionFeed(
    private val bootstrap: VerifiedStatusBootstrap,
    private val path: Path,
    private val database: DatabaseClient,
    private val clock: Clock,
) : UpstreamSigningAuthority {
    private val profile get() = bootstrap.horizon.profileId
    private val run get() = bootstrap.horizon.runId
    private var accepted: Accepted? = null

    @Synchronized
    override fun permits(type: StatusListType, signer: ProjectionSigner, issuedAt: Instant): Boolean = runCatching {
        val now = clock.instant()
        require(!now.isBefore(bootstrap.horizon.runStart) && now.isBefore(bootstrap.horizon.expiresAt))
        val bytes = readStatusTrustFile(path, 67_108_864)
        val digest = sha256Hex(bytes)
        val head = accepted?.takeIf { it.archiveDigest == digest } ?: verifyArchive(bytes, digest, now).also { accepted = it }
        require(now.isBefore(head.expiresAt) && storedHead() == head.checkpoint)
        head.history.permits(type, signer, issuedAt)
    }.getOrDefault(false)

    private data class Accepted(
        val archiveDigest: String,
        val expiresAt: Instant,
        val history: StatusSignerHistory,
        val checkpoint: Pair<Int, String>,
    )

    private fun verifyArchive(bytes: ByteArray, digest: String, now: Instant): Accepted {
        val archive = exactObject(bytes, setOf("namespace", "finalized", "objects"))
        require(Jcs.encode(archive).contentEquals(bytes))
        val namespace = archive["namespace"]
        require(namespace.propertyNames().toSet() == setOf("artifact_id", "profile_id", "run_id") &&
            namespace.text("artifact_id") == "PROJECTION_TRUST" && namespace.text("profile_id") == profile &&
            namespace.text("run_id") == run && archive["finalized"]?.isBoolean == true && !archive["finalized"].asBoolean())
        val objects = archive.array("objects")
        require(objects.size() in 1..8_192)
        val digests = mutableListOf<String>()
        val succession = bootstrap.horizon.runStart.plusSeconds(86_400)
        var history = bootstrap.history
        var kid = bootstrap.initialProjectionKid
        var issuedAt = bootstrap.horizon.runStart
        var expiresAt = Instant.MIN
        var domain: JsonNode? = null
        for ((index, wrapped) in objects.withIndex()) {
            require(wrapped.isString)
            val wire = Base64.getDecoder().decode(wrapped.asString())
            require(wire.size in 1..262_144)
            val claimedKid = compactKid(wire)
            val signingRow = history.single { it.text("key_version_id") == claimedKid }
            val key = TrustVerificationKey("trust-projection-signer", projectionSpki(signingRow))
            val envelope = CompactJwsCodec(key).verify(wire, PROJECTION_TYP, envelopeFields, statusHeader = false)
            val previousTime = issuedAt
            issuedAt = envelope.second("issued_at")
            expiresAt = envelope.second("expires_at")
            require(envelope.text("profile_id") == profile && envelope.text("run_id") == run &&
                envelope["sequence"]?.isIntegralNumber == true && envelope["sequence"].asLong() == index.toLong() &&
                envelope.text("previous_digest") == (digests.lastOrNull() ?: "0".repeat(64)) &&
                signingRow.text("logical_key_id") == key.logicalKeyId && key.keyVersionId == claimedKid &&
                issuedAt in signingRow.second("signing_not_before")..signingRow.second("signing_not_after") &&
                issuedAt <= now && expiresAt == issuedAt.plusSeconds(86_400))
            require(if (index == 0) issuedAt == previousTime else issuedAt >= previousTime)
            if (claimedKid != kid) {
                require(index > 0 && kid == bootstrap.initialProjectionKid && issuedAt == succession && signingRow.text("state") == "NEXT" &&
                    signingRow.second("signing_not_before") == succession)
                kid = claimedKid
            } else {
                require(signingRow.text("state") == "CURRENT" &&
                    (kid != bootstrap.initialProjectionKid || issuedAt < succession))
            }
            val payload = envelope["payload"] as? ObjectNode ?: error("Invalid trust projection payload")
            require(payload.propertyNames().toSet() == projectionFields &&
                payload["schema_version"]?.isIntegralNumber == true && payload["schema_version"].asLong() == 1L &&
                envelope.text("payload_digest") == sha256Hex(Jcs.encode(payload)) &&
                payload.text("profile_id") == profile && payload.text("run_id") == run &&
                payload.text("bootstrap_digest") == bootstrap.digest && payload.text("final_teardown_publication") == "NONE")
            val statusDomain = payload.array("trust_domains").single { it.text("trust_domain_id") == "TOKEN_STATUS_LISTS" }
            require(bootstrap.statusRoot.properties().all { (name, value) -> statusDomain[name] == value })
            domain = statusDomain
            history = payload.array("key_history")
            require((0 until history.size()).map { history[it].text("key_version_id") }.distinct().size == history.size() &&
                history.single { it.text("key_version_id") == kid }.text("state") == "CURRENT")
            digests += sha256Hex(wire)
        }
        require(now.isBefore(expiresAt) && remember(digests)) { "Stale or rolled-back status trust projection" }
        return Accepted(digest, expiresAt, StatusSignerHistory(checkNotNull(domain), history), digests.lastIndex to digests.last())
    }

    private fun storedHead(): Pair<Int, String>? = database.sql(
            "SELECT sequence,digest FROM status_upstream_trust_head WHERE profile_id=:profile AND run_id=:run",
        ).bind("profile", profile).bind("run", run).map { row, _ ->
            row.get("sequence", Int::class.javaObjectType)!! to row.get("digest", String::class.java)!!
        }.one().block()

    private fun remember(digests: List<String>): Boolean {
        val prior = storedHead()
        if (prior != null && digests.getOrNull(prior.first) != prior.second) return false
        val writes = if (prior == null) {
            database.sql(
                """INSERT INTO status_upstream_trust_head(profile_id,run_id,sequence,digest)
                   VALUES(:profile,:run,:sequence,:digest) ON CONFLICT DO NOTHING""",
            )
        } else {
            database.sql(
                """UPDATE status_upstream_trust_head SET sequence=:sequence,digest=:digest
                   WHERE profile_id=:profile AND run_id=:run AND sequence=:prior AND digest=:previous""",
            ).bind("prior", prior.first).bind("previous", prior.second)
        }
        return writes.bind("profile", profile).bind("run", run).bind("sequence", digests.lastIndex)
            .bind("digest", digests.last()).fetch().rowsUpdated().block() == 1L
    }

    private companion object {
        const val PROJECTION_TYP = "application/vnd.bg-open-wallet.trust-projection.v1+jws"
        val envelopeFields = setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest", "payload_digest", "payload")
        val projectionFields = setOf("schema_version", "profile_id", "run_id", "bootstrap_digest", "trust_domains",
            "key_history", "final_teardown_publication")
    }
}

private class TrustVerificationKey(override val logicalKeyId: String, private val spki: ByteArray) : ProjectionSigner {
    override val keyVersionId = "$logicalKeyId.${B64.encodeToString(sha256(spki))}"
    override fun publicKeySpki(): ByteArray = spki.copyOf()
    override fun leafCertificateDer(): ByteArray = error("Trust projections do not carry x5c")
    override fun signP1363(signingInput: ByteArray): ByteArray = error("Verification key")
}

private fun compactKid(compact: ByteArray): String =
    exactObject(decodeB64(compact.toString(Charsets.US_ASCII).substringBefore('.')), setOf("alg", "kid", "typ")).text("kid")

private fun projectionSpki(row: JsonNode): ByteArray {
    val jwk = row["public_jwk"]
    require(jwk.isObject && jwk.propertyNames().toSet() == setOf("crv", "kty", "x", "y") &&
        jwk.text("kty") == "EC" && jwk.text("crv") == "P-256")
    fun coordinate(name: String) = java.math.BigInteger(1, decodeB64(jwk.text(name)).also { require(it.size == 32) })
    val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
    val spec = ECPublicKeySpec(ECPoint(coordinate("x"), coordinate("y")), params.getParameterSpec(ECParameterSpec::class.java))
    return KeyFactory.getInstance("EC").generatePublic(spec).encoded.also { require(sha256Hex(it) == row.text("spki_sha256")) }
}

internal fun readStatusTrustFile(path: Path, limit: Int): ByteArray =
    Files.newInputStream(path).use { it.readNBytes(limit + 1).also { bytes -> require(bytes.size in 1..limit) } }

private fun JsonNode.text(name: String): String =
    get(name)?.takeIf(JsonNode::isString)?.asString() ?: error("Invalid trust field $name")

private fun JsonNode.second(name: String): Instant = text(name).let { wire ->
    Instant.parse(wire).also { require(it.nano == 0 && it.toString() == wire) }
}

private fun JsonNode.array(name: String): JsonNode = get(name)?.takeIf(JsonNode::isArray) ?: error("Invalid trust array $name")
