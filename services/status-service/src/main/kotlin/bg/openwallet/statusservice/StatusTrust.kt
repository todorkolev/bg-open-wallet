package bg.openwallet.statusservice

import bg.openwallet.infra.keys.FinalStatusListDigest
import bg.openwallet.infra.keys.RunHorizon
import org.springframework.r2dbc.core.DatabaseClient
import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ObjectNode
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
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
    val pidSnapshotGenesisDigest: String,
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
            val genesis = claims["initial_monotonic_chain_genesis_digests"]
            require(genesis?.isObject == true)
            val pidSnapshotGenesisDigest = genesis.text("STATUS_PID_PAIR_SNAPSHOT").also { require(it.matches(TRUST_DIGEST)) }
            return VerifiedStatusBootstrap(horizon, sha256Hex(compact), history, projectionKid, root, pidSnapshotGenesisDigest)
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

internal fun extractHeadListRows(head: PairSnapshotHead): List<Pair<String, String>>? {
    val segments = head.compact.bytes().toString(Charsets.US_ASCII).split('.')
    if (segments.size != 3) return null
    val payload = runCatching { JSON.readTree(decodeB64(segments[1])) }.getOrNull() ?: return null
    val result = mutableListOf<Pair<String, String>>()
    for (field in listOf("pid_mdoc_lists", "pid_sd_jwt_vc_lists")) {
        val rows = payload[field] ?: return null
        if (!rows.isArray) return null
        for (row in rows) {
            val uri = row["uri"]?.asString() ?: return null
            val digest = row["compact_jws_sha256"]?.asString() ?: return null
            result += uri to digest
        }
    }
    return result
}

/** Immutable sequence-zero bytes authenticated by the run bootstrap. */
class PidSnapshotGenesis internal constructor(
    private val digest: String,
    private val runStart: Instant,
    private val stagedFile: Path?,
) {
    internal fun verify(head: PairSnapshotHead) {
        if (head.sequence != 0L || head.previousDigest != "0".repeat(64) ||
            head.issuedAt != runStart || head.expiresAt != runStart.plusSeconds(86_400) ||
            sha256Hex(head.compact.bytes()) != digest
        ) throw StatusRefusal(RefusalCode.CHAIN_INVALID)
    }

    internal fun install(chain: PairSnapshotChain, objectStore: PublishedObjectStore) {
        chain.genesisOrNull()?.let { verify(it); return }
        val exact = objectStore.get(digest) ?: stagedFile?.let { ExactBytes(readStatusTrustFile(it, 262_144)) }
            ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        val genesis = PairSnapshotHead(0, runStart, runStart.plusSeconds(86_400), "0".repeat(64), exact)
        verify(genesis)
        val rows = extractHeadListRows(genesis) ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        for ((_, digest) in rows) {
            val list = objectStore.get(digest) ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            if (sha256Hex(list.bytes()) != digest) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        }
        if (!chain.compareAndSwap(null, genesis)) {
            val durable = chain.genesisOrNull() ?: throw StatusRefusal(RefusalCode.SNAPSHOT_CAS_CONFLICT)
            verify(durable)
        }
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
        val head = readHead(now)
        StatusSignerHistory(head.domain, head.history).permits(type, signer, issuedAt)
    }.getOrDefault(false)

    @Synchronized
    fun finalPidCommitted(snapshotDigest: String, statusDigests: Set<String>): Boolean {
        val now = clock.instant()
        if (now < bootstrap.horizon.expiresAt) return false
        val cached = accepted?.head?.takeIf { it.finalPublication != null && now < it.expiresAt }
        val head = cached ?: run {
            // Failure to read the latch must never authorize the ordinary head.
            val prior = storedHead()
            try {
                readHead(now, prior)
            } catch (failure: Exception) {
                if (prior?.couldBeFinal() == true) throw failure
                // A concurrent verifier may have latched a final checkpoint while this read failed.
                if (storedHead()?.couldBeFinal() == true) throw failure
                return false
            }
        }
        val final = head.finalPublication ?: return false
        if (final.pidSnapshotDigest != snapshotDigest || final.statusDigests != statusDigests) {
            throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        }
        return true
    }

    private data class Checkpoint(val sequence: Int, val digest: String, val finalized: Boolean?) {
        fun couldBeFinal(): Boolean = finalized != false
    }

    private data class FinalPublication(val pidSnapshotDigest: String, val statusDigests: Set<String>)

    private data class VerifiedHead(
        val checkpoint: Checkpoint,
        val issuedAt: Instant,
        val expiresAt: Instant,
        val domain: JsonNode,
        val history: JsonNode,
        val signerKid: String,
        val continuousNext: JsonNode?,
        val finalPublication: FinalPublication?,
    )

    private data class ArchiveStamp(val fileKey: Any, val size: Long, val modifiedAt: FileTime)
    private data class Accepted(val stamp: ArchiveStamp, val head: VerifiedHead, val prefixDigest: ByteArray)

    private fun stamp(): ArchiveStamp {
        val attrs = Files.readAttributes(path, BasicFileAttributes::class.java, NOFOLLOW_LINKS)
        require(attrs.isRegularFile)
        return ArchiveStamp(requireNotNull(attrs.fileKey()), attrs.size(), attrs.lastModifiedTime())
    }

    private fun readHead(now: Instant, prior: Checkpoint? = storedHead()): VerifiedHead {
        val stamp = stamp()
        val cached = accepted
        if (cached?.stamp == stamp) {
            require(now >= cached.head.issuedAt && now < cached.head.expiresAt && prior == cached.head.checkpoint)
            return cached.head
        }
        val checked = verifyArchive(stamp, prior, cached, now)
        require(stamp() == stamp && remember(prior, checked.head.checkpoint)) {
            "Changed or rolled-back status trust projection archive"
        }
        accepted = checked
        return checked.head
    }

    private fun verifyArchive(stamp: ArchiveStamp, prior: Checkpoint?, cached: Accepted?, now: Instant): Accepted {
        val prefix = MessageDigest.getInstance("SHA-256")
        var head: VerifiedHead? = null
        var sawPrior = prior == null
        Files.newInputStream(path, NOFOLLOW_LINKS).buffered().use { input ->
            val finalized = input.readArchivePrefix()
            var index = 0
            while (true) {
                val encoded = input.readArchiveObject()
                prefix.update(encoded)
                val checkpoint = cached?.head?.checkpoint
                if (checkpoint != null && index <= checkpoint.sequence) {
                    if (index == checkpoint.sequence) {
                        require((prefix.clone() as MessageDigest).digest().contentEquals(cached.prefixDigest))
                        head = cached.head
                        if (prior == checkpoint) sawPrior = true
                    }
                } else {
                    val wire = Base64.getDecoder().decode(encoded)
                    require(Base64.getEncoder().encode(wire).contentEquals(encoded))
                    head = verifyProjection(index, wire, head, now, finalized)
                    if (prior?.sequence == head.checkpoint.sequence && prior.digest == head.checkpoint.digest) sawPrior = true
                }
                // Delimit each encoded object in the prefix fingerprint so it binds array boundaries.
                val entryEnd = input.read()
                if (entryEnd == ']'.code) {
                    require(input.read() == '}'.code && input.read() == -1)
                    val verified = checkNotNull(head)
                    require(sawPrior && verified.checkpoint.sequence == index && now >= verified.issuedAt &&
                        now < verified.expiresAt && finalized == (verified.finalPublication != null))
                    return Accepted(stamp, verified, prefix.digest())
                }
                require(entryEnd == ','.code)
                prefix.update(','.code.toByte())
                index = Math.incrementExact(index)
            }
        }
    }

    private fun BufferedInputStream.readArchivePrefix(): Boolean {
        fun expect(literal: ByteArray) = require(readNBytes(literal.size).contentEquals(literal))
        expect(ascii("{\"finalized\":"))
        val finalized = when (read()) {
            't'.code -> true.also { expect(ascii("rue")) }
            'f'.code -> false.also { expect(ascii("alse")) }
            else -> error("Invalid trust archive state")
        }
        expect(ascii(",\"namespace\":"))
        expect(Jcs.encode(JSON.createObjectNode().put("artifact_id", "PROJECTION_TRUST").put("profile_id", profile).put("run_id", run)))
        expect(ascii(",\"objects\":["))
        return finalized
    }

    private fun BufferedInputStream.readArchiveObject(): ByteArray {
        require(read() == '"'.code)
        val out = ByteArrayOutputStream()
        while (true) {
            val value = read()
            if (value == '"'.code) return out.toByteArray().also { require(it.isNotEmpty()) }
            require(out.size() < MAX_ARCHIVE_OBJECT_BYTES &&
                (value in 'A'.code..'Z'.code || value in 'a'.code..'z'.code || value in '0'.code..'9'.code ||
                    value == '+'.code || value == '/'.code || value == '='.code))
            out.write(value)
        }
    }

    private fun verifyProjection(index: Int, wire: ByteArray, previous: VerifiedHead?, now: Instant, finalized: Boolean): VerifiedHead {
        require(previous?.finalPublication == null && wire.size in 1..MAX_FINAL_PROJECTION_BYTES)
        val succession = bootstrap.horizon.runStart.plusSeconds(86_400)
        val history = previous?.history ?: bootstrap.history
        val previousKid = previous?.signerKid ?: bootstrap.initialProjectionKid
        val claimedKid = compactKid(wire)
        val signingRow = history.single { it.text("key_version_id") == claimedKid }
        val key = TrustVerificationKey("trust-projection-signer", projectionSpki(signingRow))
        val envelope = CompactJwsCodec(key).verify(wire, PROJECTION_TYP, envelopeFields, statusHeader = false)
        val issuedAt = envelope.second("issued_at")
        val expiresAt = envelope.second("expires_at")
        val teardown = bootstrap.horizon.expiresAt
        val final = issuedAt == teardown
        require(envelope.text("profile_id") == profile && envelope.text("run_id") == run &&
            envelope["sequence"]?.isIntegralNumber == true && envelope["sequence"].asLong() == index.toLong() &&
            envelope.text("previous_digest") == (previous?.checkpoint?.digest ?: "0".repeat(64)) &&
            signingRow.text("logical_key_id") == key.logicalKeyId && key.keyVersionId == claimedKid &&
            issuedAt in signingRow.second("signing_not_before")..signingRow.second("signing_not_after") && issuedAt <= now &&
            (if (final) finalized && previous != null && expiresAt == teardown.plusSeconds(31L * 86_400)
             else issuedAt < teardown && wire.size <= 262_144 && expiresAt == issuedAt.plusSeconds(86_400)))
        require(if (previous == null) issuedAt == bootstrap.horizon.runStart else issuedAt >= previous.issuedAt)
        if (claimedKid != previousKid) {
            require(previous != null && previousKid == bootstrap.initialProjectionKid && issuedAt == succession &&
                signingRow.text("state") == "NEXT" && signingRow.second("signing_not_before") == succession &&
                signingRow == previous.continuousNext)
        } else {
            require(signingRow.text("state") == "CURRENT" &&
                (claimedKid != bootstrap.initialProjectionKid || issuedAt < succession))
        }

        val payload = envelope["payload"] as? ObjectNode ?: error("Invalid trust projection payload")
        require(payload.propertyNames().toSet() == projectionFields &&
            payload["schema_version"]?.isIntegralNumber == true && payload["schema_version"].asLong() == 1L &&
            envelope.text("payload_digest") == sha256Hex(Jcs.encode(payload)) &&
            payload.text("profile_id") == profile && payload.text("run_id") == run &&
            payload.text("bootstrap_digest") == bootstrap.digest)
        val domain = payload.array("trust_domains").single { it.text("trust_domain_id") == "TOKEN_STATUS_LISTS" }
        require(bootstrap.statusRoot.properties().all { (name, value) -> domain[name] == value })
        val nextHistory = payload.array("key_history")
        val versions = HashSet<String>()
        for (row in nextHistory) require(versions.add(row.text("key_version_id")))
        val current = nextHistory.single { it.text("key_version_id") == claimedKid } as ObjectNode
        require(current.text("state") == "CURRENT" &&
            current.text("logical_key_id") == key.logicalKeyId && projectionSpki(current).contentEquals(key.publicKeySpki()))
        if (claimedKid != previousKid) {
            val expectedCurrent = (signingRow as ObjectNode).deepCopy().put("state", "CURRENT")
            require(current == expectedCurrent)
        }
        val continuousNext = if (issuedAt < succession) {
            nextHistory.single {
                it.text("logical_key_id") == key.logicalKeyId && it.text("state") == "NEXT"
            }.also { successor ->
                require(successor.second("signing_not_before") == succession &&
                    successor.second("signing_not_after") > succession &&
                    successor.text("key_version_id") == TrustVerificationKey(key.logicalKeyId, projectionSpki(successor)).keyVersionId &&
                    (previous == null || successor == previous.continuousNext))
            }
        } else null
        val finalPublication = if (final) {
            val decision = payload["final_teardown_publication"]
            require(decision.isObject && decision.propertyNames().toSet() ==
                setOf("teardown_at", "final_status_list_digests", "final_pid_status_snapshot_digest", "final_trusted_time_anchor_digest") &&
                decision.second("teardown_at") == teardown && decision.text("final_trusted_time_anchor_digest").matches(TRUST_DIGEST))
            val statusRows = buildList {
                for (row in decision.array("final_status_list_digests")) {
                    require(row.isObject && row.propertyNames().toSet() == setOf("status_type", "list_uri", "compact_jwt_sha256"))
                    add(FinalStatusListDigest(row.text("status_type"), row.text("list_uri"), row.text("compact_jwt_sha256")))
                }
            }
            FinalStatusListDigest.requireOrdered(statusRows, run)
            FinalPublication(
                decision.text("final_pid_status_snapshot_digest").also { require(it.matches(TRUST_DIGEST)) },
                statusRows.map(FinalStatusListDigest::compactJwtSha256).toSet(),
            )
        } else {
            require(payload.text("final_teardown_publication") == "NONE")
            null
        }
        return VerifiedHead(Checkpoint(index, sha256Hex(wire), final), issuedAt, expiresAt, domain, nextHistory, claimedKid, continuousNext, finalPublication)
    }

    private fun storedHead(): Checkpoint? = database.sql(
        "SELECT sequence,digest,finalized FROM status_upstream_trust_head WHERE profile_id=:profile AND run_id=:run",
    ).bind("profile", profile).bind("run", run).map { row, _ ->
        Checkpoint(row.get("sequence", Int::class.javaObjectType)!!, row.get("digest", String::class.java)!!,
            row.get("finalized", Boolean::class.javaObjectType))
    }.one().block()

    private fun remember(prior: Checkpoint?, next: Checkpoint): Boolean {
        if (prior == next) return storedHead() == next
        if (prior?.finalized == true) return false
        val writes = if (prior == null) {
            database.sql(
                """INSERT INTO status_upstream_trust_head(profile_id,run_id,sequence,digest,finalized)
                   VALUES(:profile,:run,:sequence,:digest,:finalized) ON CONFLICT DO NOTHING""",
            )
        } else {
            database.sql(
                """UPDATE status_upstream_trust_head SET sequence=:sequence,digest=:digest,finalized=:finalized
                   WHERE profile_id=:profile AND run_id=:run AND sequence=:prior AND digest=:previous AND finalized IS NOT TRUE""",
            ).bind("prior", prior.sequence).bind("previous", prior.digest)
        }
        return writes.bind("profile", profile).bind("run", run).bind("sequence", next.sequence)
            .bind("digest", next.digest).bind("finalized", checkNotNull(next.finalized)).fetch().rowsUpdated().block() == 1L
    }

    private companion object {
        const val MAX_FINAL_PROJECTION_BYTES = 4 * 1024 * 1024
        const val MAX_ARCHIVE_OBJECT_BYTES = (MAX_FINAL_PROJECTION_BYTES + 2) / 3 * 4
        const val PROJECTION_TYP = "application/vnd.bg-open-wallet.trust-projection.v1+jws"
        val envelopeFields = setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest", "payload_digest", "payload")
        val projectionFields = setOf("schema_version", "profile_id", "run_id", "bootstrap_digest", "trust_domains",
            "key_history", "final_teardown_publication")
    }
}

private val TRUST_DIGEST = Regex("[0-9a-f]{64}")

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
