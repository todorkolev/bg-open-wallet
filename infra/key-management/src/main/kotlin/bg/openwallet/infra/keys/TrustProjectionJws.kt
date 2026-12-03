package bg.openwallet.infra.keys

import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64

internal data class ProjectionChainHead(
    val sequence: Long, val digest: String, val issuedAt: Instant, val decisionDigest: String? = null,
)

internal data class ProjectionSuccessor(val sequence: Long, val issuedAt: Instant, val decisionDigest: String)

/** Validates the initial NEXT prepublication and subsequent trust-projection signing inputs. */
internal object TrustProjectionJws {
    private const val TYP = "application/vnd.bg-open-wallet.trust-projection.v1+jws"
    private val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val decoder = Base64.getUrlDecoder()
    private val envelopeFields = setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at",
        "previous_digest", "payload_digest", "payload")
    private val contentFields = setOf("schema_version", "profile_id", "run_id", "bootstrap_digest",
        "trust_domains", "key_history", "final_teardown_publication")

    fun isProjectionInput(input: ByteArray): Boolean {
        val end = input.indexOf('.'.code.toByte())
        if (end !in 1..512) return false
        return try {
            val header = StrictJson.parse(decoder.decode(input.copyOf(end))).objectValue()
            header.text("typ") == TYP
        } catch (_: Exception) { false }
    }

    fun nextFingerprint(compact: String, successorVersion: String): String {
        val content = canonicalJwsSegment(compact.split('.')[1]).members.getValue("payload").objectValue()
        val row = content.members.getValue("key_history").arrayValue().values.map(JsonValue::objectValue)
            .single { it.text("key_version_id") == successorVersion }
        return nextFingerprint(row)
    }

    private fun nextFingerprint(row: JsonObject): String =
        sha(CanonicalJson.bytes(JsonObject(LinkedHashMap(row.members).apply { remove("state") })))

    private fun requirePreviousInterval(row: JsonObject, horizon: RunHorizon) {
        require(row.members.getValue("activation_sequence").integerValue() == 1L &&
            ChainWindow.timestamp(row.text("signing_not_before")) <= horizon.runStart &&
            ChainWindow.timestamp(row.text("signing_not_after")) == horizon.runStart.plus(ChainWindow.validity))
    }

    private fun requireNextInterval(row: JsonObject, horizon: RunHorizon) {
        val boundary = horizon.runStart.plus(ChainWindow.validity)
        val validFrom = ChainWindow.timestamp(row.text("valid_from"))
        val validUntil = ChainWindow.timestamp(row.text("valid_until"))
        val signingUntil = ChainWindow.timestamp(row.text("signing_not_after"))
        require(row.members.getValue("activation_sequence").integerValue() == 2L &&
            ChainWindow.timestamp(row.text("signing_not_before")) == boundary && signingUntil > boundary &&
            signingUntil <= validUntil && validFrom <= horizon.runStart && validUntil >= horizon.expiresAt)
    }

    fun requireSuccessorInput(input: ByteArray, version: String, horizon: RunHorizon, bootstrapJws: String,
        prior: ProjectionChainHead?, final: Boolean, successorVersion: String?, predecessorVersion: String?,
        prepublishedNext: String?): ProjectionSuccessor? {
        require(input.size <= MAX_COMPACT_CHAIN_BYTES - 87)
        val envelope = publicationSigningInput(input, version, TYP)
        require(envelope.members.keys == envelopeFields &&
            envelope.text("profile_id") == horizon.profileId && envelope.text("run_id") == horizon.runId)
        val sequence = envelope.members.getValue("sequence").integerValue()
        val issued = ChainWindow.timestamp(envelope.text("issued_at"))
        // Sequence zero is admitted separately by verifyInitial, which also checks the NEXT prepublication.
        if (prior == null) {
            require(!final && sequence == 0L && issued == horizon.runStart)
            return null
        }
        require(sequence == Math.addExact(prior.sequence, 1) &&
            envelope.text("previous_digest") == prior.digest && issued >= prior.issuedAt &&
            issued >= horizon.runStart && issued <= horizon.expiresAt &&
            final == ChainWindow.isFinalHead(issued, horizon))
        ChainWindow.requireExact(issued, ChainWindow.timestamp(envelope.text("expires_at")), horizon)
        val content = envelope.members.getValue("payload").objectValue()
        val decisionDigest = sha(CanonicalJson.bytes(content))
        require(content.members.keys == contentFields && content.members.getValue("schema_version").integerValue() == 1L &&
            content.text("profile_id") == horizon.profileId && content.text("run_id") == horizon.runId &&
            content.text("bootstrap_digest") == sha(bootstrapJws.toByteArray(Charsets.US_ASCII)) &&
            envelope.text("payload_digest") == decisionDigest)
        val publication = content.members.getValue("final_teardown_publication")
        val bootstrap = canonicalJwsSegment(bootstrapJws.split('.')[1])
        validateDomains(bootstrap.members.getValue("trust_roots"), content.members.getValue("trust_domains"),
            content.members.getValue("key_history"))
        val history = content.members.getValue("key_history").arrayValue().values.map(JsonValue::objectValue)
        val signers = history.filter { it.text("logical_key_id") == "trust-projection-signer" }
        val initialVersion = bootstrap.text("initial_trust_projection_signer_key_version_id")
        val next = signers.single { it.text("key_version_id") == successorVersion }
        val current = signers.single { it.text("key_version_id") == initialVersion }
        require(signers.size == 2 && next.text("spki_sha256") == sha(
            ReferenceProof.fromJwk(next.members.getValue("public_jwk").objectValue(), "ES256").encoded) &&
            next.text("key_version_id") == "trust-projection-signer." +
                encoder.encodeToString(java.util.HexFormat.of().parseHex(next.text("spki_sha256"))))
        requirePreviousInterval(current, horizon)
        requireNextInterval(next, horizon)
        require(nextFingerprint(next) == prepublishedNext)
        val nextState = next.text("state")
        if (predecessorVersion == null) {
            require(version == initialVersion && current.text("state") == "CURRENT" && nextState == "NEXT")
        } else {
            require(predecessorVersion == initialVersion && version == successorVersion &&
                nextState == "CURRENT" && current.text("state") == "RETIRED_VALIDATION_ONLY")
        }
        if (final) {
            val binding = publication.objectValue()
            require(binding.members.keys == setOf("teardown_at", "final_pid_status_snapshot_digest",
                "final_status_list_digests", "final_trusted_time_anchor_digest") &&
                ChainWindow.timestamp(binding.text("teardown_at")) == issued &&
                binding.text("final_pid_status_snapshot_digest").matches(publicationDigestPattern) &&
                binding.text("final_trusted_time_anchor_digest").matches(publicationDigestPattern))
            val rows = binding.members.getValue("final_status_list_digests").arrayValue().values.map { value ->
                val row = value.objectValue()
                require(row.members.keys == setOf("status_type", "list_uri", "compact_jwt_sha256"))
                FinalStatusListDigest(row.text("status_type"), row.text("list_uri"), row.text("compact_jwt_sha256"))
            }
            FinalStatusListDigest.requireComplete(rows, horizon.runId)
            content.members["final_teardown_publication"] = JsonString("NONE")
            require(prior.decisionDigest == sha(CanonicalJson.bytes(content)))
        } else {
            require(publication.stringValue() == "NONE")
        }
        return ProjectionSuccessor(sequence, issued, decisionDigest)
    }

    fun verifyInitial(compact: String, binding: BootstrapBinding, bootstrapJws: String,
        currentVersion: String, currentSpki: ByteArray, nextVersion: String, nextSpki: ByteArray): String {
        require(compact.length in 1..262_144 && compact.all { it.code in 33..126 })
        val segments = compact.split('.')
        require(segments.size == 3 && segments.all(String::isNotEmpty))
        val headerBytes = decode(segments[0])
        val envelopeBytes = decode(segments[1])
        val signature = decode(segments[2])
        require(signature.size == 64)
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        require(s.signum() > 0 && s <= order.shiftRight(1))
        val header = StrictJson.parse(headerBytes).objectValue()
        require(CanonicalJson.bytes(header).contentEquals(headerBytes) &&
            header.members.keys == setOf("alg", "kid", "typ") &&
            header.text("alg") == "ES256" && header.text("kid") == currentVersion &&
            header.text("typ") == TYP)
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(currentSpki)))
        verifier.update("${segments[0]}.${segments[1]}".toByteArray(Charsets.US_ASCII))
        require(verifier.verify(signature))
        val envelope = StrictJson.parse(envelopeBytes).objectValue()
        require(CanonicalJson.bytes(envelope).contentEquals(envelopeBytes) &&
            envelope.members.keys == envelopeFields && envelope.members.getValue("sequence").integerValue() == 0L)
        val horizon = binding.horizon
        require(envelope.text("profile_id") == horizon.profileId && envelope.text("run_id") == horizon.runId)
        require(ChainWindow.timestamp(envelope.text("issued_at")) == horizon.runStart &&
            ChainWindow.timestamp(envelope.text("expires_at")) == horizon.runStart.plus(ChainWindow.validity) &&
            envelope.text("previous_digest") == "0".repeat(64))
        val content = envelope.members.getValue("payload").objectValue()
        require(content.members.keys == contentFields && content.members.getValue("schema_version").integerValue() == 1L &&
            content.text("profile_id") == horizon.profileId && content.text("run_id") == horizon.runId &&
            content.text("final_teardown_publication") == "NONE")
        require(envelope.text("payload_digest") == sha(CanonicalJson.bytes(content)))
        require(content.text("bootstrap_digest") == sha(bootstrapJws.toByteArray(Charsets.US_ASCII)))

        val bootstrap = StrictJson.parse(RunBootstrapJws.verify(bootstrapJws, binding)).objectValue()
        validateDomains(bootstrap.members.getValue("trust_roots"), content.members.getValue("trust_domains"),
            content.members.getValue("key_history"))

        val bootstrapHistory = bootstrap.members.getValue("key_history").arrayValue().values
            .map(JsonValue::objectValue).associateBy { it.text("key_version_id") }
        val history = content.members.getValue("key_history").arrayValue().values.map(JsonValue::objectValue)
        require(history.size == bootstrapHistory.size + 1)
        val seenVersions = HashSet<String>()
        var previousOrder = Pair("", -1L)
        var bootstrapRetired = false
        var currentSeen = false
        var nextSeen = false
        history.forEach { row ->
            val version = row.text("key_version_id")
            val logical = row.text("logical_key_id")
            val status = row.text("state")
            val orderKey = Pair(logical, row.members.getValue("activation_sequence").integerValue())
            require(seenVersions.add(version) &&
                (orderKey.first > previousOrder.first ||
                    (orderKey.first == previousOrder.first && orderKey.second > previousOrder.second)))
            previousOrder = orderKey
            when {
                logical == "synthetic-run-bootstrap-signer" -> {
                    require(version == binding.signerVersionId && status == "RETIRED_VALIDATION_ONLY")
                    val original = bootstrapHistory.getValue(version)
                    require(row.members.keys == original.members.keys &&
                        row.text("spki_sha256") == original.text("spki_sha256"))
                    val retiredAt = ChainWindow.timestamp(row.text("signing_not_after"))
                    require(retiredAt > horizon.generatedAt && retiredAt < horizon.runStart)
                    bootstrapRetired = true
                }
                logical == "trust-projection-signer" && version == currentVersion -> {
                    require(status == "CURRENT" && row.text("spki_sha256") == sha(currentSpki))
                    requirePreviousInterval(row, horizon)
                    val bootstrapRow = LinkedHashMap(bootstrapHistory.getValue(version).members)
                    bootstrapRow["signing_not_after"] = row.members.getValue("signing_not_after")
                    require(CanonicalJson.bytes(row).contentEquals(CanonicalJson.bytes(JsonObject(bootstrapRow))))
                    currentSeen = true
                }
                logical == "trust-projection-signer" && version == nextVersion -> {
                    require(status == "NEXT" && row.text("spki_sha256") == sha(nextSpki))
                    requireNextInterval(row, horizon)
                    val point = (KeyFactory.getInstance("EC").generatePublic(
                        X509EncodedKeySpec(nextSpki)) as ECPublicKey).w
                    val jwk = row.members.getValue("public_jwk").objectValue()
                    require(jwk.members.keys == setOf("kty", "crv", "x", "y") &&
                        jwk.text("kty") == "EC" && jwk.text("crv") == "P-256" &&
                        decode(jwk.text("x")).contentEquals(unsigned32(point.affineX)) &&
                        decode(jwk.text("y")).contentEquals(unsigned32(point.affineY)))
                    nextSeen = true
                }
                else -> {
                    val original = bootstrapHistory[version] ?: error("unknown projection history row")
                    require(status == "CURRENT" &&
                        CanonicalJson.bytes(row).contentEquals(CanonicalJson.bytes(original)))
                }
            }
        }
        require(bootstrapRetired && currentSeen && nextSeen)
        return sha(compact.toByteArray(Charsets.US_ASCII))
    }

    fun validateDomains(bootstrapRoots: JsonValue, projectionDomains: JsonValue, keyHistory: JsonValue) {
        val roots = bootstrapRoots.arrayValue().values.map(JsonValue::objectValue)
        val domains = projectionDomains.arrayValue().values.map(JsonValue::objectValue)
        require(roots.size == domains.size && domains.size == 9)
        require(domains.map { it.text("trust_domain_id") } == trustLeaves.keys.sorted())
        val history = keyHistory.arrayValue().values.map(JsonValue::objectValue).filter { it.text("state") == "CURRENT" }
            .groupBy { it.text("logical_key_id") }
        roots.zip(domains).forEach { (root, domain) ->
            require(domain.members.keys == root.members.keys + "leaf_records")
            root.members.forEach { (name, value) ->
                require(CanonicalJson.bytes(value).contentEquals(CanonicalJson.bytes(domain.members.getValue(name))))
            }
            val templates = trustLeaves.getValue(domain.text("trust_domain_id"))
            val leaves = domain.members.getValue("leaf_records").arrayValue().values.map(JsonValue::objectValue)
            require(leaves.size == templates.size)
            leaves.zip(templates).forEach { (leaf, template) ->
                val (artifact, keyId, purpose) = template
                val key = history.getValue(keyId).single()
                require(leaf.members.keys == setOf("artifact_id", "logical_key_id", "key_version_id",
                    "leaf_der_sha256", "leaf_spki_sha256", "issuer_root_der_sha256", "purpose", "not_before",
                    "not_after", "status") && leaf.text("artifact_id") == artifact && leaf.text("logical_key_id") == keyId &&
                    leaf.text("purpose") == purpose && leaf.text("status") == "CURRENT" &&
                    leaf.text("key_version_id") == key.text("key_version_id") &&
                    leaf.text("leaf_der_sha256").matches(publicationDigestPattern) &&
                    leaf.text("leaf_der_sha256") == key.text("certificate_der_sha256") &&
                    leaf.text("leaf_spki_sha256").matches(publicationDigestPattern) &&
                    leaf.text("leaf_spki_sha256") == key.text("spki_sha256") &&
                    leaf.text("issuer_root_der_sha256") == root.text("root_der_sha256") &&
                    leaf.text("not_before") == key.text("valid_from") && leaf.text("not_after") == key.text("valid_until") &&
                    ChainWindow.timestamp(leaf.text("not_before")) < ChainWindow.timestamp(leaf.text("not_after")))
            }
        }
    }

    private fun decode(text: String): ByteArray {
        require(text.matches(Regex("[A-Za-z0-9_-]+")))
        val result = decoder.decode(text)
        require(encoder.encodeToString(result) == text)
        return result
    }
    private fun sha(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    private fun unsigned32(value: BigInteger): ByteArray = value.toByteArray().let { bytes ->
        val tail = bytes.takeLast(32).toByteArray()
        ByteArray(32 - tail.size) + tail
    }
    private fun JsonObject.text(name: String) = members.getValue(name).stringValue()
}


internal val trustLeaves = mapOf(
    "PID_MDOC" to listOf(Triple("CREDENTIAL_PID_MDOC_ISSUER_AUTH", "pid-mdoc-document-signer", "VERIFY_PID_MDOC_ISSUER_AUTH")),
    "PID_SD_JWT" to listOf(Triple("CREDENTIAL_PID_SD_JWT_VC", "pid-sd-jwt-signer", "VERIFY_PID_SD_JWT_VC")),
    "PROOF_OF_AGE_MDOC" to listOf(Triple("CREDENTIAL_PROOF_OF_AGE_MDOC_ISSUER_AUTH", "poa-mdoc-document-signer", "VERIFY_PROOF_OF_AGE_MDOC_ISSUER_AUTH")),
    "RP_ACCESS" to listOf(Triple("CONTROL_REMOTE_VERIFIER_JAR_REQUEST", "verifier-request-signer", "VERIFY_REMOTE_JAR_ACCESS_CERTIFICATE")),
    "SPIFFE_WORKLOAD" to emptyList(),
    "SYNTHETIC_DEVICE_SIGNING" to emptyList(),
    "TOKEN_STATUS_LISTS" to listOf(
        Triple("STATUS_KA_TOKEN_STATUS_LIST_JWT", "ka-status-signer", "VERIFY_KA_STATUS_LIST_JWT"),
        Triple("STATUS_PID_TOKEN_STATUS_LIST_JWT", "pid-status-signer", "VERIFY_PID_STATUS_LIST_JWT"),
        Triple("STATUS_PROOF_OF_AGE_TOKEN_STATUS_LIST_JWT", "poa-status-signer", "VERIFY_PROOF_OF_AGE_STATUS_LIST_JWT"),
        Triple("STATUS_WIA_TOKEN_STATUS_LIST_JWT", "wia-status-signer", "VERIFY_WIA_STATUS_LIST_JWT"),
    ),
    "TRANSPORT_TLS" to listOf(Triple("CREDENTIAL_SYNTHETIC_TRANSPORT_TLS_EDGE_CERTIFICATE", "transport-tls-edge-signer", "VERIFY_SYNTHETIC_HTTPS_SERVER")),
    "WIA_KA" to listOf(
        Triple("CREDENTIAL_KA_JWT", "wp-ka-signer", "VERIFY_KA_JWT"),
        Triple("CREDENTIAL_WIA_JWT", "wp-wia-signer", "VERIFY_WIA_JWT"),
    ),
)

/** Same canonical trust-domain boundary used by the broker and trust publisher. */
fun requireProjectionTrustDomains(bootstrapRoots: ByteArray, projectionDomains: ByteArray, keyHistory: ByteArray) {
    TrustProjectionJws.validateDomains(StrictJson.parse(bootstrapRoots), StrictJson.parse(projectionDomains),
        StrictJson.parse(keyHistory))
}
