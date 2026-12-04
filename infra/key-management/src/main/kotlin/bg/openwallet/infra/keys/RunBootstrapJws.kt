package bg.openwallet.infra.keys

import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64
import java.util.HexFormat

internal data class BootstrapBinding(
    val horizon: RunHorizon,
    val signerVersionId: String,
    val signerSpki: ByteArray,
    val trustRootRowsSha256: String,
    val lockSha256: String,
    val sequenceZeroDigests: Map<String, String>,
)

/** Exact project-wire bootstrap JWS; no unsigned JSON or unpinned public key is authority. */
internal object RunBootstrapJws {
    private const val TYP = "application/vnd.bg-open-wallet.synthetic-run-trust-bootstrap.v1+jws"
    private val order = BigInteger(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val expectedPayloadFields = setOf(
        "schema_version", "profile_id", "execution_overlay", "run_id",
        "generated_at", "run_start", "expires_at", "bootstrap_signer_spki_sha256",
        "initial_trust_projection_signer_key_version_id", "trust_roots",
        "key_history", "initial_monotonic_chain_genesis_digests")
    private val expectedGenesisFields = setOf(
        "PROJECTION_RP_REGISTRY", "STATUS_PID_PAIR_SNAPSHOT", "TRUSTED_TIME_SIGNED_ANCHOR")
    private val rootFields = setOf(
        "trust_domain_id", "root_artifact_id", "root_logical_key_id", "root_key_version_id",
        "root_der_sha256", "root_spki_sha256", "purposes", "status", "valid_from", "valid_until")
    private val historyFields = setOf("logical_key_id", "key_version_id", "artifact_ids", "purpose",
        "algorithm", "public_jwk", "spki_sha256", "certificate_der_sha256", "valid_from",
        "valid_until", "signing_not_before", "signing_not_after", "state", "activation_sequence")
    private val canonicalTrustRootKeys = mapOf(
        "PID_MDOC" to "pid-mdoc-iaca",
        "PID_SD_JWT" to "pid-jwt-root-ca",
        "PROOF_OF_AGE_MDOC" to "poa-mdoc-iaca",
        "RP_ACCESS" to "rp-access-ca",
        "SPIFFE_WORKLOAD" to "spire-upstream-ca",
        "SYNTHETIC_DEVICE_SIGNING" to "device-signing-ca",
        "TOKEN_STATUS_LISTS" to "status-root-ca",
        "TRANSPORT_TLS" to "transport-tls-root-ca",
        "WIA_KA" to "wp-wua-root-ca",
    )
    internal val ed25519KeyHistoryIds = setOf(
        "witness-release-operator-c2sp",
        "witness-independent-review-c2sp",
        "witness-audit-c2sp",
    )
    internal val requiredE2eKeyHistoryIds = setOf(
        "wp-wua-root-ca", "wp-wia-signer", "wp-ka-signer",
        "pid-mdoc-iaca", "pid-jwt-root-ca", "pid-mdoc-document-signer", "pid-sd-jwt-signer",
        "pid-activation-receipt-signer", "pid-poa-grant-signer",
        "poa-mdoc-iaca", "poa-mdoc-document-signer",
        "status-root-ca", "wia-status-signer", "ka-status-signer", "pid-status-signer", "poa-status-signer",
        "rp-access-ca", "rp-projection-signer", "verifier-request-signer",
        "trust-projection-signer", "trusted-time-signer", "synthetic-run-bootstrap-signer",
        "transport-tls-root-ca", "transport-tls-edge-signer", "device-signing-ca",
        "supply-chain-tool-signer", "release-manifest-signer", "release-provenance-signer",
        "android-synthetic-apk-signer",
        "transparency-log-signer", "transparency-log-c2sp-note-signer",
        "witness-release-operator", "witness-release-operator-c2sp",
        "witness-independent-review", "witness-independent-review-c2sp",
        "witness-audit", "witness-audit-c2sp",
        "evidence-dsse-signer", "audit-dsse-signer",
        "workforce-realm-signer", "wallet-provider-realm-signer", "pid-provider-realm-signer",
        "spire-upstream-ca",
    )
    private val timestamp = Regex("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z")
    private val digest = Regex("[0-9a-f]{64}")
    private val urlEncoder = Base64.getUrlEncoder().withoutPadding()
    private val urlDecoder = Base64.getUrlDecoder()

    fun sign(payload: ByteArray, binding: BootstrapBinding, signer: (ByteArray) -> ByteArray): String {
        validatePayload(payload, binding)
        val header = CanonicalJson.bytes(JsonObject(linkedMapOf(
            "alg" to JsonString("ES256"),
            "kid" to JsonString(binding.signerVersionId),
            "typ" to JsonString(TYP))))
        val input = "${urlEncoder.encodeToString(header)}.${urlEncoder.encodeToString(payload)}"
        val raw = derToJose(signer(input.toByteArray(Charsets.US_ASCII)))
        return "$input.${urlEncoder.encodeToString(raw)}"
    }

    fun verify(compact: String, binding: BootstrapBinding): ByteArray {
        require(compact.length <= 1_000_000 && compact.all { it.code in 33..126 })
        val segments = compact.split('.')
        require(segments.size == 3 && segments.all(String::isNotEmpty))
        val headerBytes = decode(segments[0])
        val payload = decode(segments[1])
        val signature = decode(segments[2])
        val header = StrictJson.parse(headerBytes).objectValue()
        require(CanonicalJson.bytes(header).contentEquals(headerBytes))
        require(header.members.keys == setOf("alg", "kid", "typ"))
        require(header.members.getValue("alg").stringValue() == "ES256")
        require(header.members.getValue("kid").stringValue() == binding.signerVersionId)
        require(header.members.getValue("typ").stringValue() == TYP)
        validatePayload(payload, binding)
        require(signature.size == 64)
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        require(s.signum() > 0 && s <= order.shiftRight(1)) { "high-S bootstrap signature" }
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(binding.signerSpki)))
        verifier.update("${segments[0]}.${segments[1]}".toByteArray(Charsets.US_ASCII))
        require(verifier.verify(signature)) { "bootstrap signature mismatch" }
        return payload
    }

    fun initialTrustVersionId(compact: String, binding: BootstrapBinding): String =
        StrictJson.parse(verify(compact, binding)).objectValue()
            .members.getValue("initial_trust_projection_signer_key_version_id").stringValue()

    fun validatePayload(payload: ByteArray, binding: BootstrapBinding) {
        binding.horizon.validate()
        require(binding.signerVersionId.startsWith("synthetic-run-bootstrap-signer."))
        require(binding.trustRootRowsSha256.matches(digest) && binding.lockSha256.matches(digest))
        require(binding.sequenceZeroDigests.keys == expectedGenesisFields)
        require(binding.sequenceZeroDigests.values.all { it.matches(digest) })
        val body = StrictJson.parse(payload).objectValue()
        require(CanonicalJson.bytes(body).contentEquals(payload)) { "noncanonical bootstrap payload" }
        require(body.members.keys == expectedPayloadFields)
        require(body.members.getValue("schema_version").integerValue() == 1L)
        require(body.text("profile_id") == binding.horizon.profileId)
        require(body.text("execution_overlay") == binding.horizon.executionOverlay)
        require(body.text("run_id") == binding.horizon.runId)
        require(parseSecond(body.text("generated_at")) == binding.horizon.generatedAt)
        require(parseSecond(body.text("run_start")) == binding.horizon.runStart)
        require(parseSecond(body.text("expires_at")) == binding.horizon.expiresAt)
        require(body.text("bootstrap_signer_spki_sha256") == sha256(binding.signerSpki))
        val roots = body.members.getValue("trust_roots").arrayValue().values
        require(roots.size == 9)
        var previous = ""
        val rootRows = LinkedHashMap<String, JsonObject>(9)
        roots.forEach { item ->
            val row = item.objectValue()
            require(row.members.keys == rootFields && row.text("status") == "CURRENT")
            val name = row.text("trust_domain_id")
            require(name > previous && canonicalTrustRootKeys[name] == row.text("root_logical_key_id"))
            previous = name
            require(row.text("root_der_sha256").matches(digest))
            require(row.text("root_spki_sha256").matches(digest))
            require(row.text("root_key_version_id") ==
                "${row.text("root_logical_key_id")}.${urlEncoder.encodeToString(HexFormat.of().parseHex(row.text("root_spki_sha256")))}")
            val purposes = row.members.getValue("purposes").arrayValue().values.map(JsonValue::stringValue)
            require(purposes.isNotEmpty() && purposes.size == purposes.toSet().size)
            require(parseSecond(row.text("valid_from")) < parseSecond(row.text("valid_until")))
            rootRows[row.text("root_logical_key_id")] = row
        }
        require(rootRows.size == 9)
        require(sha256(CanonicalJson.bytes(JsonArray(roots.toMutableList()))) == binding.trustRootRowsSha256)
        val history = body.members.getValue("key_history").arrayValue().values
        require(history.isNotEmpty())
        var lastKey = ""
        val seen = LinkedHashMap<String, JsonObject>(history.size)
        val signerPoint = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(binding.signerSpki)) as ECPublicKey
        require(signerPoint.params.curve.field.fieldSize == 256)
        var bootstrapSignerSeen = false
        var projectionSignerSeen = false
        history.forEach { item ->
            val row = item.objectValue()
            require(row.members.keys == historyFields && row.text("state") == "CURRENT") {
                "bootstrap history must have only exact CURRENT rows and zero NEXT"
            }
            val logical = row.text("logical_key_id")
            require(logical > lastKey && seen.put(logical, row) == null)
            lastKey = logical
            require(row.members.getValue("activation_sequence").integerValue() == 1L)
            val version = row.text("key_version_id")
            val spkiDigest = row.text("spki_sha256")
            require(spkiDigest.matches(digest) &&
                version == "$logical.${urlEncoder.encodeToString(HexFormat.of().parseHex(spkiDigest))}")
            val jwk = row.members.getValue("public_jwk").objectValue()
            val jwkAlg = if (logical in ed25519KeyHistoryIds) "EdDSA" else "ES256"
            val jwkPublic = ReferenceProof.fromJwk(jwk, jwkAlg)
            require(sha256(jwkPublic.encoded) == spkiDigest)
            require(row.text("certificate_der_sha256") == "NONE" ||
                row.text("certificate_der_sha256").matches(digest))
            val artefacts = row.members.getValue("artifact_ids").arrayValue().values.map(JsonValue::stringValue)
            require(artefacts.isNotEmpty() && artefacts == artefacts.distinct().sorted())
            val validFrom = parseSecond(row.text("valid_from"))
            val validUntil = parseSecond(row.text("valid_until"))
            require(validFrom < validUntil && parseSecond(row.text("signing_not_before")) == validFrom &&
                parseSecond(row.text("signing_not_after")) == validUntil)
            if (logical == "synthetic-run-bootstrap-signer") {
                require(version == binding.signerVersionId && spkiDigest == sha256(binding.signerSpki))
                require(decode(jwk.text("x")).contentEquals(unsigned32(signerPoint.w.affineX)) &&
                    decode(jwk.text("y")).contentEquals(unsigned32(signerPoint.w.affineY)))
                bootstrapSignerSeen = true
            }
            if (logical == "trust-projection-signer") {
                require(version == body.text("initial_trust_projection_signer_key_version_id"))
                projectionSignerSeen = true
            }
        }
        val expectedCatalogue = if (binding.horizon.executionOverlay == KeySelection.SYNTHETIC_FULL_V1.executionOverlay) {
            requiredE2eKeyHistoryIds + KeyCatalogue.REQUIRED_FULL_KEY_ADDITIONS
        } else {
            requiredE2eKeyHistoryIds
        }
        require(bootstrapSignerSeen && projectionSignerSeen && seen.keys == expectedCatalogue) {
            "bootstrap key_history must cover the exact canonical asymmetric static key catalogue"
        }
        for ((rootLogicalKeyId, rootRow) in rootRows) {
            val keyRow = seen[rootLogicalKeyId] ?: error("missing root CA key_history row: $rootLogicalKeyId")
            require(
                keyRow.text("key_version_id") == rootRow.text("root_key_version_id") &&
                    keyRow.text("spki_sha256") == rootRow.text("root_spki_sha256") &&
                    keyRow.text("certificate_der_sha256") == rootRow.text("root_der_sha256") &&
                    keyRow.text("valid_from") == rootRow.text("valid_from") &&
                    keyRow.text("valid_until") == rootRow.text("valid_until"),
            ) { "trust root $rootLogicalKeyId does not match its key_history row" }
        }
        val genesis = body.members.getValue("initial_monotonic_chain_genesis_digests").objectValue()
        require(genesis.members.keys == expectedGenesisFields)
        require(genesis.members.mapValues { it.value.stringValue() } == binding.sequenceZeroDigests)
    }

    private fun parseSecond(text: String): Instant {
        require(text.matches(timestamp)) { "timestamp must be UTC seconds" }
        return Instant.parse(text)
    }
    private fun decode(text: String): ByteArray {
        require(text.matches(Regex("[A-Za-z0-9_-]+")))
        val decoded = urlDecoder.decode(text)
        require(urlEncoder.encodeToString(decoded) == text) { "noncanonical base64url" }
        return decoded
    }
    private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }

    /** SoftHSM returns DER ECDSA. JOSE uses fixed-width P1363 with low-S. */
    internal fun derToJose(der: ByteArray): ByteArray {
        require(der.size in 8..72 && der[0] == 0x30.toByte() && (der[1].toInt() and 0xff) == der.size - 2)
        var offset = 2
        fun integer(): BigInteger {
            require(offset + 2 <= der.size && der[offset++] == 0x02.toByte())
            val length = der[offset++].toInt() and 0xff
            require(length in 1..33 && offset + length <= der.size)
            val bytes = der.copyOfRange(offset, offset + length)
            offset += length
            val number = BigInteger(bytes)
            require(number.signum() > 0 && number < order)
            return number
        }
        val r = integer()
        val originalS = integer()
        require(offset == der.size)
        val s = minOf(originalS, order.subtract(originalS))
        return fixed32(r) + fixed32(s)
    }
    private fun fixed32(number: BigInteger): ByteArray {
        val bytes = number.toByteArray()
        require(bytes.size <= 33)
        return bytes.copyOfRange(maxOf(0, bytes.size - 32), bytes.size)
            .let { ByteArray(32 - it.size) + it }
    }
    private fun unsigned32(number: BigInteger): ByteArray = fixed32(number)
}
