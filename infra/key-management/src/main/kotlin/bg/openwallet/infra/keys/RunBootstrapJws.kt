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

internal data class CanonicalTrustRootTemplate(
    val trustDomainId: String,
    val rootArtifactId: String,
    val rootLogicalKeyId: String,
    val purposes: List<String>,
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
    internal val canonicalTrustRoots: Map<String, CanonicalTrustRootTemplate> = linkedMapOf(
        "PID_MDOC" to CanonicalTrustRootTemplate(
            "PID_MDOC", "ROOT_PID_MDOC_IACA_CERTIFICATE", "pid-mdoc-iaca",
            listOf("VERIFY_PID_MDOC_ISSUER_AUTH"),
        ),
        "PID_SD_JWT" to CanonicalTrustRootTemplate(
            "PID_SD_JWT", "ROOT_PID_SD_JWT_CA_CERTIFICATE", "pid-jwt-root-ca",
            listOf("VERIFY_PID_SD_JWT_VC"),
        ),
        "PROOF_OF_AGE_MDOC" to CanonicalTrustRootTemplate(
            "PROOF_OF_AGE_MDOC", "ROOT_PROOF_OF_AGE_MDOC_IACA_CERTIFICATE", "poa-mdoc-iaca",
            listOf("VERIFY_PROOF_OF_AGE_MDOC_ISSUER_AUTH"),
        ),
        "RP_ACCESS" to CanonicalTrustRootTemplate(
            "RP_ACCESS", "ROOT_RP_ACCESS_CA_CERTIFICATE", "rp-access-ca",
            listOf("VERIFY_PROXIMITY_READERAUTH_ACCESS_CERTIFICATE", "VERIFY_REMOTE_JAR_ACCESS_CERTIFICATE"),
        ),
        "SPIFFE_WORKLOAD" to CanonicalTrustRootTemplate(
            "SPIFFE_WORKLOAD", "ROOT_SPIFFE_WORKLOAD_CA_CERTIFICATE", "spire-upstream-ca",
            listOf("VERIFY_SPIFFE_X509_SVID"),
        ),
        "SYNTHETIC_DEVICE_SIGNING" to CanonicalTrustRootTemplate(
            "SYNTHETIC_DEVICE_SIGNING", "ROOT_SYNTHETIC_DEVICE_SIGNING_CA_CERTIFICATE", "device-signing-ca",
            listOf("VERIFY_SYNTHETIC_DEVICE_SIGNING_CERTIFICATE"),
        ),
        "TOKEN_STATUS_LISTS" to CanonicalTrustRootTemplate(
            "TOKEN_STATUS_LISTS", "ROOT_TOKEN_STATUS_LIST_CA_CERTIFICATE", "status-root-ca",
            listOf(
                "VERIFY_KA_STATUS_LIST_JWT",
                "VERIFY_PID_STATUS_LIST_JWT",
                "VERIFY_PROOF_OF_AGE_STATUS_LIST_JWT",
                "VERIFY_WIA_STATUS_LIST_JWT",
            ),
        ),
        "TRANSPORT_TLS" to CanonicalTrustRootTemplate(
            "TRANSPORT_TLS", "ROOT_SYNTHETIC_TRANSPORT_TLS_CA_CERTIFICATE", "transport-tls-root-ca",
            listOf("VERIFY_SYNTHETIC_HTTPS_SERVER"),
        ),
        "WIA_KA" to CanonicalTrustRootTemplate(
            "WIA_KA", "ROOT_WIA_KA_SYNTHETIC_TRUST_CERTIFICATE", "wp-wua-root-ca",
            listOf("VERIFY_KA_JWT", "VERIFY_WIA_JWT"),
        ),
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
    internal val canonicalKeyArtifactIds: Map<String, List<String>> = mapOf(
        "android-synthetic-apk-signer" to listOf("RELEASE_ANDROID_SYNTHETIC_APK"),
        "audit-dsse-signer" to listOf("EVIDENCE_OPERATIONAL_AUDIT_DSSE"),
        "device-signing-ca" to listOf("ROOT_SYNTHETIC_DEVICE_SIGNING_CA_CERTIFICATE", "STATUS_SYNTHETIC_DEVICE_SIGNING_CRL"),
        "evidence-dsse-signer" to listOf("EVIDENCE_IMPLEMENTATION_INDEX_DSSE", "EVIDENCE_SYNTHETIC_RESULT_DSSE"),
        "ka-status-signer" to listOf("STATUS_KA_TOKEN_STATUS_LIST_JWT"),
        "pid-activation-receipt-signer" to listOf("CONTROL_PID_PAIR_ACTIVATION_RECEIPT"),
        "pid-jwt-root-ca" to listOf("ROOT_PID_SD_JWT_CA_CERTIFICATE"),
        "pid-mdoc-document-signer" to listOf("CREDENTIAL_PID_MDOC_ISSUER_AUTH"),
        "pid-mdoc-iaca" to listOf("ROOT_PID_MDOC_IACA_CERTIFICATE"),
        "pid-poa-grant-signer" to listOf("CONTROL_PROOF_OF_AGE_DERIVATION_GRANT"),
        "pid-provider-realm-signer" to listOf("CONTROL_PROOF_OF_AGE_REPLENISHMENT_ACCESS_TOKEN", "IDENTITY_PID_PROVIDER_OIDC_TOKEN"),
        "pid-sd-jwt-signer" to listOf("CREDENTIAL_PID_SD_JWT_VC"),
        "pid-status-signer" to listOf("STATUS_PID_PAIR_SNAPSHOT", "STATUS_PID_TOKEN_STATUS_LIST_JWT"),
        "poa-mdoc-document-signer" to listOf("CREDENTIAL_PROOF_OF_AGE_MDOC_ISSUER_AUTH"),
        "poa-mdoc-iaca" to listOf("ROOT_PROOF_OF_AGE_MDOC_IACA_CERTIFICATE"),
        "poa-status-signer" to listOf("CONTROL_PROOF_OF_AGE_GENERATION_RETIREMENT_AUTHORIZATION_RECEIPT", "STATUS_PROOF_OF_AGE_TOKEN_STATUS_LIST_JWT"),
        "release-manifest-signer" to listOf("RELEASE_SIGNED_MANIFEST"),
        "release-provenance-signer" to listOf("RELEASE_EVIDENCE_INDEX_BINDING_DSSE", "RELEASE_SBOM_AND_PROVENANCE_DSSE"),
        "rp-access-ca" to listOf("ROOT_RP_ACCESS_CA_CERTIFICATE", "STATUS_RP_ACCESS_CRL"),
        "rp-projection-signer" to listOf("PROJECTION_RP_REGISTRY"),
        "spire-upstream-ca" to listOf("ROOT_SPIFFE_WORKLOAD_CA_CERTIFICATE"),
        "status-root-ca" to listOf("ROOT_TOKEN_STATUS_LIST_CA_CERTIFICATE"),
        "supply-chain-tool-signer" to listOf("RELEASE_SUPPLY_CHAIN_TOOL_IMAGE"),
        "synthetic-run-bootstrap-signer" to listOf("TRUST_SYNTHETIC_RUN_BOOTSTRAP"),
        "transparency-log-c2sp-note-signer" to listOf("RELEASE_EXTERNAL_C2SP_CHECKPOINT_NOTE"),
        "transparency-log-signer" to listOf("RELEASE_TRANSPARENCY_CHECKPOINT"),
        "transport-tls-edge-signer" to listOf("CREDENTIAL_SYNTHETIC_TRANSPORT_TLS_EDGE_CERTIFICATE"),
        "transport-tls-root-ca" to listOf("ROOT_SYNTHETIC_TRANSPORT_TLS_CA_CERTIFICATE"),
        "trust-projection-signer" to listOf("PROJECTION_TRUST"),
        "trusted-time-signer" to listOf("CONTROL_TRUSTED_TIME_REFRESH_PROOF", "TRUSTED_TIME_SIGNED_ANCHOR"),
        "verifier-request-signer" to listOf("CONTROL_REMOTE_VERIFIER_JAR_REQUEST"),
        "wallet-provider-realm-signer" to listOf("IDENTITY_WALLET_PROVIDER_OIDC_TOKEN"),
        "wia-status-signer" to listOf("STATUS_WIA_TOKEN_STATUS_LIST_JWT"),
        "witness-audit" to listOf("RELEASE_WITNESS_AUDIT_COSIGNATURE"),
        "witness-audit-c2sp" to listOf("RELEASE_EXTERNAL_WITNESS_AUDIT_C2SP_COSIGNATURE"),
        "witness-independent-review" to listOf("RELEASE_WITNESS_INDEPENDENT_REVIEW_COSIGNATURE"),
        "witness-independent-review-c2sp" to listOf("RELEASE_EXTERNAL_WITNESS_INDEPENDENT_REVIEW_C2SP_COSIGNATURE"),
        "witness-release-operator" to listOf("RELEASE_WITNESS_OPERATOR_COSIGNATURE"),
        "witness-release-operator-c2sp" to listOf("RELEASE_EXTERNAL_WITNESS_OPERATOR_C2SP_COSIGNATURE"),
        "workforce-realm-signer" to listOf("IDENTITY_WORKFORCE_OIDC_TOKEN"),
        "wp-ka-signer" to listOf("CREDENTIAL_KA_JWT"),
        "wp-wia-signer" to listOf("CREDENTIAL_WIA_JWT"),
        "wp-wua-root-ca" to listOf("ROOT_WIA_KA_SYNTHETIC_TRUST_CERTIFICATE"),
        // SYNTHETIC_FULL_V1 additions from catalogue-full-v1.json
        "browser-intermediary-request-signer" to listOf("CONTROL_REMOTE_BROWSER_INTERMEDIARY_JAR_REQUEST"),
        "membership-credential-signer" to listOf("CREDENTIAL_DEMO_MEMBERSHIP_SD_JWT_VC"),
        "membership-rp-a-request-signer" to listOf("CONTROL_REMOTE_MEMBERSHIP_RP_A_JAR_REQUEST"),
        "membership-rp-b-request-signer" to listOf("CONTROL_REMOTE_MEMBERSHIP_RP_B_JAR_REQUEST"),
        "membership-status-signer" to listOf("STATUS_DEMO_MEMBERSHIP_TOKEN_STATUS_LIST_JWT"),
        "payment-rp-request-signer" to listOf("CONTROL_REMOTE_PAYMENT_RP_JAR_REQUEST"),
        "provider-status-signer" to listOf("STATUS_PROVIDER_LIFECYCLE_TOKEN_STATUS_LIST_JWT"),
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
            val template = canonicalTrustRoots[name] ?: error("unknown trust domain: $name")
            require(name > previous &&
                row.text("root_artifact_id") == template.rootArtifactId &&
                row.text("root_logical_key_id") == template.rootLogicalKeyId)
            previous = name
            require(row.text("root_der_sha256").matches(digest))
            require(row.text("root_spki_sha256").matches(digest))
            require(row.text("root_key_version_id") ==
                "${row.text("root_logical_key_id")}.${urlEncoder.encodeToString(HexFormat.of().parseHex(row.text("root_spki_sha256")))}")
            val purposes = row.members.getValue("purposes").arrayValue().values.map(JsonValue::stringValue)
            require(purposes == template.purposes)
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
            require(artefacts.isNotEmpty() && artefacts == artefacts.distinct().sorted() &&
                artefacts == canonicalKeyArtifactIds[logical])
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
