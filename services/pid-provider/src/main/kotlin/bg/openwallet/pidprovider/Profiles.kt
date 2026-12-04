package bg.openwallet.pidprovider

import tools.jackson.databind.node.ArrayNode
import java.net.URI
import java.security.KeyPair
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant

data class FormatProfile(
    val configurationId: String,
    val scope: String,
    val format: String,
    val typeIdentifier: String,
)

/** Values are loaded from the canonical profile copied into the application at build time. */
object CanonicalPidProfile {
    private val source = CanonicalProfileText.load()
    private val pidWire = source.section("  wire_profile:", "  status:")
    private val pidStatus = source.section("  status:", "  technical_validity_days: 30")
    private val endpointContract = source.section("    endpoint_and_metadata_contract:", "    issuance_modes:")
    private val mdocAuth = source.section("mdoc_issuer_auth:")
    private val wiaWire = source.section("  wia_wire:", "  ka_wire:")
    private val kaWire = source.section("  ka_wire:", "  wia_ttl_minutes: 15")
    private val popProfile = source.section("    client_attestation_pop_per_http_request:", "    nonce_endpoint:")
    private val activationProof = source.section("    pid_activation_proof:", "    pid_activation_receipt:")
    private val activationReceipt = source.section("    pid_activation_receipt:", "    proof_of_age_derivation_grant:")
    private val orderedPair = source.section("    pid_ordered_pair:", "    proof_of_age_target_key_set:")
    private val metadataRows = source.section("      credential_configuration_metadata_rows:", "      authorization_and_token_http:")
    private val walletCertification = source.section("  wallet_solution_certification_information:", "  key_attestation_certification:")
    private val keyCertification = source.section("  key_attestation_certification:", "  wia_wire:")
    private val statusTemplates = source.section("    uri_templates:", "    credential_status_reference_contract:")
    private val tokenStatus = source.section("  token_status_list:", "    retain_lists_through:")
    private val statusSigners = source.section("    logical_signer_by_status_type:", "    signer_x5c:")
    private val sdJwtVc = source.section("  sd_jwt_vc:", "  iso_18013_5_proximity:")
    private val projectCompactJws = source.section("  compact_jws:", "  sha256:")
    private val poaDpopBootstrap = source.section("      dedicated_replenishment_dpop_bootstrap:", "    refresh_token_family_binding:")
    private val poaGrant = source.section("    proof_of_age_derivation_grant:", "    proof_of_age_replenishment_access_token:")
    private val poaAccessToken = source.section("    proof_of_age_replenishment_access_token:", "    proof_of_age_generation_retirement_authorization_receipt:")
    private val poaKeySet = source.section("    proof_of_age_target_key_set:", "    pid_source_profile_snapshot:")
    private val poaTransport = source.section("    cover_transport:", "    consumed_available_or_reserved_count_disclosure:")
    private val proofOfAge = source.section("proof_of_age:", "protocols:")
    private val poaPaddedSizes = source.section("      exact_encoded_body_bytes_by_message:", "      content_length:")
    private val poaRequestHeaders = source.section("      request_header_fields_in_order_by_message_class:",
        "      response_header_fields_in_order_by_message_class:")

    val profileId = source.scalar(source.lines, "profile_id")
    val poaProfileId = source.scalar(proofOfAge, "profile_id")
    val authorizationServerIssuer = source.scalar(endpointContract, "authorization_server_issuer")
    val credentialIssuer = source.scalar(endpointContract, "pid_credential_issuer_identifier")
    val clientId = source.scalar(endpointContract, "client_id")
    val androidRedirectUri = source.scalar(endpointContract, "android_redirect_uri")
    val iosRedirectUri = source.scalar(endpointContract, "ios_redirect_uri")
    val parEndpointTemplate = source.scalar(endpointContract, "par")
    val authorizationEndpointTemplate = source.scalar(endpointContract, "authorization")
    val tokenEndpointTemplate = source.scalar(endpointContract, "token")
    val nonceEndpointTemplate = source.scalar(endpointContract, "pid_nonce")
    val credentialEndpointTemplate = source.scalar(endpointContract, "pid_credential")
    val walletName = source.scalar(wiaWire, "wallet_name")
    val walletLink = source.scalar(wiaWire, "wallet_link")
    val walletCertificationUri = source.scalar(walletCertification, "uri")
    val keyCertificationUri = source.scalar(keyCertification, "uri")
    val wiaType = source.scalar(wiaWire, "type_header")
    val wiaPopType = source.scalar(popProfile, "type_header")
    val kaType = source.scalar(kaWire, "type_header")
    val credentialProofType = source.scalar(kaWire, "jwt_proof_type_header")
    val activationProofType = source.scalar(activationProof, "typ")
    val activationDomain = source.scalar(activationProof, "domain")
    val activationReceiptKeyId = source.scalar(activationReceipt, "key_id")
    val activationReceiptType = source.scalar(activationReceipt, "typ")
    val activationReceiptDomain = source.scalar(activationReceipt, "domain")
    val initialPredecessorDisposition = source.scalar(activationReceipt, "initial_predecessor_disposition")
    val initialStatusOutboxReference = source.scalar(activationReceipt, "initial_status_outbox_commit_reference")
    val orderedPairDomain = source.scalar(orderedPair, "domain")
    val orderedCredentialNames = source.list(orderedPair, "credential_order")
    val proofTypes = source.list(metadataRows, "proof_types_supported_exact_fields")
    val keyStorage = source.list(metadataRows, "key_storage").single()
    val userAuthentication = source.list(metadataRows, "user_authentication").single()
    val proofOfAgeScope = source.scalarExact("      additional_scope")
    val dpopType = source.scalar(source.section("      proof_header:", "      required_claims:"), "typ")
    val dpopAlgorithm = source.scalar(source.section("      proof_header:", "      required_claims:"), "alg")
    val poaDpopProofType = source.scalar(poaDpopBootstrap, "compact_proof_typ")
    val poaDpopAlgorithm = source.scalar(poaDpopBootstrap, "protected_header_alg")
    val poaDpopPayloadFields = source.list(poaDpopBootstrap, "payload_exact_fields").toSet()
    val activationKinds = source.list(source.section("  reissuance_cutover:", "proof_of_age:"), "activation_kind_values")
    val initialActivationKind = activationKinds.first()
    val ordinaryReissuanceKind = activationKinds[1]
    val lostUnitReplacementKind = activationKinds[2]
    val preferredStatusPeriod = source.scalar(metadataRows, "preferred_key_storage_status_period").toLong()
    val poaGrantKeyId = source.scalar(poaGrant, "key_id")
    val poaGrantType = source.scalar(poaGrant, "typ")
    val poaGrantDomain = source.scalar(poaGrant, "domain")
    val poaGrantClaims = source.list(poaGrant, "payload_fields").toSet()
    val poaAccessTokenKeyId = source.scalar(poaAccessToken, "key_id")
    val poaAccessTokenType = source.scalar(poaAccessToken, "typ")
    val poaAccessTokenClaims = source.list(poaAccessToken, "payload_fields").toSet()
    val poaTargetKeySetDomain = source.scalar(poaKeySet, "domain")
    val poaGrantEndpointTemplate = source.scalar(poaTransport, "path_template", 3)
    val poaGrantRequestBytes = source.scalar(poaPaddedSizes, "SVC_PID_DERIVATION_GRANT_REQUEST").toInt()
    val poaGrantResponseBytes = source.scalar(poaPaddedSizes, "SVC_PID_DERIVATION_GRANT_RESPONSE").toInt()
    val poaRefreshRequestBytes = source.scalar(poaPaddedSizes, "SVC_PID_TOKEN_REFRESH_REQUEST").toInt()
    val poaRefreshResponseBytes = source.scalar(poaPaddedSizes, "SVC_PID_TOKEN_REFRESH_RESPONSE").toInt()
    val poaRefreshRequestHeaderNames = source.messageHeaderNames(poaRequestHeaders, "SVC_PID_TOKEN_REFRESH")
    val poaRefreshRequestH2HeaderNames = source.messageH2HeaderNames(poaRequestHeaders, "SVC_PID_TOKEN_REFRESH")
    val poaGrantRequestHeaderNames = source.messageHeaderNames(poaRequestHeaders, "SVC_PID_DERIVATION_GRANT")
    val poaGrantRequestH2HeaderNames = source.messageH2HeaderNames(poaRequestHeaders, "SVC_PID_DERIVATION_GRANT")
    private val poaReleaseWindow = Regex(
        "^SAME_EXACT_ENCODED_BODY_SIZE_DATA_FRAME_PROFILE_AND_(\\d+)_TO_(\\d+)_MILLISECOND_RELEASE_WINDOW_AS_THE_MESSAGE_CLASS_SUCCESS_RESPONSE$",
    ).matchEntire(source.scalar(poaTransport, "error_padding_and_timing"))
        ?: error("canonical PoA release window is malformed")
    val poaReleaseMinimumMillis = poaReleaseWindow.groupValues[1].toLong()
    val poaReleaseMaximumMillis = poaReleaseWindow.groupValues[2].toLong().also {
        check(poaReleaseMinimumMillis <= it) { "canonical PoA release window is reversed" }
    }

    val mdoc = FormatProfile(
        source.scalar(pidWire, "credential_configuration_id", 0),
        source.scalar(pidWire, "scope", 0),
        source.scalar(mdocAuth, "wire_format"),
        source.scalar(pidWire, "doc_type"),
    )
    val sdJwt = FormatProfile(
        source.scalar(pidWire, "credential_configuration_id", 1),
        source.scalar(pidWire, "scope", 1),
        source.scalar(pidWire, "format"),
        source.scalar(pidWire, "vct"),
    )
    val mdocNamespace = source.scalar(pidWire, "namespace")
    val sdAlgorithm = source.scalar(pidWire, "sd_algorithm")
    val disclosureSaltBytes = source.scalar(pidWire, "disclosure_salt_entropy_bits").toInt() / 8
    val clearSdJwtClaims = source.list(pidWire, "clear_claims").toSet()
    val prohibitedSdJwtClaims = source.list(pidWire, "prohibited_clear_or_present_claims").toSet()
    val msoVersion = source.scalar(mdocAuth, "mso_version")
    val msoDigestAlgorithm = source.scalar(mdocAuth, "digest_algorithm")
    val deviceKeyCurve = source.scalar(mdocAuth, "device_key_curve")
    val issuerSignedItemRandomBytes = source.scalar(mdocAuth, "issuer_signed_item_random_bytes").toInt()
    val mdocStatusTemplate = source.scalar(pidStatus, "uri_template", 0)
    val sdJwtStatusTemplate = source.scalar(pidStatus, "uri_template", 1)
    val wiaStatusTemplate = source.scalar(statusTemplates, "wia_client_status")
    val kaStatusTemplate = source.scalar(statusTemplates, "ka_key_storage_status")
    internal val statusIssuer = source.scalar(tokenStatus, "issuer")
    internal val statusEntriesPerList = source.scalar(tokenStatus, "entries_per_list").toInt()
    internal val statusTtlSeconds = source.scalar(tokenStatus, "ttl_seconds").toLong()
    internal val statusTokenExpirySeconds = source.scalar(tokenStatus, "token_expiry_seconds").toLong()
    internal val wiaStatusSigner = source.scalar(statusSigners, "WIA_CLIENT_STATUS")
    internal val kaStatusSigner = source.scalar(statusSigners, "KA_KEY_STORAGE_STATUS")
    val sdJwtIssuerX5cRule = source.scalar(sdJwtVc, "issuer_x5c")
    val sdJwtProducerKidRule = source.scalar(sdJwtVc, "producer_issuer_kid")
    val keyVersionIdFormula = source.scalar(projectCompactJws, "key_version_id_formula")
    val statusAllocatableCardinality = source.scalar(source.lines, "allocatable_cardinality_per_list").toInt()
    val mdocSignerLogicalKeyId = source.keyIdForPurpose("PID_MDOC_ISSUER_AUTH")
    val sdJwtSignerLogicalKeyId = source.keyIdForPurpose("PID_SD_JWT_VC_SIGNING")

    val claimMapping = run {
        val rows = linkedMapOf<String, Pair<String, String>>()
        source.section("    canonical_claim_mapping:", "    synthetic_values:").chunked(3).forEach { row ->
            val canonical = row.firstOrNull { it.trim().startsWith("- canonical:") }?.substringAfter(':')?.trim()
            if (canonical != null) rows[canonical] = source.scalar(row, "mdoc") to source.scalar(row, "sd_jwt_vc")
        }
        check(rows.isNotEmpty()) { "canonical claim mapping is empty" }
        rows
    }

    fun endpoint(template: String, runId: String): String = template.replace("{run_id}", runId)
    fun statusUri(template: String, runId: String, listId: String): String =
        endpoint(template, runId).replace("{list_id}", listId)
}

val PidConfiguration.wireId: String
    get() = when (this) {
        PidConfiguration.MDOC -> CanonicalPidProfile.mdoc.configurationId
        PidConfiguration.SD_JWT -> CanonicalPidProfile.sdJwt.configurationId
    }

private class CanonicalProfileText private constructor(val lines: List<String>) {
    fun section(start: String, end: String? = null): List<String> {
        val from = lines.indexOfFirst { it.trimEnd() == start }
        check(from >= 0) { "canonical profile section is absent: $start" }
        val to = end?.let { marker -> lines.indexOfFirst { it.trimEnd() == marker }.takeIf { it > from } } ?: lines.size
        return lines.subList(from + 1, to)
    }

    fun scalar(rows: List<String>, key: String, occurrence: Int = 0): String {
        val candidates = rows.map(String::trim).filter { it.startsWith("$key:") }
        check(candidates.size > occurrence) { "canonical profile scalar is absent: $key[$occurrence]" }
        return candidates[occurrence].substringAfter(':').trim().removeSurrounding("\"")
    }

    fun scalarExact(indentedKey: String): String {
        val row = lines.singleOrNull { it.startsWith("$indentedKey:") }
            ?: error("canonical profile exact scalar is absent or ambiguous: $indentedKey")
        return row.substringAfter(':').trim().removeSurrounding("\"")
    }

    fun list(rows: List<String>, key: String): List<String> {
        val start = rows.indexOfFirst { it.trim() == "$key:" }
        check(start >= 0) { "canonical profile list is absent: $key" }
        val indent = rows[start].indexOfFirst { !it.isWhitespace() }
        return rows.drop(start + 1).takeWhile {
            it.isBlank() || it.indexOfFirst { character -> !character.isWhitespace() } > indent
        }.map(String::trim).filter { it.startsWith("- ") }.map { it.removePrefix("- ").trim() }
    }

    fun keyIdForPurpose(purpose: String): String {
        val purposeIndex = lines.indexOfFirst { it.trim() == "purpose: $purpose" }
        check(purposeIndex >= 0) { "canonical key purpose is absent: $purpose" }
        return lines.subList(0, purposeIndex).asReversed().firstOrNull { it.trim().startsWith("- key_id:") }
            ?.substringAfter(':')?.trim() ?: error("canonical key ID is absent for purpose: $purpose")
    }

    fun messageHeaderNames(rows: List<String>, messageClass: String): List<String> =
        messageH2HeaderNames(rows, messageClass)
            .mapNotNull { name -> when (name) {
                ":authority" -> "host"
                ":method", ":scheme", ":path" -> null
                else -> name
            } }.also {
                check(it.isNotEmpty() && it.distinct().size == it.size) {
                    "canonical message header list is empty or has duplicates: $messageClass"
                }
            }

    fun messageH2HeaderNames(rows: List<String>, messageClass: String): List<String> {
        val start = rows.indexOfFirst { it.trim() == "$messageClass:" }
        check(start >= 0) { "canonical message header class is absent: $messageClass" }
        val indent = rows[start].indexOfFirst { !it.isWhitespace() }
        return rows.drop(start + 1).takeWhile {
            it.isBlank() || it.indexOfFirst { character -> !character.isWhitespace() } > indent
        }.map(String::trim).filter { it.startsWith("- ") }
            .map { it.removePrefix("- ").trim().removeSurrounding("'").substringBefore('=').lowercase() }
            .also {
                check(it.isNotEmpty() && it.distinct().size == it.size) {
                    "canonical message header list is empty or has duplicates: $messageClass"
                }
            }
    }

    companion object {
        fun load(): CanonicalProfileText {
            val stream = Thread.currentThread().contextClassLoader
                .getResourceAsStream("canonical/onboarding-synthetic-v1.yaml")
                ?: error("canonical onboarding profile resource is unavailable")
            return CanonicalProfileText(stream.bufferedReader(Charsets.UTF_8).use { it.readLines() })
        }
    }
}

class SdJwtSignerMaterial(
    val logicalKeyId: String,
    val keyVersionId: String,
    val keyPair: KeyPair,
    certificateChainDer: List<ByteArray>,
) {
    private val chainBytes = certificateChainDer.map(ByteArray::copyOf)
    private val chain = parseChain(chainBytes)

    init {
        if (chain.isEmpty() || chain.last().subjectX500Principal == chain.last().issuerX500Principal ||
            keyVersionId != deriveKeyVersionId(logicalKeyId, keyPair.public)) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        requireBoundSigningKey(keyPair, chain.first().publicKey, FailureReason.SIGNER_UNAVAILABLE)
        chain.zipWithNext().forEach { (child, issuer) ->
            if (child.issuerX500Principal != issuer.subjectX500Principal) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
            child.verify(issuer.publicKey)
        }
    }

    fun certificateChainDer(): List<ByteArray> = chainBytes.map(ByteArray::copyOf)

    /** The signer leaf's `notAfter`: no credential it signs may outlive it. */
    internal fun leafNotAfter(): Instant = chain.first().notAfter.toInstant()

    private fun parseChain(encoded: List<ByteArray>): List<X509Certificate> {
        val factory = CertificateFactory.getInstance("X.509")
        return encoded.map { value ->
            try { factory.generateCertificate(value.copyOf().inputStream()) as X509Certificate }
            catch (_: java.security.cert.CertificateException) { throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE) }
        }
    }
}

class SdJwtIssuer(
    private val material: SdJwtSignerMaterial,
    private val random: SecureRandom = SecureRandom(),
    private val publicOrigin: String = CanonicalPidProfile.credentialIssuer,
) {
    internal fun withPublicOrigin(origin: String): SdJwtIssuer = SdJwtIssuer(material, random, origin)

    companion object {
        const val SD_JWT_EXPIRY_GRANULARITY_SECONDS = 86_400L
    }

    fun issue(record: CanonicalPidRecord, targetKey: PublicJwk, status: StatusReference, now: Instant): CredentialBytes {
        val disclosures = JSON.createArrayNode()
        val digests = mutableListOf<String>()
        record.claims.entries.sortedBy { it.key }.forEach { (canonical, value) ->
            val descriptor = CanonicalPidProfile.claimMapping.getValue(canonical).second
            val wire = descriptor.substringBefore(':')
            val salt = B64.encodeToString(ByteArray(CanonicalPidProfile.disclosureSaltBytes).also(random::nextBytes))
            val disclosure = JSON.createArrayNode().add(salt).add(wire)
            addValue(disclosure, descriptor.substringAfter(':'), value)
            val encoded = B64.encodeToString(Jcs.encode(disclosure))
            disclosures.add(encoded)
            digests.add(canonicalDigestB64(CanonicalPidProfile.sdAlgorithm, encoded))
        }
        check(CanonicalPidProfile.clearSdJwtClaims.intersect(CanonicalPidProfile.prohibitedSdJwtClaims).isEmpty())
        val payload = JSON.createObjectNode()
        CanonicalPidProfile.clearSdJwtClaims.sorted().forEach { claim -> when (claim) {
            "iss" -> payload.put(claim, publicOrigin)
            "iat", "nbf" -> payload.put(claim, now.epochSecond)
            "exp" -> payload.put(claim, coarseExpiry(minOf(record.credentialValidUntil, material.leafNotAfter()), now))
            "vct" -> payload.put(claim, CanonicalPidProfile.sdJwt.typeIdentifier)
            "cnf.jwk" -> payload.set("cnf", JSON.createObjectNode().set("jwk", targetKey.canonicalNode()))
            "status" -> payload.set(claim, JSON.createObjectNode().set("status_list",
                JSON.createObjectNode().put("idx", status.idx).put("uri", status.uri)))
            else -> throw ProtocolFailure(FailureReason.WRONG_BODY)
        } }
        val orderedDigests = JSON.createArrayNode().also { array -> digests.sorted().forEach(array::add) }
        payload.put("_sd_alg", CanonicalPidProfile.sdAlgorithm).set("_sd", orderedDigests)
        if (CanonicalPidProfile.prohibitedSdJwtClaims.any(payload::has)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val x5c = when (CanonicalPidProfile.sdJwtIssuerX5cRule) {
            "REQUIRED_LEAF_TO_ROOT_WITH_TRUST_ROOT_OMITTED" -> JSON.createArrayNode().also { chain ->
                material.certificateChainDer().forEach { chain.add(java.util.Base64.getEncoder().encodeToString(it)) }
            }
            else -> error("unsupported canonical SD-JWT x5c rule: ${CanonicalPidProfile.sdJwtIssuerX5cRule}")
        }
        val kid = when (CanonicalPidProfile.sdJwtProducerKidRule) {
            "CURRENT_IMMUTABLE_KEY_VERSION_ID_FOR_PID_SD_JWT_SIGNER_AT_ISSUANCE" -> material.keyVersionId
            else -> error("unsupported canonical SD-JWT producer kid rule: ${CanonicalPidProfile.sdJwtProducerKidRule}")
        }
        val header = JSON.createObjectNode().put("alg", "ES256").put("kid", kid)
            .put("typ", CanonicalPidProfile.sdJwt.format).set("x5c", x5c)
        val compact = Jose.sign(header, payload, material.keyPair, material.logicalKeyId) + "~" + disclosures.joinToString("~") { it.asString() } + "~"
        return CredentialBytes(compact.toByteArray(Charsets.US_ASCII))
    }

    /**
     * `exp` rounded down to a UTC day boundary, never past the record's credential validity nor the signer
     * certificate's `notAfter`, unless that would precede `iat`.
     */
    private fun coarseExpiry(validUntil: Instant, issuedAt: Instant): Long {
        val exact = validUntil.epochSecond
        val coarse = exact - Math.floorMod(exact, SD_JWT_EXPIRY_GRANULARITY_SECONDS)
        return if (coarse > issuedAt.epochSecond) coarse else exact
    }

    private fun addValue(target: ArrayNode, type: String, value: Any) {
        when (type) {
            "string", "full-date-string", "iso-3166-alpha-2-string" -> target.add(value as String)
            "json-object-country-region-locality-string-at-least-one" -> target.addPOJO(value as Map<*, *>)
            "array-of-iso-3166-alpha-2-string" -> target.addPOJO(value as List<*>)
            "data-url-image-jpeg-base64-string" ->
                target.add("data:image/jpeg;base64,${java.util.Base64.getEncoder().encodeToString((value as ByteArray).copyOf())}")
            else -> throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
    }
}

internal fun hasValidUriAuthority(uri: URI): Boolean {
    val host = uri.host
    if (host.isNullOrBlank() || uri.rawUserInfo != null) return false
    if (uri.port != -1 && uri.port !in 1..65535) return false
    val expectedAuthority = if (uri.port == -1) host else "$host:${uri.port}"
    return uri.rawAuthority == expectedAuthority
}

internal fun configuredPidPublicOrigin(environment: Map<String, String>): String {
    val production = environment["BGOW_ENVIRONMENT"]?.trim()?.lowercase() in setOf("prod", "production")
    val origin = environment["BGOW_PID_PUBLIC_ORIGIN"]?.trim()
    require(origin != null || !production) { "BGOW_PID_PUBLIC_ORIGIN is required in production" }
    return normalizePublicOrigin(origin ?: CanonicalPidProfile.credentialIssuer, production)
}

private fun normalizePublicOrigin(origin: String, production: Boolean): String {
    val uri = try {
        URI(origin)
    } catch (failure: java.net.URISyntaxException) {
        throw IllegalArgumentException("BGOW_PID_PUBLIC_ORIGIN must be an HTTPS origin", failure)
    }
    require(uri.scheme == "https" && hasValidUriAuthority(uri) &&
        uri.rawPath in setOf("", "/") && uri.rawQuery == null && uri.rawFragment == null) {
        "BGOW_PID_PUBLIC_ORIGIN must be an HTTPS origin"
    }
    val host = uri.host.lowercase()
    if (production) {
        val reserved = setOf("test", "example", "invalid", "localhost")
        val exampleDomains = setOf("example.com", "example.net", "example.org")
        val dnsName = host.trimEnd('.')
        require('.' in dnsName && dnsName.substringAfterLast('.') !in reserved &&
            exampleDomains.none { dnsName == it || dnsName.endsWith(".$it") } &&
            runCatching { java.net.InetAddress.ofLiteral(dnsName) }.isFailure) {
            "BGOW_PID_PUBLIC_ORIGIN must use a public hostname in production"
        }
    }
    return URI("https", null, host, if (uri.port == 443) -1 else uri.port, null, null, null).toASCIIString()
}
