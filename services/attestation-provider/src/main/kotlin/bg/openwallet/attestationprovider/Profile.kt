package bg.openwallet.attestationprovider

/** Values that affect a protocol decision are parsed from the release-bundled canonical profile. */
object CanonicalAttestationProfile {
    private val source = CanonicalProfileText.load()
    private val poa = source.section("proof_of_age:", "protocols:")
    private val grant = source.section("    proof_of_age_derivation_grant:", "    proof_of_age_replenishment_access_token:")
    private val accessToken = source.section("    proof_of_age_replenishment_access_token:", "    proof_of_age_generation_retirement_authorization_receipt:")
    private val replenishment = source.section("  replenishment_authorization:", "  format: ISO_18013_5_MDOC")
    private val endpoints = source.section("    endpoint_and_metadata_contract:", "    issuance_modes:")
    private val metadata = source.section("      proof_of_age_credential_issuer_metadata:", "      credential_configuration_metadata_rows:")
    private val rows = source.section("      credential_configuration_metadata_rows:", "      authorization_and_token_http:")
    private val credentialRequest = source.section("      credential_request:", "    flow:")
    private val ka = source.section("  ka_wire:", "  wia_ttl_minutes: 15")
    private val kaCertification = source.section("  key_attestation_certification:", "  wia_wire:")
    private val wia = source.section("  wia_wire:", "  ka_wire:")
    private val mdoc = source.section("mdoc_issuer_auth:", "project_wire_formats:")
    private val keySet = source.section("    proof_of_age_target_key_set:", "    pid_source_profile_snapshot:")
    private val transport = source.section("    cover_transport:", "    consumed_available_or_reserved_count_disclosure:")
    private val sizes = source.section("      exact_encoded_body_bytes_by_message:", "      content_length:")
    private val requestHeaders = source.section("      request_header_fields_in_order_by_message_class:",
        "      response_header_fields_in_order_by_message_class:")
    private val compactJws = source.section("  compact_jws:", "  sha256:")
    private val statusUris = source.section("    uri_templates:", "    credential_status_reference_contract:")
    private val tokenStatus = source.section("  token_status_list:", "    retain_lists_through:")
    private val statusSigners = source.section("    logical_signer_by_status_type:", "    signer_x5c:")
    private val trustProjection = source.section("    trust_projection:", "    synthetic_run_trust_bootstrap:")
    private val trustProjectionPayload = source.section("  trust_projection_payload:", "  key_history:")
    private val keyHistory = source.section("  key_history:", "  projection_envelope:")

    val rootProfileId = source.scalar(source.lines, "profile_id")
    val profileId = source.scalar(poa, "profile_id")
    val issuer = source.scalar(endpoints, "proof_of_age_credential_issuer_identifier")
    val pidIssuer = source.scalar(endpoints, "authorization_server_issuer")
    val nonceEndpointTemplate = source.scalar(endpoints, "proof_of_age_nonce")
    val credentialEndpointTemplate = source.scalar(endpoints, "proof_of_age_credential")
    val configurationId = source.scalar(credentialRequest, "proof_of_age_request_credential_configuration_id")
    val scope = source.scalar(rows, "scope", 2)
    val docType = source.scalar(poa, "doc_type")
    val namespace = source.scalar(poa, "namespace")
    val batchSize = source.scalar(poa, "batch_size").toInt()
    val validityDays = source.scalar(poa, "technical_validity_days").toLong()
    val grantKeyId = source.scalar(grant, "key_id")
    val grantType = source.scalar(grant, "typ")
    val grantDomain = source.scalar(grant, "domain")
    val grantClaims = source.list(grant, "payload_fields").toSet()
    val grantTtlSeconds = source.scalar(source.section("  derivation_grant:", "  replenishment_authorization:"), "ttl_minutes").toLong() * 60
    val accessTokenKeyId = source.scalar(accessToken, "key_id")
    val accessTokenType = source.scalar(accessToken, "typ")
    val accessTokenClaims = source.list(accessToken, "payload_fields").toSet()
    val accessTokenTtlSeconds = source.scalar(source.section("      token_request:", "      proof_of_age_refresh_token_request:"), "access_token_expiry_seconds").toLong()
    val accessTokenScope = source.scalar(source.section("      proof_of_age_refresh_token_request:", "      standard_nonce_http:"), "scope")
    val accessTokenAudience = source.list(replenishment, "access_token_audience")
    val proofType = source.scalar(ka, "jwt_proof_type_header")
    val kaType = source.scalar(ka, "type_header")
    val wiaType = source.scalar(wia, "type_header")
    val proofHeaderFields = source.list(credentialRequest, "jwt_protected_header_exact_fields").toSet()
    val proofPayloadFields = source.list(credentialRequest, "jwt_payload_exact_fields").toSet()
    val credentialRequestFields = source.list(credentialRequest, "exact_fields").toSet()
    val proofObjectFields = source.list(credentialRequest, "proofs_exact_fields").toSet()
    val targetKeySetDomain = source.scalar(keySet, "domain")
    val nonceRequestBytes = source.scalar(sizes, "SVC_ATTEST_C_NONCE_REQUEST").toInt()
    val nonceResponseBytes = source.scalar(sizes, "SVC_ATTEST_C_NONCE_RESPONSE").toInt()
    val credentialRequestBytes = source.scalar(sizes, "SVC_ATTEST_BATCH_CREDENTIAL_REQUEST").toInt()
    val credentialResponseBytes = source.scalar(sizes, "SVC_ATTEST_BATCH_CREDENTIAL_RESPONSE").toInt()
    val nonceRequestHeaders = source.messageHeaderNames(requestHeaders, "SVC_ATTEST_C_NONCE")
    val credentialRequestHeaders = source.messageHeaderNames(requestHeaders, "SVC_ATTEST_BATCH_CREDENTIAL")
    val runIdPathSegment = source.scalar(transport, "run_id_path_segment")
    val releaseWindow = Regex(".*_(\\d+)_TO_(\\d+)_MILLISECOND_RELEASE_WINDOW_.*")
        .matchEntire(source.scalar(transport, "error_padding_and_timing"))
        ?: error("canonical PoA release window is malformed")
    val releaseMinimumMillis = releaseWindow.groupValues[1].toLong()
    val releaseMaximumMillis = releaseWindow.groupValues[2].toLong().also {
        check(releaseMinimumMillis <= it) { "canonical release window is reversed" }
    }
    val msoVersion = source.scalar(mdoc, "mso_version")
    val digestAlgorithm = source.scalar(mdoc, "digest_algorithm")
    val randomBytes = source.scalar(mdoc, "issuer_signed_item_random_bytes").toInt()
    val poaStatusUriTemplate = source.scalar(statusUris, "proof_of_age_mdoc")
    val wiaStatusUriTemplate = source.scalar(statusUris, "wia_client_status")
    val kaStatusUriTemplate = source.scalar(statusUris, "ka_key_storage_status")
    val statusIssuer = source.scalar(tokenStatus, "issuer")
    val statusEntriesPerList = source.scalar(tokenStatus, "entries_per_list").toInt()
    val statusTtlSeconds = source.scalar(tokenStatus, "ttl_seconds").toLong()
    val statusTokenExpirySeconds = source.scalar(tokenStatus, "token_expiry_seconds").toLong()
    val wiaStatusSigner = source.scalar(statusSigners, "WIA_CLIENT_STATUS")
    val kaStatusSigner = source.scalar(statusSigners, "KA_KEY_STORAGE_STATUS")
    val kaCertificationUri = source.scalar(kaCertification, "uri")
    val preferredStatusPeriod = source.scalar(rows, "preferred_key_storage_status_period").toLong()
    val keyVersionIdFormula = source.scalar(compactJws, "key_version_id_formula")
    val signerLogicalKeyId = source.keyIdForPurpose("PROOF_OF_AGE_MDOC_ISSUER_AUTH")
    val trustProjectionKeyId = source.scalar(trustProjection, "key_id")
    val trustProjectionType = source.scalar(trustProjection, "typ")
    val trustProjectionClaims = source.list(trustProjection, "payload_fields").toSet()
    val trustProjectionPayloadFields = source.list(trustProjectionPayload, "exact_fields").toSet()
    val keyHistoryFields = source.list(keyHistory, "row_exact_fields").toSet()
    val metadataBatchSize = source.scalar(metadata, "batch_size").toInt()

    fun requireRunId(candidate: String): String {
        check(runIdPathSegment == "BASE64URL_NO_PADDING_EXACTLY_22_ASCII_CHARACTERS_DECODING_TO_16_OCTETS") {
            "unsupported canonical run-id path-segment shape"
        }
        if (candidate.any { it !in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" }) {
            throw ProtocolFailure(FailureReason.WRONG_RUN)
        }
        val decoded = try { decodeBase64Url(candidate) }
        catch (_: ProtocolFailure) { throw ProtocolFailure(FailureReason.WRONG_RUN) }
        if (candidate.length != 22 || decoded.size != 16) throw ProtocolFailure(FailureReason.WRONG_RUN)
        return candidate
    }

    fun endpoint(template: String, runId: String): String = template.replace("{run_id}", runId)

    fun statusUriMatches(template: String, runId: String, candidate: String): Boolean {
        val listMarker = "{list_id}"
        if (template.countOccurrences("{run_id}") != 1 || template.countOccurrences(listMarker) != 1) return false
        val runBound = template.replace("{run_id}", runId)
        val prefix = runBound.substringBefore(listMarker)
        val suffix = runBound.substringAfter(listMarker)
        if (!candidate.startsWith(prefix) || !candidate.endsWith(suffix)) return false
        val listIdEnd = candidate.length - suffix.length
        if (listIdEnd < prefix.length) return false
        val listId = candidate.substring(prefix.length, listIdEnd)
        return listId.isNotEmpty() && '/' !in listId && '?' !in listId && '#' !in listId &&
            candidate == runBound.replace(listMarker, listId)
    }

    private fun String.countOccurrences(value: String): Int = windowed(value.length).count { it == value }
}

private class CanonicalProfileText private constructor(val lines: List<String>) {
    fun section(start: String, end: String? = null): List<String> {
        val from = lines.indexOfFirst { it.trimEnd() == start }
        check(from >= 0) { "canonical section is absent: $start" }
        val to = end?.let { marker -> lines.indexOfFirst { it.trimEnd() == marker }.takeIf { it > from } } ?: lines.size
        return lines.subList(from + 1, to)
    }

    fun scalar(rows: List<String>, key: String, occurrence: Int = 0): String {
        val values = rows.map(String::trim).filter { it.startsWith("$key:") }
        check(values.size > occurrence) { "canonical scalar is absent: $key[$occurrence]" }
        return values[occurrence].substringAfter(':').trim().removeSurrounding("\"")
    }

    fun list(rows: List<String>, key: String): List<String> {
        val start = rows.indexOfFirst { it.trim() == "$key:" }
        check(start >= 0) { "canonical list is absent: $key" }
        val indent = rows[start].indexOfFirst { !it.isWhitespace() }
        return rows.drop(start + 1).takeWhile {
            it.isBlank() || it.indexOfFirst { character -> !character.isWhitespace() } > indent
        }.map(String::trim).filter { it.startsWith("- ") }.map { it.removePrefix("- ").trim() }
    }

    fun messageHeaderNames(rows: List<String>, messageClass: String): List<String> {
        val start = rows.indexOfFirst { it.trim() == "$messageClass:" }
        check(start >= 0)
        val indent = rows[start].indexOfFirst { !it.isWhitespace() }
        return rows.drop(start + 1).takeWhile {
            it.isBlank() || it.indexOfFirst { c -> !c.isWhitespace() } > indent
        }.map(String::trim).filter { it.startsWith("- ") }
            .map { it.removePrefix("- ").trim().removeSurrounding("'").substringBefore('=').lowercase() }
    }

    fun keyIdForPurpose(purpose: String): String {
        val index = lines.indexOfFirst { it.trim() == "purpose: $purpose" }
        check(index >= 0)
        return lines.subList(0, index).asReversed().first { it.trim().startsWith("- key_id:") }.substringAfter(':').trim()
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
