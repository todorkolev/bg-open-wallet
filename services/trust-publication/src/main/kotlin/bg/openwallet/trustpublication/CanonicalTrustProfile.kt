package bg.openwallet.trustpublication

import bg.openwallet.infra.keys.KeyCatalogue
import bg.openwallet.infra.keys.KeySelection
import java.io.InputStream
import java.net.URI

data class TrustRootTemplate(
    val trustDomainId: String,
    val rootArtifactId: String,
    val rootLogicalKeyId: String,
    val purposes: List<String>,
)

data class ArtifactContract(
    val artifactId: String,
    val logicalKeyId: String,
    val typ: String,
    val payloadFields: List<String>,
    val signedValidityHours: Long,
    val heartbeatMinutes: Long,
    val currentPathTemplate: String,
    val chainPagePathTemplate: String,
    val successorsPagePathTemplate: String,
)

data class CanonicalTrustProfile(
    val profileId: String,
    val executionOverlay: String,
    val projection: ArtifactContract,
    val trustedTime: ArtifactContract,
    val bootstrapArtifactId: String,
    val bootstrapLogicalKeyId: String,
    val bootstrapTyp: String,
    val bootstrapPayloadFields: List<String>,
    val refreshArtifactId: String,
    val refreshLogicalKeyId: String,
    val refreshTyp: String,
    val refreshPayloadFields: List<String>,
    val refreshPathTemplate: String,
    val runIdOctets: Int,
    val runDurationMinimumExclusiveHours: Long,
    val runDurationMaximumDays: Long,
    val preparationGapMinutes: Long,
    val rotationHours: Long,
    val finalTeardownValidityHours: Long,
    val issuedAtSkewMinutes: Long,
    val refreshRttSeconds: Long,
    val refreshExpirySeconds: Long,
    val challengeOctets: Int,
    val lowFreshnessHours: Long,
    val elevatedFreshnessHours: Long,
    val highOfflineProhibited: Boolean,
    val rootCardinality: Int,
    val activeTrustDomainIds: List<String>,
    val trustRootFields: List<String>,
    val keyHistoryFields: List<String>,
    val genesisDigestFields: List<String>,
    val projectionDecisionFields: List<String>,
    val chainResponseFields: List<String>,
    val chainObjectCardinalityMaximum: Int,
    val chainObjectMaximumBytes: Int,
    val chainResponseMaximumBytesPerPage: Int,
    val currentResponseMaximumBytes: Int,
    val currentResponseMediaType: String,
    val chainResponseMediaType: String,
    val currentResponseCacheControl: String,
    val refreshRequestMediaType: String,
    val refreshResponseMediaType: String,
    val refreshResponseMaximumBytes: Int,
    val retrievalOrigin: URI,
    val retrievalTransport: String,
    val emptyChainValue: String,
    val jwsHeaderFields: List<String>,
    val jwsAlgorithm: String,
    val signatureEncoding: String,
    val highSRule: String,
    val keyVersionFormula: String,
    val trustRootLogicalKeyIds: Map<String, String>,
    val requiredKeyHistoryIds: Set<String>,
    val ed25519KeyHistoryIds: Set<String>,
    val trustRootTemplates: Map<String, TrustRootTemplate>,
    val keyArtifactIds: Map<String, List<String>>,
    val keyPurposes: Map<String, String>,
) {
    init {
        require(rootCardinality == activeTrustDomainIds.size) { "bootstrap roots must derive from active templates" }
        require(activeTrustDomainIds == activeTrustDomainIds.sorted() && activeTrustDomainIds.toSet().size == rootCardinality)
        require(rootCardinality == 9) { "selected synthetic profile must contain nine active trust roots" }
        require(trustRootLogicalKeyIds.keys == activeTrustDomainIds.toSet()) { "trust root keys must match active domains" }
        require(trustRootTemplates.keys == activeTrustDomainIds.toSet()) { "trust root templates must match active domains" }
        require(requiredKeyHistoryIds.containsAll(trustRootLogicalKeyIds.values)) { "key catalog must cover every trust root CA" }
        require(requiredKeyHistoryIds.containsAll(ed25519KeyHistoryIds) && ed25519KeyHistoryIds.isNotEmpty())
        require(requiredKeyHistoryIds.all { it in keyArtifactIds && keyArtifactIds.getValue(it).isNotEmpty() }) {
            "artifact bindings must cover every required asymmetric key"
        }
        require(bootstrapLogicalKeyId in requiredKeyHistoryIds && projection.logicalKeyId in requiredKeyHistoryIds)
        require(rotationHours == 24L && finalTeardownValidityHours == 744L)
        require(jwsHeaderFields.toSet() == setOf("alg", "kid", "typ"))
        require(emptyChainValue == "0".repeat(64))
    }

    fun expectedKeyArtifactIds(logicalKeyId: String): List<String>? =
        keyArtifactIds[logicalKeyId] ?: FULL_KEY_ARTIFACT_IDS[logicalKeyId]
            ?.takeIf { executionOverlay == KeySelection.SYNTHETIC_FULL_V1.executionOverlay }

    companion object {
        internal val FULL_KEY_ARTIFACT_IDS: Map<String, List<String>> = mapOf(
            "browser-intermediary-request-signer" to listOf("CONTROL_REMOTE_BROWSER_INTERMEDIARY_JAR_REQUEST"),
            "membership-credential-signer" to listOf("CREDENTIAL_DEMO_MEMBERSHIP_SD_JWT_VC"),
            "membership-rp-a-request-signer" to listOf("CONTROL_REMOTE_MEMBERSHIP_RP_A_JAR_REQUEST"),
            "membership-rp-b-request-signer" to listOf("CONTROL_REMOTE_MEMBERSHIP_RP_B_JAR_REQUEST"),
            "membership-status-signer" to listOf("STATUS_DEMO_MEMBERSHIP_TOKEN_STATUS_LIST_JWT"),
            "payment-rp-request-signer" to listOf("CONTROL_REMOTE_PAYMENT_RP_JAR_REQUEST"),
            "provider-status-signer" to listOf("STATUS_PROVIDER_LIFECYCLE_TOKEN_STATUS_LIST_JWT"),
        )

        internal val FULL_KEY_PURPOSES: Map<String, String> = mapOf(
            "browser-intermediary-request-signer" to "BROWSER_INTERMEDIARY_REMOTE_JAR_REQUEST_SIGNING",
            "membership-credential-signer" to "DEMO_MEMBERSHIP_SD_JWT_VC_SIGNING",
            "membership-rp-a-request-signer" to "MEMBERSHIP_RP_A_REMOTE_JAR_REQUEST_SIGNING",
            "membership-rp-b-request-signer" to "MEMBERSHIP_RP_B_REMOTE_JAR_REQUEST_SIGNING",
            "membership-status-signer" to "DEMO_MEMBERSHIP_STATUS_LIST_SIGNING",
            "payment-rp-request-signer" to "TS12_PAYMENT_RP_REMOTE_JAR_REQUEST_SIGNING",
            "provider-status-signer" to "PROVIDER_LIFECYCLE_STATUS_LIST_SIGNING",
        )

        fun load(profileId: String = KeySelection.SYNTHETIC_E2E_V1.profileId): CanonicalTrustProfile {
            val selection = KeySelection.fromProfileId(profileId)
            val baseStream = CanonicalTrustProfile::class.java.classLoader
                .getResourceAsStream("canonical/onboarding-synthetic-v1.yaml")
                ?: error("embedded canonical machine profile is absent")
            val base = baseStream.use(::parse)
            return when (selection) {
                KeySelection.SYNTHETIC_E2E_V1 -> base
                KeySelection.SYNTHETIC_FULL_V1 -> {
                    val deltaStream = CanonicalTrustProfile::class.java.classLoader
                        .getResourceAsStream("canonical/synthetic-full-v1.yaml")
                        ?: error("embedded canonical synthetic-full-v1 delta profile is absent")
                    deltaStream.use { parseFullDelta(it, base) }
                }
            }
        }

        /**
         * Resolves the deployment-selected canonical trust profile (`BGOW_TRUST_PROFILE_ID`, or
         * shared `BGOW_PROFILE_ID`) with zero silent runtime fallback between E2E and FULL.
         */
        fun loadForEnvironment(environment: Map<String, String>): CanonicalTrustProfile {
            val trustProfile = environment["BGOW_TRUST_PROFILE_ID"]?.trim()?.takeIf(String::isNotEmpty)
            val sharedProfile = environment["BGOW_PROFILE_ID"]?.trim()?.takeIf(String::isNotEmpty)
            if (trustProfile != null && sharedProfile != null && trustProfile != sharedProfile) {
                throw IllegalArgumentException(
                    "conflicting profile configuration: BGOW_TRUST_PROFILE_ID=$trustProfile vs BGOW_PROFILE_ID=$sharedProfile",
                )
            }
            val selected = trustProfile ?: sharedProfile ?: KeySelection.SYNTHETIC_E2E_V1.profileId
            return load(selected)
        }

        internal fun parse(stream: InputStream): CanonicalTrustProfile = TrustYaml(stream.bufferedReader().readLines()).profile()

        internal fun parseFullDelta(stream: InputStream, parent: CanonicalTrustProfile): CanonicalTrustProfile =
            TrustYaml(stream.bufferedReader().readLines()).applyFullDelta(parent)
    }
}

private data class YLine(val indent: Int, val text: String)

private class TrustYaml(rawLines: List<String>) {
    private val lines = rawLines.filter { it.trim().isNotEmpty() && !it.trimStart().startsWith('#') }
        .map { raw -> YLine(raw.indexOfFirst { it != ' ' }.let { if (it < 0) raw.length else it }, raw.trim()) }

    fun profile(): CanonicalTrustProfile {
        val projectWire = section(lines, 0, "project_wire_formats")
        val compact = section(projectWire, 2, "compact_jws")
        val sha = section(projectWire, 2, "sha256")
        val chain = section(projectWire, 2, "monotonic_signed_chain_contract")
        val validity = section(chain, 4, "signed_validity_hours_by_artifact_id")
        val intervals = section(chain, 4, "publisher_successor_max_interval_minutes_by_artifact_id")
        val retrieval = section(chain, 4, "retrieval")
        val endpoints = section(retrieval, 6, "endpoints")
        val signedArtifacts = section(projectWire, 2, "signed_artifacts")
        val projection = section(signedArtifacts, 4, "trust_projection")
        val time = section(signedArtifacts, 4, "trusted_time_anchor")
        val bootstrap = section(signedArtifacts, 4, "synthetic_run_trust_bootstrap")
        val refresh = section(signedArtifacts, 4, "trusted_time_refresh_proof")
        val horizon = section(lines, 0, "synthetic_run_horizon")
        val trustedTime = section(lines, 0, "trusted_time")
        val liveRefresh = section(trustedTime, 2, "live_refresh_bootstrap")
        val trustAndStatus = section(lines, 0, "trust_and_status")
        val runBootstrap = section(trustAndStatus, 2, "synthetic_run_bootstrap")
        val trustPayload = section(trustAndStatus, 2, "trust_projection_payload")
        val keyHistory = section(trustAndStatus, 2, "key_history")
        val projectionEnvelope = section(trustAndStatus, 2, "projection_envelope")
        val activeTemplates = section(trustPayload, 4, "active_trust_domain_templates")
        val domainIds = listItemScalars(activeTemplates, 6, "trust_domain_id")
        val trustRootTemplates = domainIds.sorted().associateWith { domainId ->
            val item = itemByScalar(activeTemplates, 6, "trust_domain_id", domainId)
            val purposes = list(section(item, 8, "purposes"), 10)
            require(purposes.isNotEmpty() && purposes == purposes.sorted() && purposes.size == purposes.toSet().size)
            TrustRootTemplate(
                trustDomainId = domainId,
                rootArtifactId = scalar(item, 8, "root_artifact_id"),
                rootLogicalKeyId = scalar(item, 8, "root_logical_key_id"),
                purposes = purposes,
            )
        }
        val trustRootLogicalKeyIds = trustRootTemplates.mapValues { it.value.rootLogicalKeyId }
        val keyManagement = section(lines, 0, "key_management")
        val keyCatalog = section(keyManagement, 2, "key_catalog")
        val catalogKeyIds = listItemScalars(keyCatalog, 4, "key_id")
        val asymmetricKeyClasses = setOf("synthetic_ca_p256", "online_signer_p256", "online_c2sp_cosigner_ed25519")
        val requiredKeyHistoryIds = LinkedHashSet<String>()
        val ed25519KeyHistoryIds = LinkedHashSet<String>()
        val keyPurposes = LinkedHashMap<String, String>()
        catalogKeyIds.forEach { keyId ->
            val row = itemByScalar(keyCatalog, 4, "key_id", keyId)
            val keyClass = scalar(row, 6, "key_class")
            if (keyClass in asymmetricKeyClasses) {
                requiredKeyHistoryIds += keyId
                keyPurposes[keyId] = scalar(row, 6, "purpose")
                if (keyClass == "online_c2sp_cosigner_ed25519") ed25519KeyHistoryIds += keyId
            }
        }
        val bindingsSection = section(keyManagement, 2, "artefact_key_bindings")
        val keyArtifactAccumulator = LinkedHashMap<String, MutableSet<String>>()
        listItemScalars(bindingsSection, 4, "artefact_id").forEach { artefactId ->
            val bindingRow = itemByScalar(bindingsSection, 4, "artefact_id", artefactId)
            val keyId = scalar(bindingRow, 6, "key_id")
            if (keyId in requiredKeyHistoryIds) {
                keyArtifactAccumulator.computeIfAbsent(keyId) { LinkedHashSet() }.add(artefactId)
            }
        }
        val keyArtifactIds = keyArtifactAccumulator.mapValues { (_, values) -> values.sorted() }
        val duration = Regex("^PLANNED_ENVIRONMENT_TEARDOWN_AT_STRICTLY_MORE_THAN_([0-9]+)_HOURS_AND_NO_MORE_THAN_([0-9]+)_DAYS_AFTER_RUN_START$")
            .matchEntire(scalar(horizon, 2, "duration_rule")) ?: error("unsupported run horizon")
        val runId = Regex("^BASE64URL_NO_PADDING_EXACTLY_([0-9]+)_OS_CSPRNG_OCTETS$")
            .matchEntire(scalar(chain, 4, "run_id_encoding")) ?: error("unsupported run-id encoding")
        val challenge = Regex("^BASE64URL_NO_PADDING_EXACTLY_([0-9]+)_OS_CSPRNG_OCTETS$")
            .matchEntire(scalar(refresh, 6, "client_challenge_encoding")) ?: error("unsupported challenge encoding")
        val projectionEndpoint = itemByScalar(endpoints, 8, "artifact_id", "PROJECTION_TRUST")
        val timeEndpoint = itemByScalar(endpoints, 8, "artifact_id", "TRUSTED_TIME_SIGNED_ANCHOR")
        fun artifact(source: List<YLine>, endpoint: List<YLine>, id: String) = ArtifactContract(
            scalar(source, 6, "artifact_id"), scalar(source, 6, "key_id"), scalar(source, 6, "typ"),
            list(section(source, 6, "payload_fields"), 8), scalar(validity, 6, id).toLong(),
            scalar(intervals, 6, id).toLong(), scalar(endpoint, 10, "current_path_template"),
            scalar(endpoint, 10, "chain_page_path_template"), scalar(endpoint, 10, "successors_page_path_template"),
        )
        require(scalar(chain, 4, "publication") == "ATOMIC_SINGLE_WRITER_COMPARE_AND_SWAP_ON_NAMESPACE_AND_PRIOR_DIGEST")
        require(scalar(chain, 4, "stale_object_use") == "HISTORICAL_CHAIN_VERIFICATION_ONLY_NEVER_CURRENT_DECISION_DATA")
        require(scalar(retrieval, 6, "partial_page_acceptance") == "PROHIBITED_RETAIN_PRIOR_COMPLETE_LOCALLY_ACCEPTED_HEAD_UNTIL_ALL_PAGES_VERIFY")
        require(scalar(liveRefresh, 4, "cache_control") == "no-store")
        require(scalar(liveRefresh, 4, "authentication_cookies_query_fragment_redirect_or_business_identifier") == "PROHIBITED")
        require(scalar(keyHistory, 4, "old_signing_overlap_after_cutover_hours") == "0")
        return CanonicalTrustProfile(
            scalar(lines, 0, "profile_id"), scalar(lines, 0, "execution_overlay"),
            artifact(projection, projectionEndpoint, "PROJECTION_TRUST"),
            artifact(time, timeEndpoint, "TRUSTED_TIME_SIGNED_ANCHOR"),
            scalar(bootstrap, 6, "artifact_id"), scalar(bootstrap, 6, "key_id"), scalar(bootstrap, 6, "typ"),
            list(section(bootstrap, 6, "payload_fields"), 8),
            scalar(refresh, 6, "artifact_id"), scalar(refresh, 6, "key_id"), scalar(refresh, 6, "typ"),
            list(section(refresh, 6, "payload_fields"), 8), endpointPath(scalar(liveRefresh, 4, "endpoint")),
            runId.groupValues[1].toInt(), duration.groupValues[1].toLong(), duration.groupValues[2].toLong(),
            scalar(horizon, 2, "pre_run_preparation_max_minutes").toLong(), scalar(keyHistory, 4, "next_prepublication_hours").toLong(),
            scalar(projectionEnvelope, 4, "final_teardown_projection_validity_hours").toLong(),
            5L, scalar(liveRefresh, 4, "maximum_monotonic_round_trip_seconds").toLong(),
            parseSeconds(scalar(refresh, 6, "expires_at_rule")), challenge.groupValues[1].toInt(),
            scalar(trustedTime, 2, "low_anchor_max_age_hours").toLong(), scalar(trustedTime, 2, "elevated_anchor_max_age_hours").toLong(),
            scalar(section(lines, 0, "offline_policy"), 2, "high_risk_offline") == "PROHIBITED",
            scalar(runBootstrap, 4, "trust_root_cardinality").toInt(), domainIds.sorted(),
            list(section(runBootstrap, 4, "trust_root_row_exact_fields"), 6),
            list(section(keyHistory, 4, "row_exact_fields"), 6),
            list(section(runBootstrap, 4, "initial_monotonic_chain_genesis_digests_exact_fields"), 6),
            list(section(trustPayload, 4, "exact_fields"), 6), list(section(retrieval, 6, "chain_response_exact_fields"), 8),
            scalar(retrieval, 6, "chain_object_cardinality_maximum").toInt(), scalar(retrieval, 6, "chain_object_maximum_bytes").toInt(),
            scalar(retrieval, 6, "chain_response_maximum_bytes_per_page").toInt(), scalar(retrieval, 6, "current_response_maximum_bytes").toInt(),
            scalar(retrieval, 6, "current_response_media_type"), scalar(retrieval, 6, "chain_response_media_type"),
            scalar(retrieval, 6, "current_response_cache_control"), scalar(liveRefresh, 4, "request_media_type"),
            scalar(liveRefresh, 4, "response_media_type"), scalar(liveRefresh, 4, "response_maximum_bytes").toInt(),
            URI(scalar(projectionEndpoint, 10, "origin")), scalar(retrieval, 6, "transport"),
            if (scalar(sha, 4, "empty_chain_value") == "SIXTY_FOUR_ASCII_ZEROES") "0".repeat(64) else error("unsupported genesis"),
            list(section(compact, 4, "protected_header_exact_fields"), 6), scalar(compact, 4, "alg"),
            scalar(compact, 4, "signature_encoding"), scalar(compact, 4, "high_s_signature"), scalar(compact, 4, "key_version_id_formula"),
            trustRootLogicalKeyIds, requiredKeyHistoryIds, ed25519KeyHistoryIds,
            trustRootTemplates, keyArtifactIds, keyPurposes,
        )
    }

    fun applyFullDelta(parent: CanonicalTrustProfile): CanonicalTrustProfile {
        val profileId = scalar(lines, 0, "profile_id")
        val overlay = scalar(lines, 0, "execution_overlay")
        val parentOverlay = scalar(lines, 0, "parent_execution_overlay")
        val composition = section(lines, 0, "composition")
        require(profileId == KeySelection.SYNTHETIC_FULL_V1.profileId) { "unexpected FULL delta profile_id: $profileId" }
        require(overlay == KeySelection.SYNTHETIC_FULL_V1.executionOverlay) { "unexpected FULL delta overlay: $overlay" }
        require(parentOverlay == parent.executionOverlay) { "FULL delta parent overlay mismatch: $parentOverlay" }
        require(scalar(composition, 2, "inherit") == "ALL_PARENT_RULES_EXCEPT_EXPLICIT_DELTA")
        require(scalar(composition, 2, "select_at") == "BUILD_AND_DEPLOYMENT")
        require(scalar(composition, 2, "runtime_fallback") == "PROHIBITED")
        return parent.copy(
            profileId = profileId,
            executionOverlay = overlay,
            requiredKeyHistoryIds = parent.requiredKeyHistoryIds + KeyCatalogue.REQUIRED_FULL_KEY_ADDITIONS,
            keyArtifactIds = parent.keyArtifactIds + CanonicalTrustProfile.FULL_KEY_ARTIFACT_IDS,
            keyPurposes = parent.keyPurposes + CanonicalTrustProfile.FULL_KEY_PURPOSES,
        )
    }

    private fun endpointPath(endpoint: String): String {
        val origin = "https://trust.bg-open-wallet.test"
        require(endpoint.startsWith(origin)) { "trusted-time refresh origin changed" }
        return endpoint.removePrefix(origin).also { require(it.startsWith('/')) }
    }
    private fun parseSeconds(rule: String): Long = Regex("^SERVER_TIME_PLUS_EXACTLY_([0-9]+)_SECONDS$")
        .matchEntire(rule)?.groupValues?.get(1)?.toLong() ?: error("unsupported refresh expiry")

    private fun section(source: List<YLine>, indent: Int, key: String): List<YLine> {
        val start = source.indexOfFirst { it.indent == indent && it.text == "$key:" }
        require(start >= 0) { "missing canonical section: $key" }
        val end = (start + 1 until source.size).firstOrNull { source[it].indent <= indent } ?: source.size
        return source.subList(start + 1, end)
    }

    private fun scalar(source: List<YLine>, indent: Int, key: String): String {
        val matches = source.filter { it.indent == indent && it.text.startsWith("$key:") }
        require(matches.size == 1) { "canonical scalar is missing or duplicate: $key" }
        return unquote(matches.single().text.substringAfter(':').trim())
    }

    private fun list(source: List<YLine>, indent: Int): List<String> = source
        .filter { it.indent == indent && it.text.startsWith("- ") }
        .map { unquote(it.text.removePrefix("- ")) }

    private fun listItemScalars(source: List<YLine>, indent: Int, key: String): List<String> = source
        .filter { it.indent == indent && it.text.startsWith("- $key:") }
        .map { unquote(it.text.substringAfter(':').trim()) }

    private fun itemByScalar(source: List<YLine>, indent: Int, key: String, value: String): List<YLine> {
        val starts = source.indices.filter { source[it].indent == indent && source[it].text.startsWith("- $key:") }
        val start = starts.singleOrNull { unquote(source[it].text.substringAfter(':').trim()) == value }
            ?: error("missing canonical list row $key=$value")
        val end = (start + 1 until source.size).firstOrNull { source[it].indent <= indent } ?: source.size
        return listOf(YLine(indent + 2, source[start].text.removePrefix("- "))) + source.subList(start + 1, end)
    }

    private fun unquote(raw: String): String = if (raw.length >= 2 && raw.first() == '"' && raw.last() == '"') {
        raw.substring(1, raw.length - 1).replace("\\\"", "\"").replace("\\\\", "\\")
    } else raw
}
