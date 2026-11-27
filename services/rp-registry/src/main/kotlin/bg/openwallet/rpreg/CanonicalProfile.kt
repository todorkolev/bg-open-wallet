package bg.openwallet.rpreg

import java.io.InputStream
import java.net.URI

data class CanonicalRpProfile(
    val profileId: String,
    val executionOverlay: String,
    val registryProfile: String,
    val registrationCertificate: String,
    val projectionMode: String,
    val perPresentationCall: String,
    val allowedAttributesDigestDomain: String,
    val records: List<CanonicalRpRecord>,
    val projectionArtifactId: String,
    val projectionKeyId: String,
    val projectionTyp: String,
    val projectionPayloadFields: List<String>,
    val jwsHeaderFields: List<String>,
    val jwsAlgorithm: String,
    val signatureEncoding: String,
    val highSRule: String,
    val keyVersionFormula: String,
    val runIdOctets: Int,
    val runDurationMinimumExclusiveHours: Long,
    val runDurationMaximumDays: Long,
    val issuedAtFutureSkewMinutes: Long,
    val signedValidityHours: Long,
    val heartbeatMinutes: Long,
    val emptyChainValue: String,
    val retrievalMethod: String,
    val retrievalRestrictions: Set<RetrievalRestriction>,
    val retrievalOrigin: URI,
    val retrievalTransport: String,
    val currentPathTemplate: String,
    val chainPagePathTemplate: String,
    val successorsPagePathTemplate: String,
    val currentResponseMediaType: String,
    val currentResponseMaximumBytes: Int,
    val currentResponseCacheControl: String,
    val chainResponseMediaType: String,
    val chainResponseExactFields: List<String>,
    val chainObjectCardinalityMaximum: Int,
    val chainObjectMaximumBytes: Int,
    val chainResponseMaximumBytesPerPage: Int,
    val canonicalChainLeafCount: Int,
    val alternativeAccessProfile: String,
    val alternativeAccessUseCases: List<String>,
    val alternativeAccessResult: String,
) {
    val recordByUseCase: Map<String, CanonicalRpRecord> = records.associateBy(CanonicalRpRecord::useCaseId)

    init {
        require(records.size == recordByUseCase.size && records.map(CanonicalRpRecord::rpId).distinct().size == records.size)
        when (executionOverlay) {
            "SYNTHETIC_E2E_V1" -> {
                require(records.size == 2) { "canon must materialize exactly two RP use cases" }
                require(records.map(CanonicalRpRecord::useCaseId) == alternativeAccessUseCases) { "alternative route use cases diverge" }
            }
            "SYNTHETIC_FULL_V1" -> require(profileId == FULL_PROFILE_ID &&
                records.map(CanonicalRpRecord::fields) == FullRegistration.records.map(CanonicalRpRecord::fields))
            else -> error("unsupported RP registry overlay")
        }
        require(projectionPayloadFields.toSet() == setOf(
            "profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest", "payload_digest", "payload",
        )) { "projection payload fields are unsupported" }
        require(jwsHeaderFields.toSet() == setOf("alg", "kid", "typ")) { "JWS header field contract changed" }
        require(emptyChainValue.length == 64 && emptyChainValue.all { it == '0' })
    }

    companion object {
        fun load(profileId: String = "onboarding-synthetic-v1"): CanonicalRpProfile {
            val parent = loadParent()
            return when (profileId) {
                parent.profileId -> parent
                FULL_PROFILE_ID -> parent.copy(
                    profileId = FULL_PROFILE_ID, executionOverlay = "SYNTHETIC_FULL_V1",
                    records = FullRegistration.records, alternativeAccessUseCases = emptyList(),
                )
                else -> error("unsupported RP registry profile")
            }
        }

        private fun loadParent(): CanonicalRpProfile {
            val stream = CanonicalRpProfile::class.java.classLoader
                .getResourceAsStream("canonical/onboarding-synthetic-v1.yaml")
                ?: error("embedded canonical machine profile is absent")
            return stream.use(::parse)
        }

        internal fun parse(stream: InputStream): CanonicalRpProfile = CanonicalYaml(stream.bufferedReader().readLines()).rpProfile()
    }
}

private data class YLine(val sourceLine: Int, val indent: Int, val text: String)

private class CanonicalYaml(rawLines: List<String>) {
    private val consumedLeafSourceLines = mutableSetOf<Int>()
    private val lines = rawLines.filter { raw -> raw.trim().isNotEmpty() && !raw.trimStart().startsWith('#') }
        .mapIndexed { index, raw ->
            YLine(index + 1, raw.indexOfFirst { it != ' ' }.let { if (it < 0) raw.length else it }, raw.trim())
        }

    fun rpProfile(): CanonicalRpProfile {
        val rootProfile = scalar(lines, 0, "profile_id")
        val overlay = scalar(lines, 0, "execution_overlay")
        val rp = section(lines, 0, "relying_parties")
        val schema = section(rp, 2, "registry_fixture_schema")
        val commonFields = list(section(schema, 4, "common_required_fields"), 6)
        val variants = section(schema, 4, "channel_variants")
        val variantRules = variants.filter { it.indent == 6 && it.text.endsWith(':') }.associate { header ->
            val name = header.text.removeSuffix(":")
            val body = section(variants, 6, name)
            val required = listOrNone(body, 8, "required_additional_fields")
            val forbidden = listOrNone(body, 8, "forbidden_fields")
            name to (required to forbidden)
        }
        val records = parseRecords(section(rp, 2, "use_cases"))
        val projectionRecordSchema = section(rp, 2, "signed_projection_record_schema")
        val allowedAttributesDigestInput = section(projectionRecordSchema, 4, "allowed_attributes_digest_input")
        records.forEach { record ->
            val rules = variantRules[record.channel] ?: error("unknown canonical RP channel: ${record.channel}")
            val expected = (commonFields + rules.first).toSet()
            require(record.fields.keys == expected) {
                "canonical RP ${record.useCaseId} fields do not match its discriminated channel schema"
            }
            require(record.fields.keys.none { it in rules.second }) { "canonical channel carries a forbidden field" }
        }

        val projectWire = section(lines, 0, "project_wire_formats")
        val compact = section(projectWire, 2, "compact_jws")
        val sha = section(projectWire, 2, "sha256")
        val chain = section(projectWire, 2, "monotonic_signed_chain_contract")
        val runIdEncoding = scalar(chain, 4, "run_id_encoding")
        val runIdOctets = Regex("^BASE64URL_NO_PADDING_EXACTLY_([0-9]+)_OS_CSPRNG_OCTETS$")
            .matchEntire(runIdEncoding)?.groupValues?.get(1)?.toInt()
            ?: error("unsupported canonical run-id encoding")
        val horizonRule = scalar(section(lines, 0, "synthetic_run_horizon"), 2, "duration_rule")
        val horizon = Regex(
            "^PLANNED_ENVIRONMENT_TEARDOWN_AT_STRICTLY_MORE_THAN_([0-9]+)_HOURS_AND_NO_MORE_THAN_([0-9]+)_DAYS_AFTER_RUN_START$",
        ).matchEntire(horizonRule) ?: error("unsupported canonical run-horizon rule")
        val validity = section(chain, 4, "signed_validity_hours_by_artifact_id")
        val intervals = section(chain, 4, "publisher_successor_max_interval_minutes_by_artifact_id")
        val retrieval = section(chain, 4, "retrieval")
        val endpoints = section(retrieval, 6, "endpoints")
        val rpEndpoint = itemByScalar(endpoints, 8, "artifact_id", "PROJECTION_RP_REGISTRY")
        val issuedAtFutureSkewMinutes = parseIssuedAtFutureSkewMinutes(scalar(chain, 4, "issued_at_rule"))
        requireSupportedRpChainContract(chain, retrieval)
        val projection = section(section(projectWire, 2, "signed_artifacts"), 4, "rp_registry_projection")
        val accessibility = section(lines, 0, "accessibility")

        val chainLeaves = chain.filter(::isLeaf)
        val result = CanonicalRpProfile(
            profileId = rootProfile,
            executionOverlay = overlay,
            registryProfile = scalar(rp, 2, "registry_profile"),
            registrationCertificate = scalar(rp, 2, "registration_certificate"),
            projectionMode = scalar(rp, 2, "projection"),
            perPresentationCall = scalar(rp, 2, "per_presentation_registry_call"),
            allowedAttributesDigestDomain = scalar(allowedAttributesDigestInput, 6, "domain"),
            records = records,
            projectionArtifactId = scalar(projection, 6, "artifact_id"),
            projectionKeyId = scalar(projection, 6, "key_id"),
            projectionTyp = scalar(projection, 6, "typ"),
            projectionPayloadFields = list(section(projection, 6, "payload_fields"), 8),
            jwsHeaderFields = list(section(compact, 4, "protected_header_exact_fields"), 6),
            jwsAlgorithm = scalar(compact, 4, "alg"),
            signatureEncoding = scalar(compact, 4, "signature_encoding"),
            highSRule = scalar(compact, 4, "high_s_signature"),
            keyVersionFormula = scalar(compact, 4, "key_version_id_formula"),
            runIdOctets = runIdOctets,
            runDurationMinimumExclusiveHours = horizon.groupValues[1].toLong(),
            runDurationMaximumDays = horizon.groupValues[2].toLong(),
            issuedAtFutureSkewMinutes = issuedAtFutureSkewMinutes,
            signedValidityHours = scalar(validity, 6, "PROJECTION_RP_REGISTRY").toLong(),
            heartbeatMinutes = scalar(intervals, 6, "PROJECTION_RP_REGISTRY").toLong(),
            emptyChainValue = when (scalar(sha, 4, "empty_chain_value")) {
                "SIXTY_FOUR_ASCII_ZEROES" -> "0".repeat(64)
                else -> error("unsupported canonical genesis encoding")
            },
            retrievalMethod = scalar(retrieval, 6, "method"),
            retrievalRestrictions = parseRetrievalRestrictions(
                scalar(retrieval, 6, "request_credentials_cookies_query_fragment_redirect_or_business_identifier"),
            ),
            retrievalOrigin = URI(scalar(rpEndpoint, 10, "origin")),
            retrievalTransport = scalar(retrieval, 6, "transport"),
            currentPathTemplate = scalar(rpEndpoint, 10, "current_path_template"),
            chainPagePathTemplate = scalar(rpEndpoint, 10, "chain_page_path_template"),
            successorsPagePathTemplate = scalar(rpEndpoint, 10, "successors_page_path_template"),
            currentResponseMediaType = scalar(retrieval, 6, "current_response_media_type"),
            currentResponseMaximumBytes = scalar(retrieval, 6, "current_response_maximum_bytes").toInt(),
            currentResponseCacheControl = scalar(retrieval, 6, "current_response_cache_control"),
            chainResponseMediaType = scalar(retrieval, 6, "chain_response_media_type"),
            chainResponseExactFields = list(section(retrieval, 6, "chain_response_exact_fields"), 8),
            chainObjectCardinalityMaximum = scalar(retrieval, 6, "chain_object_cardinality_maximum").toInt(),
            chainObjectMaximumBytes = scalar(retrieval, 6, "chain_object_maximum_bytes").toInt(),
            chainResponseMaximumBytesPerPage = scalar(retrieval, 6, "chain_response_maximum_bytes_per_page").toInt(),
            canonicalChainLeafCount = chainLeaves.size,
            alternativeAccessProfile = scalar(accessibility, 2, "alternative_access_profile"),
            alternativeAccessUseCases = list(section(accessibility, 2, "alternative_access_use_cases"), 4),
            alternativeAccessResult = scalar(accessibility, 2, "alternative_access_result"),
        )
        val unconsumed = chainLeaves.filterNot { it.sourceLine in consumedLeafSourceLines }
        require(unconsumed.isEmpty()) {
            "canonical chain contains unbound leaves: ${unconsumed.joinToString { "line ${it.sourceLine} ${it.text}" }}"
        }
        return result
    }

    private fun parseIssuedAtFutureSkewMinutes(rule: String): Long {
        val match = Regex(
            "^GREATER_THAN_OR_EQUAL_PRIOR_ISSUED_AT_AND_NOT_FUTURE_BEYOND_([A-Z]+)_MINUTE_SKEW$",
        ).matchEntire(rule) ?: error("unsupported canonical issued-at rule")
        return when (match.groupValues[1]) {
            "FIVE" -> 5L
            else -> error("unsupported canonical issued-at future skew")
        }
    }

    private fun parseRetrievalRestrictions(rule: String): Set<RetrievalRestriction> {
        require(rule == "PROHIBITED") { "unsupported canonical retrieval restriction" }
        return RetrievalRestriction.entries.toSet()
    }

    /** Bind every common and RP-applicable scalar/list rule in the canonical chain section. */
    private fun requireSupportedRpChainContract(chain: List<YLine>, retrieval: List<YLine>) {
        fun exact(source: List<YLine>, indent: Int, key: String, expected: String) {
            require(scalar(source, indent, key) == expected) { "unsupported canonical chain rule: $key" }
        }
        fun exactList(source: List<YLine>, indent: Int, key: String, expected: List<String>) {
            require(list(section(source, indent, key), indent + 2) == expected) { "unsupported canonical chain list: $key" }
        }

        exactList(chain, 4, "applies_to_artifact_ids", listOf(
            "PROJECTION_RP_REGISTRY", "PROJECTION_TRUST", "RELEASE_SIGNED_MANIFEST",
            "STATUS_PID_PAIR_SNAPSHOT", "TRUSTED_TIME_SIGNED_ANCHOR",
        ))
        exactList(chain, 4, "chain_namespace_exact_fields", listOf("artifact_id", "profile_id", "run_id"))
        exact(chain, 4, "sequence_encoding", "JSON_SAFE_NONNEGATIVE_INTEGER")
        exact(chain, 4, "genesis_sequence", "0")
        exact(chain, 4, "genesis_previous_digest", "SIXTY_FOUR_ASCII_ZEROES")
        exact(chain, 4, "genesis_equivalence", "SEQUENCE_ZERO_IF_AND_ONLY_IF_PREVIOUS_DIGEST_IS_SIXTY_FOUR_ASCII_ZEROES")
        exact(chain, 4, "successor_sequence", "EXACT_PRIOR_SEQUENCE_PLUS_ONE")
        exact(chain, 4, "successor_previous_digest", "SHA256_ASCII_EXACT_PRIOR_COMPACT_JWS_LOWERCASE_HEX")
        exact(chain, 4, "issued_at_encoding", "RFC3339_UTC_SECONDS_Z")
        parseIssuedAtFutureSkewMinutes(scalar(chain, 4, "issued_at_rule"))
        exact(chain, 4, "expires_at_rule", "EXACTLY_ISSUED_AT_PLUS_ARTIFACT_SPECIFIC_SIGNED_VALIDITY_HOURS")
        val validity = section(chain, 4, "signed_validity_hours_by_artifact_id")
        listOf(
            "PROJECTION_RP_REGISTRY", "PROJECTION_TRUST", "RELEASE_SIGNED_MANIFEST",
            "STATUS_PID_PAIR_SNAPSHOT", "TRUSTED_TIME_SIGNED_ANCHOR",
        ).forEach { exact(validity, 6, it, "24") }
        val intervals = section(chain, 4, "publisher_successor_max_interval_minutes_by_artifact_id")
        exact(intervals, 6, "PROJECTION_RP_REGISTRY", "15")
        exact(intervals, 6, "PROJECTION_TRUST", "15")
        exact(intervals, 6, "RELEASE_SIGNED_MANIFEST", "720")
        exact(intervals, 6, "STATUS_PID_PAIR_SNAPSHOT", "15")
        exact(intervals, 6, "TRUSTED_TIME_SIGNED_ANCHOR", "15")
        exact(chain, 4, "successor_trigger", "IMMEDIATE_ON_AUTHORIZED_DECISION_CONTENT_CHANGE_OR_HEARTBEAT_NO_LATER_THAN_ARTIFACT_SPECIFIC_INTERVAL_EVEN_WHEN_DECISION_CONTENT_IS_UNCHANGED")
        exact(chain, 4, "unchanged_content_heartbeat", "NEW_SEQUENCE_ISSUED_AT_EXPIRES_AT_PREVIOUS_DIGEST_AND_SIGNATURE_WITH_BYTE_IDENTICAL_DECISION_CONTENT")
        exact(chain, 4, "pid_status_heartbeat", "REPUBLISH_EVERY_CURRENT_PID_MDOC_AND_SD_JWT_STATUS_LIST_WITH_UNCHANGED_STATUS_BITS_STRICTLY_GREATER_IAT_AND_PID_STATUS_EPOCH_EQUAL_NEW_SNAPSHOT_SEQUENCE_THEN_ATOMICALLY_CAS_THE_NEW_SNAPSHOT")
        exact(chain, 4, "release_manifest_heartbeat", "POLICY_ONLY_SAME_VERSION_BUILD_ID_AND_ARTIFACT_SET_SUCCESSOR_REQUIRING_NEW_REKOR_CHECKPOINT_BINDING_AND_TWO_OF_THREE_NEW_WITNESS_BINDINGS_BEFORE_PUBLICATION_AS_CURRENT")
        exact(chain, 4, "missed_heartbeat", "ALERT_AND_NEVER_EXTEND_OR_REUSE_OLD_BYTES_CONSUMERS_FAIL_CLOSED_AT_EXPIRY_AND_PUBLISHER_RECOVERS_WITH_ONE_NORMAL_CHAINED_SUCCESSOR")
        exactList(chain, 4, "heartbeat_conformance_tests", listOf(
            "INJECTED_CLOCK_NO_CONTENT_CHANGE_SUCCESSOR_BEFORE_EVERY_ARTIFACT_INTERVAL",
            "CONTENT_CHANGE_AND_HEARTBEAT_RACE_PRODUCES_ONE_CAS_SUCCESSOR_AND_NO_FORK",
            "PROCESS_RESTART_PRESERVES_DURABLE_NEXT_DUE_TIME_AND_SINGLE_WRITER_SEQUENCE",
            "MISSED_INTERVAL_ALERTS_WITHOUT_CONSUMER_ACCEPTANCE_PAST_SIGNED_EXPIRY",
            "EXPIRED_HEAD_RECOVERY_LINKS_EXACT_EXPIRED_HEAD_WITHOUT_RESET_OR_GAP",
            "PID_HEARTBEAT_NEVER_EXPOSES_MIXED_FORMAT_EPOCH_OR_PARTIALLY_PUBLISHED_LIST_SET",
            "RELEASE_HEARTBEAT_NEVER_BECOMES_CURRENT_BEFORE_TRANSPARENCY_QUORUM",
        ))
        exact(chain, 4, "gaps_resets_forks_or_parallel_current_heads", "REJECT")
        exact(chain, 4, "publication", "ATOMIC_SINGLE_WRITER_COMPARE_AND_SWAP_ON_NAMESPACE_AND_PRIOR_DIGEST")
        exact(chain, 4, "key_rotation", "DOES_NOT_RESET_NAMESPACE_SEQUENCE_OR_PREVIOUS_DIGEST_CHAIN")
        exact(chain, 4, "verification", "COMPLETE_CONTIGUOUS_CHAIN_FROM_TRUSTED_GENESIS_OR_LOCALLY_ACCEPTED_HEAD_TO_ONE_CURRENT_UNEXPIRED_HEAD")
        exact(chain, 4, "stale_object_use", "HISTORICAL_CHAIN_VERIFICATION_ONLY_NEVER_CURRENT_DECISION_DATA")
        exact(chain, 4, "unknown_namespace_or_cross_run_link", "REJECT")

        exact(retrieval, 6, "method", "GET")
        exactList(retrieval, 6, "endpoint_row_exact_fields", listOf(
            "artifact_id", "origin", "current_path_template", "chain_page_path_template", "successors_page_path_template",
        ))
        val endpoints = section(retrieval, 6, "endpoints")
        fun endpoint(artifactId: String, origin: String, current: String, chainPage: String, successors: String) {
            val row = itemByScalar(endpoints, 8, "artifact_id", artifactId)
            require(row.filter { it.indent == 10 }.map { it.text.substringBefore(':') } == listOf(
                "artifact_id", "origin", "current_path_template", "chain_page_path_template", "successors_page_path_template",
            )) { "unsupported canonical endpoint row fields: $artifactId" }
            exact(row, 10, "artifact_id", artifactId)
            exact(row, 10, "origin", origin)
            exact(row, 10, "current_path_template", current)
            exact(row, 10, "chain_page_path_template", chainPage)
            exact(row, 10, "successors_page_path_template", successors)
        }
        endpoint("PROJECTION_RP_REGISTRY", "https://trust.bg-open-wallet.test", "/rp-registry/{run_id}/current.jws", "/rp-registry/{run_id}/chain-page/{first_sequence}/through/{target_head_sequence}.json", "/rp-registry/{run_id}/successors-after/{after_sequence}/through/{target_head_sequence}.json")
        endpoint("PROJECTION_TRUST", "https://trust.bg-open-wallet.test", "/projection/{run_id}/current.jws", "/projection/{run_id}/chain-page/{first_sequence}/through/{target_head_sequence}.json", "/projection/{run_id}/successors-after/{after_sequence}/through/{target_head_sequence}.json")
        endpoint("RELEASE_SIGNED_MANIFEST", "https://updates.bg-open-wallet.test", "/synthetic-e2e-v1/{run_id}/manifest.jws", "/synthetic-e2e-v1/{run_id}/manifest-chain-page/{first_sequence}/through/{target_head_sequence}.json", "/synthetic-e2e-v1/{run_id}/manifest-successors-after/{after_sequence}/through/{target_head_sequence}.json")
        endpoint("STATUS_PID_PAIR_SNAPSHOT", "https://status.bg-open-wallet.test", "/pid-pair-snapshot/v1/{run_id}/current.jws", "/pid-pair-snapshot/v1/{run_id}/chain-page/{first_sequence}/through/{target_head_sequence}.json", "/pid-pair-snapshot/v1/{run_id}/successors-after/{after_sequence}/through/{target_head_sequence}.json")
        endpoint("TRUSTED_TIME_SIGNED_ANCHOR", "https://trust.bg-open-wallet.test", "/trusted-time/{run_id}/current.jws", "/trusted-time/{run_id}/chain-page/{first_sequence}/through/{target_head_sequence}.json", "/trusted-time/{run_id}/successors-after/{after_sequence}/through/{target_head_sequence}.json")
        exact(retrieval, 6, "current_response_body", "ASCII_EXACT_COMPACT_JWS")
        exact(retrieval, 6, "target_head_capture", "SHA256_ASCII_EXACT_CURRENT_RESPONSE_COMPACT_JWS_AND_ITS_SIGNED_SEQUENCE")
        exact(retrieval, 6, "chain_response_serialization", "RFC8785_JCS_UTF8_NO_BOM")
        exactList(retrieval, 6, "chain_response_exact_fields", listOf(
            "schema_version", "artifact_id", "profile_id", "run_id", "first_sequence", "last_sequence",
            "target_head_sequence", "target_head_digest", "has_more", "objects",
        ))
        exact(retrieval, 6, "chain_object_encoding", "ASCII_COMPACT_JWS")
        exact(retrieval, 6, "chain_object_order", "SEQUENCE_ASCENDING_CONTIGUOUS_FROM_FIRST_SEQUENCE_THROUGH_LAST_SEQUENCE")
        exact(retrieval, 6, "page_rule", "LAST_SEQUENCE_EQUALS_MIN_FIRST_SEQUENCE_PLUS_119_AND_TARGET_HEAD_SEQUENCE_WITH_EARLIER_CUT_BEFORE_BYTE_CAP")
        exact(retrieval, 6, "byte_aware_page_rule", "PUBLISHER_ADDS_NEXT_OBJECT_ONLY_IF_COMPLETE_JCS_RESPONSE_REMAINS_AT_OR_BELOW_PAGE_BYTE_CAP_AND_AT_LEAST_ONE_OBJECT_IS_REQUIRED")
        exact(retrieval, 6, "continuation_rule", "HAS_MORE_IFF_LAST_SEQUENCE_LESS_THAN_TARGET_HEAD_SEQUENCE_THEN_NEXT_FIRST_SEQUENCE_EQUALS_LAST_SEQUENCE_PLUS_ONE_WITH_SAME_TARGET_HEAD")
        exact(retrieval, 6, "target_binding", "EVERY_PAGE_TARGET_HEAD_SEQUENCE_AND_DIGEST_EQUAL_CAPTURED_CURRENT_RESPONSE_PAIR_AND_ONLY_HAS_MORE_FALSE_FINAL_PAGE_LAST_OBJECT_MUST_EQUAL_THAT_PAIR")
        exact(retrieval, 6, "partial_page_acceptance", "PROHIBITED_RETAIN_PRIOR_COMPLETE_LOCALLY_ACCEPTED_HEAD_UNTIL_ALL_PAGES_VERIFY")
        exact(retrieval, 6, "request_credentials_cookies_query_fragment_redirect_or_business_identifier", "PROHIBITED")
        exact(retrieval, 6, "transport", "TLS_1_3_NORMAL_HOSTNAME_VALIDATION")
        val genesisAcquisition = section(retrieval, 6, "genesis_acquisition_by_artifact_id")
        exact(genesisAcquisition, 8, "PROJECTION_TRUST", "EXACT_EMBEDDED_SEQUENCE_ZERO_DIGEST_BOUND_BY_BOOTSTRAP_AND_RELEASE_MANIFEST")
        exact(genesisAcquisition, 8, "PROJECTION_RP_REGISTRY", "FETCH_PAGED_CHAIN_FROM_ZERO_AND_REQUIRE_SEQUENCE_ZERO_DIGEST_EQUAL_VERIFIED_BOOTSTRAP_INITIAL_GENESIS_DIGEST")
        exact(genesisAcquisition, 8, "RELEASE_SIGNED_MANIFEST", "FETCH_PAGED_CHAIN_FROM_ZERO_AND_REQUIRE_ONE_EXACT_RELEASE_TRANSPARENCY_BUNDLE_FOR_EVERY_SEQUENCE_BEFORE_ANY_HISTORY_OR_CURRENT_HEAD_ACCEPTANCE")
        exact(genesisAcquisition, 8, "STATUS_PID_PAIR_SNAPSHOT", "FETCH_PAGED_CHAIN_FROM_ZERO_AND_REQUIRE_SEQUENCE_ZERO_DIGEST_EQUAL_VERIFIED_BOOTSTRAP_INITIAL_GENESIS_DIGEST")
        exact(genesisAcquisition, 8, "TRUSTED_TIME_SIGNED_ANCHOR", "FETCH_PAGED_CHAIN_FROM_ZERO_AND_REQUIRE_SEQUENCE_ZERO_DIGEST_EQUAL_VERIFIED_BOOTSTRAP_INITIAL_GENESIS_DIGEST_THEN_LIVE_CHALLENGE_REFRESH")
        exact(retrieval, 6, "cached_head_recovery", "FETCH_PAGED_SUCCESSORS_AFTER_EXACT_LOCALLY_ACCEPTED_SEQUENCE_THROUGH_CAPTURED_CURRENT_HEAD_AND_PRIOR_COMPACT_JWS_DIGEST")
        exact(retrieval, 6, "missing_oversize_gap_fork_reset_wrong_namespace_wrong_first_or_head_sequence_invalid_signature_or_stale_head", "REJECT_WITHOUT_ADVANCING_LOCAL_HEAD")
    }

    private fun parseRecords(useCases: List<YLine>): List<CanonicalRpRecord> {
        val starts = useCases.indices.filter { index -> useCases[index].indent == 4 && useCases[index].text.startsWith("- use_case_id:") }
        return starts.mapIndexed { position, start ->
            val end = starts.getOrNull(position + 1) ?: useCases.size
            val body = useCases.subList(start, end)
            val fields = linkedMapOf<String, Any>()
            fields["use_case_id"] = value(body.first().text.substringAfter(':').trim())
            var index = 1
            while (index < body.size) {
                val line = body[index]
                if (line.indent != 6 || ':' !in line.text) { index++; continue }
                val key = line.text.substringBefore(':')
                val remainder = line.text.substringAfter(':').trim()
                when {
                    remainder.isNotEmpty() -> fields[key] = value(remainder)
                    key == "allowed_attributes" -> {
                        val items = mutableListOf<String>()
                        index++
                        while (index < body.size && body[index].indent == 8 && body[index].text.startsWith("- ")) {
                            items += value(body[index].text.removePrefix("- ")) as String
                            index++
                        }
                        fields[key] = items
                        continue
                    }
                    key == "recipients" -> {
                        val recipients = mutableListOf<Map<String, Any>>()
                        index++
                        while (index < body.size && body[index].indent >= 8) {
                            require(body[index].indent == 8 && body[index].text.startsWith("- id:"))
                            val recipient = linkedMapOf<String, Any>("id" to value(body[index].text.substringAfter(':').trim()))
                            index++
                            while (index < body.size && body[index].indent == 10) {
                                recipient[body[index].text.substringBefore(':')] = value(body[index].text.substringAfter(':').trim())
                                index++
                            }
                            require(recipient.keys == setOf("id", "name_bg", "name_en"))
                            recipients += recipient
                        }
                        fields[key] = recipients
                        continue
                    }
                    else -> error("unsupported nested canonical RP field: $key")
                }
                index++
            }
            CanonicalRpRecord(fields)
        }
    }

    private fun value(raw: String): Any {
        val text = if (raw.length >= 2 && raw.first() == '"' && raw.last() == '"') {
            raw.substring(1, raw.length - 1).replace("\\\"", "\"").replace("\\\\", "\\")
        } else raw
        return when (text) {
            "true" -> true
            "false" -> false
            else -> text.toIntOrNull() ?: text
        }
    }

    private fun section(source: List<YLine>, indent: Int, key: String): List<YLine> {
        val start = source.indexOfFirst { it.indent == indent && it.text == "$key:" }
        require(start >= 0) { "missing canonical section: $key" }
        val end = (start + 1 until source.size).firstOrNull { source[it].indent <= indent } ?: source.size
        return source.subList(start + 1, end)
    }

    private fun scalar(source: List<YLine>, indent: Int, key: String): String {
        val prefix = "$key:"
        val matches = source.filter { it.indent == indent && it.text.startsWith(prefix) }
        require(matches.size == 1) { "canonical scalar is missing or duplicate: $key" }
        consumedLeafSourceLines += matches.single().sourceLine
        return value(matches.single().text.removePrefix(prefix).trim()) as? String
            ?: value(matches.single().text.removePrefix(prefix).trim()).toString()
    }

    private fun list(source: List<YLine>, indent: Int): List<String> {
        val items = source.filter { it.indent == indent && it.text.startsWith("- ") }
        consumedLeafSourceLines += items.map(YLine::sourceLine)
        return items.map { value(it.text.removePrefix("- ")) as String }
    }

    private fun listOrNone(source: List<YLine>, indent: Int, key: String): List<String> {
        val inline = source.singleOrNull { it.indent == indent && it.text.startsWith("$key:") }
        if (inline != null && inline.text.substringAfter(':').trim() == "NONE") return emptyList()
        return list(section(source, indent, key), indent + 2)
    }

    private fun itemByScalar(source: List<YLine>, indent: Int, key: String, value: String): List<YLine> {
        val starts = source.indices.filter { index ->
            source[index].indent == indent && source[index].text.startsWith("- $key:")
        }
        val start = starts.singleOrNull { index ->
            this.value(source[index].text.substringAfter(':').trim()).toString() == value
        } ?: error("missing canonical list row $key=$value")
        val end = (start + 1 until source.size).firstOrNull { source[it].indent <= indent } ?: source.size
        val firstAsScalar = YLine(source[start].sourceLine, indent + 2, source[start].text.removePrefix("- "))
        return listOf(firstAsScalar) + source.subList(start + 1, end)
    }

    private fun isLeaf(line: YLine): Boolean {
        val content = line.text.removePrefix("- ")
        return !line.text.endsWith(':') &&
            ((line.text.startsWith("- ") && ':' !in content) || ": " in content)
    }
}
