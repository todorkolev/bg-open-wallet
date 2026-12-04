package bg.openwallet.integration.attestation

import bg.openwallet.attestationprovider.FailureReason as AttestFailureReason
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant

internal object Canon {
    private val sealedWorkspace = Path.of("/workspace")
    val root: Path = if (Files.isRegularFile(sealedWorkspace.resolve("settings.gradle.kts"))) sealedWorkspace
        else Path.of("../..").toAbsolutePath().normalize()
    val composition: Path = Path.of("attestation-composition-v1.jcs.json").toAbsolutePath().normalize()
    val obligations: Path = Path.of("attestation-obligations.tsv").toAbsolutePath().normalize()
    val expectedResults: Path = Path.of("attestation-expected-results-v1.jcs.json").toAbsolutePath().normalize()
    val profile: Path = root.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml")
    val profileWire: ProfileWire by lazy { ProfileWire.load(profile) }

    // Exact parent E2E-selected SVC-CATALOG manifest bytes, retained here as an
    // independent literal so a positive E2E-selected specimen can be
    // materialised without reading the FULL-selected repository manifest.
    val e2eSelectedCatalogueManifest: ByteArray =
        ("{\"component_id\":\"SVC-CATALOG\",\"execution_overlays\":[]," +
            "\"implementation_locks\":[],\"profile_id\":\"onboarding-synthetic-v1\",\"schema_version\":1}")
            .toByteArray(Charsets.UTF_8)
    const val e2eSelectedCatalogueManifestSha256 =
        "83dfcb473edbb8d0c8096e6a9568db9eaafbb1b7bcb259f1b52c9853a50752c5"
    const val fullSelectedCatalogueManifestSha256 =
        "4ab87c8f97c988c6f05263f7726b582188a7da426482156004ff61375a53c24a"

    const val rootProfileId = "onboarding-synthetic-v1"
    const val profileId = "synthetic-proof-of-age-mdoc-v1"
    const val runId = "AQIDBAUGBwgJCgsMDQ4PEA"
    const val issuer = "https://attest.bg-open-wallet.test"
    const val pidIssuer = "https://pid.bg-open-wallet.test"
    const val clientId = "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1"
    const val configurationId = "synthetic_proof_of_age_mdoc_v1"
    const val scope = "proof_of_age_replenishment"
    const val docType = "eu.europa.ec.av.1"
    const val namespace = "eu.europa.ec.av.1"
    const val element = "age_over_18"
    const val batchSize = 30
    const val technicalValidityDays = 30L
    const val nonceRequestBytes = 16_384
    const val nonceResponseBytes = 16_384
    const val walletRequestBytes = 65_536
    const val walletResponseBytes = 65_536
    const val refreshRequestBytes = 65_536
    const val refreshResponseBytes = 32_768
    const val grantRequestBytes = 16_384
    const val grantResponseBytes = 16_384
    const val credentialRequestBytes = 65_536
    const val credentialResponseBytes = 1_048_576
    const val retirementRequestBytes = 32_768
    const val retirementResponseBytes = 32_768
    const val releaseMinimumMillis = 5_000L
    const val releaseMaximumMillis = 5_100L
    const val drainingBarrierSeconds = 120L
    const val syntheticOutcome = "SYNTHETIC_ONLY"

    val now: Instant = Instant.parse("2026-08-24T12:00:05Z")
    val plannedTeardown: Instant = bg.openwallet.integration.onboarding.Canon.plannedTeardown
    val statusExpiresAt: Instant = plannedTeardown.plusSeconds(31 * 24 * 3600L)
    val componentIds = listOf("SVC-WP", "SVC-PID", "SVC-ATTEST", "SVC-STATUS")
    val disabledBoundaries = setOf(
        "ADP-MATCH", "REAL_AUTHENTIC_SOURCE_PROVIDER", "REAL_IDENTITY_PROOFING_PROVIDER", "SVC-CATALOG", "WUS",
    )
    val initialConnections = listOf("SVC_ATTEST_C_NONCE", "SVC_WP_WIA_KA", "SVC_PID_TOKEN_REFRESH",
        "SVC_PID_DERIVATION_GRANT", "SVC_ATTEST_BATCH_CREDENTIAL")
    val dailyConnections = initialConnections + "SVC_STATUS_PRIOR_GENERATION_RETIREMENT"
    val exactBodySizes = linkedMapOf(
        "SVC_ATTEST_C_NONCE_REQUEST" to nonceRequestBytes,
        "SVC_ATTEST_C_NONCE_RESPONSE" to nonceResponseBytes,
        "SVC_WP_WIA_KA_REQUEST" to walletRequestBytes,
        "SVC_WP_WIA_KA_RESPONSE" to walletResponseBytes,
        "SVC_PID_TOKEN_REFRESH_REQUEST" to refreshRequestBytes,
        "SVC_PID_TOKEN_REFRESH_RESPONSE" to refreshResponseBytes,
        "SVC_PID_DERIVATION_GRANT_REQUEST" to grantRequestBytes,
        "SVC_PID_DERIVATION_GRANT_RESPONSE" to grantResponseBytes,
        "SVC_ATTEST_BATCH_CREDENTIAL_REQUEST" to credentialRequestBytes,
        "SVC_ATTEST_BATCH_CREDENTIAL_RESPONSE" to credentialResponseBytes,
        "SVC_STATUS_PRIOR_GENERATION_RETIREMENT_REQUEST" to retirementRequestBytes,
        "SVC_STATUS_PRIOR_GENERATION_RETIREMENT_RESPONSE" to retirementResponseBytes,
    )
    val forbiddenIdentityFields = setOf("person", "pid_credential", "derivation_reference", "birth_date", "exact_age")
    val forbiddenRoutes = listOf("/eaa", "/pubeaa", "/qeaa", "/zkp", "/representations", "/catalogue",
        "/matching", "/external-issuer", "/real-source", "/qualification")
    val attestationReasons = setOf(
        AttestFailureReason.WRONG_ENDPOINT, AttestFailureReason.WRONG_KEY, AttestFailureReason.WRONG_TIME,
        AttestFailureReason.WRONG_ATH, AttestFailureReason.WRONG_HEADER, AttestFailureReason.WRONG_BODY,
        AttestFailureReason.WRONG_RUN, AttestFailureReason.INVALID_NONCE, AttestFailureReason.INVALID_PROOF,
        AttestFailureReason.SECOND_INVALID_NONCE,
        AttestFailureReason.NONCE_CAPACITY,
        AttestFailureReason.REPLAY, AttestFailureReason.CONFLICT, AttestFailureReason.EXPIRED,
        AttestFailureReason.STATUS_UNAVAILABLE, AttestFailureReason.SIGNER_UNAVAILABLE, AttestFailureReason.TERMINAL_GONE,
    )
}

internal data class ProfileWire(
    val profileId: String,
    val docType: String,
    val namespace: String,
    val batchSize: Int,
    val element: String,
    val technicalValidityDays: Long,
    val releaseMinimumMillis: Long,
    val releaseMaximumMillis: Long,
    val initialConnectionCount: Int,
    val dailyConnectionCount: Int,
    val exactBodySizes: Map<String, Int>,
) {
    companion object {
        fun load(path: Path): ProfileWire {
            val source = Files.readString(path)
            val poa = source.substringAfter("proof_of_age:\n").substringBefore("\nprotocols:\n")
            fun scalar(key: String, occurrence: Int = 0): String {
                val values = Regex("""(?m)^\s+$key: "?([^"\n]+)"?$""").findAll(poa)
                    .map { it.groupValues[1].trim() }.toList()
                check(values.size > occurrence) { "canonical PoA $key is missing" }
                return values[occurrence]
            }
            val elementBlock = poa.substringAfter("  elements:\n").substringBefore("  other_elements:")
            val element = Regex("(?m)^\\s{4}([a-z0-9_]+): BOOLEAN_ISSUER_SIGNED_REQUIRED$")
                .findAll(elementBlock).map { it.groupValues[1] }.single()
            val release = poa.substringAfter("      server_response_release_window_milliseconds_after_complete_request_body_by_server_monotonic_clock:\n")
                .substringBefore("      maximum_request_to_response_monotonic_seconds:")
            val initial = scalar("initial_exchange_order_and_connection_count")
            val daily = scalar("daily_exchange_order_and_connection_count")
            val sizes = poa.substringAfter("      exact_encoded_body_bytes_by_message:\n")
                .substringBefore("      content_length:")
                .lineSequence().filter(String::isNotBlank).associate { line ->
                    val fields = line.trim().split(Regex(":\\s+"), limit = 2)
                    fields[0] to fields[1].toInt()
                }
            return ProfileWire(
                scalar("profile_id"), scalar("doc_type"), scalar("namespace"), scalar("batch_size").toInt(), element,
                scalar("technical_validity_days").toLong(),
                Regex("(?m)^\\s+minimum_inclusive: (\\d+)$").find(release)!!.groupValues[1].toLong(),
                Regex("(?m)^\\s+maximum_inclusive: (\\d+)$").find(release)!!.groupValues[1].toLong(),
                Regex("EXACTLY_(FIVE|5)_CONNECTIONS").find(initial)?.let { 5 } ?: error("initial count absent"),
                Regex("EXACTLY_(SIX|6)_CONNECTIONS").find(daily)?.let { 6 } ?: error("daily count absent"),
                sizes,
            )
        }
    }
}
