package bg.openwallet.integration.onboarding

import bg.openwallet.pidprovider.FailureReason
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant

internal object Canon {
    private val sealedWorkspace = Path.of("/workspace")
    val root: Path = if (Files.isRegularFile(sealedWorkspace.resolve("settings.gradle.kts"))) sealedWorkspace
        else Path.of("../..").toAbsolutePath().normalize()
    val composition: Path = Path.of("onboarding-composition-v1.jcs.json").toAbsolutePath().normalize()
    val obligations: Path = Path.of("onboarding-obligations.tsv").toAbsolutePath().normalize()
    val expectedResults: Path = Path.of("onboarding-expected-results-v1.jcs.json").toAbsolutePath().normalize()
    val profile: Path = root.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml")
    val personas: Path = root.resolve("packages/testkit/onboarding/fixtures/onboarding-personas-v1.json")
    val profileWire: ProfileWire by lazy { ProfileWire.load(profile) }

    const val profileId = "onboarding-synthetic-v1"
    const val runId = "AQIDBAUGBwgJCgsMDQ4PEA"
    const val issuer = "https://pid.bg-open-wallet.test"
    const val clientId = "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1"
    const val walletName = "bg-open-wallet-synthetic"
    const val walletVersion = "synthetic-e2e-v1"
    const val walletLink = "https://wallet.bg-open-wallet.test/info"
    const val walletCertificationUri = "https://certification.bg-open-wallet.test/wallet-solution/v1"
    const val keyCertificationUri = "https://certification.bg-open-wallet.test/key-storage/v1"
    const val wiaType = "oauth-client-attestation+jwt"
    const val wiaPopType = "oauth-client-attestation-pop+jwt"
    const val kaType = "key-attestation+jwt"
    const val credentialProofType = "openid4vci-proof+jwt"
    const val dpopType = "dpop+jwt"
    const val poaDpopProofType = "application/vnd.bg-open-wallet.proof-of-age-replenishment-dpop-proof+jwt"
    const val proofOfAgeScope = "proof_of_age_replenishment"
    const val mdocConfiguration = "pid_mdoc_v1"
    const val sdJwtConfiguration = "pid_sd_jwt_vc_v1"
    const val mdocScope = "pid_mdoc"
    const val sdJwtScope = "pid_sd_jwt_vc"
    const val mdocType = "eu.europa.ec.eudi.pid.1"
    const val sdJwtType = "urn:eudi:pid:1"
    const val mdocNamespace = "eu.europa.ec.eudi.pid.1"
    const val activationDomain = "BGOW_PID_PAIR_ACTIVATION_V1"
    const val activationProofType = "application/vnd.bg-open-wallet.pid-pair-activation-proof.v1+jws"
    const val orderedPairDomain = "BGOW_PID_ORDERED_PAIR_V1"
    const val initialStatusReference = "NONE_INITIAL"
    const val consentType = "application/vnd.bg-open-wallet.poa-consent-decision.v1+jwt"
    const val invalidationType = "application/vnd.bg-open-wallet.unit-invalidation-receipt.v1+jwt"
    const val cleanupType = "application/vnd.bg-open-wallet.wallet-cleanup-receipt.v1+jwt"
    const val syntheticOutcome = "SYNTHETIC_ONLY"
    const val assuranceClaim = "NONE"
    const val syntheticLane = "SYNTHETIC_TEST"
    const val technicalValidityDays = 30L

    val now: Instant = Instant.parse("2026-08-24T12:00:00Z")
    val plannedTeardown: Instant = now.plusSeconds(10 * 24 * 3600L)
    val statusExpiresAt: Instant = plannedTeardown.plusSeconds(31 * 24 * 3600L)
    val componentIds = listOf("SVC-WP", "SVC-PID", "SVC-ATTEST", "SVC-STATUS")
    val disabledBoundaries = setOf(
        "ADP-MATCH", "REAL_AUTHENTIC_SOURCE_PROVIDER", "REAL_IDENTITY_PROOFING_PROVIDER", "SVC-CATALOG", "WUS",
    )
    // The functional persona set is canon-derived, so its cardinality is read
    // from the machine profile at assertion time rather than restated here. A
    // second copy of the number in this object would make the canonical read
    // inert: the fixture and the literal would drift together and agree.
    val canonicalPersonaCount: Int by lazy { readCanonicalPersonaCount(profile) }

    // What DOES stay an independent literal is the part scenarios and journeys
    // bind to: the three historical representatives BGOW-001.03 materialised,
    // the locale domain, and the supported initial-phase combinations. Those
    // are contracts of this suite, not counts of a fixture.
    val anchoredPersonaLocales = mapOf(
        "PERSONA-ONBOARDING-01" to "bg-BG",
        "PERSONA-ONBOARDING-02" to "bg-BG",
        "PERSONA-ONBOARDING-03" to "en-GB",
    )
    val personaLocaleDomain = setOf("bg-BG", "en-GB")
    const val syntheticIdentifierPrefix = "SYN-"
    val supportedPhaseCombinations: Set<List<String>> = setOf(
        listOf(
            "UNIT_UNREGISTERED", "ACCOUNT_ABSENT", "RECOVERY_UNCONFIGURED",
            "PROOFING_NOT_STARTED", "ISSUANCE_NOT_STARTED", "ACTIVATION_NOT_STARTED",
        ),
        listOf(
            "UNIT_REGISTERED", "ACCOUNT_PRESENT", "RECOVERY_CONFIGURED",
            "PROOFING_NOT_STARTED", "ISSUANCE_NOT_STARTED", "ACTIVATION_NOT_STARTED",
        ),
        listOf(
            "UNIT_REGISTERED", "ACCOUNT_PRESENT", "RECOVERY_CONFIGURED",
            "PROOFING_VERIFIED", "ISSUANCE_AUTHORIZED", "ACTIVATION_NOT_STARTED",
        ),
    )
    val orderedConfigurations = listOf("PID_MDOC", "PID_SD_JWT_VC")
    val activationKinds = setOf("INITIAL", "ORDINARY_REISSUANCE", "LOST_UNIT_REPLACEMENT")
    /** Production input. This object is never used as the review oracle. */
    val sourceClaims: Map<String, Any> = linkedMapOf(
        "family_name" to "Синтетичен",
        "given_name" to "Тест",
        "birth_date" to "1990-02-03",
        "birth_place" to linkedMapOf("country" to "BG", "locality" to "Синтетичен град"),
        "nationality" to listOf("BG"),
        "issuing_authority" to "BGOW synthetic issuer",
        "issuing_country" to "BG",
        "portrait" to byteArrayOf(0xff.toByte(), 0xd8.toByte(), 0xff.toByte(), 0xd9.toByte()),
        "personal_administrative_number" to "SYN-ISSUANCE",
    )
    /** Independent persona literals. This object is never fed to CanonicalPidSource. */
    val expectedPersonaClaims: Map<String, Any> = linkedMapOf(
        "family_name" to "Синтетичен",
        "given_name" to "Тест",
        "birth_date" to "1990-02-03",
        "nationality" to listOf("BG"),
        "issuing_authority" to "BGOW synthetic issuer",
    )
    val mdocWireNames = mapOf(
        "family_name" to "family_name",
        "given_name" to "given_name",
        "birth_date" to "birth_date",
        "birth_place" to "place_of_birth",
        "nationality" to "nationality",
        "issuing_authority" to "issuing_authority",
        "issuing_country" to "issuing_country",
        "portrait" to "portrait",
        "personal_administrative_number" to "personal_administrative_number",
    )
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

    val sdJwtWireNames = mapOf(
        "family_name" to "family_name",
        "given_name" to "given_name",
        "birth_date" to "birthdate",
        "birth_place" to "place_of_birth",
        "nationality" to "nationalities",
        "issuing_authority" to "issuing_authority",
        "issuing_country" to "issuing_country",
        "portrait" to "picture",
        "personal_administrative_number" to "personal_administrative_number",
    )
    val pidReasons = setOf(
        FailureReason.WRONG_ENDPOINT, FailureReason.WRONG_KEY, FailureReason.WRONG_JKT,
        FailureReason.WRONG_TIME, FailureReason.WRONG_ATH, FailureReason.WRONG_HEADER,
        FailureReason.WRONG_BODY, FailureReason.KEY_REUSE, FailureReason.MIXED_BATCH,
        FailureReason.REPLAY, FailureReason.WRONG_RUN, FailureReason.INVALID_NONCE,
        FailureReason.SECOND_INVALID_NONCE, FailureReason.NONCE_CAPACITY, FailureReason.AMBIGUOUS_FAILURE,
        FailureReason.WRONG_ORDER, FailureReason.EXPIRED, FailureReason.CONFLICT,
        FailureReason.PARTIAL_ACTIVATION, FailureReason.PENDING, FailureReason.WIA_REUSE,
        FailureReason.SIGNER_REPLACED, FailureReason.SIGNER_UNAVAILABLE,
    )
    val fullMatchingPidReasons = setOf(
        FailureReason.MATCHING_NO_MATCH, FailureReason.MATCHING_AMBIGUOUS, FailureReason.MATCHING_INSUFFICIENT,
        FailureReason.MATCHING_DISABLED, FailureReason.MATCHING_WRONG_PURPOSE, FailureReason.MATCHING_WRONG_PROFILE,
        FailureReason.MATCHING_TRANSACTION_BINDING_MISMATCH, FailureReason.MATCHING_SOURCE_NOT_ALLOWLISTED,
        FailureReason.MATCHING_REPLAY_MARKER_CONFLICT, FailureReason.MATCHING_STALE, FailureReason.MATCHING_SOURCE_UNAVAILABLE,
    )
    val walletFaultCodes = setOf(
        "WUA_REPLAY", "WUA_BINDING_FAILED", "WUA_DEVICE_EVIDENCE_SIGNATURE_INVALID",
        "WUA_DEVICE_EVIDENCE_INVALID", "WUA_NON_SYNTHETIC_ADMISSION_REJECTED", "WUA_ISSUER_AUTHENTICATION_FAILED",
        "WUA_NONCE_BINDING_MISMATCH", "WUA_KEY_BINDING_MISMATCH", "WUA_PID_FORMAT_ORDER_INVALID",
        "WUA_AMBIGUOUS_RESULT", "WUA_WUS_DISABLED",
    )
    // AC6: required entry points, not a frozen full present set. A later Run 2
    // task may add a public method; removing one of these is still a regression.
    val walletRequiredMethods = setOf(
        "activate", "cancelBootstrap", "cleanup", "issue", "ready", "registerIssuerNonce", "rejectWusInvocation", "startBootstrap",
    )

    // The forbidden seam set this scenario owns. It is asserted as an absence,
    // and nothing outside it is frozen.
    val forbiddenSeamTokens = setOf("match", "catalog", "realprovider", "externalegress", "wus")
    val forbiddenSeamExceptions = setOf("rejectWusInvocation")

    val pidRequiredMethods = setOf(
        "activate", "activationChallenge", "activationEndpoint", "ambiguousFailure", "authorize", "credential",
        "credentialEndpoint", "decideStatus", "grantPoa", "issuanceIdForRequestUri", "issuanceIdForToken", "metrics",
        "newTransactionId", "nonce", "nonceEndpoint", "oauthEndpoint", "par", "poaGrantEndpoint", "poaReleaseDelay",
        "purgeAtTeardown", "refreshPoa", "rejectCredentialRequest", "runId", "storeView", "token", "view",
    )
}

/**
 * Read the canonical functional persona count from the machine profile. Fail
 * closed: an absent, repeated or non-integer statement is an error here rather
 * than a default, because a defaulted count would be indistinguishable from a
 * correct one at exactly the assertion this feeds.
 */
private fun readCanonicalPersonaCount(path: Path): Int {
    val matches = Regex("(?m)^ {2}personas: ([0-9]+)$").findAll(Files.readString(path))
        .map { it.groupValues[1] }.toList()
    check(matches.size == 1) { "canonical functional persona count is missing or ambiguous" }
    return matches.single().toInt()
}

internal data class ProfileWire(
    val issuer: String,
    val clientId: String,
    val androidRedirectUri: String,
    val iosRedirectUri: String,
    val walletName: String,
    val mdocConfiguration: String,
    val mdocScope: String,
    val mdocType: String,
    val sdJwtConfiguration: String,
    val sdJwtScope: String,
    val sdJwtType: String,
    val proofOfAgeScope: String,
) {
    companion object {
        fun load(path: Path): ProfileWire {
            val source = Files.readString(path)
            fun unique(pattern: Regex, label: String): String {
                val matches = pattern.findAll(source).map { it.groupValues[1] }.toList()
                check(matches.size == 1) { "canonical profile $label is missing or ambiguous" }
                return matches.single()
            }
            val wire = source.substringAfter("  wire_profile:\n").substringBefore("  status:\n")
            fun wireBlock(start: String, end: String): String = wire.substringAfter(start).substringBefore(end)
            fun scalar(block: String, key: String): String {
                val matches = Regex("(?m)^\\s+$key: \\\"?([^\\\"\\n]+)\\\"?$").findAll(block)
                    .map { it.groupValues[1].trim() }.toList()
                check(matches.size == 1) { "canonical profile wire $key is missing or ambiguous" }
                return matches.single()
            }
            val mdoc = wireBlock("    mdoc:\n", "    sd_jwt_vc:\n")
            val sdJwt = wireBlock("    sd_jwt_vc:\n", "    canonical_claim_mapping:\n")
            val proofScopes = Regex("(?m)^\\s+scope: (proof_of_age_replenishment)$").findAll(source)
                .map { it.groupValues[1] }.toSet()
            check(proofScopes == setOf("proof_of_age_replenishment")) { "canonical PoA scope is missing" }
            return ProfileWire(
                unique(Regex("(?m)^\\s+pid_credential_issuer_identifier: \\\"([^\\\"]+)\\\"$"), "PID issuer"),
                unique(Regex("(?m)^\\s+client_id: \\\"(https://wallet\\.bg-open-wallet\\.test/oauth-client/synthetic-v1)\\\"$"), "client_id"),
                unique(Regex("(?m)^\\s+android_redirect_uri: \\\"([^\\\"]+)\\\"$"), "Android redirect"),
                unique(Regex("(?m)^\\s+ios_redirect_uri: \\\"([^\\\"]+)\\\"$"), "iOS redirect"),
                unique(Regex("(?m)^\\s+wallet_name: (bg-open-wallet-synthetic)$"), "wallet_name"),
                scalar(mdoc, "credential_configuration_id"), scalar(mdoc, "scope"), scalar(mdoc, "doc_type"),
                scalar(sdJwt, "credential_configuration_id"), scalar(sdJwt, "scope"), scalar(sdJwt, "vct"),
                proofScopes.single(),
            )
        }
    }
}
