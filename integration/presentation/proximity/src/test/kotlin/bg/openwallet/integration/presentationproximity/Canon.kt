package bg.openwallet.integration.presentationproximity

internal object Canon {
    const val PROFILE_ID = "onboarding-synthetic-v1"
    const val RUN_ID = "AAAAAAAAAAAAAAAAAAAAAA"
    const val USE_CASE_ID = "RP-SYN-AGE-CHECK"
    const val RP_ID = "rp-syn-age-check"
    const val LEGAL_NAME_EN = "Synthetic proof-of-age verifier — test"
    const val SERVICE_ID = "urn:bgow:synthetic:service:age-check"
    const val SERVICE_INSTANCE_ID = "rp-syn-age-check-v1"
    const val ROUTE = "PROXIMITY_ISO_18013_5"
    const val PURPOSE = "SYNTHETIC_AGE_OVER_18_CHECK"
    const val PURPOSE_EN = "Verify only whether the person is at least 18 years old"
    const val POLICY_VERSION = "rp-syn-age-check-policy-v1"
    const val CONTROLLER_ID = "urn:bgow:synthetic:controller:age-check"
    const val CONTROLLER_NAME_EN = "Synthetic controller for the proof-of-age check — test"
    const val LAWFUL_BASIS = "NOT_APPLICABLE_SYNTHETIC"
    const val LAWFUL_BASIS_SOURCE = "SYNTHETIC_TEST_DECLARATION_NOT_LEGAL_APPROVAL"
    const val RECIPIENT_ID = "urn:bgow:synthetic:recipient:age-check-terminal"
    const val RECIPIENT_NAME_EN = "Synthetic proof-of-age terminal — test"
    const val RAW_RETENTION = "DELETE_AT_SESSION_END_MAX_15_MINUTES_NO_BACKUP"
    const val RESULT_RETENTION = "LOCAL_TYPED_BOOLEAN_DELETE_MAX_15_MINUTES_NO_BACKUP"
    const val TEST_MARKER_ROLE = "TEST_MARKER_NOT_LEGAL_BASIS"
    const val POLICY_DIGEST = "afcd7bc12355004614aa2d8ca306a23a233d922833aa87089713714c0dbb024c"
    const val DOCUMENT_TYPE = "eu.europa.ec.av.1"
    const val AGE_ATTRIBUTE = "age_over_18"
    const val READER_AUTH_EKU = "1.0.18013.5.1.6"
    const val FINAL_SESSION_STATUS = 20
    const val DEVICE_RESPONSE_STATUS = 0
    const val MAX_ROUND_TRIP_MILLIS = 30_000L
    const val MIN_RELEASE_MILLIS = 5_000L
    const val MAX_RELEASE_MILLIS = 5_100L

    val ATTRIBUTES = setOf(AGE_ATTRIBUTE)
    val REVIEW_ELEMENTS = linkedSetOf(
        "verified_rp_identity", "purpose", "exact_attributes", "controller", "lawful_basis_field",
        "recipients", "retention", "synthetic_test_marker",
    )
    val NO_ROUTE_IDS = listOf(
        "WALLET_TO_WALLET", "REMOTE_MDOC_DOWNGRADE", "REVERSE_RETRIEVAL", "SERVER_RETRIEVAL",
    )
    val FORBIDDEN_PRESENTATION_ROUTES = listOf(
        "wallet-provider://presentation", "pid-issuer://presentation", "rp-registry://presentation",
        "status-origin://presentation", "telemetry://presentation",
    )
    const val LOW_MAX_AGE_SECONDS = 86_400L
    const val ELEVATED_MAX_AGE_SECONDS = 3_600L
}
