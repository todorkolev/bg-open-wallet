package bg.openwallet.integration.presentationonline

import bg.openwallet.verifier.ValidationObservation

internal object Canon {
    const val PROFILE_ID = "onboarding-synthetic-v1"
    const val RUN_ID = "AAAAAAAAAAAAAAAAAAAAAA"
    const val USE_CASE_ID = "RP-SYN-EGOV-LOGIN"
    const val RP_ID = "rp-syn-egov-login"
    const val LEGAL_NAME_EN = "Synthetic e-government login service — test"
    const val SERVICE_ID = "urn:bgow:synthetic:service:egov-login"
    const val SERVICE_INSTANCE_ID = "rp-syn-egov-login-v1"
    const val ROUTE = "ONLINE_OPENID4VP"
    const val PURPOSE = "SYNTHETIC_EGOV_ACCOUNT_LOGIN"
    const val PURPOSE_EN = "Sign in to an isolated synthetic e-government service"
    const val POLICY_VERSION = "rp-syn-egov-login-policy-v1"
    const val CONTROLLER_ID = "urn:bgow:synthetic:controller:egov-login"
    const val CONTROLLER_NAME_EN = "Synthetic controller for the login service — test"
    const val LAWFUL_BASIS = "NOT_APPLICABLE_SYNTHETIC"
    const val LAWFUL_BASIS_SOURCE = "SYNTHETIC_TEST_DECLARATION_NOT_LEGAL_APPROVAL"
    const val RECIPIENT_ID = "urn:bgow:synthetic:recipient:egov-login-service"
    const val RECIPIENT_NAME_EN = "Synthetic login service — test"
    const val RAW_RETENTION = "DELETE_AFTER_ONE_PARSE_MAX_15_MINUTES_NO_BACKUP"
    const val RESULT_RETENTION = "ONE_TIME_DELIVERY_DELETE_MAX_15_MINUTES_NO_BACKUP"
    const val TEST_MARKER_ROLE = "TEST_MARKER_NOT_LEGAL_BASIS"
    const val POLICY_DIGEST = "5abce93e9bc92f55059ed1e7d80535fa1d0d9f8e9ad72ac7eecb65a679160299"

    val ATTRIBUTES = linkedSetOf("family_name", "given_name", "personal_administrative_number")
    val REVIEW_ELEMENTS = linkedSetOf(
        "verified_rp_identity", "purpose", "exact_attributes", "controller", "lawful_basis_field",
        "recipients", "retention", "synthetic_test_marker",
    )
    val DISABLED_BRANCHES = linkedMapOf(
        "BROWSER" to ValidationObservation.UNSUPPORTED_CHANNEL,
        "COMBINED" to ValidationObservation.UNSUPPORTED_CHANNEL,
        "INTERMEDIARY" to ValidationObservation.UNSUPPORTED_CHANNEL,
        "ZKP" to ValidationObservation.UNSUPPORTED_ZKP,
        "REPRESENTATION" to ValidationObservation.UNSUPPORTED_REPRESENTATION,
        "PAYMENT_SCA" to ValidationObservation.UNSUPPORTED_PAYMENT_SCA,
    )
    val FORBIDDEN_PRESENTATION_ROUTES = listOf(
        "wallet-provider://presentation", "pid-issuer://presentation", "rp-registry://presentation",
        "status-origin://presentation", "telemetry://presentation",
    )

    const val REQUEST_TTL_SECONDS = 300L
    const val RAW_RESPONSE_TTL_SECONDS = 900L
    const val RESULT_TTL_SECONDS = 900L
    const val REPLAY_TTL_SECONDS = 86_400L
    const val LOW_MAX_AGE_SECONDS = 86_400L
    const val ELEVATED_MAX_AGE_SECONDS = 3_600L
    const val MAX_SKEW_SECONDS = 300L
}
