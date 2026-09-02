package bg.openwallet.integration.presentationproximity

import java.nio.file.Files
import java.nio.file.Path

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
    private val proximity = CanonicalProximity.load()
    val DOCUMENT_TYPE = proximity.scalar("requested_doc_type")
    val AGE_ATTRIBUTE = proximity.requestedElement
    val READER_AUTH_EKU = proximity.scalar("reader_certificate_extended_key_usage_oid")
    val FINAL_SESSION_STATUS = proximity.scalar("final_session_data_status").toInt()
    val DEVICE_RESPONSE_STATUS = proximity.scalar("device_response_status").toInt()
    val MAX_ROUND_TRIP_MILLIS = proximity.scalar("ble_connection_timeout_seconds").toLong() * 1_000L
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

private class CanonicalProximity private constructor(private val lines: List<String>) {
    fun scalar(key: String): String {
        val prefix = "    $key:"
        val matches = lines.filter { it.startsWith(prefix) && it.takeWhile { c -> c == ' ' }.length == 4 }
        check(matches.size == 1) { "canonical proximity scalar absent or repeated: $key" }
        return matches.single().removePrefix(prefix).trim().removeSurrounding("\"")
    }

    val requestedElement: String
        get() {
            val start = lines.indexOf("    requested_elements:")
            check(start >= 0) { "canonical requested_elements absent" }
            return lines.drop(start + 1).first { it.takeWhile { c -> c == ' ' }.length == 6 }
                .trim().removeSuffix(":")
        }

    companion object {
        fun load(): CanonicalProximity {
            val override = System.getenv("BGOW_PROXIMITY_CANON")?.let(Path::of)
            val staged = Path.of("baseline/test-profiles/onboarding-synthetic-v1.yaml").toAbsolutePath().normalize()
            val mounted = Path.of("/workspace/baseline/test-profiles/onboarding-synthetic-v1.yaml")
            val path = listOfNotNull(override, staged, mounted).firstOrNull { Files.isRegularFile(it) }
                ?: error("canonical proximity profile is absent")
            val all = Files.readAllLines(path)
            val start = all.indexOf("  iso_18013_5_proximity:")
            check(start >= 0) { "canonical proximity section absent" }
            val end = ((start + 1) until all.size).firstOrNull { index ->
                all[index].isNotBlank() && all[index].takeWhile { it == ' ' }.length <= 2
            } ?: all.size
            return CanonicalProximity(all.subList(start + 1, end))
        }
    }
}
