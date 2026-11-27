package bg.openwallet.integration.accessibility

import java.nio.file.Files
import java.nio.file.Path

internal data class AccessibilityProfile(
    val profileId: String,
    val languages: Set<String>,
    val criticalFlows: Set<String>,
    val assistiveLanes: Set<String>,
    val reflowCssPixels: Int,
    val zoomPercent: Int,
    val normalContrast: Double,
    val largeContrast: Double,
    val legalClaim: String,
    val humanClaim: String,
)

internal object Canon {
    private val sealedWorkspace = Path.of("/workspace")
    val root: Path =
        if (Files.isRegularFile(sealedWorkspace.resolve("settings.gradle.kts"))) sealedWorkspace
        else Path.of("../..").toAbsolutePath().normalize()

    val module: Path = root.resolve("integration/accessibility")

    val selfCareFlows = setOf(
        "LOST_UNIT_HOLD_REVOCATION_REPLACEMENT",
        "SELFCARE_RECOVERY",
        "RIGHTS_AND_SUPPORT_HANDOFF",
    )
    val verifierFlows = setOf(
        "ONLINE_PRESENTATION_AUTHORIZATION",
        "PROXIMITY_PRESENTATION_AUTHORIZATION",
    )

    val requiredObligations = setOf(
        "ACC-029-AC1", "ACC-029-AC2", "ACC-029-AC3", "ACC-029-AC4",
        "ACC-029-AC5", "ACC-029-AC6", "WAL-014",
    )

    val externalTestNames = setOf(
        "web-axe-pin-and-rules",
        "web-keyboard-reflow-zoom-contrast-ax",
        "web-dynamic-state-error-timeout-no-colour",
        "web-verifier-handoff",
        "ios-core-bilingual-deterministic-semantics",
    )

    val expectedDeferrals = mapOf(
        "ANDROID_TALKBACK" to DeferralExpectation("BGOW-001.48", "ACC-029-AC2"),
        "IOS_VOICEOVER" to DeferralExpectation("BGOW-001.49", "ACC-029-AC2"),
        "WEB_NVDA_FIREFOX" to DeferralExpectation("BGOW-001.48", "ACC-029-AC2"),
        "WEB_VOICEOVER_SAFARI" to DeferralExpectation("BGOW-001.49", "ACC-029-AC2"),
        "ANDROID_COMPOSE_ESPRESSO" to DeferralExpectation("BGOW-001.48", "ACC-029-AC4"),
        "IOS_XCUITEST_AUDIT" to DeferralExpectation("BGOW-001.49", "ACC-029-AC4"),
    )

    val compositionJcs =
        "{\"assistive_lanes\":[\"ANDROID_TALKBACK\",\"IOS_VOICEOVER\",\"WEB_NVDA_FIREFOX\",\"WEB_VOICEOVER_SAFARI\"]," +
            "\"core_lanes\":[\"ANDROID_CORE\",\"IOS_CORE\",\"SELFCARE_WEB\",\"VERIFIER_WEB\"]," +
            "\"profile_id\":\"synthetic-accessibility-v1\",\"surfaces\":{" +
            "\"ANDROID_CORE\":\"apps/android-wallet\",\"IOS_CORE\":\"apps/ios-wallet\"," +
            "\"SELFCARE_WEB\":\"apps/selfcare-portal\",\"VERIFIER_WEB\":\"apps/verifier\"},\"version\":1}"

    val expectedResultsJcs =
        "{\"assistive_technology_result\":\"DEFERRED_NOT_PASS\"," +
            "\"claims\":{\"human_subject_or_pilot\":false,\"legal_conformance\":false}," +
            "\"contrast\":{\"large_text_minimum\":3,\"normal_text_minimum\":4.5}," +
            "\"languages\":[\"bg\",\"en\"],\"native_instrumentation_result\":\"DEFERRED_NOT_PASS\"," +
            "\"native_shell_core_result\":\"PASS\"," +
            "\"profile_id\":\"synthetic-accessibility-v1\",\"version\":1,\"web\":{" +
            "\"keyboard_only\":\"PASS\",\"reflow_css_pixels\":320,\"zoom_percent\":200}}"

    fun profile(): AccessibilityProfile {
        val all = Files.readAllLines(root.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml"))
        val start = all.indexOfFirst { it == "accessibility:" }
        require(start >= 0) { "CANON_ACCESSIBILITY_SECTION_MISSING" }
        val section = all.drop(start + 1).takeWhile { it.isBlank() || it.startsWith(' ') }
        fun scalar(name: String): String {
            val prefix = "  $name: "
            return section.singleOrNull { it.startsWith(prefix) }?.removePrefix(prefix)
                ?: error("CANON_SCALAR_MISSING:$name")
        }
        fun list(name: String): Set<String> {
            val index = section.indexOf("  $name:")
            require(index >= 0) { "CANON_LIST_MISSING:$name" }
            return section.drop(index + 1).takeWhile { it.startsWith("    - ") }
                .map { it.removePrefix("    - ") }.toSet()
        }
        return AccessibilityProfile(
            profileId = scalar("profile_id"),
            languages = list("languages"),
            criticalFlows = list("critical_flows"),
            assistiveLanes = list("assistive_technology_matrix"),
            reflowCssPixels = scalar("web_reflow_css_pixels").toInt(),
            zoomPercent = scalar("web_zoom_percent").toInt(),
            normalContrast = scalar("normal_text_contrast_minimum").toDouble(),
            largeContrast = scalar("large_text_contrast_minimum").toDouble(),
            legalClaim = scalar("legal_conformance_claim"),
            humanClaim = scalar("human_subject_or_pilot_testing"),
        )
    }
}
