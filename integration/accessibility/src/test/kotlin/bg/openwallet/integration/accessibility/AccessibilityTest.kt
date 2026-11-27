package bg.openwallet.integration.accessibility

import bg.openwallet.androidwallet.AccessibilityRole
import bg.openwallet.androidwallet.BilingualText
import bg.openwallet.androidwallet.CertificationAssertion
import bg.openwallet.androidwallet.CriticalFlow
import bg.openwallet.androidwallet.ShellSurface
import bg.openwallet.androidwallet.WalletLocale
import bg.openwallet.androidwallet.WalletShell
import java.nio.charset.StandardCharsets
import java.nio.file.Files

private data class Regression(val name: String, val body: () -> Unit)

private val coreTestNames = setOf(
    "profile-oracle-and-coverage-matrix",
    "obligations-are-total-and-executable",
    "deferrals-are-enforced-and-self-invalidating",
    "android-core-bilingual-deterministic-semantics",
    "claim-boundary-and-canonical-evidence",
)

private val regressions: List<Regression> = listOf(
    Regression("profile-oracle-and-coverage-matrix") {
        val profile = Canon.profile()
        checkThat(profile.profileId == "synthetic-accessibility-v1", "CANON_PROFILE_ID_MISMATCH")
        checkThat(profile.languages == setOf("bg", "en"), "CANON_LANGUAGES_MISMATCH")
        checkThat(
            profile.assistiveLanes == setOf(
                "ANDROID_TALKBACK", "IOS_VOICEOVER", "WEB_NVDA_FIREFOX", "WEB_VOICEOVER_SAFARI",
            ),
            "CANON_ASSISTIVE_LANES_MISMATCH",
        )
        checkThat(profile.reflowCssPixels == 320, "CANON_REFLOW_MISMATCH")
        checkThat(profile.zoomPercent == 200, "CANON_ZOOM_MISMATCH")
        checkThat(profile.normalContrast == 4.5, "CANON_NORMAL_CONTRAST_MISMATCH")
        checkThat(profile.largeContrast == 3.0, "CANON_LARGE_CONTRAST_MISMATCH")
        CoverageEvidence.verify(
            Canon.module.resolve("accessibility-coverage.tsv"),
            CoverageExpectation(profile.criticalFlows, profile.languages, Canon.selfCareFlows, Canon.verifierFlows),
        )
    },
    Regression("obligations-are-total-and-executable") {
        val browserRunner = Files.readString(Canon.module.resolve("browser-suite.mjs"))
        val gradleRunner = Files.readString(Canon.module.resolve("build.gradle.kts"))
        checkThat("startPortalFixture" in browserRunner &&
            "portalHttp" in browserRunner &&
            "writePortalFixtureClasspath" in gradleRunner, "WEB_BFF_FIXTURES_NOT_REGISTERED")
        Canon.externalTestNames.forEach { test ->
            val registered = if (test.startsWith("web-")) {
                "[\"$test\"," in browserRunner
            } else {
                test == "ios-core-bilingual-deterministic-semantics" &&
                    "IOSWalletCoreTests.testAC1BilingualAccessibleShellEncryptedBoundariesAndPayloadFreeTelemetry" in gradleRunner
            }
            checkThat(registered, "EXTERNAL_TEST_NOT_REGISTERED:$test")
        }
        ObligationEvidence.verify(
            Canon.module.resolve("accessibility-obligations.tsv"),
            Canon.requiredObligations,
            coreTestNames + Canon.externalTestNames,
        )
    },
    Regression("deferrals-are-enforced-and-self-invalidating") {
        DeferralEvidence.verify(
            Canon.module.resolve("accessibility-deferrals.tsv"),
            Canon.root,
            Canon.expectedDeferrals,
        )
    },
    Regression("android-core-bilingual-deterministic-semantics") {
        val profile = Canon.profile()
        val flows = profile.criticalFlows.associateWith(::androidFlow)
        checkThat(flows.size == profile.criticalFlows.size, "ANDROID_CANON_FLOW_MAPPING_GAP")
        val labelsByLocale = mutableMapOf<String, MutableSet<String>>()
        for (localeName in profile.languages) {
            val locale = when (localeName) {
                "bg" -> WalletLocale.BG
                "en" -> WalletLocale.EN
                else -> error("ANDROID_CANON_LOCALE_UNMAPPED:$localeName")
            }
            val labels = labelsByLocale.getOrPut(localeName) { mutableSetOf() }
            for ((canonFlow, flow) in flows) {
                val elements = WalletShell.render(locale, flow, CertificationAssertion.ABSENT)
                checkThat(
                    elements.map { it.surface } == listOf(
                        ShellSurface.TITLE,
                        ShellSurface.FLOW_ACTION, ShellSurface.STATUS,
                    ),
                    "ANDROID_FOCUS_ORDER:$canonFlow:$localeName",
                )
                checkThat(
                    elements.map { it.role } == listOf(
                        AccessibilityRole.HEADER,
                        AccessibilityRole.BUTTON, AccessibilityRole.STATUS,
                    ),
                    "ANDROID_ROLE_ORDER:$canonFlow:$localeName",
                )
                checkThat(elements.all { it.text.isNotBlank() && it.accessibleName == it.text }, "ANDROID_ACCESSIBLE_NAME:$canonFlow:$localeName")
                checkThat(elements.none { it.colorOnlyMeaning }, "ANDROID_COLOUR_ONLY_CUE:$canonFlow:$localeName")
                checkThat(elements.all { it.error == null }, "ANDROID_SUCCESS_ERROR_STATE:$canonFlow:$localeName")
                checkThat(elements.single { it.surface == ShellSurface.STATUS }.state == "READY", "ANDROID_STATE:$canonFlow:$localeName")
                labels += elements.single { it.surface == ShellSurface.FLOW_ACTION }.text
            }
            checkThat(labels.size == profile.criticalFlows.size, "ANDROID_DYNAMIC_FLOW_TEXT:$localeName")
        }
        for (flow in profile.criticalFlows) {
            val android = requireNotNull(flows[flow])
            val bg = WalletShell.render(WalletLocale.BG, android, CertificationAssertion.ABSENT)
                .single { it.surface == ShellSurface.FLOW_ACTION }.text
            val en = WalletShell.render(WalletLocale.EN, android, CertificationAssertion.ABSENT)
                .single { it.surface == ShellSurface.FLOW_ACTION }.text
            checkThat(bg != en, "ANDROID_BILINGUAL_TEXT_COLLAPSED:$flow")
        }
        expectFailure("both Bulgarian and English text are required") { BilingualText("", "English") }
    },
    Regression("claim-boundary-and-canonical-evidence") {
        val profile = Canon.profile()
        checkThat(profile.legalClaim == "PROHIBITED", "CANON_LEGAL_CLAIM_NOT_PROHIBITED")
        checkThat(profile.humanClaim == "PROHIBITED", "CANON_HUMAN_CLAIM_NOT_PROHIBITED")
        exactJcs("accessibility-composition-v1.jcs.json", Canon.compositionJcs)
        exactJcs("accessibility-expected-results-v1.jcs.json", Canon.expectedResultsJcs)
        val readme = Files.readString(Canon.module.resolve("README.md"))
        checkThat("not a legal-conformance claim" in readme, "EVIDENCE_LEGAL_BOUNDARY_MISSING")
        checkThat("not a human-subject result" in readme, "EVIDENCE_HUMAN_BOUNDARY_MISSING")
        checkThat("not a pilot result" in readme, "EVIDENCE_PILOT_BOUNDARY_MISSING")
    },
)

private val testRegistryIsExact = regressions.map { it.name }.toSet() == coreTestNames

private fun androidFlow(name: String): CriticalFlow = when (name) {
    "WALLET_UNIT_ACTIVATION" -> CriticalFlow.UNIT_ACTIVATION
    "PID_ISSUANCE_AND_ACTIVATION" -> CriticalFlow.PID_ISSUANCE_ACTIVATION
    "ONLINE_PRESENTATION_AUTHORIZATION" -> CriticalFlow.ONLINE_AUTHORIZATION
    "PROXIMITY_PRESENTATION_AUTHORIZATION" -> CriticalFlow.PROXIMITY_AUTHORIZATION
    "LOST_UNIT_HOLD_REVOCATION_REPLACEMENT" -> CriticalFlow.LOST_UNIT_REPLACEMENT
    "SELFCARE_RECOVERY" -> CriticalFlow.SELF_CARE_RECOVERY
    "SYNTHETIC_DEVICE_SIGNING_AND_VALIDATION" -> CriticalFlow.SYNTHETIC_SIGNING_VALIDATION
    "RIGHTS_AND_SUPPORT_HANDOFF" -> CriticalFlow.RIGHTS_SUPPORT_HANDOFF
    else -> error("ANDROID_CANON_FLOW_UNMAPPED:$name")
}

private fun exactJcs(filename: String, expected: String) {
    val bytes = Files.readAllBytes(Canon.module.resolve(filename))
    checkThat(bytes.isNotEmpty() && bytes[0] != 0xef.toByte(), "JCS_BOM:$filename")
    checkThat(bytes.none { it == '\n'.code.toByte() || it == '\r'.code.toByte() }, "JCS_TRAILING_OR_EMBEDDED_NEWLINE:$filename")
    checkThat(bytes.contentEquals(expected.toByteArray(StandardCharsets.UTF_8)), "JCS_CANONICAL_BYTES_MISMATCH:$filename")
}

private fun expectFailure(reason: String, action: () -> Unit) {
    val failure = runCatching(action).exceptionOrNull() ?: error("EXPECTED_FAILURE_NOT_REACHED:$reason")
    checkThat(failure.message?.contains(reason) == true, "EXPECTED_FAILURE_REASON_MISMATCH:$reason:${failure.message}")
}

private fun checkThat(condition: Boolean, reason: String) {
    if (!condition) error(reason)
}

fun main(args: Array<String>) {
    checkThat(testRegistryIsExact, "CORE_TEST_REGISTRY_MISMATCH")
    val selected = args.toList().windowed(2).firstOrNull { it.first() == "--test" }?.last()
    val runnable = if (selected == null) regressions else regressions.filter { it.name == selected }
    checkThat(runnable.isNotEmpty(), "UNKNOWN_ACCESSIBILITY_TEST:${selected ?: "all"}")
    for (regression in runnable) {
        regression.body()
        println("ACCESSIBILITY_TEST PASS ${regression.name}")
    }
    println("ACCESSIBILITY_CORE PASS tests=${runnable.size}")
}
