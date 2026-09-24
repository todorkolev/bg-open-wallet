package bg.openwallet.apps.operatorportal

import java.nio.charset.StandardCharsets
import java.nio.file.Path

private fun checkThat(condition: Boolean, message: String) {
    if (!condition) throw AssertionError(message)
}

private fun refusal(expected: String, case: String, body: () -> Unit) {
    try {
        body()
    } catch (failure: ComponentAdmissionRefusal) {
        checkThat(
            failure.reason == expected,
            "$case: expected $expected, observed ${failure.reason}",
        )
        return
    }
    throw AssertionError("$case: expected refusal $expected, observed acceptance")
}

private fun repositoryRoot(): Path =
    Path.of(System.getProperty("bgow.repository.root") ?: ".").toAbsolutePath().normalize()

private const val GRADLE_LOCK_ROW =
    """{"lock_kind":"NATIVE_LOCK","path":"gradle/verification-metadata.xml"}"""
private const val NPM_LOCK_ROW =
    """{"lock_kind":"NATIVE_LOCK","path":"package-lock.json"}"""

private const val AUTHORIZED_MANIFEST =
    """{"component_id":"APP-OPERATOR","execution_overlays":["SYNTHETIC_FULL_V1"],""" +
        """"implementation_locks":[""" + GRADLE_LOCK_ROW + "," + NPM_LOCK_ROW + """],""" +
        """"profile_id":"synthetic-full-v1","schema_version":1}"""

/** Positive: the tracked manifest is exactly the authorized FULL manifest. */
fun admitsTheSelectedFullManifest(): String {
    val admitted = ComponentFoundation.admitTrackedManifest(repositoryRoot())
    val text = String(admitted, StandardCharsets.UTF_8)
    checkThat(text == AUTHORIZED_MANIFEST, "admitted manifest bytes drifted: $text")
    checkThat(ComponentFoundation.EXECUTION_UNIT == "operator-portal", "execution unit drift")
    // The coordinated set, in the order the repository-owned attribution
    // renders it. A single-lock expectation would silently re-admit the
    // pre-BGOW-001.130 manifest, so the whole ordered list is the property.
    checkThat(
        ComponentFoundation.NATIVE_LOCKS ==
            listOf("gradle/verification-metadata.xml", "package-lock.json"),
        "lock drift: ${ComponentFoundation.NATIVE_LOCKS}",
    )
    return text
}

/**
 * Negative: each substitution an admitted-topology attacker would try is
 * refused by the same typed reason. Each case mutates exactly one field, so a
 * test that stopped checking that field fails here rather than passing.
 */
fun refusesEveryFullManifestSubstitution(text: String) {
    val substitutions = listOf(
        "parent profile" to text.replace("synthetic-full-v1", "onboarding-synthetic-v1"),
        "parent overlay" to text.replace("SYNTHETIC_FULL_V1", "SYNTHETIC_E2E_V1"),
        "inactive overlay" to text.replace("""["SYNTHETIC_FULL_V1"]""", "[]"),
        "foreign component" to text.replace("APP-OPERATOR", "ADP-QTSP"),
        // A genuinely foreign lock: scripts/build/requirements.lock is a real
        // repository lock that APP-OPERATOR does not consume. Substituting the
        // npm lock here would only duplicate a row this manifest now legitimately
        // carries, which is a different defect and is exercised separately below.
        "foreign native lock" to text.replace(
            "gradle/verification-metadata.xml",
            "scripts/build/requirements.lock",
        ),
        "duplicate lock row" to text.replace(
            "gradle/verification-metadata.xml",
            "package-lock.json",
        ),
        // Either required row on its own is a different manifest. The npm case is
        // the exact regression the frontend workspace registration introduced.
        "missing gradle lock row" to text.replace(GRADLE_LOCK_ROW + ",", ""),
        "missing npm lock row" to text.replace("," + NPM_LOCK_ROW, ""),
        "reordered lock rows" to text.replace(
            GRADLE_LOCK_ROW + "," + NPM_LOCK_ROW,
            NPM_LOCK_ROW + "," + GRADLE_LOCK_ROW,
        ),
        "altered lock kind" to text.replace(
            """{"lock_kind":"NATIVE_LOCK","path":"package-lock.json"}""",
            """{"lock_kind":"OWNER_IMPLEMENTATION_LOCK","path":"package-lock.json"}""",
        ),
        "empty locks" to text.replace(
            "[" + GRADLE_LOCK_ROW + "," + NPM_LOCK_ROW + "]",
            "[]",
        ),
        "non-canonical octets" to (text + "\n"),
    )
    substitutions.forEach { (case, spoiled) ->
        checkThat(spoiled != text, "$case did not change the manifest")
        refusal("COMPONENT_MANIFEST_NOT_ADMITTED", case) {
            ComponentFoundation.admitManifestBytes(spoiled.toByteArray(StandardCharsets.UTF_8))
        }
    }
}

/** Failure: an absent manifest is a typed refusal, never a silent pass. */
fun refusesAnAbsentManifest() {
    refusal("COMPONENT_MANIFEST_ABSENT", "absent manifest") {
        ComponentFoundation.admitTrackedManifest(
            repositoryRoot().resolve("build/no-such-repository-root")
        )
    }
}

fun main() {
    val text = admitsTheSelectedFullManifest()
    refusesEveryFullManifestSubstitution(text)
    refusesAnAbsentManifest()
    println("APP-OPERATOR foundation OK: admitted manifest, 12 substitution refusals, 1 absence refusal")
}
