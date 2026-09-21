package bg.openwallet.adapters.providernotifications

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

private const val AUTHORIZED_MANIFEST =
    """{"component_id":"ADP-PROVIDER-NOTIF","execution_overlays":["SYNTHETIC_FULL_V1"],""" +
        """"implementation_locks":[{"lock_kind":"NATIVE_LOCK","path":"gradle/verification-metadata.xml"}],""" +
        """"profile_id":"synthetic-full-v1","schema_version":1}"""

/** Positive: the tracked manifest is exactly the authorized FULL manifest. */
fun admitsTheSelectedFullManifest(): String {
    val admitted = ComponentFoundation.admitTrackedManifest(repositoryRoot())
    val text = String(admitted, StandardCharsets.UTF_8)
    checkThat(text == AUTHORIZED_MANIFEST, "admitted manifest bytes drifted: $text")
    checkThat(ComponentFoundation.EXECUTION_UNIT == "adapter-worker", "execution unit drift")
    checkThat(ComponentFoundation.NATIVE_LOCK == "gradle/verification-metadata.xml", "lock drift")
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
        "foreign component" to text.replace("ADP-PROVIDER-NOTIF", "ADP-QTSP"),
        "wrong native lock" to text.replace("gradle/verification-metadata.xml", "package-lock.json"),
        "empty locks" to text.replace(
            """[{"lock_kind":"NATIVE_LOCK","path":"gradle/verification-metadata.xml"}]""",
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
    println("ADP-PROVIDER-NOTIF foundation OK: admitted manifest, 7 substitution refusals, 1 absence refusal")
}
