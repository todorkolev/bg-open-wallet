package bg.openwallet.apps.operatorportal

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import org.erdtman.jcs.JsonCanonicalizer

/** Typed refusal of an admitted-component manifest binding. */
class ComponentAdmissionRefusal(val reason: String, detail: String) :
    IllegalStateException("$reason: $detail")

/**
 * The APP-OPERATOR build-root foundation.
 *
 * BGOW-001.81 admits this component as one of the 35 active
 * SYNTHETIC_FULL_V1 manifest and build roots. The foundation owns exactly the
 * admission binding: it renders the manifest its registration authorizes,
 * canonicalises it with the locked RFC 8785 implementation and refuses any
 * stored bytes that differ. It implements no APP-OPERATOR product behaviour;
 * that stays with the component's own implementation task.
 */
object ComponentFoundation {
    const val COMPONENT_ID: String = "APP-OPERATOR"
    const val COMPONENT_ROOT: String = "apps/operator-portal"
    const val PROFILE_ID: String = "synthetic-full-v1"
    const val EXECUTION_OVERLAY: String = "SYNTHETIC_FULL_V1"
    const val EXECUTION_UNIT: String = "operator-portal"
    const val MANIFEST_PATH: String = "apps/operator-portal/COMPONENT.yaml"

    /**
     * The exact native locks this registration consumes, in the order the
     * repository-owned attribution renders them.
     *
     * The Kotlin/WebFlux backend-for-frontend build root resolves the Gradle
     * dependency verification metadata. BGOW-001.130 registers the
     * operator-portal frontend as a root npm workspace, so the component also
     * resolves the root npm lock. Both rows are required: this list is the
     * coordinated set, not a preference order, and dropping either one renders
     * a different manifest that admitManifestBytes refuses by name.
     */
    val NATIVE_LOCKS: List<String> =
        listOf("gradle/verification-metadata.xml", "package-lock.json")

    /** The exact RFC 8785 octets this registration authorizes. */
    fun expectedManifestBytes(): ByteArray {
        val locks = NATIVE_LOCKS.joinToString(",") {
            """{"lock_kind":"NATIVE_LOCK","path":"$it"}"""
        }
        val document = """
            {"component_id":"$COMPONENT_ID",
              "execution_overlays":["$EXECUTION_OVERLAY"],
              "implementation_locks":[$locks],
              "profile_id":"$PROFILE_ID",
              "schema_version":1}
        """.trimIndent()
        return JsonCanonicalizer(document).encodedUTF8
    }

    /** Refuse stored manifest bytes that are not exactly the authorized ones. */
    fun admitManifestBytes(stored: ByteArray): ByteArray {
        val expected = expectedManifestBytes()
        if (!stored.contentEquals(expected)) {
            throw ComponentAdmissionRefusal(
                "COMPONENT_MANIFEST_NOT_ADMITTED",
                "$MANIFEST_PATH is not the authorized $PROFILE_ID manifest; " +
                    "stored=${String(stored, StandardCharsets.UTF_8)}",
            )
        }
        return stored
    }

    /** Read and admit the tracked manifest under the given repository root. */
    fun admitTrackedManifest(repositoryRoot: Path): ByteArray {
        val path = repositoryRoot.resolve(MANIFEST_PATH)
        if (!Files.isRegularFile(path)) {
            throw ComponentAdmissionRefusal("COMPONENT_MANIFEST_ABSENT", MANIFEST_PATH)
        }
        return admitManifestBytes(Files.readAllBytes(path))
    }
}
