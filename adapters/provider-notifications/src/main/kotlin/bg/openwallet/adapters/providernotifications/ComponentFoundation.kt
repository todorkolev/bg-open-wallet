package bg.openwallet.adapters.providernotifications

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import org.erdtman.jcs.JsonCanonicalizer

/** Typed refusal of an admitted-component manifest binding. */
class ComponentAdmissionRefusal(val reason: String, detail: String) :
    IllegalStateException("$reason: $detail")

/**
 * The ADP-PROVIDER-NOTIF build-root foundation.
 *
 * BGOW-001.81 admits this component as one of the 35 active
 * SYNTHETIC_FULL_V1 manifest and build roots. The foundation owns exactly the
 * admission binding: it renders the manifest its registration authorizes,
 * canonicalises it with the locked RFC 8785 implementation and refuses any
 * stored bytes that differ. It implements no ADP-PROVIDER-NOTIF product behaviour;
 * that stays with the component's own implementation task.
 */
object ComponentFoundation {
    const val COMPONENT_ID: String = "ADP-PROVIDER-NOTIF"
    const val COMPONENT_ROOT: String = "adapters/provider-notifications"
    const val PROFILE_ID: String = "synthetic-full-v1"
    const val EXECUTION_OVERLAY: String = "SYNTHETIC_FULL_V1"
    const val EXECUTION_UNIT: String = "adapter-worker"
    const val NATIVE_LOCK: String = "gradle/verification-metadata.xml"
    const val MANIFEST_PATH: String = "adapters/provider-notifications/COMPONENT.yaml"

    /** The exact RFC 8785 octets this registration authorizes. */
    fun expectedManifestBytes(): ByteArray {
        val document = """
            {"component_id":"$COMPONENT_ID",
              "execution_overlays":["$EXECUTION_OVERLAY"],
              "implementation_locks":[{"lock_kind":"NATIVE_LOCK","path":"$NATIVE_LOCK"}],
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
