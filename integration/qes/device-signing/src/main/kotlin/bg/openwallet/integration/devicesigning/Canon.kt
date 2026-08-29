package bg.openwallet.integration.devicesigning

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

internal object DeviceSigningCanon {
    const val PROFILE_ID = "onboarding-synthetic-v1"
    const val SIGNING_PROFILE_ID = "synthetic-device-signing-v1"
    const val RELEASE_PROFILE_ID = "V1-A_SYNTHETIC_SIGNING_ONLY"
    const val EXECUTION_OVERLAY = "SYNTHETIC_E2E_V1"
    const val ACTIVE_LOCAL_PROFILE_MANIFEST_DIGEST = "6b5f1178cb50e22922d75632c18e449ebf75b9420703dbff4f770c946e7928e5"
    const val TRUST_BOOTSTRAP_DIGEST = "84be0563892f0966c9a1ff79aa98a5f65629d67b915c335b2fda91f1d968332b"
    const val INITIAL_TRUST_PROJECTION_DIGEST = "4b1ce2336782e021e6879cf51eb9cbd1af66f697851e058ac6a10bfc52823e7d"
    const val SYNTHETIC_LABEL = "SYNTHETIC TEST"
    const val NO_LEGAL_EFFECT = "No timestamp, QES, qualified certificate/service, legal effect, or AdES claim"
}

internal fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
internal fun sha256Hex(bytes: ByteArray): String = sha256(bytes).joinToString("") { "%02x".format(it) }
internal fun b64Url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

internal fun decodeB64Url(value: String, label: String): ByteArray = try {
    require(value.isNotEmpty() && '=' !in value && '+' !in value && '/' !in value)
    Base64.getUrlDecoder().decode(value).also { require(b64Url(it) == value) }
} catch (failure: IllegalArgumentException) {
    throw IllegalArgumentException("$label is not canonical base64url", failure)
}

internal fun jcsString(value: String): String = buildString {
    append('"')
    value.forEach { character ->
        when (character) {
            '"' -> append("\\\"")
            '\\' -> append("\\\\")
            '\b' -> append("\\b")
            '\u000c' -> append("\\f")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> {
                require(character.code !in 0..31) { "JCS string contains a control character" }
                append(character)
            }
        }
    }
    append('"')
}

internal fun jcsObject(vararg fields: Pair<String, String>): ByteArray = fields
    .sortedBy(Pair<String, String>::first)
    .joinToString(separator = ",", prefix = "{", postfix = "}") { (name, encodedValue) -> "${jcsString(name)}:$encodedValue" }
    .toByteArray(StandardCharsets.UTF_8)

internal fun requireExactFields(json: String, expected: Map<String, String>, reason: String) {
    val canonical = jcsObject(*expected.map { it.key to jcsString(it.value) }.toTypedArray())
        .toString(StandardCharsets.UTF_8)
    require(json == canonical) { "$reason actual=$json expected=$canonical" }
}
