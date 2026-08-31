package bg.openwallet.integration.androidqualification

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest

internal object Canon {
    private val sealedRoot = Path.of("/workspace")
    val root: Path = if (Files.isRegularFile(sealedRoot.resolve("settings.gradle.kts"))) {
        sealedRoot
    } else {
        Path.of("../../..").toAbsolutePath().normalize()
    }
    val module: Path = root.resolve("integration/mobile/android-qualification")

    val requiredOwnerFields: Set<String> by lazy {
        val schema = StrictJson.parseObject(
            Files.readAllBytes(root.resolve("packages/contracts/generated/implementation-locks/android-qualification-v1.schema.json")),
        )
        arrayValue(schema["required"], "CANON_REQUIRED_FIELDS_MISSING").map {
            stringValue(it, "CANON_REQUIRED_FIELD_TYPE")
        }.toSet()
    }

    val expectedComputableFields = setOf(
        "schema_version", "profile_id", "execution_overlay", "owner_task", "status",
        "baseline_versions_lock_sha256", "toolchains_lock_sha256", "source_inputs",
        "native_locks", "static_assessment_tool",
    )

    val expectedUnresolvedFields = setOf(
        "run_id", "release_run_context_lock_sha256", "android_toolchain", "android_sdk",
        "verifier_tools", "runner", "signer",
    )

    val testNames = setOf(
        "computable-inputs-bind-canon-and-index",
        "owner-input-validator-covers-schema-and-prohibitions",
        "owner-input-freezes-before-build",
        "unresolved-ledger-is-total-self-invalidating-and-owner-bound",
        "forged-signature-receipt-clears-sdk-row",
        "configured-authority-valid-signature-resolves-row",
        "configured-authority-wrong-key-fails-signature-verification",
        "shipped-empty-authority-keeps-row-unresolved",
        "unresolved-state-denies-install-release-and-pass",
        "producer-input-preconditions-are-load-bearing",
        "producer-request-validation-is-load-bearing",
        "producer-result-validation-is-load-bearing",
        "producer-schema-validation-is-load-bearing",
        "producer-dsse-validation-is-load-bearing",
        "producer-native-evidence-validation-is-load-bearing",
        "fixture-producer-chain-is-acyclic-and-bound",
        "fixture-producer-deletes-raw-reports",
        "wrong-tool-or-nonpass-stops-before-downstream-stages",
        "device-policy-and-harness-are-canonical-and-executable",
        "obligations-are-total-and-executable",
    )

    fun profileScalar(name: String): String {
        val lines = Files.readAllLines(root.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml"))
        val start = lines.indexOfFirst { it == "  android_qualification:" }
        require(start >= 0) { "CANON_ANDROID_QUALIFICATION_MISSING" }
        val section = lines.drop(start + 1).takeWhile { it.isBlank() || it.startsWith("    ") }
        val prefix = "    $name: "
        return section.singleOrNull { it.startsWith(prefix) }?.removePrefix(prefix)
            ?: error("CANON_ANDROID_SCALAR_MISSING:$name")
    }

    fun independentSha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    fun sourceTreeDigest(sourceId: String, rootPath: String): String {
        val records = Files.readAllLines(module.resolve("source-inputs.tsv")).drop(1).filter(String::isNotBlank)
            .map { it.split('\t') }.filter { it[0] == sourceId && it[1] == rootPath }
            .map { mapOf("mode" to it[3], "path" to it[2], "sha256" to it[4]) }
            .sortedBy { it.getValue("path") }
        val tree = mapOf(
            "domain" to "BGOW_ANDROID_QUALIFICATION_SOURCE_TREE_V1",
            "entries" to records,
            "root_path" to rootPath,
            "source_id" to sourceId,
        )
        return independentSha256(independentJcs(tree).toByteArray(StandardCharsets.UTF_8))
    }

    fun independentJcs(value: Any?): String = when (value) {
        null -> "null"
        is Boolean, is Byte, is Short, is Int, is Long -> value.toString()
        is String -> buildString {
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
                    else -> if (character.code < 0x20) append("\\u%04x".format(character.code)) else append(character)
                }
            }
            append('"')
        }
        is List<*> -> value.joinToString(prefix = "[", postfix = "]", separator = ",", transform = ::independentJcs)
        is Map<*, *> -> value.entries.map { (key, child) ->
            require(key is String) { "ORACLE_JCS_KEY_TYPE" }
            key to child
        }.sortedBy { it.first }.joinToString(prefix = "{", postfix = "}", separator = ",") {
            independentJcs(it.first) + ":" + independentJcs(it.second)
        }
        else -> error("ORACLE_JCS_UNSUPPORTED")
    }

}
