package bg.openwallet.integration.androidqualification

import java.nio.file.Files
import java.nio.file.Path
import java.text.Normalizer

internal data class SourceInput(val sourceId: String, val rootPath: String, val treeSha256: String)
internal data class NativeInput(val path: String, val sha256: String)
private data class ProjectedSourceRow(
    val sourceId: String,
    val rootPath: String,
    val path: String,
    val mode: String,
    val sha256: String,
)

internal data class ComputableInputs(
    val schemaVersion: Long,
    val profileId: String,
    val executionOverlay: String,
    val ownerTask: String,
    val status: String,
    val baselineVersionsSha256: String,
    val toolchainsSha256: String,
    val sourceInputs: List<SourceInput>,
    val nativeInputs: List<NativeInput>,
    val staticAssessmentTool: Map<String, Any?>,
) {
    val fieldNames: Set<String> = setOf(
        "schema_version", "profile_id", "execution_overlay", "owner_task", "status",
        "baseline_versions_lock_sha256", "toolchains_lock_sha256", "source_inputs",
        "native_locks", "static_assessment_tool",
    )
}

internal object InputComputer {
    private val sources = listOf(
        "ANDROID_VERIFIER" to "apps/verifier",
        "ANDROID_WALLET" to "apps/android-wallet",
    )

    fun compute(repositoryRoot: Path): ComputableInputs {
        val toolchainsPath = repositoryRoot.resolve("scripts/build/toolchains.lock.json")
        val toolchainsBytes = Files.readAllBytes(toolchainsPath)
        val toolchains = StrictJson.parseObject(toolchainsBytes)
        val staticTool = objectValue(toolchains["mobile_static_assessment"], "TOOLCHAINS_MOBSF_ROW_MISSING")
        verifyStaticTool(repositoryRoot, staticTool)
        return ComputableInputs(
            schemaVersion = 1,
            profileId = "onboarding-synthetic-v1",
            executionOverlay = "SYNTHETIC_E2E_V1",
            ownerTask = "BGOW-001.48",
            status = "ACCEPTED_QUALIFICATION_INPUT",
            baselineVersionsSha256 = sha256(Files.readAllBytes(repositoryRoot.resolve("baseline/versions.lock"))),
            toolchainsSha256 = sha256(toolchainsBytes),
            sourceInputs = sources.map { (sourceId, root) ->
                sourceInput(repositoryRoot, sourceId, root, projectedRows(repositoryRoot))
            },
            nativeInputs = nativeInputs(repositoryRoot),
            staticAssessmentTool = staticTool,
        )
    }

    private fun sourceInput(
        repositoryRoot: Path,
        sourceId: String,
        root: String,
        projection: List<ProjectedSourceRow>,
    ): SourceInput {
        val projected = projection.filter { it.sourceId == sourceId && it.rootPath == root }
        require(projected.isNotEmpty()) { "SOURCE_PROJECTION_EMPTY:$sourceId" }
        verifyWorkingTree(repositoryRoot, sourceId, root, projected)
        verifyGitIndexWhenAvailable(repositoryRoot, sourceId, root, projected)
        val records = projected.map { row ->
            mapOf("path" to row.path, "mode" to row.mode, "sha256" to row.sha256)
        }.sortedBy { stringValue(it["path"], "SOURCE_PATH_TYPE") }
        require(records.isNotEmpty()) { "SOURCE_INDEX_EMPTY:$sourceId" }
        require(records.map { it["path"] }.distinct().size == records.size) { "SOURCE_INDEX_PATH_DUPLICATE:$sourceId" }
        val tree = mapOf(
            "domain" to "BGOW_ANDROID_QUALIFICATION_SOURCE_TREE_V1",
            "entries" to records,
            "root_path" to root,
            "source_id" to sourceId,
        )
        return SourceInput(sourceId, root, sha256(StrictJson.canonicalBytes(tree)))
    }

    private fun projectedRows(repositoryRoot: Path): List<ProjectedSourceRow> {
        val path = repositoryRoot.resolve("integration/mobile/android-qualification/source-inputs.tsv")
        val lines = Files.readAllLines(path)
        require(lines.isNotEmpty()) { "SOURCE_PROJECTION_FILE_EMPTY" }
        require(lines.first() == "source_id\troot_path\tpath\tmode\tsha256") { "SOURCE_PROJECTION_HEADERS" }
        require(lines.none { it.endsWith(' ') || it.endsWith('\t') }) { "SOURCE_PROJECTION_TRAILING_WHITESPACE" }
        val rows = lines.drop(1).filter(String::isNotBlank).mapIndexed { index, line ->
            val cells = line.split('\t')
            require(cells.size == 5 && cells.all(String::isNotBlank)) { "SOURCE_PROJECTION_ROW:${index + 2}" }
            val row = ProjectedSourceRow(cells[0], cells[1], cells[2], cells[3], cells[4])
            require(sources.contains(row.sourceId to row.rootPath)) { "SOURCE_PROJECTION_ROOT:${row.sourceId}" }
            requireValidRelativePath(row.path, "SOURCE_PROJECTION_PATH:${row.sourceId}:${row.path}")
            require(row.mode in setOf("100644", "100755")) { "SOURCE_PROJECTION_MODE:${row.sourceId}:${row.path}" }
            requireDigest(row.sha256, "SOURCE_PROJECTION_DIGEST:${row.sourceId}:${row.path}")
            row
        }
        require(rows.map { Triple(it.sourceId, it.rootPath, it.path) }.distinct().size == rows.size) {
            "SOURCE_PROJECTION_DUPLICATE"
        }
        require(rows == rows.sortedWith(compareBy(ProjectedSourceRow::sourceId, ProjectedSourceRow::path))) {
            "SOURCE_PROJECTION_ORDER"
        }
        return rows
    }

    private fun verifyWorkingTree(
        repositoryRoot: Path,
        sourceId: String,
        root: String,
        projected: List<ProjectedSourceRow>,
    ) {
        projected.forEach { row ->
            val file = repositoryRoot.resolve(root).resolve(row.path)
            require(Files.isRegularFile(file) && !Files.isSymbolicLink(file)) { "SOURCE_WORKTREE_FILE_MISSING:$sourceId:${row.path}" }
            require(sha256(Files.readAllBytes(file)) == row.sha256) { "SOURCE_WORKTREE_DIGEST_MISMATCH:$sourceId:${row.path}" }
            val executable = Files.isExecutable(file)
            require((row.mode == "100755") == executable) { "SOURCE_WORKTREE_MODE_MISMATCH:$sourceId:${row.path}" }
        }
        val ignoredSegments = setOf("build", "node_modules", ".gradle")
        val actual = Files.walk(repositoryRoot.resolve(root)).use { paths ->
            paths.filter { Files.isRegularFile(it) && !Files.isSymbolicLink(it) }
                .map { repositoryRoot.resolve(root).relativize(it).joinToString("/") }
                .filter { relative -> relative.split('/').none { it in ignoredSegments } }
                .toList().toSet()
        }
        val expected = projected.map { it.path }.toSet()
        require(actual == expected) { "SOURCE_WORKTREE_UNPROJECTED_INPUT:$sourceId" }
    }

    private fun verifyGitIndexWhenAvailable(
        repositoryRoot: Path,
        sourceId: String,
        root: String,
        projected: List<ProjectedSourceRow>,
    ) {
        val output = processOrNull(repositoryRoot, "git", "ls-files", "--stage", "-z", "--", root) ?: return
        val actual = output.splitOnZero().filter(ByteArray::isNotEmpty).map { record ->
            val separator = record.indexOf('\t'.code.toByte())
            require(separator > 0) { "SOURCE_INDEX_RECORD_INVALID:$sourceId" }
            val metadata = record.copyOfRange(0, separator).decodeToString().split(' ')
            require(metadata.size == 3 && metadata[2] == "0") { "SOURCE_INDEX_STAGE_INVALID:$sourceId" }
            val path = record.copyOfRange(separator + 1, record.size).decodeToString()
            require(path.startsWith("$root/")) { "SOURCE_INDEX_ROOT_ESCAPE:$sourceId:$path" }
            val blob = process(repositoryRoot, "git", "cat-file", "blob", metadata[1])
            ProjectedSourceRow(sourceId, root, path.removePrefix("$root/"), metadata[0], sha256(blob))
        }.sortedBy { it.path }
        require(actual == projected.sortedBy { it.path }) { "SOURCE_PROJECTION_GIT_INDEX_MISMATCH:$sourceId" }
    }

    private fun nativeInputs(repositoryRoot: Path): List<NativeInput> {
        val paths = sources.flatMap { (_, root) ->
            val component = StrictJson.parseObject(Files.readAllBytes(repositoryRoot.resolve("$root/COMPONENT.yaml")))
            arrayValue(component["implementation_locks"], "COMPONENT_NATIVE_LOCKS_MISSING:$root").map { row ->
                val value = objectValue(row, "COMPONENT_NATIVE_LOCK_ROW_INVALID:$root")
                require(value.keys == setOf("lock_kind", "path")) { "COMPONENT_NATIVE_LOCK_FIELDS:$root" }
                require(value["lock_kind"] == "NATIVE_LOCK") { "COMPONENT_NATIVE_LOCK_KIND:$root" }
                stringValue(value["path"], "COMPONENT_NATIVE_LOCK_PATH:$root")
            }
        }.distinct().sorted()
        require(paths.isNotEmpty() && paths.size <= 1000) { "NATIVE_LOCK_UNION_CARDINALITY" }
        return paths.map { path ->
            requireValidRelativePath(path, "NATIVE_LOCK_PATH_INVALID:$path")
            val candidate = repositoryRoot.resolve(path)
            require(Files.isRegularFile(candidate) && !Files.isSymbolicLink(candidate)) { "NATIVE_LOCK_MISSING:$path" }
            NativeInput(path, sha256(Files.readAllBytes(candidate)))
        }
    }

    private fun verifyStaticTool(repositoryRoot: Path, row: Map<String, Any?>) {
        require(row.keys == STATIC_TOOL_FIELDS) { "STATIC_TOOL_FIELDS_MISMATCH" }
        require(row["tool_id"] == "MOBSF") { "STATIC_TOOL_ID_MISMATCH" }
        require(VERSION.matches(stringValue(row["version"], "STATIC_TOOL_VERSION_TYPE"))) { "STATIC_TOOL_VERSION_INVALID" }
        STATIC_TOOL_PATH_DIGEST_PAIRS.forEach { (pathField, digestField) ->
            val path = stringValue(row[pathField], "STATIC_TOOL_PATH_TYPE:$pathField")
            require(path == STATIC_TOOL_PATHS.getValue(pathField)) { "STATIC_TOOL_PATH_MISMATCH:$pathField" }
            val actual = sha256(Files.readAllBytes(repositoryRoot.resolve(path)))
            require(row[digestField] == actual) { "STATIC_TOOL_DIGEST_MISMATCH:$digestField" }
        }
        requireDigest(row["container_manifest_sha256"], "STATIC_TOOL_CONTAINER_DIGEST")
    }

    private fun process(repositoryRoot: Path, vararg command: String): ByteArray {
        val process = ProcessBuilder(*command).directory(repositoryRoot.toFile()).redirectErrorStream(false).start()
        val output = process.inputStream.readAllBytes()
        val error = process.errorStream.readAllBytes().decodeToString()
        require(process.waitFor() == 0) { "PROCESS_FAILED:${command.joinToString(" ")}:$error" }
        return output
    }

    private fun processOrNull(repositoryRoot: Path, vararg command: String): ByteArray? {
        val process = ProcessBuilder(*command).directory(repositoryRoot.toFile()).redirectErrorStream(true).start()
        val output = process.inputStream.readAllBytes()
        return if (process.waitFor() == 0) output else null
    }

    private fun ByteArray.splitOnZero(): List<ByteArray> {
        val result = mutableListOf<ByteArray>()
        var start = 0
        indices.forEach { index ->
            if (this[index] == 0.toByte()) {
                result += copyOfRange(start, index)
                start = index + 1
            }
        }
        if (start < size) result += copyOfRange(start, size)
        return result
    }
}

internal object OwnerInputValidator {
    private const val maximumBytes = 1_048_576
    private val digest = Regex("^[0-9a-f]{64}$")
    private val runId = Regex("^[A-Za-z0-9_-]{22}$")
    private val version = Regex("^[0-9]+(?:\\.[0-9]+)*$")
    private val path = Regex("^(?!/)(?!.*(?:^|/)\\.\\.(?:/|$))(?!.*\\\\)[A-Za-z0-9._/-]+$")
    private val keyVersion = Regex("^[A-Za-z0-9._:-]{1,256}$")
    private val logicalKey = Regex("^[a-z][a-z0-9-]{0,127}$")
    private val forbidden = setOf(
        "artifact", "artifacts", "evidence", "finding", "findings", "result", "results", "outcome",
        "qualification_lock_sha256", "source_commit", "self_digest", "self_sha256",
    )

    fun validate(bytes: ByteArray): Map<String, Any?> {
        require(bytes.size <= maximumBytes) { "LOCK_MAXIMUM_BYTES" }
        val root = StrictJson.parseObject(bytes)
        val forbiddenField = allFieldNames(root).firstOrNull { it in forbidden }
        require(forbiddenField == null) { "LOCK_FORBIDDEN_POST_BUILD_FIELD:$forbiddenField" }
        rejectPlaceholders(root)
        require(bytes.contentEquals(StrictJson.canonicalBytes(root))) { "LOCK_NOT_RFC8785_JCS" }
        exact(root, TOP_FIELDS, "LOCK_TOP_LEVEL_FIELDS")
        require(root["schema_version"] == 1L) { "LOCK_SCHEMA_VERSION" }
        require(root["profile_id"] == "onboarding-synthetic-v1") { "LOCK_PROFILE_ID" }
        require(root["execution_overlay"] == "SYNTHETIC_E2E_V1") { "LOCK_EXECUTION_OVERLAY" }
        require(root["owner_task"] == "BGOW-001.48") { "LOCK_OWNER_TASK" }
        require(root["status"] == "ACCEPTED_QUALIFICATION_INPUT") { "LOCK_STATUS" }
        requireDigest(root["baseline_versions_lock_sha256"], "LOCK_BASELINE_DIGEST")
        require(runId.matches(stringValue(root["run_id"], "LOCK_RUN_ID_TYPE"))) { "LOCK_RUN_ID" }
        requireDigest(root["release_run_context_lock_sha256"], "LOCK_CONTEXT_DIGEST")
        requireDigest(root["toolchains_lock_sha256"], "LOCK_TOOLCHAINS_DIGEST")
        validateSources(root["source_inputs"])
        validateNative(root["native_locks"])
        validateToolchain(root["android_toolchain"])
        validateSdk(root["android_sdk"])
        validateVerifierTools(root["verifier_tools"])
        validateStaticTool(root["static_assessment_tool"])
        validateRunner(root["runner"])
        validateSigner(root["signer"])
        return root
    }

    private fun validateSources(value: Any?) {
        val rows = arrayValue(value, "LOCK_SOURCE_INPUTS_TYPE")
        require(rows.size == 2) { "LOCK_SOURCE_INPUTS_CARDINALITY" }
        val expected = listOf("ANDROID_VERIFIER" to "apps/verifier", "ANDROID_WALLET" to "apps/android-wallet")
        rows.zip(expected).forEachIndexed { index, (untyped, expectedRow) ->
            val row = objectValue(untyped, "LOCK_SOURCE_ROW_TYPE:$index")
            exact(row, setOf("source_id", "root_path", "tree_sha256"), "LOCK_SOURCE_ROW_FIELDS:$index")
            require(row["source_id"] == expectedRow.first) { "LOCK_SOURCE_ID_ORDER:$index" }
            require(row["root_path"] == expectedRow.second) { "LOCK_SOURCE_ROOT_BINDING:$index" }
            requireDigest(row["tree_sha256"], "LOCK_SOURCE_TREE_DIGEST:$index")
        }
        require(rows.map(StrictJson::canonical).distinct().size == rows.size) { "LOCK_SOURCE_ROWS_UNIQUE" }
    }

    private fun validateNative(value: Any?) {
        val rows = arrayValue(value, "LOCK_NATIVE_INPUTS_TYPE")
        require(rows.size in 1..1000) { "LOCK_NATIVE_INPUTS_CARDINALITY" }
        val parsed = rows.mapIndexed { index, untyped ->
            val row = objectValue(untyped, "LOCK_NATIVE_ROW_TYPE:$index")
            exact(row, setOf("path", "sha256"), "LOCK_NATIVE_ROW_FIELDS:$index")
            val rowPath = stringValue(row["path"], "LOCK_NATIVE_PATH_TYPE:$index")
            require(rowPath.length <= 1024 && path.matches(rowPath)) { "LOCK_NATIVE_PATH:$index" }
            requireDigest(row["sha256"], "LOCK_NATIVE_DIGEST:$index")
            rowPath
        }
        require(parsed == parsed.distinct().sorted()) { "LOCK_NATIVE_ORDER_OR_UNIQUENESS" }
    }

    private fun validateToolchain(value: Any?) {
        val row = objectValue(value, "LOCK_ANDROID_TOOLCHAIN_TYPE")
        exact(row, TOOLCHAIN_FIELDS, "LOCK_ANDROID_TOOLCHAIN_FIELDS")
        mapOf(
            "kotlin_version" to "2.4.0", "android_gradle_plugin_version" to "9.2.1",
            "gradle_version" to "9.5.0", "jdk_vendor" to "ECLIPSE_TEMURIN",
            "jdk_version" to "21", "jvm_target" to "17",
        ).forEach { (field, expected) -> require(row[field] == expected) { "LOCK_ANDROID_TOOLCHAIN_CONST:$field" } }
        requireDigest(row["jdk_distribution_sha256"], "LOCK_JDK_DISTRIBUTION_DIGEST")
    }

    private fun validateSdk(value: Any?) {
        val row = objectValue(value, "LOCK_ANDROID_SDK_TYPE")
        exact(row, SDK_FIELDS, "LOCK_ANDROID_SDK_FIELDS")
        require(row["compile_sdk"] == 37L) { "LOCK_COMPILE_SDK" }
        require(row["target_sdk"] == 37L) { "LOCK_TARGET_SDK" }
        require(row["min_sdk"] == 29L) { "LOCK_MIN_SDK" }
        listOf("build_tools_version", "platform_tools_version").forEach { field ->
            require(version.matches(stringValue(row[field], "LOCK_SDK_VERSION_TYPE:$field"))) { "LOCK_SDK_VERSION:$field" }
        }
        listOf(
            "platform_package_sha256", "build_tools_package_sha256", "platform_tools_package_sha256",
        ).forEach { requireDigest(row[it], "LOCK_SDK_DIGEST:$it") }
    }

    private fun validateVerifierTools(value: Any?) {
        val rows = arrayValue(value, "LOCK_VERIFIER_TOOLS_TYPE")
        require(rows.size == 3) { "LOCK_VERIFIER_TOOLS_CARDINALITY" }
        val expected = listOf("ADB", "APKSIGNER", "BUNDLETOOL")
        rows.forEachIndexed { index, untyped ->
            val row = objectValue(untyped, "LOCK_VERIFIER_TOOL_ROW_TYPE:$index")
            exact(row, setOf("tool_id", "version", "binary_sha256"), "LOCK_VERIFIER_TOOL_FIELDS:$index")
            require(row["tool_id"] == expected[index]) { "LOCK_VERIFIER_TOOL_ORDER:$index" }
            val toolVersion = stringValue(row["version"], "LOCK_VERIFIER_TOOL_VERSION_TYPE:$index")
            require(toolVersion.length in 1..256 && toolVersion.none { it.code < 0x20 }) { "LOCK_VERIFIER_TOOL_VERSION:$index" }
            requireDigest(row["binary_sha256"], "LOCK_VERIFIER_TOOL_DIGEST:$index")
        }
        require(rows.map(StrictJson::canonical).distinct().size == rows.size) { "LOCK_VERIFIER_TOOLS_UNIQUE" }
    }

    private fun validateStaticTool(value: Any?) {
        val row = objectValue(value, "LOCK_STATIC_TOOL_TYPE")
        exact(row, STATIC_TOOL_FIELDS, "LOCK_STATIC_TOOL_FIELDS")
        require(row["tool_id"] == "MOBSF") { "LOCK_STATIC_TOOL_ID" }
        require(version.matches(stringValue(row["version"], "LOCK_STATIC_TOOL_VERSION_TYPE"))) { "LOCK_STATIC_TOOL_VERSION" }
        STATIC_TOOL_PATHS.forEach { (field, expected) -> require(row[field] == expected) { "LOCK_STATIC_TOOL_PATH:$field" } }
        STATIC_TOOL_FIELDS.filter { it.endsWith("_sha256") }.forEach {
            requireDigest(row[it], "LOCK_STATIC_TOOL_DIGEST:$it")
        }
    }

    private fun validateRunner(value: Any?) {
        val row = objectValue(value, "LOCK_RUNNER_TYPE")
        exact(row, RUNNER_FIELDS, "LOCK_RUNNER_FIELDS")
        require(row["runner_class"] == "MANAGED_ANDROID_PHYSICAL_DEVICE") { "LOCK_RUNNER_CLASS" }
        require(row["os_id"] in setOf("LINUX", "MACOS")) { "LOCK_RUNNER_OS" }
        require(row["architecture"] in setOf("AMD64", "ARM64")) { "LOCK_RUNNER_ARCHITECTURE" }
        require(row["qualification_harness_path"] == "integration/mobile/android-qualification/qualification-harness-v1") {
            "LOCK_RUNNER_HARNESS_PATH"
        }
        require(row["device_policy_path"] == "integration/mobile/android-qualification/device-policy-v1.jcs.json") {
            "LOCK_RUNNER_POLICY_PATH"
        }
        listOf("runner_image_manifest_sha256", "qualification_harness_sha256", "device_policy_sha256").forEach {
            requireDigest(row[it], "LOCK_RUNNER_DIGEST:$it")
        }
    }

    private fun validateSigner(value: Any?) {
        val row = objectValue(value, "LOCK_SIGNER_TYPE")
        exact(row, SIGNER_FIELDS, "LOCK_SIGNER_FIELDS")
        require(logicalKey.matches(stringValue(row["logical_key_id"], "LOCK_SIGNER_LOGICAL_ID_TYPE"))) {
            "LOCK_SIGNER_LOGICAL_ID"
        }
        require(keyVersion.matches(stringValue(row["key_version_id"], "LOCK_SIGNER_VERSION_ID_TYPE"))) {
            "LOCK_SIGNER_VERSION_ID"
        }
        listOf("certificate_der_sha256", "spki_der_sha256", "key_history_entry_sha256").forEach {
            requireDigest(row[it], "LOCK_SIGNER_DIGEST:$it")
        }
    }

    private fun allFieldNames(value: Any?): Sequence<String> = sequence {
        when (value) {
            is Map<*, *> -> value.forEach { (key, child) ->
                if (key is String) yield(key)
                yieldAll(allFieldNames(child))
            }
            is List<*> -> value.forEach { yieldAll(allFieldNames(it)) }
        }
    }

    private fun rejectPlaceholders(value: Any?) {
        when (value) {
            is String -> require(value !in setOf("PENDING", "TBD", "TODO", "PLACEHOLDER", "UNRESOLVED")) {
                "LOCK_PLACEHOLDER_VALUE:$value"
            }
            is Map<*, *> -> value.values.forEach(::rejectPlaceholders)
            is List<*> -> value.forEach(::rejectPlaceholders)
        }
    }
}

internal class FrozenQualificationInput(initialBytes: ByteArray) {
    private var bytes = initialBytes.copyOf().also(OwnerInputValidator::validate)
    private var buildStarted = false

    fun beginBuild(): String {
        buildStarted = true
        return sha256(bytes)
    }

    fun replace(replacement: ByteArray) {
        require(!buildStarted) { "QUALIFICATION_INPUT_REWRITE_AFTER_BUILD_START" }
        OwnerInputValidator.validate(replacement)
        bytes = replacement.copyOf()
    }
}

private fun exact(value: Map<String, Any?>, expected: Set<String>, reason: String) {
    require(value.keys == expected) { "$reason:expected=${expected.sorted()}:actual=${value.keys.sorted()}" }
}

internal fun requireDigest(value: Any?, reason: String) {
    val text = stringValue(value, "$reason:TYPE")
    require(Regex("^[0-9a-f]{64}$").matches(text)) { "$reason:ENCODING" }
    require(text.any { it != '0' }) { "$reason:ALL_ZERO" }
}

internal fun requireValidRelativePath(value: String, reason: String) {
    require(value.isNotEmpty() && value.length <= 4096) { reason }
    require(Normalizer.normalize(value, Normalizer.Form.NFC) == value) { reason }
    require(!value.startsWith('/') && '\\' !in value && '\u0000' !in value) { reason }
    require(value.split('/').none { it.isEmpty() || it == "." || it == ".." }) { reason }
    require(value.none { it.code in 1..31 || it.code == 127 }) { reason }
}

internal val STATIC_TOOL_PATHS = mapOf(
    "assessment_request_schema_path" to "packages/contracts/generated/evidence/mobile-static-assessment-request-v1.schema.json",
    "command_path" to "scripts/build/mobile-static-assessment/mobsf-command-v1.jcs.json",
    "config_path" to "scripts/build/mobile-static-assessment/mobsf-config-v1.jcs.json",
    "normalized_result_schema_path" to "packages/contracts/generated/evidence/mobile-static-assessment-result-v1.schema.json",
    "policy_path" to "scripts/build/mobile-static-assessment/mobsf-policy-v1.jcs.json",
    "rule_data_path" to "scripts/build/mobile-static-assessment/mobsf-rule-data-v1.jcs.json",
)

internal val STATIC_TOOL_PATH_DIGEST_PAIRS = listOf(
    "policy_path" to "policy_sha256", "config_path" to "config_sha256",
    "command_path" to "command_sha256", "rule_data_path" to "rule_data_sha256",
    "assessment_request_schema_path" to "assessment_request_schema_sha256",
    "normalized_result_schema_path" to "normalized_result_schema_sha256",
)

internal val STATIC_TOOL_FIELDS = setOf(
    "tool_id", "version", "container_manifest_sha256", "policy_path", "policy_sha256",
    "config_path", "config_sha256", "command_path", "command_sha256", "rule_data_path",
    "rule_data_sha256", "assessment_request_schema_path", "assessment_request_schema_sha256",
    "normalized_result_schema_path", "normalized_result_schema_sha256",
)

private val TOP_FIELDS = setOf(
    "schema_version", "profile_id", "execution_overlay", "owner_task", "status",
    "baseline_versions_lock_sha256", "run_id", "release_run_context_lock_sha256",
    "toolchains_lock_sha256", "source_inputs", "native_locks", "android_toolchain",
    "android_sdk", "verifier_tools", "static_assessment_tool", "runner", "signer",
)
private val TOOLCHAIN_FIELDS = setOf(
    "kotlin_version", "android_gradle_plugin_version", "gradle_version", "jdk_vendor",
    "jdk_version", "jdk_distribution_sha256", "jvm_target",
)
private val SDK_FIELDS = setOf(
    "compile_sdk", "target_sdk", "min_sdk", "platform_package_sha256", "build_tools_version",
    "build_tools_package_sha256", "platform_tools_version", "platform_tools_package_sha256",
)
private val RUNNER_FIELDS = setOf(
    "runner_class", "os_id", "architecture", "runner_image_manifest_sha256",
    "qualification_harness_path", "qualification_harness_sha256", "device_policy_path", "device_policy_sha256",
)
private val SIGNER_FIELDS = setOf(
    "logical_key_id", "key_version_id", "certificate_der_sha256", "spki_der_sha256", "key_history_entry_sha256",
)
private val VERSION = Regex("^[0-9]+(?:\\.[0-9]+)*$")
