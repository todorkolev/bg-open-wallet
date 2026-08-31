package bg.openwallet.integration.androidqualification

import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

internal enum class TriggerKind {
    ARTIFACT,
    EXECUTION_EVIDENCE,
    EXECUTABLE_SET,
}

internal data class UnresolvedOracle(
    val oracle: String,
    val criteria: Set<String>,
    val state: String,
    val missingInput: String,
    val ownerTask: String,
    val triggerKind: TriggerKind,
    val triggerTarget: String,
    val triggerSelector: String,
    val reason: String,
)

internal enum class AdmissionOperation(val rejection: String) {
    PHYSICAL_INSTALL_VERIFICATION("UNRESOLVED_QUALIFICATION_PHYSICAL_INSTALL_VERIFICATION"),
    RELEASE_AGGREGATION("UNRESOLVED_QUALIFICATION_RELEASE_AGGREGATION"),
    PASS_CLAIM("UNRESOLVED_QUALIFICATION_PASS_CLAIM"),
}

internal object UnresolvedQualification {
    private val headers = listOf(
        "oracle", "criteria", "state", "missing_input", "owner_task", "trigger_kind", "trigger_target",
        "trigger_selector", "reason",
    )
    private val requiredOracles = setOf(
        "RUN_ID", "RELEASE_RUN_CONTEXT_SHA256", "ANDROID_TOOLCHAIN", "ANDROID_SDK", "VERIFIER_TOOLS",
        "RUNNER", "SIGNER", "MANAGED_DEVICE_PROVISIONING", "SPLIT_DNS_PRIVATE_DNS_DISABLED",
        "APP_LINK_VERIFICATION", "ADB_CLEAN_INSTALL", "ADB_IN_PLACE_UPGRADE", "ADB_ALLOWED_ROLLBACK",
        "TEARDOWN_STATE_REMOVAL", "WALLET_HARDWARE_KEY_BOUNDARIES", "VERIFIER_READERAUTH_KEY_BOUNDARY",
    )
    private val artifactTargets = mapOf(
        "RELEASE_RUN_CONTEXT" to "infra/platform/local/locks/synthetic-release-run-context-v1.lock.json",
        "ANDROID_TOOLCHAIN" to "scripts/build/toolchains.lock.json",
    )
    private val executionEvidenceTargets = mapOf(
        "ANDROID_SDK_INSTALLATION_RECEIPT" to
            "integration/mobile/android-qualification/results/android-sdk-installation-receipt-v1.dsse.json",
        "QUALIFIED_MANAGED_DEVICE_RUN_RECEIPT" to
            "integration/mobile/android-qualification/results/qualified-managed-device-run-receipt-v1.dsse.json",
        "ANDROID_SIGNING_PROVIDERS_AVAILABILITY_RECEIPT" to
            "integration/mobile/android-qualification/results/android-signing-providers-availability-receipt-v1.dsse.json",
        "MANAGED_DEVICE_PROVISIONING_RESULT" to
            "integration/mobile/android-qualification/results/managed-device-provisioning-result-v1.dsse.json",
        "SPLIT_DNS_PRIVATE_DNS_RESULT" to
            "integration/mobile/android-qualification/results/split-dns-private-dns-result-v1.dsse.json",
        "APP_LINK_VERIFICATION_RESULT" to
            "integration/mobile/android-qualification/results/app-link-verification-result-v1.dsse.json",
        "ADB_CLEAN_INSTALL_RESULT" to
            "integration/mobile/android-qualification/results/adb-clean-install-result-v1.dsse.json",
        "ADB_IN_PLACE_UPGRADE_RESULT" to
            "integration/mobile/android-qualification/results/adb-in-place-upgrade-result-v1.dsse.json",
        "ADB_ALLOWED_ROLLBACK_RESULT" to
            "integration/mobile/android-qualification/results/adb-allowed-rollback-result-v1.dsse.json",
        "TEARDOWN_STATE_REMOVAL_RESULT" to
            "integration/mobile/android-qualification/results/teardown-state-removal-result-v1.dsse.json",
        "WALLET_HARDWARE_KEY_BOUNDARY_RESULT" to
            "integration/mobile/android-qualification/results/wallet-hardware-key-boundary-result-v1.dsse.json",
        "VERIFIER_READERAUTH_KEY_BOUNDARY_RESULT" to
            "integration/mobile/android-qualification/results/verifier-readerauth-key-boundary-result-v1.dsse.json",
    )

    fun load(
        path: Path,
        repositoryRoot: Path,
        executableLookup: (String) -> Boolean = ::executableAvailable,
        artifactLookup: (UnresolvedOracle, Path) -> Boolean = ::artifactAvailable,
    ): List<UnresolvedOracle> {
        val lines = Files.readAllLines(path)
        require(lines.isNotEmpty()) { "UNRESOLVED_LEDGER_EMPTY" }
        require(lines.none { it.endsWith(' ') || it.endsWith('\t') }) { "UNRESOLVED_LEDGER_TRAILING_WHITESPACE" }
        require(lines.first().split('\t') == headers) { "UNRESOLVED_LEDGER_HEADERS" }
        val rows = lines.drop(1).filter(String::isNotBlank).mapIndexed { index, line ->
            val values = line.split('\t')
            require(values.size == headers.size) { "UNRESOLVED_LEDGER_COLUMNS:${index + 2}" }
            require(values.all(String::isNotBlank)) { "UNRESOLVED_LEDGER_EMPTY_CELL:${index + 2}" }
            val row = headers.zip(values).toMap()
            val oracle = row.getValue("oracle")
            require(row.getValue("state") == "UNRESOLVED_QUALIFICATION") { "UNRESOLVED_STATE_INVALID:$oracle" }
            require(row.getValue("owner_task") == "BGOW-001.48") { "UNRESOLVED_OWNER_INVALID:$oracle" }
            require(taskExists(repositoryRoot, row.getValue("owner_task"))) { "UNRESOLVED_OWNER_TASK_MISSING:$oracle" }
            val triggerKind = try {
                TriggerKind.valueOf(row.getValue("trigger_kind"))
            } catch (_: IllegalArgumentException) {
                throw IllegalArgumentException("UNRESOLVED_TRIGGER_KIND:$oracle")
            }
            val triggerTarget = row.getValue("trigger_target")
            val triggerSelector = row.getValue("trigger_selector")
            when (triggerKind) {
                TriggerKind.ARTIFACT -> require(artifactTargets[triggerSelector] == triggerTarget) {
                    "UNRESOLVED_ARTIFACT_TRIGGER_BINDING:$oracle"
                }
                TriggerKind.EXECUTION_EVIDENCE -> require(
                    executionEvidenceTargets[triggerSelector] == triggerTarget,
                ) { "UNRESOLVED_EXECUTION_EVIDENCE_TRIGGER_BINDING:$oracle" }
                TriggerKind.EXECUTABLE_SET -> require(
                    triggerSelector == "ALL_REQUIRED_EXECUTABLES" &&
                        triggerTarget == "adb,apksigner,bundletool",
                ) { "UNRESOLVED_EXECUTABLE_TRIGGER_BINDING:$oracle" }
            }
            UnresolvedOracle(
                oracle = oracle,
                criteria = row.getValue("criteria").split(',').toSet(),
                state = row.getValue("state"),
                missingInput = row.getValue("missing_input"),
                ownerTask = row.getValue("owner_task"),
                triggerKind = triggerKind,
                triggerTarget = triggerTarget,
                triggerSelector = triggerSelector,
                reason = row.getValue("reason"),
            )
        }
        require(rows.isNotEmpty()) { "UNRESOLVED_LEDGER_NO_ROWS" }
        require(rows.map { it.oracle }.distinct().size == rows.size) { "UNRESOLVED_LEDGER_DUPLICATE_ORACLE" }
        require(rows.map { it.oracle }.containsAll(requiredOracles)) { "UNRESOLVED_LEDGER_REQUIRED_ORACLE_MISSING" }
        require(rows.filter { "AC2" in it.criteria }.all {
            (it.missingInput.contains("ANDROID") && it.triggerKind == TriggerKind.EXECUTION_EVIDENCE) ||
                it.oracle == "VERIFIER_TOOLS"
        }) { "UNRESOLVED_AC2_EXECUTION_EVIDENCE_NOT_NAMED" }
        require(rows.filter { "AC3" in it.criteria }.all {
            it.missingInput.startsWith("QUALIFIED_MANAGED_ANDROID") &&
                it.triggerKind == TriggerKind.EXECUTION_EVIDENCE
        }) { "UNRESOLVED_AC3_EXECUTION_EVIDENCE_NOT_NAMED" }
        return rows.filterNot { row ->
            when (row.triggerKind) {
                TriggerKind.ARTIFACT -> artifactLookup(row, repositoryRoot)
                TriggerKind.EXECUTION_EVIDENCE -> artifactLookup(row, repositoryRoot)
                TriggerKind.EXECUTABLE_SET -> row.triggerTarget.split(',').all(executableLookup)
            }
        }
    }

    fun admit(rows: List<UnresolvedOracle>, operation: AdmissionOperation) {
        require(rows.isEmpty()) { operation.rejection + ":" + rows.first().reason }
    }

    private fun taskExists(repositoryRoot: Path, taskId: String): Boolean {
        val prefix = taskId.lowercase() + " - "
        Files.list(repositoryRoot.resolve("backlog/tasks")).use { files ->
            return files.anyMatch { it.fileName.toString().startsWith(prefix) && it.fileName.toString().endsWith(".md") }
        }
    }

    private fun executableAvailable(name: String): Boolean {
        val path = System.getenv("PATH") ?: return false
        return path.split(System.getProperty("path.separator")).any { directory ->
            val candidate = Path.of(directory).resolve(name)
            directory.isNotEmpty() && Files.isRegularFile(candidate) && Files.isExecutable(candidate)
        }
    }

    private fun artifactAvailable(row: UnresolvedOracle, repositoryRoot: Path): Boolean {
        val probe = repositoryRoot.resolve(
            "integration/mobile/android-qualification/qualification-trigger-probe-v1",
        )
        if (!Files.isRegularFile(probe) || Files.isSymbolicLink(probe) || !Files.isExecutable(probe)) return false
        val process = ProcessBuilder(
            probe.toString(), repositoryRoot.toString(), row.triggerSelector, row.triggerTarget,
        ).redirectErrorStream(true).start()
        process.inputStream.use { it.readAllBytes() }
        if (!process.waitFor(10, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            return false
        }
        return process.exitValue() == 0
    }
}
