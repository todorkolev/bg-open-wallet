package bg.openwallet.integration.accessibility

import java.nio.file.Files
import java.nio.file.Path

internal data class TsvTable(
    val headers: List<String>,
    val rows: List<Map<String, String>>,
)

internal fun readTsv(path: Path): TsvTable {
    val lines = Files.readAllLines(path)
    require(lines.isNotEmpty()) { "TSV_EMPTY:${path.fileName}" }
    require(lines.none { it.endsWith(' ') || it.endsWith('\t') }) { "TSV_TRAILING_WHITESPACE:${path.fileName}" }
    val headers = lines.first().split('\t')
    require(headers.isNotEmpty() && headers.all(String::isNotBlank) && headers.distinct().size == headers.size) {
        "TSV_HEADER_INVALID:${path.fileName}"
    }
    val rows = lines.drop(1).filter(String::isNotBlank).mapIndexed { index, line ->
        val values = line.split('\t')
        require(values.size == headers.size) { "TSV_COLUMN_COUNT:${path.fileName}:${index + 2}" }
        headers.zip(values).toMap()
    }
    return TsvTable(headers, rows)
}

internal data class CoverageExpectation(
    val flows: Set<String>,
    val locales: Set<String>,
    val selfCareFlows: Set<String>,
    val verifierFlows: Set<String>,
)

internal object CoverageEvidence {
    private val requiredColumns = setOf(
        "flow", "locale", "android_core", "ios_core", "selfcare_web", "verifier_web",
        "android_talkback", "ios_voiceover", "web_nvda_firefox", "web_voiceover_safari",
    )
    private val results = setOf("PASS", "DEFERRED_NOT_PASS", "NOT_APPLICABLE")

    fun verify(path: Path, expected: CoverageExpectation) {
        val table = readTsv(path)
        require(table.headers.containsAll(requiredColumns)) { "COVERAGE_REQUIRED_LANE_MISSING" }
        val indexed = table.rows.associateBy { requireNotNull(it["flow"]) to requireNotNull(it["locale"]) }
        require(indexed.size == table.rows.size) { "COVERAGE_DUPLICATE_FLOW_LOCALE" }

        for (flow in expected.flows) {
            for (locale in expected.locales) {
                val row = indexed[flow to locale] ?: error("COVERAGE_FLOW_LOCALE_MISSING:$flow:$locale")
                requiredColumns.minus(setOf("flow", "locale")).forEach { lane ->
                    require(row[lane] in results) { "COVERAGE_RESULT_INVALID:$flow:$locale:$lane" }
                }
                require(row["android_core"] == "PASS") { "ANDROID_CORE_NOT_EXECUTED:$flow:$locale" }
                require(row["ios_core"] == "PASS") { "IOS_CORE_NOT_EXECUTED:$flow:$locale" }
                require(row["android_talkback"] == "DEFERRED_NOT_PASS") { "TALKBACK_FALSE_PASS:$flow:$locale" }
                require(row["ios_voiceover"] == "DEFERRED_NOT_PASS") { "IOS_VOICEOVER_FALSE_PASS:$flow:$locale" }
                verifyWebLane(row, "selfcare_web", flow in expected.selfCareFlows, flow, locale)
                verifyWebLane(row, "verifier_web", flow in expected.verifierFlows, flow, locale)
                val hasWebSurface = flow in expected.selfCareFlows || flow in expected.verifierFlows
                verifyDeferredWebAt(row, "web_nvda_firefox", hasWebSurface, flow, locale)
                verifyDeferredWebAt(row, "web_voiceover_safari", hasWebSurface, flow, locale)
            }
        }
    }

    private fun verifyWebLane(row: Map<String, String>, lane: String, applicable: Boolean, flow: String, locale: String) {
        val expected = if (applicable) "PASS" else "NOT_APPLICABLE"
        require(row[lane] == expected) { "WEB_SURFACE_RESULT_MISMATCH:$flow:$locale:$lane:$expected" }
    }

    private fun verifyDeferredWebAt(row: Map<String, String>, lane: String, applicable: Boolean, flow: String, locale: String) {
        val expected = if (applicable) "DEFERRED_NOT_PASS" else "NOT_APPLICABLE"
        require(row[lane] == expected) { "WEB_AT_RESULT_MISMATCH:$flow:$locale:$lane:$expected" }
    }
}

internal data class DeferralExpectation(val producingTask: String, val criterion: String)

internal object DeferralEvidence {
    private val requiredColumns = setOf(
        "entry", "criterion", "delivered_here", "missing_input", "producing_task", "invalidates_when_available",
    )

    fun verify(path: Path, repositoryRoot: Path, expected: Map<String, DeferralExpectation>) {
        val table = readTsv(path)
        require(table.headers.containsAll(requiredColumns)) { "DEFERRAL_COLUMN_MISSING" }
        val rows = table.rows.associateBy { requireNotNull(it["entry"]) }
        require(rows.size == table.rows.size) { "DEFERRAL_DUPLICATE_ENTRY" }
        rows.forEach { (entry, row) ->
            requiredColumns.forEach { column ->
                require(!row[column].isNullOrBlank()) { "DEFERRAL_CELL_EMPTY:$entry:$column" }
            }
            require(row["delivered_here"] == "DEFERRED_NOT_PASS") { "DEFERRAL_RECORDED_AS_PASS:$entry" }
            val producingTask = requireNotNull(row["producing_task"])
            require(taskExists(repositoryRoot, producingTask)) { "DEFERRAL_PRODUCING_TASK_MISSING:$entry" }
            val executable = requireNotNull(row["invalidates_when_available"])
            require(!executableAvailable(executable)) { "DEFERRAL_TOOL_NOW_AVAILABLE:$entry:$executable" }
        }
        expected.forEach { (entry, expectation) ->
            val row = rows[entry] ?: error("DEFERRAL_ENTRY_MISSING:$entry")
            require(row["criterion"] == expectation.criterion) { "DEFERRAL_CRITERION_MISMATCH:$entry" }
            require(row["producing_task"] == expectation.producingTask) { "DEFERRAL_OWNER_MISMATCH:$entry" }
        }
    }

    private fun taskExists(repositoryRoot: Path, taskId: String): Boolean {
        val prefix = taskId.lowercase() + " - "
        Files.list(repositoryRoot.resolve("backlog/tasks")).use { paths ->
            return paths.anyMatch { it.fileName.toString().startsWith(prefix) && it.fileName.toString().endsWith(".md") }
        }
    }

    private fun executableAvailable(name: String): Boolean {
        if ('/' in name) return Files.isExecutable(Path.of(name))
        val path = System.getenv("PATH") ?: return false
        return path.split(System.getProperty("path.separator")).any { directory ->
            directory.isNotEmpty() && Files.isExecutable(Path.of(directory).resolve(name))
        }
    }
}

internal object ObligationEvidence {
    fun verify(path: Path, required: Set<String>, executableTests: Set<String>) {
        val table = readTsv(path)
        require(table.headers.containsAll(setOf("obligation", "test", "expected_reason"))) {
            "OBLIGATION_COLUMN_MISSING"
        }
        val obligations = table.rows.groupBy { requireNotNull(it["obligation"]) }
        table.rows.forEach { row ->
            val obligation = requireNotNull(row["obligation"])
            val test = requireNotNull(row["test"])
            require(obligation.isNotBlank()) { "OBLIGATION_ID_MISSING" }
            require(test in executableTests) { "OBLIGATION_TEST_NOT_EXECUTABLE:$obligation:$test" }
            require(!row["expected_reason"].isNullOrBlank()) { "OBLIGATION_REASON_MISSING:$obligation:$test" }
        }
        required.forEach { obligation ->
            require(obligations[obligation]?.isNotEmpty() == true) { "OBLIGATION_MISSING:$obligation" }
        }
    }
}
