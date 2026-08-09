package bg.openwallet.infra.observability

import java.nio.file.Files
import java.nio.file.Path

private val moduleRoot: Path = Path.of("").toAbsolutePath().normalize()

private fun checkThat(value: Boolean, label: String) {
    if (!value) throw AssertionError(label)
}

private fun exactCanonBytes(obligation: Obligation): ByteArray {
    val bytes = Files.readAllBytes(obligation.source)
    val lineStarts = buildList {
        add(0)
        bytes.indices.filterTo(mutableListOf()) { bytes[it] == '\n'.code.toByte() }
            .forEach { newline -> if (newline + 1 < bytes.size) add(newline + 1) }
    }
    return obligation.ranges.flatMap { range ->
        checkThat(range.endInclusive <= lineStarts.size, "live canon anchor ${obligation.identifier}")
        val start = lineStarts[range.start - 1]
        val endExclusive = lineStarts.getOrElse(range.endInclusive) { bytes.size }
        bytes.copyOfRange(start, endExclusive).asIterable()
    }.toByteArray()
}

private fun expectCanonSourceRefusal(label: String, resolve: () -> Path) {
    var refused = false
    try {
        resolve()
    } catch (_: IllegalArgumentException) {
        refused = true
    }
    checkThat(refused, label)
}

private fun testAbsoluteCanonSourceIsRefused() {
    expectCanonSourceRefusal(
        "absolute canon source refusal",
    ) { CanonSourcePaths.resolve("/workspace/docs/requirements/acceptance-criteria.md") }
}

private fun testTraversalOutsideMountIsRefusedAfterNormalization() {
    expectCanonSourceRefusal(
        "normalised canon source containment",
    ) { CanonSourcePaths.resolve("../proc/self/root/workspace/docs/requirements/acceptance-criteria.md") }
}

private fun testSymlinkOutsideMountIsRefusedAfterResolution() {
    val scratchDirectory = Files.createTempDirectory(Path.of("/work"), "ops-observability-canon-")
    val outsideWorkspace = scratchDirectory.resolve("outside-workspace")
    try {
        Files.createSymbolicLink(outsideWorkspace, Path.of("/etc/hosts"))
        expectCanonSourceRefusal("real canon source containment") {
            CanonSourcePaths.resolveRealSourceWithinMount(outsideWorkspace, scratchDirectory)
        }
    } finally {
        Files.deleteIfExists(outsideWorkspace)
        Files.deleteIfExists(scratchDirectory)
    }
}

private fun testCandidateOwnedCanonCopyIsRefused() {
    expectCanonSourceRefusal(
        "candidate-owned canon source refusal",
    ) { CanonSourcePaths.resolve("infra/observability/src/test/fixtures/candidate-owned-canon-copy.md") }
}

private fun testExactlyOneBacklogAnchoredRowIsRefused() {
    val targetIdentifier = "R-ACC-001"
    val backlogSource =
        "backlog/tasks/bgow-001.07 - Implement-payload-free-observability-and-immutable-synthetic-evidence.md"
    val originalRows = Files.readAllLines(moduleRoot.resolve("condition-ledger.tsv"))
    val deferralHeader = Files.readAllLines(moduleRoot.resolve("deferrals.tsv")).first()
    val scratchDirectory = Files.createTempDirectory(Path.of("/work"), "ops-observability-backlog-anchor-")
    val failedIdentifiers = mutableSetOf<String>()
    try {
        Files.write(scratchDirectory.resolve("deferrals.tsv"), listOf(deferralHeader))
        for (row in originalRows.drop(1)) {
            val columns = row.split('\t', limit = 4).toMutableList()
            if (columns[0] == targetIdentifier) columns[1] = backlogSource
            Files.write(
                scratchDirectory.resolve("condition-ledger.tsv"),
                listOf(originalRows.first(), columns.joinToString("\t")),
            )
            try {
                LedgerFiles.load(scratchDirectory)
            } catch (_: IllegalArgumentException) {
                failedIdentifiers.add(columns[0])
            }
        }
    } finally {
        Files.deleteIfExists(scratchDirectory.resolve("condition-ledger.tsv"))
        Files.deleteIfExists(scratchDirectory.resolve("deferrals.tsv"))
        Files.deleteIfExists(scratchDirectory)
    }
    checkThat(failedIdentifiers == setOf(targetIdentifier), "exact backlog-anchored row refusal")
}

private fun testLiveCanonAnchors() {
    val ledger = LedgerFiles.load(moduleRoot)
    for (obligation in ledger.obligations) {
        checkThat(
            obligation.canonPhrase.contentEquals(exactCanonBytes(obligation)),
            "canon phrase at live anchor ${obligation.identifier}",
        )
    }
}

fun main() {
    testAbsoluteCanonSourceIsRefused()
    testTraversalOutsideMountIsRefusedAfterNormalization()
    testSymlinkOutsideMountIsRefusedAfterResolution()
    testCandidateOwnedCanonCopyIsRefused()
    testExactlyOneBacklogAnchoredRowIsRefused()
    testLiveCanonAnchors()
    val ledger = LedgerFiles.load(moduleRoot)
    println("OPS-OBS: ${ledger.obligations.size} obligations anchored; 0 observed; ${ledger.deferrals.size} deferred")
}
