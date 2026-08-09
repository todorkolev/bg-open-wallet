package bg.openwallet.infra.observability

import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64

data class CanonRange(val start: Int, val endInclusive: Int)

data class Obligation(
    val identifier: String,
    val source: Path,
    val ranges: List<CanonRange>,
    val canonPhrase: ByteArray,
)

data class Deferral(
    val identifier: String,
    val ownerTask: String,
    val settlingArtefact: String,
)

data class DeferredLedger(
    val obligations: List<Obligation>,
    val deferrals: List<Deferral>,
)

object CanonSourcePaths {
    private val mountRoot = Path.of("/workspace").toAbsolutePath().normalize()
    private val immutableCanonRoots = listOf(
        mountRoot.resolve("docs"),
        mountRoot.resolve("baseline"),
    )
    private val candidateModuleRoot = mountRoot.resolve("infra/observability")
    private val candidateSettings = mountRoot.resolve("settings.gradle.kts")

    fun resolve(source: String): Path {
        val relativeSource = Path.of(source)
        require(!relativeSource.isAbsolute) { "canon source must be relative" }

        val normalizedSource = mountRoot.resolve(relativeSource).normalize()
        require(normalizedSource.startsWith(mountRoot)) { "canon source escapes the workspace mount" }
        require(immutableCanonRoots.any(normalizedSource::startsWith)) {
            "canon source must be under docs or baseline"
        }

        val realSource = resolveRealSourceWithinMount(normalizedSource, mountRoot)
        require(immutableCanonRoots.any(realSource::startsWith)) {
            "canon source resolves outside docs and baseline"
        }
        require(!realSource.startsWith(candidateModuleRoot) && realSource != candidateSettings) {
            "canon source resolves to a candidate-owned path"
        }
        return realSource
    }

    internal fun resolveRealSourceWithinMount(normalizedSource: Path, mountRoot: Path): Path {
        val realSource = normalizedSource.toRealPath()
        require(realSource.startsWith(mountRoot)) { "canon source resolves outside the workspace mount" }
        return realSource
    }
}

object LedgerFiles {
    private const val OBLIGATION_HEADER = "identifier\tsource\tanchors\tcanon_phrase_utf8_base64"
    private const val DEFERRAL_HEADER = "identifier\towner_task\tsettling_artefact"

    fun load(moduleRoot: Path): DeferredLedger = DeferredLedger(
        obligations = readRows(moduleRoot.resolve("condition-ledger.tsv"), OBLIGATION_HEADER).map { row ->
            val columns = row.split('\t', limit = 4)
            require(columns.size == 4 && columns.all { it.isNotEmpty() }) { "invalid obligation row" }
            Obligation(
                columns[0],
                CanonSourcePaths.resolve(columns[1]),
                parseRanges(columns[2]),
                Base64.getDecoder().decode(columns[3]),
            )
        },
        deferrals = readRows(moduleRoot.resolve("deferrals.tsv"), DEFERRAL_HEADER).map { row ->
            val columns = row.split('\t', limit = 3)
            require(columns.size == 3 && columns.all { it.isNotEmpty() }) { "invalid deferral row" }
            Deferral(columns[0], columns[1], columns[2])
        },
    )

    private fun readRows(path: Path, expectedHeader: String): List<String> {
        val lines = Files.readAllLines(path)
        require(lines.firstOrNull() == expectedHeader) { "invalid ledger header" }
        return lines.drop(1).filter { it.isNotBlank() }
    }

    private fun parseRanges(value: String): List<CanonRange> = value.split(',').map { token ->
        val bounds = token.split('-', limit = 2)
        val start = bounds[0].toInt()
        val end = bounds.getOrElse(1) { bounds[0] }.toInt()
        require(start > 0 && end >= start) { "invalid canon anchor" }
        CanonRange(start, end)
    }
}
