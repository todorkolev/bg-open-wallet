package bg.openwallet.integration.disabledcapabilities

import java.nio.file.Files
import java.nio.file.Path
import java.util.stream.Collectors

class ProofFailure(message: String) : IllegalStateException(message)

internal fun prove(condition: Boolean, message: String) {
    if (!condition) throw ProofFailure(message)
}

/** Mirrors final-review's comment-stripping code(path) helper. */
internal fun code(path: Path): String = code(Files.readString(path))

internal fun code(source: String): String =
    source
        .replace(Regex("/\\*.*?\\*/", RegexOption.DOT_MATCHES_ALL), " ")
        .lines()
        .joinToString("\n") { line -> line.substringBefore("//") }

internal fun regularFiles(directory: Path): Set<String> {
    if (!Files.isDirectory(directory)) return emptySet()
    Files.list(directory).use { paths ->
        return paths
            .filter(Files::isRegularFile)
            .map { it.fileName.toString() }
            .collect(Collectors.toSet())
    }
}

internal fun childDirectories(directory: Path): Set<String> {
    Files.list(directory).use { paths ->
        return paths
            .filter(Files::isDirectory)
            .filter { it.fileName.toString() !in setOf("build", ".gradle") }
            .map { it.fileName.toString() }
            .collect(Collectors.toSet())
    }
}

internal fun sourceFiles(root: Path, suffix: String): Map<String, String> {
    Files.walk(root).use { paths ->
        return paths
            .filter(Files::isRegularFile)
            .filter { it.fileName.toString().endsWith(suffix) }
            .sorted()
            .collect(Collectors.toMap(
                { root.relativize(it).toString().replace('\\', '/') },
                Files::readString,
                { _, _ -> throw ProofFailure("duplicate source path") },
                ::linkedMapOf,
            ))
    }
}

internal object DisabledCapabilitiesOracle {
    val disabledCapabilities = linkedSetOf(
        "QES",
        "QSEAL",
        "QUALIFIED_TIMESTAMP",
        "QUALIFIED_PRESERVATION",
        "ZKP",
        "PAYMENT_SCA",
        "REPRESENTATION",
    )

    val disabledObservations = linkedMapOf(
        "QES" to "UNSUPPORTED_QES",
        "QSEAL" to "UNSUPPORTED_QSEAL",
        "QUALIFIED_TIMESTAMP" to "UNSUPPORTED_QUALIFIED_TIMESTAMP",
        "QUALIFIED_PRESERVATION" to "UNSUPPORTED_PRESERVATION",
        "ZKP" to "UNSUPPORTED_ZKP",
        "PAYMENT_SCA" to "UNSUPPORTED_PAYMENT_SCA",
        "REPRESENTATION" to "UNSUPPORTED_REPRESENTATION",
    )

    val activeVerifierRoutes = setOf("ONLINE_OPENID4VP", "PROXIMITY_ISO_18013_5")
    val controlPlaneComponents = listOf(
        "OPS-PLATFORM",
        "OPS-IAM",
        "OPS-KEYS",
        "OPS-OBS",
        "OPS-EVIDENCE",
        "SVC-TLOG",
        "SVC-WIT",
    )

    private val disabledSettingsRoute = Regex(
        "(^|[:_.-])(qtsp|payment)([:_.-]|$)",
        RegexOption.IGNORE_CASE,
    )
    private val disabledFutureDirectory = setOf("identity-transparency", "payment", "qtsp-adapter")
    private val disabledAdapterBuildFile = setOf("build.gradle", "build.gradle.kts", "compose.yaml", "Dockerfile")
    private val disabledWalletDeclaration = Regex(
        "(qes|qseal|qtsp|qualified.*(sign|seal|timestamp|preserv)|payment.*(sca|sign|auth)|" +
            "identity.*transparency|zkp|zero.*knowledge|preserv|representation)",
        RegexOption.IGNORE_CASE,
    )
    private val disabledCoordinate = Regex(
        "(^|[:_.-])(qtsp|payment|adp-sca)([:_.-]|$)",
        RegexOption.IGNORE_CASE,
    )

    private val evidenceFunctions = mapOf(
        "Composition.kt" to setOf("protectedObjects", "provision", "store"),
        "Counterparts.kt" to setOf("declaration", "load", "string", "strings"),
        "Dsse.kt" to setOf("decode", "envelope", "preAuthenticationEncoding", "string", "verify"),
        "EvidenceBatchStore.kt" to setOf(
            "current", "isDeleted", "lineage", "reconcileRetention", "record", "refuse", "restore",
            "sameStored", "submit", "validateRestored",
        ),
        "EvidenceProfile.kt" to emptySet(),
        "ProtectedObjectStore.kt" to setOf(
            "accessHistory", "audit", "authenticatedData", "close", "fromWireOrNull", "issueDeletionReceipt",
            "keyId", "openStream", "publicObject", "read", "receipt", "reconcileRetention", "record",
            "rejectProtected", "requireReceiptMatchesRecord", "restore", "retentionFields", "sameRecord",
            "snapshot", "submit", "validateReceipt", "validateRecord", "validateRecordMetadata",
        ),
        "PublicEvidence.kt" to setOf("admit", "canonicalBytes", "reject", "retentionUntil", "text"),
        "TypedValues.kt" to setOf("equals", "format", "hashCode", "of", "ofOrNull", "parseOrNull", "toString"),
    )

    fun inspectDisabledSources(modelSource: String, validationSource: String, outcomeSource: String) {
        val model = code(modelSource)
        val enumBody = Regex(
            "enum\\s+class\\s+DisabledCapability\\s*\\{(.*?)\\}",
            RegexOption.DOT_MATCHES_ALL,
        ).find(model)?.groupValues?.get(1) ?: throw ProofFailure("DisabledCapability enum missing")
        val names = enumBody.split(',').map(String::trim).filter(String::isNotEmpty).toSet()
        prove(names == disabledCapabilities, "DISABLED_CAPABILITY_ALLOWLIST_DRIFT actual=${names.sorted()}")

        val mappings = Regex(
            "DisabledCapability\\.([A-Z_]+)\\s*->\\s*ValidationObservation\\.([A-Z_]+)",
        ).findAll(code(validationSource)).associate { it.groupValues[1] to it.groupValues[2] }
        prove(mappings == disabledObservations, "DISABLED_CAPABILITY_MAPPING_DRIFT actual=$mappings")

        val outcome = code(outcomeSource)
        disabledObservations.values.forEach { observation ->
            val observationIndex = outcome.indexOf("ValidationObservation.$observation")
            val unsupportedIndex = outcome.indexOf("-> ValidationOutcome.UNSUPPORTED", observationIndex)
            prove(observationIndex >= 0 && unsupportedIndex > observationIndex, "$observation no longer maps to UNSUPPORTED")
        }
    }

    fun inspectVerifierSource(source: String) {
        val stripped = code(source)
        val allowlist = stripped.substringBefore("class VerifierFacade")
        val routes = Regex("\"([A-Z0-9_]+)\"\\s+to\\s+RoutePolicy").findAll(allowlist)
            .map { it.groupValues[1] }.toSet()
        prove(routes == activeVerifierRoutes, "ACTIVE_ROUTE_POLICIES_DRIFT actual=${routes.sorted()}")
    }

    fun inspectControlPlaneSource(source: String) {
        val stripped = code(source)
        val componentBlock = stripped.substringAfter("private val EXPECTED_COMPONENTS = listOf(")
            .substringBefore("private val EXPECTED_STARTUP")
        val components = Regex("ComponentBinding\\(\"([^\"]+)\"").findAll(componentBlock)
            .map { it.groupValues[1] }.toList()
        prove(components == controlPlaneComponents, "CONTROL_PLANE_COMPONENT_ALLOWLIST_DRIFT actual=$components")
    }

    data class RegistryRow(val componentId: String, val path: String, val active: Boolean, val locks: String)

    fun inspectRegistrySource(source: String): List<RegistryRow> {
        val stripped = source.lines().joinToString("\n") { it.substringBefore('#') }
        val rowPattern = Regex(
            "Component\\(\"([^\"]+)\",\\s*\"([^\"]+)\",\\s*(True|False),\\s*(.+)\\),",
        )
        val rows = stripped.lines().mapNotNull { line -> rowPattern.find(line.trim()) }.map { match ->
            RegistryRow(match.groupValues[1], match.groupValues[2], match.groupValues[3] == "True", match.groupValues[4])
        }
        prove(rows.size == 38, "COMPONENT_REGISTRY_CARDINALITY_DRIFT actual=${rows.size}")
        prove(rows.count(RegistryRow::active) == 29, "ACTIVE_COMPONENT_CARDINALITY_DRIFT")
        val expected = mapOf(
            "ADP-QTSP" to "adapters/qtsp/COMPONENT.yaml",
            "ADP-SCA" to "adapters/payment-sca/COMPONENT.yaml",
        )
        expected.forEach { (id, path) ->
            val row = rows.singleOrNull { it.componentId == id }
            prove(row == RegistryRow(id, path, false, "NO_LOCKS"), "$id is not an inactive no-lock component: $row")
        }
        prove(
            "\"execution_overlays\": [SELECTED_OVERLAY] if component.active else []" in stripped,
            "inactive registry rows no longer derive an empty execution overlay",
        )
        return rows
    }

    fun inspectTransparencyGate(source: String) {
        val stripped = code(source)
        val constants = Regex("const\\s+([A-Za-z_][A-Za-z0-9_]*)\\s*=\\s*\"([^\"]*)\"")
            .findAll(stripped).map { it.groupValues[1] to it.groupValues[2] }.toList()
        prove(constants == listOf("ReleaseEventType" to "release"), "TRANSPARENCY_EVENT_ALLOWLIST_DRIFT actual=$constants")
        val submit = stripped.substringAfter("func Submit(").substringBefore("func Retry(")
        val gate = submit.indexOf("if eventType != ReleaseEventType")
        val disabled = submit.indexOf("ErrEventDisabled")
        val prepare = submit.indexOf("prepare()")
        val commit = submit.indexOf("sink.CommitRelease")
        prove(gate >= 0 && disabled > gate && prepare > disabled && commit > prepare, "TRANSPARENCY_GATE_ORDER_DRIFT")
        val retry = stripped.substringAfter("func Retry(")
        prove("return Submit(eventType, prepare, sink)" in retry, "TRANSPARENCY_RETRY_BYPASSES_GATE")
    }

    fun inspectEvidenceSources(sources: Map<String, String>) {
        prove(sources.keys == evidenceFunctions.keys, "EVIDENCE_SOURCE_ALLOWLIST_DRIFT actual=${sources.keys.sorted()}")
        sources.forEach { (file, source) ->
            val functions = Regex("\\bfun\\s+([A-Za-z_][A-Za-z0-9_]*)")
                .findAll(code(source)).map { it.groupValues[1] }.toSet()
            prove(functions == evidenceFunctions.getValue(file), "EVIDENCE_CALLABLE_ALLOWLIST_DRIFT $file actual=${functions.sorted()}")
        }
    }

    fun inspectSettings(source: String) {
        val includes = Regex("include\\(\"([^\"]+)\"\\)").findAll(code(source))
            .map { it.groupValues[1] }.toSet()
        val disabled = includes.filter { project ->
            project in setOf(":adp-qtsp", ":adp-sca") || disabledSettingsRoute.containsMatchIn(project)
        }
        prove(disabled.isEmpty(), "DISABLED_SETTINGS_PROJECT_PRESENT actual=${disabled.sorted()}")
    }

    fun inspectAdapterStubs(adaptersRoot: Path) {
        listOf("qtsp", "payment-sca").forEach { adapter ->
            val files = regularFiles(adaptersRoot.resolve(adapter))
            prove(files == setOf("COMPONENT.yaml"), "ADAPTER_STUB_TOPOLOGY_DRIFT $adapter actual=${files.sorted()}")
            prove(childDirectories(adaptersRoot.resolve(adapter)).isEmpty(), "ADAPTER_STUB_DIRECTORY_DRIFT $adapter")
        }
    }

    fun inspectDirectoryAllowlists(repositoryRoot: Path) {
        inspectAdapterStubs(repositoryRoot.resolve("adapters"))
        val future = listOf("adapters", "integration").flatMap { root ->
            Files.walk(repositoryRoot.resolve(root)).use { paths ->
                paths.filter(Files::isDirectory)
                    .map { repositoryRoot.relativize(it).toString().replace('\\', '/') }
                    .filter { path -> path.substringAfterLast('/') in disabledFutureDirectory }
                    .toList()
            }
        }
        prove(future.isEmpty(), "FUTURE_DISABLED_DIRECTORY_PRESENT actual=${future.sorted()}")
    }

    fun inspectDisabledAdapterBuildTopology(repositoryRoot: Path) {
        val forbidden = listOf("adapters/qtsp", "adapters/payment-sca").flatMap { relative ->
            val adapterRoot = repositoryRoot.resolve(relative)
            if (!Files.isDirectory(adapterRoot)) emptyList() else Files.walk(adapterRoot).use { paths ->
                paths.filter(Files::isRegularFile)
                    .filter { it.fileName.toString() in disabledAdapterBuildFile }
                    .map { repositoryRoot.relativize(it).toString().replace('\\', '/') }
                    .toList()
            }
        }
        prove(forbidden.isEmpty(), "DISABLED_ADAPTER_BUILD_TOPOLOGY_PRESENT actual=${forbidden.sorted()}")
    }

    fun declarationInventory(sources: Map<String, String>, language: String): List<String> {
        val pattern = when (language) {
            "kotlin" -> Regex("\\b(enum class|data class|value class|sealed interface|class|object|interface|fun)\\s+([A-Za-z_][A-Za-z0-9_]*)")
            "swift" -> Regex("\\b(enum|struct|class|protocol|func)\\s+([A-Za-z_][A-Za-z0-9_]*)")
            else -> throw ProofFailure("unknown declaration language: $language")
        }
        return sources.flatMap { (path, source) ->
            pattern.findAll(code(source)).map { match -> "$path:${match.groupValues[1]}:${match.groupValues[2]}" }.toList()
        }.sorted()
    }

    fun inspectWalletSourceAllowlists(androidSources: Map<String, String>, iosSources: Map<String, String>) {
        val android = declarationInventory(androidSources, "kotlin")
        val disabledAndroid = android.filter { disabledWalletDeclaration.containsMatchIn(it.substringAfterLast(':')) }
        prove(disabledAndroid.isEmpty(), "ANDROID_DISABLED_DECLARATION_PRESENT actual=$disabledAndroid")
        val ios = declarationInventory(iosSources, "swift")
        val disabledIos = ios.filter { disabledWalletDeclaration.containsMatchIn(it.substringAfterLast(':')) }
        prove(disabledIos.isEmpty(), "IOS_DISABLED_DECLARATION_PRESENT actual=$disabledIos")
    }

    fun inspectVerificationMetadata(source: String) {
        val coordinates = Regex(
            "<component group=\"([^\"]+)\" name=\"([^\"]+)\" version=\"([^\"]+)\">",
        ).findAll(source).map { "${it.groupValues[1]}:${it.groupValues[2]}:${it.groupValues[3]}" }.sorted().toList()
        val disabled = coordinates.filter { coordinate ->
            disabledCoordinate.containsMatchIn(coordinate.substringBeforeLast(':'))
        }
        prove(disabled.isEmpty(), "DISABLED_GRADLE_COORDINATE_PRESENT actual=$disabled")
    }
}
