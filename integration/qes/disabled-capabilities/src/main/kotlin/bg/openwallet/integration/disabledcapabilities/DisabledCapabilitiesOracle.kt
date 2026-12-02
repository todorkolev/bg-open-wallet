package bg.openwallet.integration.disabledcapabilities

import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.util.stream.Collectors

class ProofFailure(message: String) : IllegalStateException(message)

internal fun prove(condition: Boolean, message: String) {
    if (!condition) throw ProofFailure(message)
}

/** Mirrors final-review's comment-stripping code(path) helper while preserving string literals. */
internal fun code(path: Path): String = code(Files.readString(path))

internal fun code(source: String): String {
    val out = StringBuilder(source.length)
    var i = 0
    val n = source.length
    while (i < n) {
        val c = source[i]
        if (c == '"' && i + 2 < n && source[i + 1] == '"' && source[i + 2] == '"') {
            out.append("\"\"\"")
            i += 3
            while (i < n) {
                if (source[i] == '"' && i + 2 < n && source[i + 1] == '"' && source[i + 2] == '"') {
                    var runEnd = i + 3
                    while (runEnd < n && source[runEnd] == '"') runEnd++
                    out.append(source, i, runEnd)
                    i = runEnd
                    break
                }
                out.append(source[i])
                i++
            }
            continue
        }
        if (c == '"') {
            out.append(c)
            i++
            while (i < n) {
                val ch = source[i]
                out.append(ch)
                i++
                if (ch == '\\' && i < n) {
                    out.append(source[i])
                    i++
                } else if (ch == '"' || ch == '\n') {
                    break
                }
            }
            continue
        }
        if (c == '\'') {
            out.append(c)
            i++
            while (i < n) {
                val ch = source[i]
                out.append(ch)
                i++
                if (ch == '\\' && i < n) {
                    out.append(source[i])
                    i++
                } else if (ch == '\'' || ch == '\n') {
                    break
                }
            }
            continue
        }
        if (c == '`') {
            out.append(c)
            i++
            while (i < n) {
                val ch = source[i]
                out.append(ch)
                i++
                if (ch == '`') break
            }
            continue
        }
        if (c == '/' && i + 1 < n && source[i + 1] == '/') {
            i += 2
            while (i < n && source[i] != '\n') i++
            continue
        }
        if (c == '/' && i + 1 < n && source[i + 1] == '*') {
            out.append(' ')
            i += 2
            var depth = 1
            while (i < n && depth > 0) {
                if (source[i] == '/' && i + 1 < n && source[i + 1] == '*') {
                    depth++
                    i += 2
                } else if (source[i] == '*' && i + 1 < n && source[i + 1] == '/') {
                    depth--
                    i += 2
                } else {
                    if (source[i] == '\n') out.append('\n')
                    i++
                }
            }
            continue
        }
        out.append(c)
        i++
    }
    return out.toString()
}

internal fun stripTomlComments(source: String): String {
    val out = StringBuilder(source.length)
    var i = 0
    val n = source.length
    while (i < n) {
        val c = source[i]
        if (c == '"') {
            out.append(c)
            i++
            while (i < n) {
                val ch = source[i]
                out.append(ch)
                i++
                if (ch == '\\' && i < n) {
                    out.append(source[i])
                    i++
                } else if (ch == '"' || ch == '\n') {
                    break
                }
            }
            continue
        }
        if (c == '\'') {
            out.append(c)
            i++
            while (i < n) {
                val ch = source[i]
                out.append(ch)
                i++
                if (ch == '\'' || ch == '\n') break
            }
            continue
        }
        if (c == '#') {
            while (i < n && source[i] != '\n') i++
            continue
        }
        out.append(c)
        i++
    }
    return out.toString()
}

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

/** The explicitly selected build/deployment profile this oracle evaluates. */
internal enum class SelectedProfile { SYNTHETIC_E2E_V1, SYNTHETIC_FULL_V1 }

internal object DisabledCapabilitiesOracle {
    /**
     * BGOW-001.81 admits the SYNTHETIC_FULL_V1 topology, so the oracle
     * evaluates that selection by default. The parent branch stays complete
     * and actually executable: [evaluatingSelection] evaluates the same
     * oracles for an E2E-selected set, so the parent's forbidden sets are
     * exercised rather than left as unreachable code.
     */
    private val selection = ThreadLocal.withInitial { SelectedProfile.SYNTHETIC_FULL_V1 }

    val selected: SelectedProfile get() = selection.get()

    /** Evaluate the same oracles for an explicitly selected profile. */
    fun <T> evaluatingSelection(profile: SelectedProfile, block: () -> T): T {
        val previous = selection.get()
        selection.set(profile)
        return try {
            block()
        } finally {
            selection.set(previous)
        }
    }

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

    // AC6: an absence oracle asserts only the FORBIDDEN set. Freezing the
    // present route set made this oracle fail whenever a later Run 2 task
    // added an admitted route it does not own, which is a topology freeze
    // rather than an absence proof.
    val forbiddenVerifierRoutes: Set<String>
        get() = buildSet {
            addAll(setOf("QES", "QSEAL", "QUALIFIED_TIMESTAMP", "QUALIFIED_PRESERVATION", "REPRESENTATION"))
            if (selected == SelectedProfile.SYNTHETIC_E2E_V1) addAll(setOf("ZKP", "PAYMENT_SCA"))
        }
    // The components that must never obtain a control-plane binding. The
    // admitted control-plane membership is owned by the control-plane tasks;
    // this oracle owns only the absence of a disabled component in it.
    val forbiddenControlPlaneComponents: Set<String>
        get() = when (selected) {
            SelectedProfile.SYNTHETIC_E2E_V1 -> setOf(
                "ADP-QTSP", "ADP-SCA", "ADP-NOTIF", "ADP-RP-REGCERT-CA", "SVC-WUS",
            )
            SelectedProfile.SYNTHETIC_FULL_V1 -> setOf(
                "ADP-QTSP", "ADP-NOTIF", "ADP-RP-REGCERT-CA", "SVC-WUS",
            )
        }

    private val disabledSettingsRoute: Regex
        get() = when (selected) {
            SelectedProfile.SYNTHETIC_E2E_V1 -> Regex("(^|[:_./\\\\-])(qtsp|csc|qes|qseal|payment)([:_./\\\\-]|$)", RegexOption.IGNORE_CASE)
            // DEC-030 admits CAP-033 and activates ADP-SCA. Under FULL, ONLY the
            // exact :adp-qtsp project is admitted solely as a fail-closed CSC API v2.0
            // protocol client library (inactive in the registry, no compose/Dockerfile,
            // no application plugin or runtime mainClass, no control-plane binding,
            // no dependency/import outside adapters/qtsp/, and runtime QES remains
            // refused with UNSUPPORTED_QES). Any other qtsp/csc/qes/qseal project is forbidden.
            SelectedProfile.SYNTHETIC_FULL_V1 -> Regex("(^|[:_./\\\\-])(qtsp|csc|qes|qseal)([:_./\\\\-]|$)", RegexOption.IGNORE_CASE)
        }
    private val allowedSettingsProjects: Set<String>
        get() = when (selected) {
            SelectedProfile.SYNTHETIC_E2E_V1 -> emptySet()
            SelectedProfile.SYNTHETIC_FULL_V1 -> setOf(":adp-qtsp")
        }
    private val forbiddenSettingsProjects: Set<String>
        get() = when (selected) {
            SelectedProfile.SYNTHETIC_E2E_V1 -> setOf(":adp-qtsp", ":adp-sca")
            SelectedProfile.SYNTHETIC_FULL_V1 -> setOf(":adp-qtsp-runtime", ":qes-runtime")
        }
    private val disabledFutureDirectory = setOf("identity-transparency", "payment", "qtsp-adapter")
    private val disabledAdapterBuildFile: Set<String>
        get() = when (selected) {
            SelectedProfile.SYNTHETIC_E2E_V1 -> setOf("build.gradle", "build.gradle.kts", "compose.yaml", "Dockerfile")
            SelectedProfile.SYNTHETIC_FULL_V1 -> setOf("compose.yaml", "Dockerfile")
        }
    private val disabledWalletDeclaration: Regex
        get() = when (selected) {
            SelectedProfile.SYNTHETIC_E2E_V1 -> Regex(
                "(qes|qseal|qtsp|qualified.*(sign|seal|timestamp|preserv)|payment.*(sca|sign|auth)|" +
                    "identity.*transparency|zkp|zero.*knowledge|preserv|representation)",
                RegexOption.IGNORE_CASE,
            )
            // DEC-030 admits the bounded AgeAtLeast18V1 ZKP profile and the
            // TS12 SCA lane, so their wallet declarations are no longer
            // forbidden entry points; their implementations stay with the
            // tasks that own them. Every remaining FULL-disabled branch is
            // still refused here.
            SelectedProfile.SYNTHETIC_FULL_V1 -> Regex(
                "(qes|qseal|qtsp|qualified.*(sign|seal|timestamp|preserv)|" +
                    "identity.*transparency|preserv|representation)",
                RegexOption.IGNORE_CASE,
            )
        }
    private val disabledCoordinate: Regex
        get() = when (selected) {
            SelectedProfile.SYNTHETIC_E2E_V1 ->
                Regex("(^|[:_.-])(qtsp|payment|adp-sca)([:_.-]|$)", RegexOption.IGNORE_CASE)
            SelectedProfile.SYNTHETIC_FULL_V1 ->
                Regex("(^|[:_.-])qtsp([:_.-]|$)", RegexOption.IGNORE_CASE)
        }

    // The evidence runtime must expose no disabled-capability callable. The
    // present callable set is owned by the evidence task, so freezing it here
    // would break every later task that adds an evidence function.
    private val forbiddenEvidenceDeclaration = Regex(
        "(qes|qseal|qtsp|qualified|preserv|timestamp.*authority|representation)",
        RegexOption.IGNORE_CASE,
    )
    private val requiredEvidenceSources = setOf(
        "EvidenceBatchStore.kt", "ProtectedObjectStore.kt", "PublicEvidence.kt",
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
        prove(routes.isNotEmpty(), "ACTIVE_ROUTE_POLICY_SOURCE_UNREADABLE")
        val forbidden = routes.filter { route ->
            forbiddenVerifierRoutes.any { name -> route == name || route.contains(name) }
        }
        prove(forbidden.isEmpty(), "DISABLED_ROUTE_POLICY_PRESENT actual=${forbidden.sorted()}")
    }

    fun inspectControlPlaneSource(source: String) {
        val stripped = code(source)
        val componentBlock = stripped.substringAfter("private val EXPECTED_COMPONENTS = listOf(")
            .substringBefore("private val EXPECTED_STARTUP")
        val components = Regex("ComponentBinding\\(\"([^\"]+)\"").findAll(componentBlock)
            .map { it.groupValues[1] }.toList()
        prove(components.isNotEmpty(), "CONTROL_PLANE_COMPONENT_SOURCE_UNREADABLE")
        prove(components.toSet().size == components.size, "CONTROL_PLANE_DUPLICATE_COMPONENT")
        val forbidden = components.filter { it in forbiddenControlPlaneComponents }
        prove(forbidden.isEmpty(), "DISABLED_CONTROL_PLANE_COMPONENT_PRESENT actual=${forbidden.sorted()}")
    }

    data class RegistryRow(val componentId: String, val path: String, val active: Boolean, val locks: String)

    /** The component roots the selection admits no build or runtime topology for. */
    val inactiveDisabledAdapterRoots: Set<String>
        get() = when (selected) {
            SelectedProfile.SYNTHETIC_E2E_V1 -> setOf("qtsp", "payment-sca")
            SelectedProfile.SYNTHETIC_FULL_V1 -> setOf("qtsp")
        }

    /** The component identifiers the selection keeps inactive and lock-free. */
    val inactiveComponentIds: Set<String>
        get() = when (selected) {
            SelectedProfile.SYNTHETIC_E2E_V1 -> setOf(
                "ADP-MATCH", "ADP-NOTIF", "ADP-PROVIDER-NOTIF", "ADP-QTSP", "ADP-RP-REGCERT-CA",
                "ADP-SCA", "SVC-CATALOG", "SVC-PREG", "SVC-WUS",
            )
            SelectedProfile.SYNTHETIC_FULL_V1 -> setOf(
                "ADP-NOTIF", "ADP-QTSP", "ADP-RP-REGCERT-CA", "SVC-WUS",
            )
        }

    /**
     * Re-derive the EFFECTIVE registry topology from the registry source.
     *
     * The parent rows and the canonical FULL delta are both read out of the
     * source and the delta's own merge rule is applied here, so the effective
     * cardinality is a derived consequence rather than a retyped number. A
     * literal 38 or 39 in this oracle would agree with a registry that had
     * silently stopped applying the delta.
     */
    fun inspectRegistrySource(source: String): List<RegistryRow> {
        val stripped = source.lines().joinToString("\n") { it.substringBefore('#') }
        val rowPattern = Regex(
            "Component\\(\"([^\"]+)\",\\s*\"([^\"]+)\",\\s*(True|False),\\s*(.+)\\),",
        )
        val parent = stripped.lines().mapNotNull { line -> rowPattern.find(line.trim()) }.map { match ->
            RegistryRow(match.groupValues[1], match.groupValues[2], match.groupValues[3] == "True", match.groupValues[4])
        }
        prove(parent.isNotEmpty(), "COMPONENT_REGISTRY_SOURCE_UNREADABLE")
        prove(
            parent.map(RegistryRow::componentId).toSet().size == parent.size,
            "COMPONENT_REGISTRY_DUPLICATE_ROW",
        )
        val overrides = delta(stripped, "FULL_ACTIVATION_OVERRIDES")
        val additions = delta(stripped, "FULL_ADDED_COMPONENTS")
        val rows = when (selected) {
            SelectedProfile.SYNTHETIC_E2E_V1 -> parent
            SelectedProfile.SYNTHETIC_FULL_V1 -> {
                prove(overrides.isNotEmpty() && additions.isNotEmpty(), "FULL_REGISTRY_DELTA_ABSENT")
                val merged = parent.map { row ->
                    val path = overrides[row.componentId]
                    if (path == null) row else {
                        prove(path == row.path, "FULL_OVERRIDE_RENAMES_PATH ${row.componentId}")
                        row.copy(active = true)
                    }
                } + additions.map { (id, path) -> RegistryRow(id, path, true, "FULL_ADDED") }
                merged.sortedBy(RegistryRow::componentId)
            }
        }
        val inactive = rows.filterNot(RegistryRow::active).map(RegistryRow::componentId).toSet()
        prove(inactive == inactiveComponentIds, "INACTIVE_COMPONENT_SET_DRIFT actual=${inactive.sorted()}")
        prove(
            rows.size == parent.size + (if (selected == SelectedProfile.SYNTHETIC_FULL_V1) additions.size else 0),
            "COMPONENT_REGISTRY_CARDINALITY_DRIFT actual=${rows.size}",
        )
        prove(
            rows.count(RegistryRow::active) == rows.size - inactiveComponentIds.size,
            "ACTIVE_COMPONENT_CARDINALITY_DRIFT actual=${rows.count(RegistryRow::active)}",
        )
        inactiveComponentIds.forEach { id ->
            val row = rows.singleOrNull { it.componentId == id }
            prove(row != null && !row.active, "$id is not an inactive component: $row")
            val declared = parent.single { it.componentId == id }
            prove(declared.locks == "NO_LOCKS", "$id declares a native lock while inactive: ${declared.locks}")
        }
        prove(
            "\"execution_overlays\": [selection.overlay] if component.active else []" in stripped,
            "inactive registry rows no longer derive an empty execution overlay",
        )
        return rows
    }

    /** Read one canonical delta tuple of (component id, path) pairs. */
    private fun delta(strippedSource: String, name: String): Map<String, String> {
        val block = strippedSource.substringAfter("$name = (", "").substringBefore(")\n", "")
        return Regex("\\(\"([^\"]+)\",\\s*\"([^\"]+)\"\\),")
            .findAll(block)
            .associate { it.groupValues[1] to it.groupValues[2] }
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
        prove(
            requiredEvidenceSources.all { it in sources.keys },
            "EVIDENCE_SOURCE_MISSING actual=${sources.keys.sorted()}",
        )
        val forbidden = sources.flatMap { (file, source) ->
            Regex("\\bfun\\s+([A-Za-z_][A-Za-z0-9_]*)")
                .findAll(code(source))
                .map { "$file:${it.groupValues[1]}" }
                .filter { forbiddenEvidenceDeclaration.containsMatchIn(it.substringAfter(':')) }
                .toList()
        }
        prove(forbidden.isEmpty(), "DISABLED_EVIDENCE_CALLABLE_PRESENT actual=${forbidden.sorted()}")
    }

    val standaloneSettingsPaths: List<String> = listOf(
        "apps/android-wallet/app/settings.gradle.kts",
        "apps/verifier/android/settings.gradle.kts",
    )

    fun settingsIncludes(source: String): Set<String> =
        extractSettingsCallStringArgs(code(source), "include").toSet()

    fun settingsIncludeBuilds(source: String): Set<String> =
        extractSettingsCallStringArgs(code(source), "includeBuild").toSet()

    private fun extractSettingsCallStringArgs(stripped: String, functionName: String): List<String> {
        val args = mutableListOf<String>()
        var i = 0
        val n = stripped.length
        while (i < n) {
            val c = stripped[i]
            if (c == '"' && i + 2 < n && stripped[i + 1] == '"' && stripped[i + 2] == '"') {
                i += 3
                while (i < n) {
                    if (stripped[i] == '"' && i + 2 < n && stripped[i + 1] == '"' && stripped[i + 2] == '"') {
                        i += 3
                        while (i < n && stripped[i] == '"') i++
                        break
                    }
                    i++
                }
                continue
            }
            if (c == '"' || c == '\'') {
                val quote = c
                i++
                while (i < n) {
                    val ch = stripped[i++]
                    if (ch == '\\' && i < n) {
                        i++
                    } else if (ch == quote || ch == '\n') {
                        break
                    }
                }
                continue
            }
            if (c.isLetter() || c == '_') {
                val start = i
                while (i < n && (stripped[i].isLetterOrDigit() || stripped[i] == '_')) i++
                val token = stripped.substring(start, i)
                if (token == functionName) {
                    var prev = start - 1
                    while (prev >= 0 && stripped[prev].isWhitespace()) prev--
                    if (prev >= 0 && stripped[prev] == '.') {
                        var receiverEnd = prev - 1
                        while (receiverEnd >= 0 && stripped[receiverEnd].isWhitespace()) receiverEnd--
                        var receiverStart = receiverEnd
                        while (receiverStart >= 0 && (stripped[receiverStart].isLetterOrDigit() || stripped[receiverStart] == '_')) {
                            receiverStart--
                        }
                        val receiver = if (receiverEnd >= 0 && receiverStart < receiverEnd) {
                            stripped.substring(receiverStart + 1, receiverEnd + 1)
                        } else {
                            ""
                        }
                        if (receiver != "settings" && receiver != "this") continue
                    }
                    var j = i
                    while (j < n && stripped[j].isWhitespace()) j++
                    if (j < n && stripped[j] == '(') {
                        j++
                        var depth = 1
                        while (j < n && depth > 0) {
                            val ch = stripped[j]
                            if (ch == '"' || ch == '\'') {
                                val quote = ch
                                j++
                                val lit = StringBuilder()
                                while (j < n) {
                                    val sc = stripped[j++]
                                    if (sc == '\\' && j < n) {
                                        lit.append(stripped[j++])
                                    } else if (sc == quote || sc == '\n') {
                                        break
                                    } else {
                                        lit.append(sc)
                                    }
                                }
                                args += lit.toString()
                            } else {
                                if (ch == '(') depth++
                                else if (ch == ')') depth--
                                j++
                            }
                        }
                        i = j
                    } else if (j < n && (stripped[j] == '"' || stripped[j] == '\'')) {
                        while (j < n) {
                            val ch = stripped[j]
                            if (ch == '"' || ch == '\'') {
                                val quote = ch
                                j++
                                val lit = StringBuilder()
                                while (j < n) {
                                    val sc = stripped[j++]
                                    if (sc == '\\' && j < n) {
                                        lit.append(stripped[j++])
                                    } else if (sc == quote || sc == '\n') {
                                        break
                                    } else {
                                        lit.append(sc)
                                    }
                                }
                                args += lit.toString()
                                while (j < n && (stripped[j] == ' ' || stripped[j] == '\t')) j++
                                if (j < n && stripped[j] == ',') {
                                    j++
                                    while (j < n && stripped[j].isWhitespace()) j++
                                } else {
                                    break
                                }
                            } else {
                                break
                            }
                        }
                        i = j
                    }
                }
                continue
            }
            i++
        }
        return args
    }

    fun inspectSettings(source: String, allowRootAdmittedProjects: Boolean = true) {
        val includes = settingsIncludes(source)
        val includeBuilds = settingsIncludeBuilds(source)
        prove(includes.isNotEmpty() || includeBuilds.isNotEmpty(), "SETTINGS_SOURCE_UNREADABLE")
        val allowed = if (allowRootAdmittedProjects) allowedSettingsProjects else emptySet()
        val disabled = includes.filter { project ->
            project !in allowed &&
                (project in forbiddenSettingsProjects || disabledSettingsRoute.containsMatchIn(project))
        }
        prove(disabled.isEmpty(), "DISABLED_SETTINGS_PROJECT_PRESENT actual=${disabled.sorted()}")
        val disabledBuilds = includeBuilds.filter { target ->
            target in forbiddenSettingsProjects ||
                disabledSettingsRoute.containsMatchIn(target) ||
                target.contains("adapters/qtsp", ignoreCase = true)
        }
        prove(disabledBuilds.isEmpty(), "DISABLED_SETTINGS_INCLUDE_BUILD_PRESENT actual=${disabledBuilds.sorted()}")
    }

    fun inspectAllSettings(repositoryRoot: Path) {
        inspectSettings(Files.readString(repositoryRoot.resolve("settings.gradle.kts")), allowRootAdmittedProjects = true)
        standaloneSettingsPaths.forEach { relative ->
            val path = repositoryRoot.resolve(relative)
            prove(Files.isRegularFile(path), "STANDALONE_SETTINGS_MISSING $relative")
            inspectSettings(Files.readString(path), allowRootAdmittedProjects = false)
        }
    }

    fun inspectQtspBuildFile(buildSource: String) {
        val stripped = code(buildSource)
        val appliesApplication =
            Regex("""plugins\s*\{[^}]*\bapplication\b""", RegexOption.DOT_MATCHES_ALL).containsMatchIn(stripped) ||
                Regex("""\bid\s*\(\s*["'](org\.gradle\.)?application["']\s*\)""").containsMatchIn(stripped) ||
                Regex("""\bapply\s*\(\s*plugin\s*=\s*["'](org\.gradle\.)?application["']\s*\)""").containsMatchIn(stripped) ||
                Regex("""^\s*application\s*\{""", RegexOption.MULTILINE).containsMatchIn(stripped)
        prove(!appliesApplication, "QTSP_BUILD_APPLIES_APPLICATION_PLUGIN")

        val allowedMainClassLine = Regex(
            """^\s*mainClass\.set\(\s*"(org\.jetbrains\.kotlin\.cli\.jvm\.K2JVMCompiler|bg\.openwallet\.adapters\.qtsp\.[A-Za-z0-9_]+TestKt)"\s*\)\s*$""",
        )
        val forbiddenMainClassLines = stripped.lines().filter { line ->
            Regex("""\bmainClass\b""").containsMatchIn(line) && !allowedMainClassLine.matches(line)
        }
        prove(
            forbiddenMainClassLines.isEmpty(),
            "QTSP_BUILD_RUNTIME_MAINCLASS_PRESENT actual=${forbiddenMainClassLines.map(String::trim)}",
        )
    }

    fun inspectNoQtspDependencyOrImport(repositoryRoot: Path) {
        val skippedDirs = setOf(".git", ".worktrees", ".gradle", "build", "node_modules", "upstream", ".idea", ".cache", "out")
        val gradleDependencyPattern = Regex(
            """["'][^"']*:adp-qtsp(?::[^"']*)?["']|""" +
                """["']adp-qtsp["']|""" +
                """\bproject\s*\(\s*["']:adp-qtsp["']\s*\)|""" +
                """\bprojects\.adpQtsp(?:\b|\.)|""" +
                """["'][^"']*\badapters/qtsp(?:[/\\][^"']*)?["']""",
        )
        val packagePattern = Regex(
            """^\s*package\s+bg\.openwallet\.adapters\.qtsp(?:\b|\.)""",
            RegexOption.MULTILINE,
        )
        val importPattern = Regex(
            """^\s*import\s+(?:static\s+)?bg\.openwallet\.adapters\.qtsp(?:\b|\.)""",
            RegexOption.MULTILINE,
        )
        val qualifiedReferencePattern = Regex("""\bbg\.openwallet\.adapters\.qtsp\.""")
        val dependencyViolations = mutableListOf<String>()
        val sourceViolations = mutableListOf<String>()

        Files.walkFileTree(repositoryRoot, object : SimpleFileVisitor<Path>() {
            override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult {
                if (dir == repositoryRoot) return FileVisitResult.CONTINUE
                val name = dir.fileName.toString()
                if (name in skippedDirs) return FileVisitResult.SKIP_SUBTREE
                val relative = repositoryRoot.relativize(dir).toString().replace('\\', '/')
                if (relative == "adapters/qtsp") return FileVisitResult.SKIP_SUBTREE
                return FileVisitResult.CONTINUE
            }

            override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                val fileName = file.fileName.toString()
                val relative = repositoryRoot.relativize(file).toString().replace('\\', '/')
                val isGradleFile = fileName.endsWith(".gradle.kts") || fileName.endsWith(".gradle")
                val isVersionsToml = fileName.endsWith(".versions.toml")
                if ((isGradleFile && relative != "settings.gradle.kts") || isVersionsToml) {
                    val stripped = if (isVersionsToml) stripTomlComments(Files.readString(file)) else code(file)
                    if (gradleDependencyPattern.containsMatchIn(stripped)) {
                        dependencyViolations += relative
                    }
                } else if (fileName.endsWith(".kt") || fileName.endsWith(".java") || fileName.endsWith(".swift")) {
                    val stripped = code(file)
                    if ((fileName.endsWith(".kt") || fileName.endsWith(".java")) && packagePattern.containsMatchIn(stripped)) {
                        sourceViolations += "$relative:package"
                    }
                    if (importPattern.containsMatchIn(stripped)) {
                        sourceViolations += "$relative:import"
                    } else if (!relative.startsWith("integration/qes/disabled-capabilities/") &&
                        qualifiedReferencePattern.containsMatchIn(stripped)
                    ) {
                        sourceViolations += "$relative:reference"
                    }
                }
                return FileVisitResult.CONTINUE
            }
        })

        prove(
            dependencyViolations.isEmpty(),
            "QTSP_GRADLE_DEPENDENCY_OUTSIDE_ADAPTER actual=${dependencyViolations.sorted()}",
        )
        prove(
            sourceViolations.isEmpty(),
            "QTSP_SOURCE_IMPORT_OUTSIDE_ADAPTER actual=${sourceViolations.sorted()}",
        )
    }

    fun androidWalletSources(repositoryRoot: Path): Map<String, String> {
        val roots = linkedMapOf(
            "core" to repositoryRoot.resolve("apps/android-wallet/src/main/kotlin"),
            "wallet-core-main" to repositoryRoot.resolve("apps/android-wallet/app/wallet-core/src/main/kotlin"),
            "wallet-core-synthetic" to repositoryRoot.resolve("apps/android-wallet/app/wallet-core/src/synthetic/kotlin"),
            "app-main" to repositoryRoot.resolve("apps/android-wallet/app/src/main/kotlin"),
            "app-production" to repositoryRoot.resolve("apps/android-wallet/app/src/production/kotlin"),
            "app-synthetic" to repositoryRoot.resolve("apps/android-wallet/app/src/synthetic/kotlin"),
            "app-synthetic-debug" to repositoryRoot.resolve("apps/android-wallet/app/src/syntheticDebug/kotlin"),
            "app-synthetic-release" to repositoryRoot.resolve("apps/android-wallet/app/src/syntheticRelease/kotlin"),
        )
        val merged = linkedMapOf<String, String>()
        roots.forEach { (prefix, dir) ->
            prove(Files.isDirectory(dir), "ANDROID_WALLET_SOURCE_ROOT_MISSING $prefix=$dir")
            val files = sourceFiles(dir, ".kt")
            prove(files.isNotEmpty(), "ANDROID_WALLET_SOURCE_ROOT_EMPTY $prefix=$dir")
            files.forEach { (relativePath, content) ->
                merged["$prefix/$relativePath"] = content
            }
        }
        return merged
    }

    fun inspectAdapterStubs(adaptersRoot: Path) {
        inactiveDisabledAdapterRoots.sorted().forEach { adapter ->
            val files = regularFiles(adaptersRoot.resolve(adapter))
            val children = childDirectories(adaptersRoot.resolve(adapter))
            when (selected) {
                SelectedProfile.SYNTHETIC_E2E_V1 -> {
                    prove(files == setOf("COMPONENT.yaml"), "ADAPTER_STUB_TOPOLOGY_DRIFT $adapter actual=${files.sorted()}")
                    prove(children.isEmpty(), "ADAPTER_STUB_DIRECTORY_DRIFT $adapter")
                }
                SelectedProfile.SYNTHETIC_FULL_V1 -> {
                    // Fail-closed protocol client library (build.gradle.kts + src/) is admitted,
                    // while runtime deployment files (compose.yaml / Dockerfile) stay forbidden.
                    prove(
                        files.all { it in setOf("COMPONENT.yaml", "build.gradle.kts") } && "COMPONENT.yaml" in files,
                        "ADAPTER_STUB_TOPOLOGY_DRIFT $adapter actual=${files.sorted()}",
                    )
                    prove(
                        children.all { it == "src" },
                        "ADAPTER_STUB_DIRECTORY_DRIFT $adapter actual=${children.sorted()}",
                    )
                }
            }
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
        val forbidden = inactiveDisabledAdapterRoots.sorted().map { "adapters/$it" }.flatMap { relative ->
            val adapterRoot = repositoryRoot.resolve(relative)
            if (!Files.isDirectory(adapterRoot)) emptyList() else Files.walk(adapterRoot).use { paths ->
                paths.filter(Files::isRegularFile)
                    .filter { it.fileName.toString() in disabledAdapterBuildFile }
                    .map { repositoryRoot.relativize(it).toString().replace('\\', '/') }
                    .toList()
            }
        }
        prove(forbidden.isEmpty(), "DISABLED_ADAPTER_BUILD_TOPOLOGY_PRESENT actual=${forbidden.sorted()}")
        val qtspBuildFile = repositoryRoot.resolve("adapters/qtsp/build.gradle.kts")
        if (selected == SelectedProfile.SYNTHETIC_FULL_V1 && Files.isRegularFile(qtspBuildFile)) {
            inspectQtspBuildFile(Files.readString(qtspBuildFile))
        }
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
