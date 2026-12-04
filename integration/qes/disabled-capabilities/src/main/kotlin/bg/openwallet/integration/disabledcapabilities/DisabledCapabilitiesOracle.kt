package bg.openwallet.integration.disabledcapabilities

import com.sun.source.tree.ClassTree
import com.sun.source.tree.MethodTree
import com.sun.source.tree.VariableTree
import com.sun.source.util.JavacTask
import com.sun.source.util.TreeScanner
import java.io.StringReader
import java.net.URI
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.util.HexFormat
import java.util.stream.Collectors
import javax.tools.Diagnostic
import javax.tools.DiagnosticCollector
import javax.tools.JavaFileObject
import javax.tools.SimpleJavaFileObject
import javax.tools.ToolProvider
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element
import org.xml.sax.InputSource

class ProofFailure(message: String) : IllegalStateException(message)

internal fun prove(condition: Boolean, message: String) {
    if (!condition) throw ProofFailure(message)
}

/** The source language whose literal and comment grammar [code] applies. */
internal enum class SourceLanguage { KOTLIN, JAVA, GROOVY, SWIFT }

internal fun languageOf(fileName: String): SourceLanguage = when {
    fileName.endsWith(".java") -> SourceLanguage.JAVA
    fileName.endsWith(".swift") -> SourceLanguage.SWIFT
    fileName.endsWith(".groovy") || fileName.endsWith(".gradle") -> SourceLanguage.GROOVY
    else -> SourceLanguage.KOTLIN
}

/** Mirrors final-review's comment-stripping code(path) helper while preserving string literals. */
internal fun code(path: Path): String = code(Files.readString(path), languageOf(path.fileName.toString()))

/**
 * Strips comments while preserving string literals, using the literal and
 * comment grammar of [language]:
 *
 * - KOTLIN: nested block comments, `${ }` templates in `"` and `"""`, and
 *   multi-dollar literals (`$$"..."`), where a template opens only after at
 *   least as many `$` as the literal's prefix.
 * - JAVA: unicode escapes are decoded first (as javac does); block comments
 *   do not nest; no templates.
 * - GROOVY: block comments do not nest; single-quoted and triple-single-quoted
 *   strings have no templates, while `"..."`/`"""..."""` carry `${ }` templates.
 * - SWIFT: nested block comments, `\( )` interpolation and `#"..."#` raw
 *   literals (interpolated by `\#( )`).
 *
 * A template or interpolation expression is lexed as nested code with its
 * own bracket depth, so a literal or comment opener inside it can never
 * desynchronise the lexer and swallow real code. With [maskStrings] each
 * literal content character becomes a space (newlines kept), so offsets stay
 * aligned with the unmasked result while code inside templates is kept.
 */
internal fun code(
    source: String,
    language: SourceLanguage = SourceLanguage.KOTLIN,
    maskStrings: Boolean = false,
): String {
    val decoded = if (language == SourceLanguage.JAVA) decodeUnicodeEscapes(source) else source
    val input = normalizeLineEndings(decoded)
    val out = StringBuilder(input.length)
    CommentLexer(input, language, out, maskStrings).lexCode(0, closer = null)
    return out.toString()
}

/**
 * Normalises CRLF to LF and refuses any remaining bare carriage return. The
 * lexer ends `//` comments and single-line literals only at `\n`, while
 * javac/kotlinc also end a line at a lone `\r`; a bare `\r` would let real
 * code hide inside what the lexer reads as a comment.
 */
internal fun normalizeLineEndings(source: String): String {
    val normalized = source.replace("\r\n", "\n")
    prove('\r' !in normalized, "SOURCE_BARE_CARRIAGE_RETURN")
    return normalized
}

/** Decodes backslash-u escapes (one or more `u`, four hex digits) that are not themselves escaped. */
internal fun decodeUnicodeEscapes(source: String): String {
    val out = StringBuilder(source.length)
    var i = 0
    val n = source.length
    while (i < n) {
        if (source[i] != '\\') {
            out.append(source[i])
            i++
            continue
        }
        var k = i
        while (k < n && source[k] == '\\') k++
        val backslashes = k - i
        // Escaped pairs are copied verbatim; only an odd trailing backslash may start an escape.
        repeat(backslashes - backslashes % 2) { out.append('\\') }
        i += backslashes - backslashes % 2
        if (backslashes % 2 == 1) {
            var j = i + 1
            while (j < n && source[j] == 'u') j++
            val hex = if (j > i + 1 && j + 4 <= n) source.substring(j, j + 4) else ""
            if (hex.length == 4 && hex.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
                out.append(hex.toInt(16).toChar())
                i = j + 4
            } else {
                out.append('\\')
                i++
            }
        }
    }
    return out.toString()
}

private class CommentLexer(
    private val s: String,
    private val language: SourceLanguage,
    private val out: StringBuilder,
    private val maskStrings: Boolean,
) {
    private val n = s.length
    private val nestedComments = language == SourceLanguage.KOTLIN || language == SourceLanguage.SWIFT
    private val dollarTemplates = language == SourceLanguage.KOTLIN || language == SourceLanguage.GROOVY

    private fun at(i: Int, text: String) = s.startsWith(text, i)

    private fun literal(ch: Char) {
        out.append(if (maskStrings && ch != '\n') ' ' else ch)
    }

    /** Lexes code from [start]; with a [closer], returns the index just after the unmatched closer. */
    fun lexCode(start: Int, closer: Char?): Int {
        val opener = when (closer) {
            '}' -> '{'
            ')' -> '('
            else -> null
        }
        var i = start
        var depth = 0
        while (i < n) {
            val c = s[i]
            if (language == SourceLanguage.KOTLIN && c == '$') {
                var run = i
                while (run < n && s[run] == '$') run++
                if (run < n && s[run] == '"') {
                    out.append(s, i, run)
                    i = lexDoubleQuoted(run, run - i)
                    continue
                }
            }
            if (language == SourceLanguage.SWIFT && c == '#') {
                var run = i
                while (run < n && s[run] == '#') run++
                if (run < n && s[run] == '"') {
                    i = lexSwiftRaw(i, run - i)
                    continue
                }
                if (run < n && s[run] == '/') {
                    i = lexSwiftRegex(i, run - i)
                    continue
                }
            }
            if (c == '"') {
                i = lexDoubleQuoted(i, 1)
                continue
            }
            if (c == '\'' && language != SourceLanguage.SWIFT) {
                i = lexSingleQuoted(i)
                continue
            }
            if (c == '`' && (language == SourceLanguage.KOTLIN || language == SourceLanguage.SWIFT)) {
                out.append(c)
                i++
                while (i < n) {
                    val ch = s[i]
                    out.append(ch)
                    i++
                    if (ch == '`' || ch == '\n') break
                }
                continue
            }
            if (at(i, "//")) {
                i += 2
                while (i < n && s[i] != '\n') i++
                continue
            }
            if (at(i, "/*")) {
                out.append(' ')
                i += 2
                var commentDepth = 1
                while (i < n && commentDepth > 0) {
                    if (nestedComments && at(i, "/*")) {
                        commentDepth++
                        i += 2
                    } else if (at(i, "*/")) {
                        commentDepth--
                        i += 2
                    } else {
                        if (s[i] == '\n') out.append('\n')
                        i++
                    }
                }
                continue
            }
            if (closer != null) {
                if (c == opener) {
                    depth++
                } else if (c == closer) {
                    if (depth == 0) {
                        out.append(c)
                        return i + 1
                    }
                    depth--
                }
            }
            out.append(c)
            i++
        }
        return i
    }

    /** Lexes `"..."` or `"""..."""` at [start]; [dollars] is the Kotlin multi-dollar prefix length. */
    private fun lexDoubleQuoted(start: Int, dollars: Int): Int {
        val triple = at(start, "\"\"\"")
        val escapes = !(triple && language == SourceLanguage.KOTLIN)
        var i = start + if (triple) 3 else 1
        out.append(if (triple) "\"\"\"" else "\"")
        while (i < n) {
            val ch = s[i]
            if (triple && at(i, "\"\"\"")) {
                var runEnd = i + 3
                if (language == SourceLanguage.KOTLIN) while (runEnd < n && s[runEnd] == '"') runEnd++
                for (k in i until runEnd - 3) literal(s[k])
                out.append("\"\"\"")
                return runEnd
            }
            if (!triple && (ch == '"' || ch == '\n')) {
                out.append(ch)
                return i + 1
            }
            if (language == SourceLanguage.SWIFT && ch == '\\' && i + 1 < n && s[i + 1] == '(') {
                out.append("\\(")
                i = lexCode(i + 2, closer = ')')
                continue
            }
            if (escapes && ch == '\\' && i + 1 < n) {
                literal(ch)
                literal(s[i + 1])
                i += 2
                continue
            }
            if (dollarTemplates && ch == '$') {
                var run = i
                while (run < n && s[run] == '$') run++
                if (run - i >= dollars && run < n && s[run] == '{') {
                    out.append(s, i, run).append('{')
                    i = lexCode(run + 1, closer = '}')
                    continue
                }
                for (k in i until run) literal(s[k])
                i = run
                continue
            }
            literal(ch)
            i++
        }
        return i
    }

    /** A Kotlin/Java char literal, or a Groovy single- or triple-single-quoted string (no templates). */
    private fun lexSingleQuoted(start: Int): Int {
        val triple = language == SourceLanguage.GROOVY && at(start, "'''")
        val quote = if (triple) "'''" else "'"
        out.append(quote)
        var i = start + quote.length
        while (i < n) {
            val ch = s[i]
            if (at(i, quote)) {
                out.append(quote)
                return i + quote.length
            }
            if (!triple && ch == '\n') {
                out.append(ch)
                return i + 1
            }
            if (ch == '\\' && i + 1 < n) {
                literal(ch)
                literal(s[i + 1])
                i += 2
                continue
            }
            literal(ch)
            i++
        }
        return i
    }

    /** A Swift raw literal with [hashes] delimiters, interpolated by a backslash, the hashes and `(`. */
    private fun lexSwiftRaw(start: Int, hashes: Int): Int {
        val delimiter = "#".repeat(hashes)
        var i = start + hashes
        val triple = at(i, "\"\"\"")
        val quote = if (triple) "\"\"\"" else "\""
        out.append(delimiter).append(quote)
        i += quote.length
        val terminator = quote + delimiter
        val interpolation = "\\" + delimiter + "("
        while (i < n) {
            if (at(i, terminator)) {
                out.append(terminator)
                return i + terminator.length
            }
            if (!triple && s[i] == '\n') {
                out.append('\n')
                return i + 1
            }
            if (at(i, interpolation)) {
                out.append(interpolation)
                i = lexCode(i + interpolation.length, closer = ')')
                continue
            }
            literal(s[i])
            i++
        }
        return i
    }

    /** A Swift extended regex literal `#/.../#` or `##/.../##` (single-line or multi-line). */
    private fun lexSwiftRegex(start: Int, hashes: Int): Int {
        val delimiter = "#".repeat(hashes)
        val opener = "$delimiter/"
        val terminator = "/$delimiter"
        out.append(opener)
        var i = start + opener.length
        while (i < n) {
            if (at(i, terminator)) {
                out.append(terminator)
                return i + terminator.length
            }
            if (s[i] == '\\' && i + 1 < n) {
                literal(s[i])
                literal(s[i + 1])
                i += 2
                continue
            }
            literal(s[i])
            i++
        }
        return i
    }
}

/**
 * Normalises Kotlin/Java qualified names for absence scanning: removes
 * backticks around plain identifiers and whitespace (including newlines and
 * stripped block comments) on either side of a `.`, so a backticked segment,
 * a segment continued on the next line, or a segment separated by an empty
 * block comment all read as one dotted name. Call on [code] output.
 */
internal fun normalizeQualifiedNames(stripped: String): String =
    stripped
        .replace(Regex("`([A-Za-z_][A-Za-z0-9_]*)`"), "$1")
        .replace(Regex("\\s*\\.\\s*(?=[A-Za-z_*])"), ".")

/**
 * Folds adjacent string-literal concatenation (`":adp-" + "qtsp"`) and
 * constant string templates (`"${":adp-"}qtsp"`) so a split literal cannot
 * hide a forbidden Gradle project path or coordinate.
 */
internal fun foldStringConcatenation(stripped: String): String {
    var folded = stripped
    while (true) {
        val next = folded
            .replace(Regex("\\$\\{\\s*\"([^\"\\\\$]*)\"\\s*\\}"), "$1")
            .replace(Regex("\\$\\{\\s*'([^'\\\\$]*)'\\s*\\}"), "$1")
            .replace(Regex("([\"'])\\s*\\+\\s*\\n?\\s*([\"'])"), "")
        if (next == folded) return folded
        folded = next
    }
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
            SelectedProfile.SYNTHETIC_E2E_V1 -> Regex("(^|[:_./\\\\-])(qtsp|csc|qes|qseal|payment)", RegexOption.IGNORE_CASE)
            // DEC-030 admits CAP-033 and activates ADP-SCA. Under FULL, ONLY the
            // exact :adp-qtsp project is admitted solely as a fail-closed CSC API v2.0
            // protocol client library (inactive in the registry, no compose/Dockerfile,
            // no application plugin or runtime mainClass, no control-plane binding,
            // no dependency/import outside adapters/qtsp/, and runtime QES remains
            // refused with UNSUPPORTED_QES). Any other qtsp/csc/qes/qseal project is forbidden.
            SelectedProfile.SYNTHETIC_FULL_V1 -> Regex("(^|[:_./\\\\-])(qtsp|csc|qes|qseal)", RegexOption.IGNORE_CASE)
        }
    private fun disabledSettingsName(name: String): Boolean {
        val separated = name.replace(Regex("([a-z0-9])([A-Z])"), "$1-$2")
            .replace(Regex("([A-Z])([A-Z][a-z])"), "$1-$2")
        return disabledSettingsRoute.containsMatchIn(name) || disabledSettingsRoute.containsMatchIn(separated)
    }

    // Component registry build roots and reviewed first-party build/test harnesses.
    private val reviewedGradleProjects = setOf(
        ":abca-extension", ":accessibility-e2e", ":adp-idproof", ":adp-incident-notif", ":adp-match",
        ":adp-notif", ":adp-provider-notif", ":adp-reg", ":adp-rp-access-ca", ":adp-rp-regcert-ca",
        ":adp-sca", ":adp-support", ":android-qualification", ":app-and", ":app-operator", ":attest-e2e",
        ":device-signing-e2e", ":disabled-capabilities-e2e", ":final-review", ":gradle-project-root-proof",
        ":ios-qualification", ":keycloak-ops-keys-provider", ":lifecycle-teardown-e2e", ":onboarding-e2e",
        ":online-presentation-e2e", ":ops-evidence", ":ops-iam", ":ops-keys", ":ops-observability",
        ":portable-conformance-e2e", ":probe-app", ":probe-library", ":proximity-core",
        ":proximity-presentation-e2e", ":recovery-migration-incidents-e2e", ":release-candidate",
        ":release-run-context", ":svc-attest", ":svc-catalog", ":svc-incident", ":svc-pid", ":svc-preg",
        ":svc-rpreg", ":svc-status", ":svc-trust", ":svc-val", ":svc-verifier", ":svc-wp", ":svc-wus",
        ":synthetic-control-plane", ":trust-status-e2e", ":verifier-local", ":wallet-core",
    )
    private val reviewedAdapterDirectories = setOf(
        "authentic-sources", "identity-matching", "identity-proofing", "incident-notifications", "notifications",
        "payment-sca", "provider-notifications", "qtsp", "rp-access-ca", "rp-registration-ca", "support-reporting",
    )
    private val reviewedGradleRootNames = setOf(
        "bg-open-wallet", "app", "verifier-android", "bgow-build-logic", "bgow-android-foundation-probe",
    )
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
    private val disabledCoordinateTokens: Set<String>
        get() {
            val qualified = setOf(
                "qtsp",
                "csc",
                "qes",
                "qseal",
                "qualified-signing",
                "qualified-sealing",
                "qualified-signature",
                "qualified-seal",
                "qualified-timestamp",
                "qualified-preservation",
            )
            return when (selected) {
                SelectedProfile.SYNTHETIC_E2E_V1 -> qualified + setOf("payment", "adp-sca")
                SelectedProfile.SYNTHETIC_FULL_V1 -> qualified
            }
        }

    private val disabledCoordinate: Regex
        get() = Regex(
            "(^|[:_.-])(" + disabledCoordinateTokens.joinToString("|", transform = Regex::escape) + ")([:_.-]|$)",
            RegexOption.IGNORE_CASE,
        )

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

    /** The two root-settings statements that admit :adp-qtsp (FULL only); every other qtsp mention is refused. */
    private val admittedQtspSettingsLines = setOf(
        "include(\":adp-qtsp\")",
        "project(\":adp-qtsp\").projectDir = file(\"adapters/qtsp\")",
    )

    private data class SettingsCalls(
        val includes: List<String>,
        val includeBuilds: List<String>,
        val projectDirs: List<Pair<String, String>>,
        val violations: List<String>,
    )

    private val settingsCallNames = setOf("include", "includeBuild", "includeFlat")
    private val settingsForbiddenTokens = setOf(
        "setProjectDir", "buildFileName", "apply", "plugins", "javaClass", "getMethod", "getDeclaredMethod",
        "forName", "loadClass", "invokeMethod", "GroovyShell", "ScriptEngineManager", "evaluate",
        "methodMissing", "propertyMissing", "settingsEvaluated", "beforeSettings",
        "setName", "withGroovyBuilder", "methods", "invoke", "findProject",
    )

    /**
     * The closed identifier vocabulary of every settings script in this
     * repository (root, build-logic, the two standalone Android builds and the
     * Android probe). Any other identifier, including every reflective,
     * dynamic-dispatch or scope-function name not listed here, is refused; a
     * new settings construct must extend this list in a reviewed change.
     */
    private val settingsVocabulary = setOf(
        "ArrayDeque", "DependencyVerificationMode", "FAIL_ON_PROJECT_REPOS", "File", "GradleException",
        "ProjectDescriptor", "RepositoriesMode", "STRICT", "String", "add", "addAll", "api", "artifact",
        "artifacts", "buildFile", "buildSet", "candidate", "canonicalFile", "canonicalRepositoryRoot", "check",
        "children", "create", "dependencyResolutionManagement", "dependencyVerificationMode", "descriptor",
        "directory", "else", "exception", "file", "files", "filter", "firstPartyGradleProjectDirectories",
        "flatMap", "forEach", "from", "google", "gradle", "gradleMetadata", "if", "import", "in", "include",
        "includeBuild", "initialization", "invariantSeparatorsPath", "isDirectory", "isEmpty", "isFile",
        "isNotEmpty", "it", "java", "joinToString", "length", "let", "listOf", "map", "mapNotNull", "maven",
        "mavenCentral", "mavenPom", "metadataSources", "minBy", "mutableListOf", "name", "nameCount", "onEnter",
        "onFail", "org", "parentFile", "path", "pendingProjectDescriptors", "pluginManagement", "project",
        "projectDir", "projectDirectory", "provisioned", "registeredGradleProjectDirectories",
        "registeredProjectDescriptors", "relativeProjectPath", "relativeTo", "removeFirst", "repeat",
        "repositories", "repositoriesMode", "repositoryRoot", "repositoryRoots", "resolve", "rootDir",
        "rootProject", "segment", "set", "setOf", "sorted", "sourceRoot", "startParameter", "startsWith",
        "takeIf", "throw", "toList", "toPath", "toSet", "unregisteredGradleProjectDirectories", "uri", "url",
        "util", "val", "var", "verification", "versionCatalogs", "walkTopDown", "while",
    )

    /** The only callable references the root settings script uses; `::class` and every other `::` are refused. */
    private val settingsCallableReferences = setOf("repositoryRoot::resolve", "File::isDirectory", "String::length")

    /** Names a settings script may not rebind with a `val`/`var` or a lambda parameter. */
    private val settingsReservedNames = setOf(
        "rootProject", "project", "include", "includeBuild", "includeFlat", "maven", "repositories", "name",
        "projectDir", "file", "settings", "it",
    )
    private val settingsLiteral = "\"[^\"\\\\$\\n]*\""
    private val settingsRootNameStatement =
        Regex("^\\s*rootProject\\.name\\s*=\\s*$settingsLiteral\\s*;?\\s*$")
    private val settingsProjectNameStatement =
        Regex("^\\s*project\\(\\s*$settingsLiteral\\s*\\)\\.name\\s*=\\s*$settingsLiteral\\s*;?\\s*$")
    private val settingsRepositoryNameStatement = Regex("^\\s*name\\s*=\\s*$settingsLiteral\\s*;?\\s*$")

    /** A string or char literal directly invoked or given a block (`"include"(...)`, `"x" { }`). */
    private val literalInvocation = Regex("[\"']\\s*[({]")
    private val settingsProjectArg = Regex("^:?[A-Za-z0-9][A-Za-z0-9._-]*(?::[A-Za-z0-9][A-Za-z0-9._-]*)*$")
    private val settingsPathArg = Regex("^[A-Za-z0-9._][A-Za-z0-9._/-]*$")
    private val settingsArgList = Regex("^\\s*\"[^\"\\\\$\\n]*\"(?:\\s*,\\s*\"[^\"\\\\$\\n]*\")*\\s*,?\\s*$")
    private val settingsArg = Regex("\"([^\"\\\\$\\n]*)\"")
    private val projectDirStatement = Regex(
        "^\\s*project\\(\\s*\"([^\"\\\\$\\n]*)\"\\s*\\)\\.projectDir\\s*=\\s*file\\(\\s*\"([^\"\\\\$\\n]*)\"\\s*\\)\\s*;?\\s*$",
    )
    private val identifierToken = Regex("`[^`\\n]*`|(?<![A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]*")

    /**
     * Positive form allowlist for a settings script. `include`, `includeBuild`
     * and `includeFlat` must start a statement (no receiver, no `.`/`?.`/`!!.`/
     * `::` before them, never backticked) and take only plain string literals
     * (no template, escape or concatenation) that match the project-name or
     * path form. A `projectDir` assignment is admitted only as
     * `project("lit").projectDir = file("lit")`. Unicode escapes, reflective
     * or script-loading tokens and settings plugins are refused outright, so no
     * other construct can register or relocate a project.
     *
     * The script is also closed over [settingsVocabulary]: every identifier
     * outside it (and every backticked identifier) is refused, as is every
     * `::` other than [settingsCallableReferences], any string or char literal
     * directly followed by `(` or `{` (dynamic invocation such as
     * `"include"(...)`), any rebinding of a [settingsReservedNames] name, and
     * any `name` occurrence outside [settingsNameFormAdmitted]. So no
     * reflective, dynamic-dispatch or scope-function route can include or
     * rename a project.
     */
    private fun parseSettings(source: String, language: SourceLanguage): SettingsCalls {
        prove(language != SourceLanguage.GROOVY, "GROOVY_SETTINGS_FORBIDDEN")
        val violations = mutableListOf<String>()
        if (source.contains("\\u")) violations += "unicode-escape"
        val stripped = code(source, language)
        val masked = code(source, language, maskStrings = true)
        check(stripped.length == masked.length) { "masked settings offsets diverged" }
        val includes = mutableListOf<String>()
        val includeBuilds = mutableListOf<String>()
        val projectDirs = mutableListOf<Pair<String, String>>()
        val unknown = sortedSetOf<String>()
        Regex("([A-Za-z_][A-Za-z0-9_]*)?\\s*::\\s*([A-Za-z_][A-Za-z0-9_]*)?").findAll(masked).forEach { reference ->
            val key = "${reference.groupValues[1]}::${reference.groupValues[2]}"
            if (key !in settingsCallableReferences) violations += "callable-reference:$key"
        }
        literalInvocation.findAll(masked).forEach { violations += "literal-invocation@${lineOf(stripped, it.range.first).trim()}" }
        Regex("\\b(?:val|var)\\s+([A-Za-z_][A-Za-z0-9_]*)").findAll(masked)
            .map { it.groupValues[1] }.filter { it in settingsReservedNames }
            .forEach { violations += "reserved-declaration:$it" }
        Regex("\\{\\s*([A-Za-z_][A-Za-z0-9_]*(?:\\s*,\\s*[A-Za-z_][A-Za-z0-9_]*)*)\\s*->").findAll(masked)
            .flatMap { it.groupValues[1].split(',').map(String::trim) }.filter { it in settingsReservedNames }
            .forEach { violations += "reserved-lambda-parameter:$it" }
        identifierToken.findAll(masked).forEach { token ->
            val backticked = token.value.startsWith("`")
            val name = if (backticked) token.value.trim('`').trim() else token.value
            if (name in settingsForbiddenTokens) violations += "forbidden-token:$name"
            if (backticked) {
                violations += "backticked:$name"
                return@forEach
            }
            if (name !in settingsVocabulary) unknown += name
            val start = token.range.first
            val end = token.range.last + 1
            if (name == "name" && !settingsNameFormAdmitted(masked, stripped, start, end)) {
                violations += "name-form:${lineOf(stripped, start).trim()}"
            }
            if (name in settingsCallNames) {
                val form = settingsCallForm(masked, stripped, start, end)
                if (form == null) {
                    violations += "call-form:$name@${lineOf(stripped, start)}"
                } else {
                    val bad = form.filterNot { (if (name == "includeBuild") settingsPathArg else settingsProjectArg).matches(it) }
                    if (bad.isNotEmpty()) violations += "argument-form:$name:$bad"
                    if (name == "includeBuild") includeBuilds += form else includes += form
                    if (name == "includeFlat") violations += "include-flat"
                }
            }
            if (name == "projectDir") {
                var k = end
                while (k < masked.length && masked[k].isWhitespace()) k++
                val assigns = k < masked.length && masked[k] == '=' && (k + 1 >= masked.length || masked[k + 1] != '=')
                if (assigns) {
                    val line = lineOf(stripped, start)
                    val match = projectDirStatement.matchEntire(line)
                    if (match == null) {
                        violations += "projectDir-form:${line.trim()}"
                    } else {
                        projectDirs += match.groupValues[1] to match.groupValues[2]
                    }
                }
            }
        }
        if (unknown.isNotEmpty()) violations += "vocabulary:$unknown"
        return SettingsCalls(includes, includeBuilds, projectDirs, violations)
    }

    /**
     * `name` may be assigned only as `rootProject.name = "lit"`,
     * `project("lit").name = "lit"`, or `name = "lit"` directly inside a
     * `repositories { maven { } }` block (a repository name). Any other
     * occurrence must be a read: `<receiver>.name` followed by `.`, `==` or
     * `!=`. Compound assignment, a call, a block, or any other receiver form
     * is refused.
     */
    private fun settingsNameFormAdmitted(masked: String, stripped: String, start: Int, end: Int): Boolean {
        var k = end
        while (k < masked.length && (masked[k] == ' ' || masked[k] == '\t')) k++
        val next = masked.getOrNull(k)
        val nextAfter = masked.getOrNull(k + 1)
        var p = start - 1
        while (p >= 0 && masked[p].isWhitespace()) p--
        val dotted = p >= 0 && masked[p] == '.'
        val line = lineOf(stripped, start)
        return when {
            next == '=' && nextAfter != '=' ->
                if (dotted) {
                    settingsRootNameStatement.matches(line) || settingsProjectNameStatement.matches(line)
                } else {
                    settingsRepositoryNameStatement.matches(line) && insideMavenRepository(masked, start)
                }
            next != null && next in "+-*/%" && nextAfter == '=' -> false
            else -> dotted && (next == '.' || (next == '=' && nextAfter == '=') || (next == '!' && nextAfter == '='))
        }
    }

    private fun insideMavenRepository(masked: String, offset: Int): Boolean {
        val maven = enclosingBlockBrace(masked, offset)
        if (maven < 0 || blockOpenerName(masked, maven) != "maven") return false
        val repositories = enclosingBlockBrace(masked, maven)
        return repositories >= 0 && blockOpenerName(masked, repositories) == "repositories"
    }

    /** The offset of the innermost unmatched `{` before [offset], or -1. */
    private fun enclosingBlockBrace(masked: String, offset: Int): Int {
        var depth = 0
        var i = offset - 1
        while (i >= 0) {
            when (masked[i]) {
                '}' -> depth++
                '{' -> if (depth == 0) return i else depth--
            }
            i--
        }
        return -1
    }

    /** The statement-initial identifier immediately before the block brace at [brace] (`maven {`), or null. */
    private fun blockOpenerName(masked: String, brace: Int): String? {
        var j = brace - 1
        while (j >= 0 && (masked[j] == ' ' || masked[j] == '\t')) j--
        val end = j + 1
        while (j >= 0 && (masked[j].isLetterOrDigit() || masked[j] == '_')) j--
        if (end == j + 1) return null
        var q = j
        while (q >= 0 && (masked[q] == ' ' || masked[q] == '\t')) q--
        val statementInitial = q < 0 || masked[q] == '\n' || masked[q] == '{' || masked[q] == ';'
        return if (statementInitial) masked.substring(j + 1, end) else null
    }

    private fun lineOf(text: String, offset: Int): String {
        val lineStart = text.lastIndexOf('\n', offset - 1) + 1
        val lineEnd = text.indexOf('\n', offset).let { if (it < 0) text.length else it }
        return text.substring(lineStart, lineEnd)
    }

    /** Returns the literal arguments of a statement-initial call at [start]..[end], or null when its form is refused. */
    private fun settingsCallForm(masked: String, stripped: String, start: Int, end: Int): List<String>? {
        var q = start - 1
        var crossedNewline = false
        while (q >= 0 && masked[q].isWhitespace()) {
            if (masked[q] == '\n') crossedNewline = true
            q--
        }
        val statementStart = q < 0 || masked[q] == '{' || masked[q] == ';' ||
            (crossedNewline && masked[q] !in ".?!:=+-*/%&|<>,([@$")
        if (!statementStart) return null
        var open = end
        while (open < masked.length && (masked[open] == ' ' || masked[open] == '\t')) open++
        if (open >= masked.length || masked[open] != '(') return null
        var depth = 0
        var close = open
        while (close < masked.length) {
            if (masked[close] == '(') depth++
            if (masked[close] == ')') {
                depth--
                if (depth == 0) break
            }
            close++
        }
        if (close >= masked.length) return null
        var after = close + 1
        while (after < masked.length && (masked[after] == ' ' || masked[after] == '\t')) after++
        if (after < masked.length && masked[after] !in "\n;}") return null
        val args = stripped.substring(open + 1, close)
        if (!settingsArgList.matches(args)) return null
        return settingsArg.findAll(args).map { it.groupValues[1] }.toList()
    }

    fun settingsIncludes(source: String): Set<String> = parseSettings(source, SourceLanguage.KOTLIN).includes.toSet()

    fun settingsIncludeBuilds(source: String): Set<String> =
        parseSettings(source, SourceLanguage.KOTLIN).includeBuilds.toSet()

    fun inspectSettings(
        source: String,
        allowRootAdmittedProjects: Boolean = true,
        requireProjects: Boolean = true,
        language: SourceLanguage = SourceLanguage.KOTLIN,
    ) {
        inspectSettingsCalls(source, allowRootAdmittedProjects, requireProjects, language)
    }

    private fun inspectSettingsCalls(
        source: String,
        allowRootAdmittedProjects: Boolean,
        requireProjects: Boolean,
        language: SourceLanguage,
    ): SettingsCalls {
        val calls = parseSettings(source, language)
        prove(calls.violations.isEmpty(), "SETTINGS_FORM_REJECTED actual=${calls.violations}")
        val includes = calls.includes.toSet()
        val includeBuilds = calls.includeBuilds.toSet()
        prove(!requireProjects || includes.isNotEmpty() || includeBuilds.isNotEmpty(), "SETTINGS_SOURCE_UNREADABLE")
        val admitQtsp = allowRootAdmittedProjects && selected == SelectedProfile.SYNTHETIC_FULL_V1
        val allowed = (reviewedGradleProjects - forbiddenSettingsProjects) +
            (if (admitQtsp) setOf(":adp-qtsp") else emptySet())
        val unreviewed = includes.filter { ":${it.trimStart(':')}" !in allowed }
        prove(unreviewed.isEmpty(), "DISABLED_SETTINGS_PROJECT_PRESENT actual=${unreviewed.sorted()}")
        val disabledBuilds = includeBuilds.filter { target ->
            target in forbiddenSettingsProjects ||
                disabledSettingsName(target) ||
                target.contains("qtsp", ignoreCase = true)
        }
        prove(disabledBuilds.isEmpty(), "DISABLED_SETTINGS_INCLUDE_BUILD_PRESENT actual=${disabledBuilds.sorted()}")
        val relocated = calls.projectDirs.filter { (project, dir) ->
            val touchesQtsp = project.contains("qtsp", ignoreCase = true) || dir.contains("qtsp", ignoreCase = true)
            val adapter = dir.removePrefix("./").takeIf { it.startsWith("adapters/") }
                ?.removePrefix("adapters/")?.substringBefore('/')
            project !in allowed || (adapter != null && adapter !in reviewedAdapterDirectories) ||
                (touchesQtsp && !(admitQtsp && project == ":adp-qtsp" && dir == "adapters/qtsp"))
        }
        prove(relocated.isEmpty(), "DISABLED_SETTINGS_PROJECT_DIR_PRESENT actual=$relocated")
        if (admitQtsp && ":adp-qtsp" in includes) {
            prove(
                calls.projectDirs.filter { it.first == ":adp-qtsp" } == listOf(":adp-qtsp" to "adapters/qtsp"),
                "SETTINGS_QTSP_PROJECT_DIR_PIN_REQUIRED",
            )
        }
        val renamed = code(source, language).lineSequence().map(String::trim)
            .filter { settingsRootNameStatement.matches(it) || settingsProjectNameStatement.matches(it) }
            .map { settingsArg.findAll(it).last().groupValues[1] }
            .filter { value ->
                value in forbiddenSettingsProjects || ":$value" in forbiddenSettingsProjects ||
                    disabledSettingsName(value) || (value !in reviewedGradleRootNames && ":$value" !in allowed)
            }.toList()
        prove(renamed.isEmpty(), "DISABLED_SETTINGS_PROJECT_RENAME_PRESENT actual=$renamed")
        val admittedLines = if (admitQtsp) admittedQtspSettingsLines else emptySet()
        val stray = foldStringConcatenation(normalizeQualifiedNames(code(source, language))).lines()
            .map(String::trim)
            .filter { it !in admittedLines && it.contains("qtsp", ignoreCase = true) }
        prove(stray.isEmpty(), "SETTINGS_QTSP_REFERENCE_OUTSIDE_ADMITTED_PROJECT actual=$stray")
        return calls
    }

    /** Inspect discovered settings and every explicitly included composite build. */
    fun inspectAllSettings(repositoryRoot: Path) {
        val root = repositoryRoot.toRealPath()
        val upstream = root.resolve("upstream")
        val rootSettings = root.resolve("settings.gradle.kts")
        val qtspDirectory = root.resolve("adapters/qtsp")
        val discovered = linkedSetOf<Path>()
        Files.walkFileTree(root, object : SimpleFileVisitor<Path>() {
            override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult =
                if (dir.parent == root && dir.fileName.toString() in setOf(".git", ".worktrees", "upstream")) {
                    FileVisitResult.SKIP_SUBTREE
                } else FileVisitResult.CONTINUE

            override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                prove(file.fileName.toString() != "settings.gradle", "GROOVY_SETTINGS_FORBIDDEN $file")
                if (file.fileName.toString() == "settings.gradle.kts") discovered.add(file)
                return FileVisitResult.CONTINUE
            }
        })
        prove(rootSettings in discovered, "ROOT_SETTINGS_MISSING")
        standaloneSettingsPaths.forEach { relative ->
            prove(root.resolve(relative) in discovered, "STANDALONE_SETTINGS_MISSING $relative")
        }

        fun realRepositoryPath(path: Path): Path {
            val real = runCatching { path.toRealPath() }.getOrElse { throw ProofFailure("SETTINGS_PATH_UNRESOLVED $path") }
            prove(real.startsWith(root) && !real.startsWith(upstream), "SETTINGS_PATH_OUTSIDE_FIRST_PARTY $path")
            return real
        }

        val pending = ArrayDeque(discovered.sorted())
        val inspected = mutableSetOf<Path>()
        while (pending.isNotEmpty()) {
            val file = pending.removeFirst()
            prove(!Files.isSymbolicLink(file), "SETTINGS_FILE_SYMLINK_FORBIDDEN $file")
            val realFile = realRepositoryPath(file)
            if (!inspected.add(realFile)) continue
            val calls = inspectSettingsCalls(
                Files.readString(realFile),
                realFile == rootSettings,
                realFile == rootSettings || root.relativize(realFile).toString() in standaloneSettingsPaths,
                SourceLanguage.KOTLIN,
            )
            for ((project, directory) in calls.projectDirs) {
                val target = realRepositoryPath(realFile.parent.resolve(directory))
                val admitted = realFile == rootSettings && project == ":adp-qtsp" &&
                    directory == "adapters/qtsp" && selected == SelectedProfile.SYNTHETIC_FULL_V1
                prove(
                    if (admitted) target == qtspDirectory else !target.startsWith(qtspDirectory),
                    "DISABLED_SETTINGS_PROJECT_DIR_PRESENT $project=$target",
                )
            }
            val assigned = calls.projectDirs.map { it.first }.toSet()
            for (project in calls.includes.filterNot { it in assigned }) {
                val implicit = realFile.parent.resolve(project.trimStart(':').replace(':', '/'))
                if (Files.exists(implicit)) {
                    val target = realRepositoryPath(implicit)
                    prove(!target.startsWith(qtspDirectory), "DISABLED_SETTINGS_PROJECT_DIR_PRESENT $project=$target")
                }
            }
            for (directory in calls.includeBuilds) {
                val target = realRepositoryPath(realFile.parent.resolve(directory))
                prove(!target.startsWith(qtspDirectory), "DISABLED_SETTINGS_INCLUDE_BUILD_PRESENT $directory=$target")
                prove(!Files.exists(target.resolve("settings.gradle")), "GROOVY_SETTINGS_FORBIDDEN $target")
                val settings = target.resolve("settings.gradle.kts")
                prove(Files.isRegularFile(settings), "INCLUDED_BUILD_SETTINGS_MISSING $target")
                pending.add(settings)
            }
        }
    }

    /** Identifiers the fail-closed :adp-qtsp library build script may use (besides its own `val` names). */
    private val qtspBuildVocabulary = setOf(
        "plugins", "base", "id", "val", "by", "it", "this", "true", "false",
        "requireNotNull", "gradle", "gradleHomeDir", "resolve", "files", "fileTree", "include", "exclude",
        "projectDir", "layout", "buildDirectory", "dir", "configurations", "creating", "dependencies",
        "libs", "bouncycastle", "pkix", "tasks", "registering", "register", "named", "JavaExec", "class",
        "group", "description", "mainClass", "set", "classpath", "jvmArgs", "inputs", "outputs", "doFirst",
        "args", "get", "asFile", "absolutePath", "asPath", "sortedBy", "path", "map", "toTypedArray",
        "dependsOn", "workingDir", "rootProject",
    )
    private val qtspBuildReservedNames = setOf(
        "apply", "application", "pluginManager", "plugins", "manifest", "attributes", "jar", "project",
        "extensions", "extra", "buildscript", "mainClass",
    )
    private val qtspAllowedPluginLines = setOf("base", "id(\"bgow.kotlin-foundation\")")
    private val qtspAllowedMainClass = listOf(
        "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
        "bg.openwallet.adapters.qtsp.CscV2QtspClientTestKt",
        "bg.openwallet.adapters.qtsp.QtspRound1TestKt",
        "bg.openwallet.adapters.qtsp.QtspRound2TestKt",
        "bg.openwallet.adapters.qtsp.QtspRound3TestKt",
    ).joinToString("|", prefix = "(?:", postfix = ")") { Regex.escape(it) }

    private fun parenthesizedArguments(masked: String, source: String, offset: Int): String? {
        var open = offset
        while (masked.getOrNull(open)?.isWhitespace() == true) open++
        if (masked.getOrNull(open) != '(') return null
        var depth = 1
        for (i in open + 1 until masked.length) {
            if (masked[i] == '(') depth++
            if (masked[i] == ')') depth--
            if (depth == 0) return source.substring(open + 1, i)
        }
        return null
    }

    private val qtspJvmArguments = Regex("""\s*"--enable-native-access=ALL-UNNAMED"\s*,\s*"-Djansi\.tmpdir=/work"\s*,?\s*""")
    private val qtspCompilerArguments = mapOf(
        "mainSources" to """
            "-Werror",
            "-no-stdlib",
            "-no-reflect",
            "-classpath", files(kotlinRuntime, componentRuntime).asPath,
            "-d", mainClasses.get().asFile.absolutePath,
            "-jvm-target", "25",
            *mainSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        """,
        "testSources" to """
            "-Werror",
            "-no-stdlib",
            "-no-reflect",
            "-classpath", files(mainClasses, kotlinRuntime, componentRuntime).asPath,
            "-d", testClasses.get().asFile.absolutePath,
            "-Xfriend-paths=${'$'}{mainClasses.get().asFile.absolutePath}",
            "-jvm-target", "25",
            *testSources.files.sortedBy { it.path }.map { it.absolutePath }.toTypedArray(),
        """,
    ).mapValues { (_, arguments) -> arguments.replace(Regex("""\s+"""), "") }

    /** Declared names that would read as Kotlin property accessors and so resolve to getters/setters. */
    private val qtspAccessorName = Regex("^(get|set|is).*")

    /** The exact statements adapters/qtsp/build.gradle.kts may place inside its single `dependencies { }`. */
    private val qtspAllowedDependencyStatements = setOf("componentRuntime(libs.bouncycastle.pkix)")

    /**
     * A script-declared name is admitted only as a plain value reference: not
     * a member selected after `.`, not given a block, not used infix (directly
     * between identifiers or literals on one line), and invoked with `(` only
     * when it is a `by configurations.creating` dependency configuration.
     */
    private fun qtspDeclaredReferenceAdmitted(masked: String, start: Int, end: Int, invocable: Boolean): Boolean {
        var p = start - 1
        while (p >= 0 && (masked[p] == ' ' || masked[p] == '\t')) p--
        val previousSameLine = masked.getOrNull(p)
        while (p >= 0 && masked[p].isWhitespace()) p--
        if (p >= 0 && masked[p] == '.') return false
        if (previousSameLine != null && (previousSameLine.isLetterOrDigit() || previousSameLine in "_\"')]}`")) {
            return false
        }
        var k = end
        while (k < masked.length && (masked[k] == ' ' || masked[k] == '\t')) k++
        val nextSameLine = masked.getOrNull(k)
        if (nextSameLine != null && (nextSameLine.isLetterOrDigit() || nextSameLine in "_\"'`")) return false
        while (k < masked.length && masked[k].isWhitespace()) k++
        val next = masked.getOrNull(k)
        if (next == '{') return false
        if (next == '(') return invocable
        return true
    }

    /** The body of the block whose `{` follows [after] (whitespace only). */
    private fun qtspBlockBody(masked: String, after: Int): IntRange? {
        var open = after
        while (open < masked.length && masked[open].isWhitespace()) open++
        if (open >= masked.length || masked[open] != '{') return null
        var depth = 0
        var close = open
        while (close < masked.length) {
            if (masked[close] == '{') depth++
            if (masked[close] == '}') {
                depth--
                if (depth == 0) break
            }
            close++
        }
        if (close >= masked.length) return null
        return (open + 1) until close
    }

    private fun qtspBlockStatements(masked: String, stripped: String, after: Int): List<String>? =
        qtspBlockBody(masked, after)?.let { stripped.substring(it).split('\n', ';').map(String::trim).filter(String::isNotEmpty) }

    private val qtspCompilerMain = "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler"
    private val qtspCompilerClasspath = "classpath = compilerClasspath"
    private val qtspTestClasspath = "classpath = files(testClasses, mainClasses, kotlinRuntime, componentRuntime)"
    private val qtspSourceTrees = setOf("mainSources", "testSources")
    private val qtspSourceInputs = Regex(
        """\s*(?:this\s*\.\s*)?inputs\s*\.\s*files\s*\(\s*(mainSources|testSources)\s*,\s*componentRuntime\s*\)\s*""",
    )

    /** Keep Kotlin continuations and nested expressions in the statement that owns them. */
    private fun qtspTaskStatements(masked: String, stripped: String, body: IntRange): List<IntRange> {
        val statements = mutableListOf<IntRange>()
        var start = body.first
        var depth = 0
        for (index in body) {
            when (masked[index]) {
                '(', '[', '{' -> depth++
                ')', ']', '}' -> depth--
                '\n', ';' -> if (depth == 0) {
                    if (masked[index] == '\n') {
                        val before = stripped.substring(start, index).lastOrNull { !it.isWhitespace() }
                        val after = stripped.substring(index + 1, body.last + 1).firstOrNull { !it.isWhitespace() }
                        if (before == null || before in ".=?:,+-*/%&|!<>" ||
                            after != null && after in ".?:+-*/%&|!<([{") continue
                    }
                    statements += start until index
                    start = index + 1
                }
            }
        }
        statements += start..body.last
        return statements
    }
    private val qtspSourceDeclarations = mapOf(
        "componentRoot" to "val componentRoot = projectDir",
        "mainSources" to """val mainSources = fileTree(componentRoot.resolve("src/main/kotlin")) { include("**/*.kt") }""",
        "testSources" to """val testSources = fileTree(componentRoot.resolve("src/test/kotlin")) { include("**/*.kt") }""",
    )

    private val qtspClasspathDeclarations = setOf(
        """val kotlinVersion = "2.3.20"""",
        """val gradleLib = requireNotNull(gradle.gradleHomeDir).resolve("lib")""",
        """val compilerClasspath = files(fileTree(gradleLib) { include("*.jar") })""",
        """val kotlinRuntime = files(gradleLib.resolve("kotlin-stdlib-${'$'}kotlinVersion.jar"))""",
        """val mainClasses = layout.buildDirectory.dir("classes/main")""",
        """val testClasses = layout.buildDirectory.dir("classes/test")""",
        """val componentRuntime by configurations.creating""",
    )

    private fun inspectQtspJavaExec(masked: String, stripped: String, mainClassTokens: Int): Map<IntRange, String> {
        val registrations = Regex(
            """\b(?:val\s+(\w+)\s+by\s+)?tasks\s*\.\s*(?:registering\(\s*JavaExec::class\s*\)|register\(\s*("[^"\n]*")\s*,\s*JavaExec::class\s*\))""",
        ).findAll(masked).toList()
        val javaExecTokens = Regex("""\bJavaExec\b""").findAll(masked).count()
        val classpathTokens = Regex("""\bclasspath\b""").findAll(masked).count()
        prove(
            registrations.size == javaExecTokens && registrations.size == mainClassTokens,
            "QTSP_BUILD_JAVAEXEC_MAINCLASS_REQUIRED",
        )
        prove(registrations.size == classpathTokens, "QTSP_BUILD_JAVAEXEC_CLASSPATH_REFUSED")
        if (registrations.isEmpty()) return emptyMap()
        val declarationNames = qtspClasspathDeclarations.map { it.substringAfter("val ").substringBefore(' ') }.toSet()
        val declarations = Regex("""^\s*val\s+([A-Za-z_][A-Za-z0-9_]*)[^\n]*""", RegexOption.MULTILINE)
            .findAll(stripped).filter { it.groupValues[1] in declarationNames }.map { it.value.trim() }.toList()
        prove(
            declarations.size == qtspClasspathDeclarations.size && declarations.toSet() == qtspClasspathDeclarations,
            "QTSP_BUILD_JAVAEXEC_CLASSPATH_DECLARATIONS_REFUSED",
        )
        val mainPattern = Regex("""mainClass\.set\(\s*"($qtspAllowedMainClass)"\s*\)""")
        val compilerBodies = mutableMapOf<IntRange, String>()
        for (registration in registrations) {
            val body = qtspBlockBody(masked, registration.range.last + 1)
            prove(body != null, "QTSP_BUILD_JAVAEXEC_MAINCLASS_REQUIRED")
            val statements = qtspTaskStatements(masked, stripped, body!!).map { stripped.substring(it).trim() }
            val mainClass = statements.mapNotNull { mainPattern.matchEntire(it)?.groupValues?.get(1) }.singleOrNull()
            prove(mainClass != null, "QTSP_BUILD_JAVAEXEC_MAINCLASS_REQUIRED")
            val expected = if (mainClass == qtspCompilerMain) qtspCompilerClasspath else qtspTestClasspath
            prove(expected in statements, "QTSP_BUILD_JAVAEXEC_CLASSPATH_REFUSED")
            if (mainClass == qtspCompilerMain) {
                val taskName = registration.groups[2]?.let { stripped.substring(it.range).removeSurrounding("\"") }
                    ?: registration.groupValues[1]
                val expectedSources = when (taskName) {
                    "compileKotlin" -> "mainSources"
                    "compileTestKotlin" -> "testSources"
                    else -> null
                }
                prove(expectedSources != null, "QTSP_BUILD_COMPILER_SOURCE_INPUTS_REFUSED $taskName")
                compilerBodies[body] = expectedSources!!
            }
        }
        return compilerBodies
    }

    /**
     * Positive allowlist for adapters/qtsp/build.gradle.kts: the script may
     * apply only `base` (or the foundation convention plugin), use only the
     * library-build vocabulary above plus its own `val` names, reference
     * `JavaExec::class` as its only callable/class reference, and set
     * `mainClass` and the matching classpath on every JavaExec to the Kotlin
     * compiler or a reviewed QTSP test harness.
     * Anything else (another plugin, `apply`, `pluginManager`, a Jar manifest,
     * an `application` block, another dependency accessor) is refused rather
     * than enumerated. A declared name may not shadow the vocabulary or look
     * like an accessor (`get*`/`set*`/`is*`) and is admitted only per
     * [qtspDeclaredReferenceAdmitted]; a literal may not be invoked; and the
     * single `dependencies { }` block holds only [qtspAllowedDependencyStatements].
     */
    fun inspectQtspBuildFile(buildSource: String) {
        prove(!buildSource.contains("\\u"), "QTSP_BUILD_UNICODE_ESCAPE_PRESENT")
        val stripped = code(buildSource)
        val masked = code(buildSource, maskStrings = true)
        val folded = foldStringConcatenation(normalizeQualifiedNames(stripped))
        val appliesApplication =
            Regex("""plugins\s*\{[^}]*\bapplication\b""", RegexOption.DOT_MATCHES_ALL).containsMatchIn(folded) ||
                Regex("""["'](org\.gradle\.)?application["']""").containsMatchIn(folded) ||
                Regex("""\b(org\.gradle\.api\.plugins\.)?(ApplicationPlugin|JavaApplication)\b""").containsMatchIn(folded) ||
                Regex("""^\s*application\s*\{""", RegexOption.MULTILINE).containsMatchIn(folded) ||
                Regex("""\b(apply|pluginManager)\b""").containsMatchIn(masked)
        prove(!appliesApplication, "QTSP_BUILD_APPLIES_APPLICATION_PLUGIN")
        // An executable-jar manifest is a runtime entry point regardless of plugin.
        prove(
            !Regex("""Main-Class|\bmanifest\b|\battributes\b""", RegexOption.IGNORE_CASE).containsMatchIn(folded),
            "QTSP_BUILD_MANIFEST_MAIN_CLASS_PRESENT",
        )
        val mainClassTokens = Regex("""\bmainClass\b""").findAll(masked).count()
        val allowedMainClasses = Regex("""\bmainClass\.set\(\s*"$qtspAllowedMainClass"\s*\)""").findAll(stripped).count()
        val forbiddenMainClassLines = stripped.lines().filter { line ->
            Regex("""\bmainClass\b""").containsMatchIn(line) &&
                !Regex("""^\s*mainClass\.set\(\s*"$qtspAllowedMainClass"\s*\)\s*$""").matches(line)
        }
        prove(
            mainClassTokens == allowedMainClasses && forbiddenMainClassLines.isEmpty(),
            "QTSP_BUILD_RUNTIME_MAINCLASS_PRESENT actual=${forbiddenMainClassLines.map(String::trim)}",
        )
        val compilerBodies = inspectQtspJavaExec(masked, stripped, mainClassTokens)
        prove(
            compilerBodies.size == qtspSourceTrees.size && compilerBodies.values.toSet() == qtspSourceTrees,
            "QTSP_BUILD_COMPILER_SOURCE_INPUTS_REFUSED missing compiler task",
        )
        val sourceUseSites = mutableSetOf<Int>()
        for ((body, expectedSources) in compilerBodies) {
            // Gradle configures these Action lambdas with the task as their receiver.
            val inputs = qtspTaskStatements(masked, stripped, body).mapNotNull { statement ->
                val sources = qtspSourceInputs.matchEntire(masked.substring(statement))?.groups?.get(1)
                if (sources != null && qtspSourceInputs.matches(stripped.substring(statement))) {
                    sources.value to (statement.first + sources.range.first)
                } else {
                    null
                }
            }.singleOrNull()
            prove(
                inputs?.first == expectedSources,
                "QTSP_BUILD_COMPILER_SOURCE_INPUTS_REFUSED $expectedSources",
            )
            sourceUseSites += inputs!!.second
        }

        val compilerArgumentBodies = mutableSetOf<IntRange>()
        for (call in Regex("""\b(jvmArgs|args)\b""").findAll(masked)) {
            val arguments = parenthesizedArguments(masked, stripped, call.range.last + 1)
            val compilerBody = compilerBodies.keys.singleOrNull { call.range.first in it }
            val admitted = arguments != null && if (call.value == "jvmArgs") {
                qtspJvmArguments.matches(arguments)
            } else {
                compilerBody != null && compilerArgumentBodies.add(compilerBody) &&
                    arguments.replace(Regex("""\s+"""), "") == qtspCompilerArguments[compilerBodies[compilerBody]]
            }
            prove(admitted, "QTSP_BUILD_JAVAEXEC_ARGUMENTS_REFUSED ${call.value}")
            if (call.value == "args") {
                val start = masked.indexOf('(', call.range.last + 1) + 1
                val end = start + arguments!!.length
                identifierToken.findAll(masked, start).takeWhile { it.range.first < end }
                    .filter { it.value in qtspSourceTrees }
                    .forEach { sourceUseSites += it.range.first }
            }
        }
        prove(compilerArgumentBodies == compilerBodies.keys, "QTSP_BUILD_JAVAEXEC_ARGUMENTS_REFUSED missing compiler args")

        val pluginBlocks = Regex("""\bplugins\s*\{([^{}]*)\}""").findAll(masked).toList()
        val pluginTokens = Regex("""\bplugins\b""").findAll(masked).count()
        val pluginLines = pluginBlocks.flatMap { block ->
            stripped.substring(block.groups[1]!!.range.first, block.groups[1]!!.range.last + 1)
                .split('\n', ';').map(String::trim).filter(String::isNotEmpty)
        }
        prove(
            pluginTokens == pluginBlocks.size && pluginLines.all { it in qtspAllowedPluginLines },
            "QTSP_BUILD_PLUGIN_NOT_ALLOWLISTED actual=$pluginLines",
        )

        val declarations = Regex("""\b(?:val|var)\s+([A-Za-z_][A-Za-z0-9_]*)""").findAll(masked).toList()
        for ((name, expected) in qtspSourceDeclarations) {
            val declaration = declarations.singleOrNull { it.groupValues[1] == name }
            prove(declaration != null, "QTSP_BUILD_SOURCE_DECLARATIONS_REFUSED $name")
            val start = declaration!!.range.first
            val end = stripped.indexOf('\n', start).let { if (it == -1) stripped.length else it }
            // These declarations are top-level and end before the next val.
            // A continuation on the next line could otherwise redirect the source roots.
            prove(
                stripped.substring(start, end).trimEnd() == expected &&
                    masked.drop(end).trimStart().startsWith("val ") && atTopLevel(masked, start),
                "QTSP_BUILD_SOURCE_DECLARATIONS_REFUSED $name",
            )
        }
        val declared = declarations.map { it.groupValues[1] }.toSet()
        val shadowing = declared.filter { it in qtspBuildReservedNames || it in qtspBuildVocabulary || qtspAccessorName.matches(it) }
        prove(shadowing.isEmpty(), "QTSP_BUILD_RESERVED_NAME_DECLARED actual=${shadowing.sorted()}")
        val invocable = Regex("""\bval\s+([A-Za-z_][A-Za-z0-9_]*)\s+by\s+configurations\.creating\b""")
            .findAll(masked).map { it.groupValues[1] }.toSet()
        val declarationSites = declarations.map { it.groups[1]!!.range.first }.toSet()
        val unreviewedSourceUses = identifierToken.findAll(masked)
            .filter {
                it.value in qtspSourceTrees && it.range.first !in declarationSites && it.range.first !in sourceUseSites
            }
            .map { lineOf(stripped, it.range.first).trim() }
            .toList()
        prove(unreviewedSourceUses.isEmpty(), "QTSP_BUILD_SOURCE_USE_REFUSED actual=$unreviewedSourceUses")
        val misusedNames = identifierToken.findAll(masked)
            .filter { it.value in declared && it.range.first !in declarationSites }
            .filterNot { qtspDeclaredReferenceAdmitted(masked, it.range.first, it.range.last + 1, it.value in invocable) }
            .map { "${it.value}@${lineOf(stripped, it.range.first).trim()}" }
            .toList()
        prove(misusedNames.isEmpty(), "QTSP_BUILD_DECLARED_NAME_FORM_REJECTED actual=$misusedNames")
        val literalCalls = literalInvocation.findAll(masked).map { lineOf(stripped, it.range.first).trim() }.toList()
        prove(literalCalls.isEmpty(), "QTSP_BUILD_LITERAL_INVOCATION_PRESENT actual=$literalCalls")
        val dependencyTokens = Regex("""\bdependencies\b""").findAll(masked).toList()
        val dependencyStatements = dependencyTokens.flatMap { token ->
            qtspBlockStatements(masked, stripped, token.range.last + 1) ?: listOf("<not a dependencies block>")
        }
        prove(
            dependencyTokens.size <= 1 && dependencyStatements.all { it in qtspAllowedDependencyStatements },
            "QTSP_BUILD_DEPENDENCY_NOT_ALLOWLISTED actual=$dependencyStatements",
        )
        val unknown = identifierToken.findAll(masked).map { it.value }
            .filter { it.startsWith("`") || (it !in qtspBuildVocabulary && it !in declared) }
            .toSortedSet()
        prove(unknown.isEmpty(), "QTSP_BUILD_VOCABULARY_REJECTED actual=$unknown")
        val references = Regex("::").findAll(masked).count()
        val javaExecReferences = Regex("""\bJavaExec::class\b(?!\s*\.)""").findAll(masked).count()
        val classTokens = Regex("""\bclass\b""").findAll(masked).count()
        prove(
            references == javaExecReferences && classTokens == javaExecReferences,
            "QTSP_BUILD_REFLECTIVE_REFERENCE_PRESENT",
        )
    }

    /** The oracle's own main and test sources, which must name the forbidden qtsp surfaces to refuse them. */
    private val qtspScanExemptSources = setOf(
        "integration/qes/disabled-capabilities/src/main/kotlin/bg/openwallet/integration/disabledcapabilities/DisabledCapabilitiesOracle.kt",
        "integration/qes/disabled-capabilities/src/test/kotlin/bg/openwallet/integration/disabledcapabilities/DisabledCapabilitiesTest.kt",
    )

    private val qtspProjectLookup = Regex("""(?:\b|\x60)(evaluationDependsOn|project|include)\x60?\s*\(""")
    private val qtspGradleReflection = Regex(
        """\b(?:childProjects|subprojects|allprojects|findProject|getChildProjects|getSubprojects|getAllprojects)\b|""" +
            """\bClass\s*\.\s*forName\b|(?:::|\.\&)\s*(?:project|evaluationDependsOn)\b""",
        RegexOption.IGNORE_CASE,
    )
    private val qtspTaskDiscovery = Regex("""\bgetTasksByName\b""", RegexOption.IGNORE_CASE)
    private val opsKeysTaskDiscoveryStart = Regex("""^val registeredCompiles = provider \{""", RegexOption.MULTILINE)

    private fun atTopLevel(masked: String, offset: Int): Boolean {
        val prefix = masked.substring(0, offset)
        return prefix.count { it == '{' } == prefix.count { it == '}' }
    }

    private fun hasUnreviewedTaskDiscovery(relative: String, stripped: String, masked: String): Boolean {
        val mentions = qtspTaskDiscovery.findAll(masked).toList()
        if (mentions.isEmpty()) return false
        if (relative != "infra/key-management/build.gradle.kts" || mentions.size != 1) return true
        val declaration = opsKeysTaskDiscoveryStart.findAll(masked).singleOrNull() ?: return true
        val start = declaration.range.first
        val body = qtspBlockBody(masked, declaration.range.last) ?: return true
        if (!atTopLevel(masked, start) || mentions.single().range.first !in body) return true
        // Pin the reviewed top-level provider, including the project-boundary filtering around the recursive call.
        val reviewedBlock = stripped.substring(start, body.last + 2)
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(reviewedBlock.toByteArray())) !=
            "6a6bc3c7a39cdb58676d1993b863f972b593bfe7bdd48eb73834726a6e692f38"
    }

    private val groovyQuotedMember = Regex("\\.\\s*(?:(\"\"\"|''')([ \\t\\r\\n]*)\\1|([\"'])([ \\t\\r\\n]*)\\3)")
    private val groovyBareMember = Regex("""[A-Za-z_$][A-Za-z0-9_$]*""")
    private val groovyLineContinuation = Regex("""\\\r?\n""")

    private fun revealGroovyQuotedMembers(stripped: String, masked: String): String {
        val result = StringBuilder(masked)
        for (match in groovyQuotedMember.findAll(masked)) {
            val tripleQuoted = match.groups[1] != null
            val nameRange = requireNotNull(match.groups[if (tripleQuoted) 2 else 4]).range
            val quoteLength = if (tripleQuoted) 3 else 1
            val rawName = stripped.substring(nameRange)
            val name = groovyLineContinuation.replace(rawName, "")
            if (groovyBareMember.matches(name)) {
                val spacing = " ".repeat(quoteLength)
                result.replace(nameRange.first - quoteLength, nameRange.first, spacing)
                // Keep offsets aligned with the stripped source for subsequent argument parsing.
                result.replace(nameRange.first, nameRange.last + 1, name.padEnd(rawName.length))
                result.replace(nameRange.last + 1, nameRange.last + 1 + quoteLength, spacing)
            }
        }
        return result.toString()
    }

    private val qtspGradlePlainString = Regex("""(?:"[^"\\$\n]*"|'[^'\\$\n]*')""")
    private val reviewedNamedProjectCalls = setOf(
        """:svc-catalog|catalogueRuntime""", """:svc-catalog|catalogueTestFixtures""",
        """:svc-preg|providerRegistryRuntime""", """:svc-preg|providerRegistryTestFixtures""",
        """:svc-status|membershipStatusRuntime""", """:svc-wp|componentRuntime""", """:svc-wp|databaseTestRuntime""",
    )
    private val namedProjectCall = Regex("""path\s*=\s*"([^"]+)"\s*,\s*configuration\s*=\s*"([^"]+)"""")

    private fun qtspGradleCallViolations(relative: String, raw: String, script: Boolean): List<String> {
        val language = languageOf(relative)
        val stripped = code(raw, language)
        val masked = code(raw, language, maskStrings = true).let {
            if (language == SourceLanguage.GROOVY) revealGroovyQuotedMembers(stripped, it) else it
        }
        val calls = mutableListOf<String>()
        if (qtspGradleReflection.containsMatchIn(masked.replace("`", "")) ||
            hasUnreviewedTaskDiscovery(relative, stripped, masked)
        ) calls += "project-enumeration-or-reflection"
        // The out-of-scope demo init script performs one computed lookup over a fixed list.
        // Pin the reviewed script so neither the list nor the lookup can silently widen.
        val reviewedDemo = relative == "infra/demo-stack/build.init.gradle" &&
            HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw.toByteArray())) ==
            "c2da8e2fc1067fcbe4cb5ee3c926949e6094cb666d57be43cef8b6284742b091"
        for (call in qtspProjectLookup.findAll(masked)) {
            val name = call.groupValues[1]
            val argument = parenthesizedArguments(masked, stripped, call.range.last)?.trim()
            val named = argument?.let(namedProjectCall::matchEntire)
            val admitted = when {
                argument != null && qtspGradlePlainString.matches(argument) -> {
                    val target = argument.substring(1, argument.length - 1)
                    name == "include" || ":${target.trimStart(':')}" in reviewedGradleProjects ||
                        (relative == "settings.gradle.kts" && target == ":adp-qtsp")
                }
                name == "include" && argument != null && settingsArgList.matches(argument) -> true
                name == "project" && named != null -> named.groupValues.drop(1).joinToString("|") in reviewedNamedProjectCalls
                else -> reviewedDemo && name == "project" && argument == "\":${'$'}it\""
            }
            if (!admitted) calls += "nonliteral-$name"
        }
        if (language == SourceLanguage.GROOVY &&
            Regex("""\b(?:project|evaluationDependsOn)[ \t]+(?:["']|[A-Za-z_$])""").containsMatchIn(masked)
        ) calls += "groovy-project-command"
        if (script) {
            for (call in Regex("""\bresolve\x60?\s*\(""").findAll(masked)) {
                val argument = parenthesizedArguments(masked, stripped, call.range.last)?.trim()
                val admitted = when (argument) {
                    """"kotlin-stdlib-${'$'}kotlinVersion.jar"""" -> true
                    """"org.keycloak.keycloak-${'$'}it-${'$'}{libs.versions.keycloak.get()}.jar"""" ->
                        relative == "services/pid-provider/abca-extension/build.gradle.kts"
                    "" -> relative == "scripts/build/dependency-probe.init.gradle"
                    else -> argument != null && qtspGradlePlainString.matches(argument)
                }
                if (!admitted) calls += "computed-path"
            }
            val pathTransforms = Regex("""\b(?:file|files|fileTree)\x60?\s*\(""")
            for (call in pathTransforms.findAll(masked)) {
                val arguments = parenthesizedArguments(masked, stripped, call.range.last).orEmpty()
                if (!reviewedDemo && Regex("""\b(?:replace|replaceFirst|joinToString)\s*\(""").containsMatchIn(arguments)) {
                    calls += "computed-classpath"
                }
            }
        }
        return calls.map { "$relative:$it" }
    }

    fun inspectNoQtspDependencyOrImport(repositoryRoot: Path) {
        // Repository-control and vendored trees are skipped only at the root.
        val rootOnlySkips = setOf(".git", ".worktrees", "upstream", ".idea")
        // Gradle/IDE output directories are skipped ONLY at a Gradle project or
        // module root outside any src/ tree; node_modules only beside a
        // package.json (or at the root) outside src/. A source directory that
        // merely happens to carry one of these names is scanned.
        val outputDirs = setOf("build", "out", ".cache", ".gradle")
        val gradleRootMarkers = listOf("build.gradle.kts", "build.gradle", "settings.gradle.kts", "settings.gradle")
        fun relativeOf(path: Path) = repositoryRoot.relativize(path).toString().replace('\\', '/')
        fun underSrc(path: Path) = relativeOf(path).split('/').any { it == "src" }
        fun skipped(dir: Path): Boolean {
            val name = dir.fileName.toString()
            val parent = dir.parent ?: return false
            if (parent == repositoryRoot && name in rootOnlySkips) return true
            if (underSrc(parent)) return false
            if (name == "node_modules") {
                return parent == repositoryRoot || Files.isRegularFile(parent.resolve("package.json"))
            }
            if (name in outputDirs) {
                return parent == repositoryRoot || gradleRootMarkers.any { Files.isRegularFile(parent.resolve(it)) }
            }
            return false
        }
        val qtspMention = Regex("qtsp", RegexOption.IGNORE_CASE)
        // Matched against normalizeQualifiedNames(code(...)): backticks and
        // whitespace/newlines/comments around '.' are already collapsed.
        val packagePattern = Regex(
            """^\s*package\s+bg\.openwallet\.adapters\.qtsp(?:\b|\.)""",
            RegexOption.MULTILINE,
        )
        val importPattern = Regex(
            """^\s*import\s+(?:static\s+)?bg\.openwallet\.adapters\.qtsp(?:\b|\.)""",
            RegexOption.MULTILINE,
        )
        val qualifiedReferencePattern = Regex("""\bbg\.openwallet\.adapters\.qtsp(?:\.|\b)""")
        val typealiasPattern = Regex("""\btypealias\s+\S+\s*(?:<[^>]*>)?\s*=\s*[^\n]*qtsp""", RegexOption.IGNORE_CASE)
        // Raw (comment-inclusive, escape-decoded, concatenation-folded) scan:
        // no lexer state can hide one of these from it. Package names, Gradle
        // project paths and accessors are case-sensitive, so the upper-case
        // registry component id ADP-QTSP stays admissible; a reflective load
        // naming qtsp in any case is refused.
        val rawSourcePattern = Regex(
            """bg\.openwallet\.adapters\.qtsp|adapters[/\\]+qtsp|adp-qtsp|adpQtsp|""" +
                """\b(?:forName|loadClass)\s*\([^)]*(?i:qtsp)""",
        )
        val sourceSuffixes = listOf(".kt", ".kts", ".java", ".swift", ".groovy")
        val dependencyViolations = mutableListOf<String>()
        val sourceViolations = mutableListOf<String>()
        val packageViolations = mutableListOf<String>()
        val declaredPackage = Regex("""\bpackage\s+([^\s;.]+(?:\s*\.\s*[^\s;.]+)*)""")

        Files.walkFileTree(repositoryRoot, object : SimpleFileVisitor<Path>() {
            override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult {
                if (dir == repositoryRoot) return FileVisitResult.CONTINUE
                if (skipped(dir)) return FileVisitResult.SKIP_SUBTREE
                return FileVisitResult.CONTINUE
            }

            override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                val fileName = file.fileName.toString()
                val relative = relativeOf(file)
                val segments = relative.split('/')
                val isGradleFile = fileName.endsWith(".gradle.kts") || fileName.endsWith(".gradle")
                if (relative.startsWith("adapters/qtsp/")) {
                    if (isGradleFile && attrs.isSymbolicLink) dependencyViolations += "$relative:symlink"
                    if (isGradleFile && attrs.isRegularFile) {
                        dependencyViolations += qtspGradleCallViolations(relative, Files.readString(file), script = true)
                    }
                    if (relative == "adapters/qtsp/src" || relative.startsWith("adapters/qtsp/src/")) {
                        if (attrs.isSymbolicLink) packageViolations += "$relative:symlink"
                        if (attrs.isRegularFile && (fileName.endsWith(".kt") || fileName.endsWith(".java"))) {
                            val masked = code(Files.readString(file), languageOf(fileName), maskStrings = true)
                            val packages = declaredPackage.findAll(normalizeQualifiedNames(masked)).map { it.groupValues[1] }.toList()
                            if (packages.singleOrNull() != "bg.openwallet.adapters.qtsp") packageViolations += relative
                        }
                    }
                    return FileVisitResult.CONTINUE
                }
                val buildLogic = segments.firstOrNull() in setOf("build-logic", "buildSrc") ||
                    segments.contains("build-logic") || segments.contains("buildSrc")
                if (attrs.isSymbolicLink) {
                    if (segments.contains("src") || buildLogic || relative == "adapters/qtsp") sourceViolations += "$relative:symlink"
                    if (isGradleFile) dependencyViolations += "$relative:symlink"
                    return FileVisitResult.CONTINUE
                }
                if (!attrs.isRegularFile) return FileVisitResult.CONTINUE
                val isVersionsToml = fileName.endsWith(".versions.toml")
                val isBuildLogicSource = buildLogic && sourceSuffixes.any(fileName::endsWith)
                if (relative == "settings.gradle.kts") {
                    // The root settings script may name qtsp only in the two admitted statements.
                    val stray = foldStringConcatenation(normalizeQualifiedNames(code(file))).lines()
                        .map(String::trim)
                        .filter { it !in admittedQtspSettingsLines && qtspMention.containsMatchIn(it) }
                    if (stray.isNotEmpty() || Files.readString(file).contains("\\u")) dependencyViolations += relative
                    dependencyViolations += qtspGradleCallViolations(relative, Files.readString(file), script = true)
                    return FileVisitResult.CONTINUE
                }
                if (isGradleFile || isVersionsToml || isBuildLogicSource) {
                    // Build scripts, catalogues and build logic may not mention qtsp at all,
                    // in code, strings or comments, nor hide text behind unicode escapes.
                    val raw = Files.readString(file)
                    val views = listOf(raw, foldStringConcatenation(raw))
                    if (views.any(qtspMention::containsMatchIn) || raw.contains("\\u") ||
                        (isVersionsToml && Regex("""\\U[0-9A-Fa-f]{8}""").containsMatchIn(raw))
                    ) dependencyViolations += relative
                    if (isGradleFile || isBuildLogicSource) {
                        dependencyViolations += qtspGradleCallViolations(relative, raw, script = isGradleFile)
                    }
                }
                if (sourceSuffixes.any(fileName::endsWith) && !isGradleFile) {
                    val raw = Files.readString(file)
                    val stripped = normalizeQualifiedNames(code(raw, languageOf(fileName)))
                    if (fileName.endsWith(".kt") || fileName.endsWith(".java")) {
                        if (packagePattern.containsMatchIn(stripped)) sourceViolations += "$relative:package"
                    }
                    if (importPattern.containsMatchIn(stripped)) sourceViolations += "$relative:import"
                    if (relative !in qtspScanExemptSources) {
                        if (qualifiedReferencePattern.containsMatchIn(stripped)) sourceViolations += "$relative:reference"
                        if (typealiasPattern.containsMatchIn(stripped)) sourceViolations += "$relative:typealias"
                        val rawViews = listOf(raw, decodeUnicodeEscapes(raw))
                            .map { foldStringConcatenation(normalizeQualifiedNames(it)) }
                        if (rawViews.any(rawSourcePattern::containsMatchIn)) sourceViolations += "$relative:raw"
                    }
                }
                return FileVisitResult.CONTINUE
            }
        })

        prove(packageViolations.isEmpty(), "QTSP_ADAPTER_PACKAGE_REFUSED actual=${packageViolations.sorted()}")
        prove(
            dependencyViolations.isEmpty(),
            "QTSP_GRADLE_DEPENDENCY_OUTSIDE_ADAPTER actual=${dependencyViolations.sorted()}",
        )
        prove(
            sourceViolations.isEmpty(),
            "QTSP_SOURCE_IMPORT_OUTSIDE_ADAPTER actual=${sourceViolations.distinct().sorted()}",
        )
    }

    fun androidWalletSources(repositoryRoot: Path): Map<String, String> {
        val wallet = repositoryRoot.resolve("apps/android-wallet")
        val merged = linkedMapOf<String, String>()

        fun scanSourceSet(prefix: String, sourceSet: Path, required: Boolean) {
            prove(!required || Files.isDirectory(sourceSet), "ANDROID_WALLET_SOURCE_ROOT_MISSING $prefix=$sourceSet")
            val startSize = merged.size
            for (languageDir in listOf("kotlin", "java")) {
                val root = sourceSet.resolve(languageDir)
                if (!Files.isDirectory(root)) continue
                val pathPrefix = "$prefix/$languageDir"
                for (suffix in listOf(".kt", ".java")) {
                    sourceFiles(root, suffix).forEach { (relativePath, content) ->
                        merged["$pathPrefix/$relativePath"] = content
                    }
                }
            }
            prove(!required || merged.size > startSize, "ANDROID_WALLET_SOURCE_ROOT_EMPTY $prefix=$sourceSet")
        }

        scanSourceSet("core", wallet.resolve("src/main"), required = true)
        val testSourceSet = Regex("(?:testFixtures|androidTest|test)(?:[A-Z].*)?")
        for ((module, sourceRoot, requiredSets) in listOf(
            Triple("wallet-core", wallet.resolve("app/wallet-core/src"), setOf("main", "synthetic")),
            Triple("app", wallet.resolve("app/src"), setOf("main", "production", "synthetic", "syntheticDebug", "syntheticRelease")),
        )) {
            val sourceSets = requiredSets + childDirectories(sourceRoot).filterNot(testSourceSet::matches)
            for (sourceSet in sourceSets.sorted()) {
                val label = Regex("[A-Z]").replace(sourceSet) { "-${it.value.lowercase()}" }
                scanSourceSet("$module-$label", sourceRoot.resolve(sourceSet), sourceSet in requiredSets)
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
        val adapters = repositoryRoot.resolve("adapters")
        val unreviewed = childDirectories(adapters) - reviewedAdapterDirectories
        prove(unreviewed.isEmpty(), "DISABLED_ADAPTER_DIRECTORY_PRESENT actual=${unreviewed.sorted()}")
        inspectAdapterStubs(adapters)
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
                paths.filter { Files.isRegularFile(it) || Files.isSymbolicLink(it) }
                    .filter { file ->
                        val name = file.fileName.toString()
                        val lower = name.lowercase()
                        val relativeToAdapter = adapterRoot.relativize(file).toString().replace('\\', '/')
                        name in disabledAdapterBuildFile ||
                            Files.isSymbolicLink(file) ||
                            lower.startsWith("dockerfile") ||
                            lower.contains("containerfile") ||
                            Regex(".*compose.*\\.ya?ml").matches(lower) ||
                            // Only the root build script is admitted; a nested build or settings
                            // script would be a second, unreviewed build topology.
                            ((lower.endsWith(".gradle") || lower.endsWith(".gradle.kts")) &&
                                relativeToAdapter != "build.gradle.kts")
                    }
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

    private val kotlinDeclarationKeyword = Regex(
        "\\b(enum\\s+class|data\\s+class|value\\s+class|sealed\\s+class|inner\\s+class|annotation\\s+class|" +
            "data\\s+object|sealed\\s+interface|fun\\s+interface|class|object|interface|typealias|fun|val|var)\\b",
    )

    private val swiftDeclarationPattern = Regex(
        "`[^`\\n]+`|\\b((?:class|static)\\s+func|enum|struct|" +
            "class(?!\\s+(?:func|var|let|subscript|init|deinit)\\b)|actor|protocol|func|typealias)\\s+|" +
            "\\b((?:class|static)\\s+(?:let|var)|let|var)(?:\\s+|(?=\\())",
    )

    // Swift Language Reference, Lexical Structure, identifier-head and identifier-character.
    // Read code points so supplementary-plane identifiers survive UTF-16 surrogate pairs.
    private val swiftIdentifierHead = listOf(
        0x41..0x5A, 0x5F..0x5F, 0x61..0x7A, 0xA8..0xA8, 0xAA..0xAA, 0xAD..0xAD, 0xAF..0xAF,
        0xB2..0xB5, 0xB7..0xBA, 0xBC..0xBE, 0xC0..0xD6, 0xD8..0xF6, 0xF8..0x2FF,
        0x370..0x167F, 0x1681..0x180D, 0x180F..0x1DBF, 0x1E00..0x1FFF, 0x200B..0x200D,
        0x202A..0x202E, 0x203F..0x2040, 0x2054..0x2054, 0x2060..0x20CF, 0x2100..0x218F,
        0x2460..0x24FF, 0x2776..0x2793, 0x2C00..0x2DFF, 0x2E80..0x2FFF, 0x3004..0x3007,
        0x3021..0x302F, 0x3031..0x303F, 0x3040..0xD7FF, 0xF900..0xFD3D, 0xFD40..0xFDCF,
        0xFDF0..0xFE1F, 0xFE30..0xFE44, 0xFE47..0xFFFD,
    ) + (1..14).map { (it shl 16)..((it shl 16) + 0xFFFD) }
    private val swiftIdentifierCharacter = swiftIdentifierHead + listOf(
        0x30..0x39, 0x300..0x36F, 0x1DC0..0x1DFF, 0x20D0..0x20FF, 0xFE20..0xFE2F,
    )

    private fun readSwiftIdentifier(text: String, start: Int): Pair<String, Int>? {
        if (start >= text.length) return null
        if (text[start] == '`') {
            val raw = readDeclarationIdentifier(text, start) ?: return null
            return raw.takeUnless { (name, _) -> name.any { it == '\\' || it == '\u0000' || it == '\r' } }
        }
        val head = text.codePointAt(start)
        if (swiftIdentifierHead.none { head in it }) return null
        var end = start + Character.charCount(head)
        while (end < text.length) {
            val next = text.codePointAt(end)
            if (swiftIdentifierCharacter.none { next in it }) break
            end += Character.charCount(next)
        }
        return text.substring(start, end) to end
    }

    private fun skipBalanced(text: String, start: Int, open: Char, close: Char): Int? {
        if (start >= text.length || text[start] != open) return null
        var depth = 0
        var i = start
        while (i < text.length) {
            if (text[i] == '`') {
                i = readDeclarationIdentifier(text, i)?.second ?: return null
                continue
            }
            when (text[i]) {
                open -> depth++
                close -> {
                    if (close == '>' && text.getOrNull(i - 1) == '-') {
                        i++
                        continue
                    }
                    depth--
                    if (depth == 0) return i + 1
                }
            }
            i++
        }
        return null
    }

    private fun skipWhitespace(text: String, start: Int): Int {
        var i = start
        while (i < text.length && text[i].isWhitespace()) i++
        return i
    }

    private fun readDeclarationIdentifier(text: String, start: Int): Pair<String, Int>? {
        if (start >= text.length) return null
        if (text[start] == '`') {
            val end = text.indexOf('`', start + 1)
            val nl = text.indexOf('\n', start + 1)
            if (end == -1 || (nl != -1 && nl < end) || end == start + 1) return null
            return text.substring(start + 1, end) to (end + 1)
        }
        val first = text[start]
        if (!first.isLetter() && first != '_') return null
        var i = start + 1
        while (i < text.length && (text[i].isLetterOrDigit() || text[i] == '_')) i++
        return text.substring(start, i) to i
    }

    private fun skipKotlinReceiverAnnotations(text: String, start: Int): Int? {
        var i = start
        while (text.getOrNull(i) == '@') {
            i = skipWhitespace(text, i + 1)
            val target = readDeclarationIdentifier(text, i)
            if (target != null) {
                val colon = skipWhitespace(text, target.second)
                if (text.getOrNull(colon) == ':') i = skipWhitespace(text, colon + 1)
            }
            if (text.getOrNull(i) == '[') {
                i = skipWhitespace(text, skipBalanced(text, i, '[', ']') ?: return null)
                continue
            }
            i = skipWhitespace(text, readDeclarationIdentifier(text, i)?.second ?: return null)
            while (text.getOrNull(i) == '.') {
                val segment = readDeclarationIdentifier(text, skipWhitespace(text, i + 1)) ?: return null
                i = skipWhitespace(text, segment.second)
            }
            if (text.getOrNull(i) == '<') {
                i = skipBalanced(text, i, '<', '>') ?: return null
            }
            i = skipWhitespace(text, i)
            if (text.getOrNull(i) == '(') {
                i = skipWhitespace(text, skipBalanced(text, i, '(', ')') ?: return null)
            }
        }
        return i
    }

    private fun extractKotlinDeclarations(path: String, masked: String): List<String> {
        val results = mutableListOf<String>()
        for (match in kotlinDeclarationKeyword.findAll(masked)) {
            val start = match.range.first
            if (start >= 2 && masked[start - 1] == ':' && masked[start - 2] == ':') continue
            if (start >= 1 && masked[start - 1] == '.') continue
            val kind = match.groupValues[1].replace(Regex("\\s+"), " ")
            var i = skipWhitespace(masked, match.range.last + 1)
            if (kind in setOf("fun", "val", "var") && i < masked.length && masked[i] == '<') {
                i = skipBalanced(masked, i, '<', '>') ?: continue
                i = skipWhitespace(masked, i)
            }
            var name: String? = null
            if (kind in setOf("fun", "val", "var")) {
                i = skipKotlinReceiverAnnotations(masked, i) ?: continue
                while (i < masked.length) {
                    if (masked[i] == '(') {
                        val afterParen = skipBalanced(masked, i, '(', ')') ?: break
                        var next = skipWhitespace(masked, afterParen)
                        while (next < masked.length && masked[next] == '?') {
                            next = skipWhitespace(masked, next + 1)
                        }
                        if (next < masked.length && masked[next] == '.') {
                            i = skipWhitespace(masked, next + 1)
                            continue
                        }
                        break
                    } else {
                        val ident = readDeclarationIdentifier(masked, i) ?: break
                        i = skipWhitespace(masked, ident.second)
                        if (i < masked.length && masked[i] == '<') {
                            val afterGeneric = skipBalanced(masked, i, '<', '>') ?: break
                            i = skipWhitespace(masked, afterGeneric)
                        }
                        while (i < masked.length && masked[i] == '?') {
                            i = skipWhitespace(masked, i + 1)
                        }
                        if (i < masked.length && masked[i] == '.') {
                            i = skipWhitespace(masked, i + 1)
                            continue
                        }
                        name = ident.first
                        break
                    }
                }
            } else {
                val ident = readDeclarationIdentifier(masked, i)
                if (ident != null) name = ident.first
            }
            if (name != null) {
                results += "$path:$kind:$name"
            }
        }
        return results
    }

    private fun nextSwiftBinding(text: String, start: Int): Int? {
        var i = start
        var previous = ' '
        while (i < text.length) {
            val ch = text[i]
            when (ch) {
                '`' -> {
                    i = readSwiftIdentifier(text, i)?.second ?: return null
                    previous = '`'
                    continue
                }
                ',' -> return skipWhitespace(text, i + 1)
                ';', ')', ']', '}' -> return null
                '\n' -> {
                    val next = text.getOrNull(skipWhitespace(text, i + 1))
                    if (next != ',' && previous !in "=:") return null
                }
                '(', '[', '{' -> {
                    val close = when (ch) {
                        '(' -> ')'
                        '[' -> ']'
                        else -> '}'
                    }
                    i = skipBalanced(text, i, ch, close) ?: return null
                    previous = close
                    continue
                }
                '<' -> {
                    if (text.getOrNull(i - 1)?.isWhitespace() == false) {
                        val end = skipBalanced(text, i, '<', '>')
                        if (end != null) {
                            i = end
                            previous = '>'
                            continue
                        }
                    }
                }
            }
            if (!ch.isWhitespace()) previous = ch
            i++
        }
        return null
    }

    private fun isSwiftConditionalBinding(text: String, start: Int): Boolean {
        var i = start - 1
        while (i >= 0 && text[i].isWhitespace()) i--
        if (text.getOrNull(i) == ',') return true
        val end = i + 1
        while (i >= 0 && (text[i].isLetterOrDigit() || text[i] == '_')) i--
        return text.substring(i + 1, end) in setOf("if", "guard", "while", "case", "for")
    }

    private fun readSwiftBindingPattern(text: String, start: Int): Pair<List<String>, Int>? {
        if (text.getOrNull(start) != '(') {
            val (name, end) = readSwiftIdentifier(text, start) ?: return null
            return listOfNotNull(name.takeUnless { it == "_" }) to end
        }

        val names = mutableListOf<String>()
        var i = skipWhitespace(text, start + 1)
        while (true) {
            val label = readSwiftIdentifier(text, i)
            if (label != null) {
                val colon = skipWhitespace(text, label.second)
                if (text.getOrNull(colon) == ':') i = skipWhitespace(text, colon + 1)
            }
            val (elementNames, end) = readSwiftBindingPattern(text, i) ?: return null
            names += elementNames
            i = skipWhitespace(text, end)
            when (text.getOrNull(i)) {
                ')' -> return names to i + 1
                ',' -> i = skipWhitespace(text, i + 1)
                else -> return null
            }
        }
    }

    private fun skipSwiftEnumRawValue(text: String, start: Int, limit: Int): Int {
        var i = start
        while (i < limit) {
            val ch = text[i]
            when (ch) {
                '`' -> {
                    i = readSwiftIdentifier(text, i)?.second ?: return limit
                    continue
                }
                ',', ';', '\n', '}' -> return i
                '(', '[', '{' -> {
                    val close = when (ch) {
                        '(' -> ')'
                        '[' -> ']'
                        else -> '}'
                    }
                    i = skipBalanced(text, i, ch, close) ?: return limit
                    continue
                }
            }
            i++
        }
        return i
    }

    private fun extractSwiftEnumCases(path: String, masked: String, afterName: Int): List<String> = buildList {
        var i = afterName
        while (i < masked.length) {
            when (masked[i]) {
                '{' -> break
                ';', '}' -> return@buildList
                '<' -> i = skipBalanced(masked, i, '<', '>') ?: return@buildList
                '(' -> i = skipBalanced(masked, i, '(', ')') ?: return@buildList
                '[' -> i = skipBalanced(masked, i, '[', ']') ?: return@buildList
                '`' -> i = readSwiftIdentifier(masked, i)?.second ?: return@buildList
                else -> i++
            }
        }
        if (i >= masked.length || masked[i] != '{') return@buildList
        val bodyEnd = skipBalanced(masked, i, '{', '}') ?: return@buildList
        var cursor = i + 1
        val limit = bodyEnd - 1
        while (cursor < limit) {
            val ch = masked[cursor]
            when (ch) {
                '`' -> {
                    cursor = readSwiftIdentifier(masked, cursor)?.second ?: break
                    continue
                }
                '{' -> {
                    cursor = skipBalanced(masked, cursor, '{', '}') ?: break
                    continue
                }
                '(' -> {
                    cursor = skipBalanced(masked, cursor, '(', ')') ?: break
                    continue
                }
                '[' -> {
                    cursor = skipBalanced(masked, cursor, '[', ']') ?: break
                    continue
                }
            }
            if (cursor + 4 < limit && masked.startsWith("case", cursor)) {
                val prevOk = cursor == i + 1 || (
                    masked[cursor - 1] != '.' &&
                        swiftIdentifierCharacter.none { masked.codePointBefore(cursor) in it }
                    )
                val nextCh = masked[cursor + 4]
                if (prevOk && nextCh.isWhitespace()) {
                    var pos = skipWhitespace(masked, cursor + 4)
                    while (pos < limit) {
                        val caseIdent = readSwiftIdentifier(masked, pos) ?: break
                        add("$path:case:${caseIdent.first}")
                        pos = skipWhitespace(masked, caseIdent.second)
                        if (pos < limit && masked[pos] == '(') {
                            pos = skipBalanced(masked, pos, '(', ')') ?: break
                            pos = skipWhitespace(masked, pos)
                        }
                        if (pos < limit && masked[pos] == '=') {
                            pos = skipSwiftEnumRawValue(masked, pos + 1, limit)
                        }
                        if (pos < limit && masked[pos] == ',') {
                            pos = skipWhitespace(masked, pos + 1)
                            continue
                        }
                        break
                    }
                    cursor = pos
                    continue
                }
            }
            cursor++
        }
    }

    private fun extractSwiftDeclarations(path: String, masked: String): List<String> = buildList {
        for (match in swiftDeclarationPattern.findAll(masked)) {
            val keyword = match.groups[1] ?: match.groups[2] ?: continue
            if (match.range.first > 0) {
                if (masked[match.range.first - 1] == '.') continue
                val previous = masked.codePointBefore(match.range.first)
                if (swiftIdentifierCharacter.any { previous in it }) continue
            }
            val kind = keyword.value.replace(Regex("\\s+"), " ")
            val start = skipWhitespace(masked, match.range.last + 1)
            if (kind.substringAfterLast(' ') !in setOf("let", "var")) {
                val identifier = readSwiftIdentifier(masked, start) ?: continue
                add("$path:$kind:${identifier.first}")
                if (kind == "enum") {
                    addAll(extractSwiftEnumCases(path, masked, identifier.second))
                }
                continue
            }
            val (names, firstEnd) = readSwiftBindingPattern(masked, start) ?: continue
            names.forEach { add("$path:$kind:$it") }
            if (isSwiftConditionalBinding(masked, match.range.first)) continue

            var end = firstEnd
            while (true) {
                val sibling = nextSwiftBinding(masked, end) ?: break
                val (bindingNames, bindingEnd) = readSwiftBindingPattern(masked, sibling) ?: break
                val separator = masked.getOrNull(skipWhitespace(masked, bindingEnd))
                if (separator !in listOf(':', '=', ',')) break
                bindingNames.forEach { add("$path:$kind:$it") }
                end = bindingEnd
            }
        }
    }

    private fun extractJavaDeclarations(path: String, source: String): List<String> {
        val compiler = ToolProvider.getSystemJavaCompiler() ?: throw ProofFailure("ANDROID_JAVA_COMPILER_MISSING")
        val input = object : SimpleJavaFileObject(URI.create("string:///WalletSource.java"), JavaFileObject.Kind.SOURCE) {
            override fun getCharContent(ignoreEncodingErrors: Boolean): CharSequence = source
        }
        val diagnostics = DiagnosticCollector<JavaFileObject>()
        return compiler.getStandardFileManager(diagnostics, null, null).use { files ->
            val task = compiler.getTask(null, files, diagnostics, listOf("-proc:none"), null, listOf(input)) as JavacTask
            val units = task.parse().toList()
            prove(diagnostics.diagnostics.none { it.kind == Diagnostic.Kind.ERROR }, "ANDROID_JAVA_DECLARATION_PARSE_FAILED $path")
            buildList {
                val visitor = object : TreeScanner<Unit, Unit>() {
                    override fun visitClass(node: ClassTree, context: Unit) {
                        if (node.simpleName.isNotEmpty()) add("$path:${node.kind.name.lowercase()}:${node.simpleName}")
                        super.visitClass(node, context)
                    }

                    override fun visitMethod(node: MethodTree, context: Unit) {
                        if (node.returnType != null) add("$path:method:${node.name}")
                        super.visitMethod(node, context)
                    }

                    override fun visitVariable(node: VariableTree, context: Unit) {
                        add("$path:variable:${node.name}")
                        super.visitVariable(node, context)
                    }
                }
                units.forEach { visitor.scan(it, Unit) }
            }
        }
    }

    fun declarationInventory(sources: Map<String, String>, language: String): List<String> = when (language) {
        "kotlin" -> sources.flatMap { (path, source) ->
            extractKotlinDeclarations(path, code(source, SourceLanguage.KOTLIN, maskStrings = true))
        }.sorted()
        "java" -> sources.flatMap { (path, source) -> extractJavaDeclarations(path, source) }.sorted()
        "swift" -> sources.flatMap { (path, source) ->
            extractSwiftDeclarations(path, code(source, SourceLanguage.SWIFT, maskStrings = true))
        }.sorted()
        else -> throw ProofFailure("unknown declaration language: $language")
    }

    fun inspectWalletSourceAllowlists(androidSources: Map<String, String>, iosSources: Map<String, String>) {
        val java = androidSources.filterKeys { it.endsWith(".java") }
        val android = declarationInventory(androidSources - java.keys, "kotlin") + declarationInventory(java, "java")
        val disabledAndroid = android.filter { disabledWalletDeclaration.containsMatchIn(it.substringAfterLast(':')) }
        prove(disabledAndroid.isEmpty(), "ANDROID_DISABLED_DECLARATION_PRESENT actual=$disabledAndroid")
        val disabledIos = iosSources.flatMap { (path, source) ->
            extractSwiftDeclarations(path, code(source, SourceLanguage.SWIFT, maskStrings = true)).filter {
                disabledWalletDeclaration.containsMatchIn(it.removePrefix("$path:").substringAfter(':'))
            }
        }.sorted()
        prove(disabledIos.isEmpty(), "IOS_DISABLED_DECLARATION_PRESENT actual=$disabledIos")
    }

    // Bound the matcher's work even when a short pattern backtracks heavily.
    private class VerificationRegexProbe(
        private val value: String,
        private val budget: IntArray = intArrayOf(20_000),
    ) : CharSequence {
        override val length: Int get() = value.length

        override fun get(index: Int): Char {
            if (--budget[0] < 0) throw IllegalArgumentException("regex match exceeds the probe budget")
            return value[index]
        }

        override fun subSequence(startIndex: Int, endIndex: Int): CharSequence =
            VerificationRegexProbe(value.substring(startIndex, endIndex), budget)
    }

    private val coordinateFields = listOf("group", "name", "file")
    private val coordinateProbeText = Regex("""[A-Za-z0-9_.-]+""")
    private val literalSingletonClass = Regex("""\[((?:\\)?[.-]|[A-Za-z0-9_])\]""")
    private val literalProbeClass = Regex("""\[([a-zA-Z0-9])[a-zA-Z0-9]*\]""")
    private val literalProbeGroup = Regex("""\((?:\?:)?([a-zA-Z0-9_.-]+)\)""")
    private val versionProbeText = Regex("""(?<![A-Za-z0-9])\d+(?:\.\d+)*(?:-[A-Za-z0-9.]+)*""")
    private fun hasDisabledCoordinate(attributes: Map<String, String>): Boolean =
        disabledCoordinate.containsMatchIn(coordinateFields.joinToString(":") { attributes.getValue(it) })

    private fun synthesizeCharClassSample(body: String): String {
        if (body.isEmpty()) return ""
        val negated = body.startsWith("^")
        val content = if (negated) body.substring(1) else body
        if (negated) {
            val excluded = mutableSetOf<Char>()
            var idx = 0
            while (idx < content.length) {
                val c = if (content[idx] == '\\' && idx + 1 < content.length) {
                    idx += 2
                    content[idx - 1]
                } else {
                    content[idx++]
                }
                if (idx + 1 < content.length && content[idx] == '-') {
                    val endChar = if (content[idx + 1] == '\\' && idx + 2 < content.length) {
                        idx += 3
                        content[idx - 1]
                    } else {
                        val ec = content[idx + 1]
                        idx += 2
                        ec
                    }
                    if (c <= endChar) {
                        for (ch in c..endChar) excluded += ch
                    }
                } else {
                    excluded += c
                }
            }
            for (candidate in listOf('a', '1', '-', '_', '.')) {
                if (candidate !in excluded) return candidate.toString()
            }
            return "x"
        }
        var idx = 0
        while (idx < content.length) {
            val c = if (content[idx] == '\\' && idx + 1 < content.length) {
                val escaped = content[idx + 1]
                idx += 2
                when (escaped) {
                    'd' -> return "1"
                    'w' -> return "a"
                    's' -> return " "
                    else -> escaped
                }
            } else {
                content[idx++]
            }
            if (idx + 1 < content.length && content[idx] == '-') {
                val endChar = if (content[idx + 1] == '\\' && idx + 2 < content.length) {
                    idx += 3
                    content[idx - 1]
                } else {
                    val ec = content[idx + 1]
                    idx += 2
                    ec
                }
                return when {
                    '1' in c..endChar -> "1"
                    'a' in c..endChar -> "a"
                    'A' in c..endChar -> "A"
                    else -> c.toString()
                }
            }
            return c.toString()
        }
        return "a"
    }

    private fun synthesizeRegexWitnesses(rawPattern: String, maxWitnesses: Int = 64): List<String> {
        if ("(?!" in rawPattern || "(?<!" in rawPattern) return emptyList()

        fun splitTopLevelBranches(expr: String): List<String> {
            val branches = mutableListOf<String>()
            var depth = 0
            var inClass = false
            var start = 0
            var i = 0
            while (i < expr.length) {
                val ch = expr[i]
                if (ch == '\\' && i + 1 < expr.length) {
                    i += 2
                    continue
                }
                if (inClass) {
                    if (ch == ']') inClass = false
                    i++
                    continue
                }
                when (ch) {
                    '[' -> inClass = true
                    '(' -> depth++
                    ')' -> if (depth > 0) depth--
                    '|' -> if (depth == 0) {
                        branches += expr.substring(start, i)
                        start = i + 1
                    }
                }
                i++
            }
            branches += expr.substring(start)
            return branches
        }

        fun combine(acc: List<String>, parts: List<String>): List<String> {
            if (parts.isEmpty()) return acc
            val out = LinkedHashSet<String>()
            for (prefix in acc) {
                for (part in parts) {
                    out += prefix + part
                    if (out.size >= maxWitnesses) return out.toList()
                }
            }
            return out.toList()
        }

        fun expand(expr: String, depth: Int): List<String> {
            if (depth > 12) return listOf("")
            val branches = splitTopLevelBranches(expr)
            if (branches.size > 1) {
                val out = LinkedHashSet<String>()
                for (branch in branches) {
                    for (w in expand(branch, depth + 1)) {
                        out += w
                        if (out.size >= maxWitnesses) return out.toList()
                    }
                }
                return out.toList()
            }
            var acc = listOf("")
            var i = 0
            while (i < expr.length) {
                val ch = expr[i]
                var atomOptions: List<String>
                var isWildcard = false
                when (ch) {
                    '^', '$' -> {
                        i++
                        continue
                    }
                    '\\' -> {
                        if (i + 1 >= expr.length) return emptyList()
                        val esc = expr[i + 1]
                        i += 2
                        when (esc) {
                            'A', 'z', 'Z', 'b', 'B', 'G' -> continue
                            'd' -> atomOptions = listOf("1")
                            'w' -> atomOptions = listOf("a")
                            's' -> atomOptions = listOf(" ")
                            'D' -> atomOptions = listOf("a")
                            'W' -> atomOptions = listOf("-")
                            'S' -> atomOptions = listOf("a")
                            'Q' -> {
                                val endQ = expr.indexOf("\\E", i)
                                val lit = if (endQ >= 0) expr.substring(i, endQ) else expr.substring(i)
                                i = if (endQ >= 0) endQ + 2 else expr.length
                                acc = combine(acc, listOf(lit))
                                continue
                            }
                            else -> atomOptions = listOf(esc.toString())
                        }
                    }
                    '.' -> {
                        isWildcard = true
                        atomOptions = listOf("a")
                        i++
                    }
                    '[' -> {
                        var j = i + 1
                        if (j < expr.length && expr[j] == '^') j++
                        if (j < expr.length && expr[j] == ']') j++
                        while (j < expr.length && expr[j] != ']') {
                            j += if (expr[j] == '\\' && j + 1 < expr.length) 2 else 1
                        }
                        if (j >= expr.length) return emptyList()
                        val body = expr.substring(i + 1, j)
                        atomOptions = listOf(synthesizeCharClassSample(body))
                        i = j + 1
                    }
                    '(' -> {
                        var depthG = 1
                        var inCls = false
                        var j = i + 1
                        while (j < expr.length && depthG > 0) {
                            val cj = expr[j]
                            if (cj == '\\' && j + 1 < expr.length) {
                                j += 2
                                continue
                            }
                            if (inCls) {
                                if (cj == ']') inCls = false
                            } else {
                                when (cj) {
                                    '[' -> inCls = true
                                    '(' -> depthG++
                                    ')' -> depthG--
                                }
                            }
                            j++
                        }
                        if (depthG != 0) return emptyList()
                        val innerRaw = expr.substring(i + 1, j - 1)
                        i = j
                        val inner = when {
                            innerRaw.startsWith("?:") -> innerRaw.substring(2)
                            innerRaw.startsWith("?=") || innerRaw.startsWith("?<=") -> ""
                            innerRaw.matches(Regex("""\?[idmsuxU-]+""")) -> ""
                            innerRaw.startsWith("?") && ':' in innerRaw -> innerRaw.substringAfter(':')
                            else -> innerRaw
                        }
                        if (inner.isEmpty() && !innerRaw.startsWith("?:")) {
                            continue
                        }
                        atomOptions = expand(inner, depth + 1)
                    }
                    else -> {
                        atomOptions = listOf(ch.toString())
                        i++
                    }
                }
                // Parse optional quantifier following the atom.
                var minRep = 1
                var maxRep = 1
                var unbounded = false
                if (i < expr.length) {
                    when (expr[i]) {
                        '*' -> {
                            minRep = 0
                            unbounded = true
                            i++
                        }
                        '+' -> {
                            minRep = 1
                            unbounded = true
                            i++
                        }
                        '?' -> {
                            minRep = 0
                            maxRep = 1
                            i++
                        }
                        '{' -> {
                            val closeBrace = expr.indexOf('}', i + 1)
                            if (closeBrace > i + 1) {
                                val q = expr.substring(i + 1, closeBrace)
                                val matchQ = Regex("""^(\d+)(?:,(\d*))?$""").matchEntire(q)
                                if (matchQ != null) {
                                    minRep = matchQ.groupValues[1].toIntOrNull()?.coerceAtMost(32) ?: 1
                                    val upper = matchQ.groupValues[2]
                                    if ("," !in q) {
                                        maxRep = minRep
                                    } else if (upper.isEmpty()) {
                                        unbounded = true
                                        maxRep = minRep
                                    } else {
                                        maxRep = upper.toIntOrNull()?.coerceAtMost(32) ?: minRep
                                    }
                                    i = closeBrace + 1
                                }
                            }
                        }
                    }
                    if (i < expr.length && (expr[i] == '?' || expr[i] == '+')) i++
                }
                val repeatedOptions = LinkedHashSet<String>()
                if (isWildcard && unbounded) {
                    if (minRep == 0) repeatedOptions += ""
                    repeatedOptions += "a".repeat(minRep.coerceAtLeast(1))
                    repeatedOptions += "qes"
                    repeatedOptions += "qualified-signature"
                } else {
                    for (atom in atomOptions) {
                        repeatedOptions += atom.repeat(minRep)
                        if (minRep == 0 && (maxRep >= 1 || unbounded)) {
                            repeatedOptions += atom
                        }
                        if (repeatedOptions.size >= maxWitnesses) break
                    }
                }
                acc = combine(acc, repeatedOptions.toList())
            }
            return acc
        }

        return expand(rawPattern, 0)
    }

    private fun verificationRegexMatchesDisabled(attributes: Map<String, String>, record: String): Boolean {
        try {
            val patterns = attributes.filterValues { it.isNotEmpty() }.mapValues { (_, value) ->
                require(value.length <= 512) { "regex exceeds the pattern length limit" }
                Regex(value)
            }
            val prefixes = listOf("", "adp-", "eidas-", "vendor-", "custom-", "my-")
            val suffixes = listOf("", "-client", "-adapter", "-provider", "-runtime", "-sdk")
            fun caseVariants(word: String) = listOf(word, word.uppercase(), word.replaceFirstChar { it.uppercaseChar() })
            val names = disabledCoordinateTokens.flatMap(::caseVariants).flatMap { token ->
                prefixes.flatMap { prefix -> suffixes.map { suffix -> "$prefix$token$suffix" } }
            }.flatMap(::caseVariants).distinct()
            val groups = names.flatMap { listOf(it, "bg.openwallet.$it", "bg.openwallet.adapters.$it", "com.vendor.$it") }
            fun normalizeLiteralClasses(pattern: String) = literalSingletonClass.replace(pattern) {
                it.groupValues[1].removePrefix("\\")
            }.replace("\\.", ".")
            val versions = buildSet {
                addAll(
                    listOf(
                        "1", "2026", "1234",
                        "1.0", "1.0.0", "1.2.3.4",
                        "2.0", "2.0.0", "0.1.0",
                        "2026.01", "2026.01.01",
                        "1.0.0-rc1", "1.0.0-alpha.1",
                    ),
                )
                for (field in coordinateFields) {
                    val normalizedField = normalizeLiteralClasses(attributes.getValue(field))
                    versionProbeText.findAll(normalizedField).forEach { add(it.value) }
                }
            }
            val files = names.flatMap { name ->
                listOf(name, "$name.jar", "$name.aar") + versions.flatMap {
                    listOf(
                        "$name-$it.jar", "$name-$it.pom", "$name-$it.aar", "$name-$it.module",
                        "${name}_$it.jar", "${name}_$it.aar",
                    )
                }
            }
            val probes = mapOf(
                "group" to if ("name" in patterns || "file" in patterns) groups else groups + "bg.openwallet",
                "name" to names,
                "file" to files,
            )
            return probes.any { (field, candidates) ->
                val pattern = patterns[field] ?: return@any false
                // Preserve witnesses for explicit coordinates with unfamiliar prefixes, suffixes, or version formats.
                val literalMatch = if ("(?!" in pattern.pattern || "(?<!" in pattern.pattern) {
                    false
                } else {
                    val normalized = normalizeLiteralClasses(pattern.pattern)
                    val literal = literalProbeGroup.replace(literalProbeClass.replace(normalized, "$1"), "$1")
                        .removePrefix("^").removeSuffix("$")
                    val directLiteral = coordinateProbeText.matches(literal) && disabledCoordinate.containsMatchIn(literal) &&
                        pattern.matches(VerificationRegexProbe(literal))
                    directLiteral || synthesizeRegexWitnesses(pattern.pattern).any { witness ->
                        disabledCoordinate.containsMatchIn(witness) && pattern.matches(VerificationRegexProbe(witness))
                    }
                }
                literalMatch || candidates.any { pattern.matches(VerificationRegexProbe(it)) }
            }
        } catch (error: IllegalArgumentException) {
            throw ProofFailure("VERIFICATION_METADATA_REGEX_INVALID rule=$record error=${error.message}")
        } catch (_: StackOverflowError) {
            throw ProofFailure("VERIFICATION_METADATA_REGEX_INVALID rule=$record error=regex exceeded stack capacity")
        }
    }

    fun inspectVerificationMetadata(source: String) {
        val factory = DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = true
            isXIncludeAware = false
            isExpandEntityReferences = false
            setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            setFeature("http://xml.org/sax/features/external-general-entities", false)
            setFeature("http://xml.org/sax/features/external-parameter-entities", false)
            setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
        }
        val document = try {
            factory.newDocumentBuilder().parse(InputSource(StringReader(source)))
        } catch (error: Exception) {
            throw ProofFailure("VERIFICATION_METADATA_XML_INVALID error=${error.message}")
        }
        val coordinateElements = listOf("component", "artifact", "trust", "trusting", "trusted-key")
        val disabled = buildList {
            for (tag in coordinateElements) {
                val nodes = document.getElementsByTagNameNS("*", tag)
                for (index in 0 until nodes.length) {
                    val element = nodes.item(index) as? Element ?: continue
                    val attributes = listOf("group", "name", "version", "file").associateWith(element::getAttribute)
                    val record = "$tag:${attributes.values.joinToString(":").trimEnd(':')}"
                    val isDisabled = if (element.getAttribute("regex").equals("true", ignoreCase = true)) {
                        verificationRegexMatchesDisabled(attributes, record)
                    } else {
                        hasDisabledCoordinate(attributes)
                    }
                    if (isDisabled) add(record)
                }
            }
        }.sorted()
        prove(disabled.isEmpty(), "DISABLED_GRADLE_COORDINATE_PRESENT actual=$disabled")
    }
}
