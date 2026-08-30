package bg.openwallet.integration.disabledcapabilities

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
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

    val settingsProjects = setOf(
        ":adp-reg", ":gradle-project-root-proof", ":adp-idproof", ":adp-rp-access-ca",
        ":ops-evidence", ":ops-keys", ":ops-observability", ":app-and", ":svc-wp",
        ":svc-pid", ":svc-rpreg", ":svc-trust", ":svc-status", ":svc-val", ":svc-attest",
        ":svc-verifier", ":verifier-local", ":final-review", ":synthetic-control-plane",
        ":onboarding-e2e", ":attest-e2e", ":trust-status-e2e", ":lifecycle-teardown-e2e",
        ":online-presentation-e2e", ":proximity-presentation-e2e", ":device-signing-e2e",
        ":disabled-capabilities-e2e",
    )

    val adapterDirectories = setOf(
        "authentic-sources", "identity-matching", "identity-proofing", "incident-notifications",
        "notifications", "payment-sca", "provider-notifications", "qtsp", "rp-access-ca",
        "rp-registration-ca", "support-reporting",
    )

    val integrationDirectories = setOf("attestation", "control-plane", "onboarding", "presentation", "qes", "verifier")
    val controlPlaneDirectories = setOf("final-review", "observability-evidence", "synthetic-control-plane")
    val presentationDirectories = setOf("lifecycle", "online", "proximity", "trust-status")
    val qesDirectories = setOf("device-signing", "disabled-capabilities")

    val composeInventory = setOf(
        "adapters/authentic-sources/compose.yaml", "adapters/identity-proofing/compose.yaml",
        "adapters/incident-notifications/compose.yaml", "adapters/rp-access-ca/compose.yaml",
        "adapters/support-reporting/compose.yaml", "apps/android-wallet/compose.yaml",
        "apps/ios-wallet/compose.yaml", "apps/selfcare-portal/compose.yaml", "apps/verifier/compose.yaml",
        "infra/evidence/compose.yaml", "infra/iam/compose.yaml", "infra/key-management/compose.yaml",
        "infra/observability/compose.yaml", "infra/platform/compose.yaml", "packages/contracts/compose.yaml",
        "packages/policy-model/compose.yaml", "packages/rp-sdk/compose.yaml", "packages/testkit/compose.yaml",
        "services/attestation-provider/compose.yaml", "services/incident-orchestration/compose.yaml",
        "services/pid-provider/compose.yaml", "services/rp-registry/compose.yaml",
        "services/status-service/compose.yaml", "services/transparency-service/compose.yaml",
        "services/trust-publication/compose.yaml", "services/validation-service/compose.yaml",
        "services/verifier/compose.yaml", "services/wallet-provider/compose.yaml",
        "services/witness-service/compose.yaml",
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
            "\"execution_overlays\": [OVERLAY] if component.active else []" in stripped,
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
        prove(includes == settingsProjects, "SETTINGS_PROJECT_ALLOWLIST_DRIFT actual=${includes.sorted()}")
    }

    fun inspectAdapterStubs(adaptersRoot: Path) {
        listOf("qtsp", "payment-sca").forEach { adapter ->
            val files = regularFiles(adaptersRoot.resolve(adapter))
            prove(files == setOf("COMPONENT.yaml"), "ADAPTER_STUB_TOPOLOGY_DRIFT $adapter actual=${files.sorted()}")
            prove(childDirectories(adaptersRoot.resolve(adapter)).isEmpty(), "ADAPTER_STUB_DIRECTORY_DRIFT $adapter")
        }
    }

    fun inspectDirectoryAllowlists(repositoryRoot: Path) {
        prove(childDirectories(repositoryRoot.resolve("adapters")) == adapterDirectories, "ADAPTER_DIRECTORY_ALLOWLIST_DRIFT")
        prove(childDirectories(repositoryRoot.resolve("integration")) == integrationDirectories, "INTEGRATION_DIRECTORY_ALLOWLIST_DRIFT")
        prove(
            childDirectories(repositoryRoot.resolve("integration/control-plane")) == controlPlaneDirectories,
            "CONTROL_PLANE_DIRECTORY_ALLOWLIST_DRIFT",
        )
        prove(
            childDirectories(repositoryRoot.resolve("integration/presentation")) == presentationDirectories,
            "PRESENTATION_DIRECTORY_ALLOWLIST_DRIFT",
        )
        prove(childDirectories(repositoryRoot.resolve("integration/qes")) == qesDirectories, "QES_DIRECTORY_ALLOWLIST_DRIFT")
        Files.walk(repositoryRoot.resolve("integration")).use { paths ->
            val future = paths.filter(Files::isDirectory)
                .map { it.fileName?.toString().orEmpty() }
                .filter { it in setOf("identity-transparency", "payment", "qtsp-adapter") }
                .toList()
            prove(future.isEmpty(), "FUTURE_INTEGRATION_DIRECTORY_PRESENT actual=$future")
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
        prove(android.size == 336, "ANDROID_DECLARATION_ALLOWLIST_SIZE_DRIFT actual=${android.size}")
        prove(sha256(android.joinToString("\n")) == "d4b0d5a89fef2295d610b999b57c31cb9bc17b4edeff87cb1d6e87d80a6e48ad", "ANDROID_DECLARATION_ALLOWLIST_DRIFT")
        val ios = declarationInventory(iosSources, "swift")
        prove(ios.size == 478, "IOS_DECLARATION_ALLOWLIST_SIZE_DRIFT actual=${ios.size}")
        prove(sha256(ios.joinToString("\n")) == "91da8bb66462530e8e62e4be05665c6c9e137155117739865e2f10cd60a7cf9e", "IOS_DECLARATION_ALLOWLIST_DRIFT")
    }

    fun inspectVerificationMetadata(source: String) {
        val coordinates = Regex(
            "<component group=\"([^\"]+)\" name=\"([^\"]+)\" version=\"([^\"]+)\">",
        ).findAll(source).map { "${it.groupValues[1]}:${it.groupValues[2]}:${it.groupValues[3]}" }.sorted().toList()
        prove(coordinates.size == 195, "GRADLE_METADATA_ALLOWLIST_SIZE_DRIFT actual=${coordinates.size}")
        prove(
            sha256(coordinates.joinToString("\n")) == "ffa0e16818d2f540c32d72114abf2d9e237715fb45ef7d493443695ffa59d63c",
            "GRADLE_METADATA_ALLOWLIST_DRIFT",
        )
    }

    fun sha256(value: String): String = MessageDigest.getInstance("SHA-256")
        .digest(value.toByteArray(StandardCharsets.UTF_8)).joinToString("") { "%02x".format(it) }
}
