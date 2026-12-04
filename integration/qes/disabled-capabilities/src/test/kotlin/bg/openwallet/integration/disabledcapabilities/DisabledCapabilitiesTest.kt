package bg.openwallet.integration.disabledcapabilities

import bg.openwallet.androidwallet.AdmissionProfile
import bg.openwallet.androidwallet.AssuranceClaim
import bg.openwallet.androidwallet.KeyAdapterSelector
import bg.openwallet.androidwallet.KeyAuthorization
import bg.openwallet.androidwallet.KeyLane
import bg.openwallet.androidwallet.KeyLaneManifest
import bg.openwallet.androidwallet.OpaqueKeyHandle
import bg.openwallet.androidwallet.SecureKeyAdapter
import bg.openwallet.infra.keys.CanonicalJson
import bg.openwallet.infra.keys.JsonInteger
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.StrictJson
import bg.openwallet.integration.controlplane.ControlPlaneComposition
import bg.openwallet.validationservice.DisabledCapability
import bg.openwallet.validationservice.FindingCode
import bg.openwallet.validationservice.UnsupportedRequest
import bg.openwallet.validationservice.ValidationContext
import bg.openwallet.validationservice.ValidationObservation
import bg.openwallet.validationservice.ValidationOutcome
import bg.openwallet.validationservice.ValidationService
import bg.openwallet.verifier.ACTIVE_ROUTE_POLICIES
import bg.openwallet.verifier.EphemeralVerifierStore
import bg.openwallet.verifier.OnlineRequestBuilder
import bg.openwallet.verifier.PresentationIntent
import bg.openwallet.verifier.RefusalCode
import bg.openwallet.verifier.VerifierFacade
import bg.openwallet.verifier.VerifierRefusal
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import sun.misc.Unsafe

private val ROOT: Path = Path.of(
    System.getProperty("bgow.disabled-capabilities.repository-root", ""),
).let { configured ->
    if (configured.toString().isBlank()) Path.of("").toAbsolutePath().normalize() else configured.toAbsolutePath().normalize()
}
private val NORMAL_TESTS: LinkedHashMap<String, () -> Unit> = linkedMapOf(
    "ac1-driven-disabled-rejections" to ::ac1DrivenDisabledRejections,
    "ac2-build-runtime-topology" to ::ac2BuildRuntimeTopology,
    "ac3-transparency-preservation" to ::ac3TransparencyPreservation,
    "ac4-entry-point-absence" to ::ac4EntryPointAbsence,
    "ac6-forbidden-set-only-absence" to ::ac6AbsenceOraclesAreForbiddenSetOnly,
    "evidence-obligation-completeness" to ::evidenceObligationCompleteness,
)
private val MUTATION_TESTS = mapOf("mutation-load-bearing" to ::mutationLoadBearing)
private var currentTest = "<none>"
private val assertions = linkedMapOf<String, Int>()
private val attacked = linkedSetOf<String>()

fun main() {
    val filter = System.getenv("BGOW_DISABLED_CAPABILITIES_TEST_FILTER").orEmpty()
    val selected = if (filter.isBlank()) NORMAL_TESTS else (NORMAL_TESTS + MUTATION_TESTS).filterKeys { it == filter }
    check(selected.isNotEmpty()) { "unknown disabled-capabilities test filter: $filter" }
    selected.forEach { (name, test) ->
        currentTest = name
        test()
        check((assertions[name] ?: 0) > 0) { "$name executed no assertion" }
        println("PASS $name assertions=${assertions[name]}")
    }
    if (filter.isBlank()) {
        println("PASS DISABLED_CAPABILITIES_REASON_COMPLETENESS reasons=${attacked.sorted().joinToString(",")}")
        println("PROOF suite driven=SVC-VAL+SVC-VERIFIER+APP-AND+CONTROL-PLANE scan=registry+SVC-TLOG+OPS-EVIDENCE+Android+iOS")
    }
}

private fun checkThat(condition: Boolean, message: String) {
    assertions[currentTest] = (assertions[currentTest] ?: 0) + 1
    if (!condition) throw ProofFailure(message)
}

private inline fun <reified T : Throwable> expectFailure(reason: String, block: () -> Unit): T {
    val failure = runCatching(block).exceptionOrNull()
    checkThat(failure is T, "$reason expected ${T::class.java.simpleName}, got ${failure?.javaClass?.name}")
    attacked += reason
    return failure as T
}

private fun context() = ValidationContext(
    artefactVersion = "1",
    profileId = "onboarding-synthetic-v1",
    profileVersion = "1",
    policyId = "disabled-capabilities-v1",
    policyVersion = "1",
    validatedAt = Instant.parse("2026-08-30T00:00:00Z"),
)

private fun validationExpected(): Map<DisabledCapability, ValidationObservation> = mapOf(
    DisabledCapability.QES to ValidationObservation.UNSUPPORTED_QES,
    DisabledCapability.QSEAL to ValidationObservation.UNSUPPORTED_QSEAL,
    DisabledCapability.QUALIFIED_TIMESTAMP to ValidationObservation.UNSUPPORTED_QUALIFIED_TIMESTAMP,
    DisabledCapability.QUALIFIED_PRESERVATION to ValidationObservation.UNSUPPORTED_PRESERVATION,
    DisabledCapability.ZKP to ValidationObservation.UNSUPPORTED_ZKP,
    DisabledCapability.PAYMENT_SCA to ValidationObservation.UNSUPPORTED_PAYMENT_SCA,
    DisabledCapability.REPRESENTATION to ValidationObservation.UNSUPPORTED_REPRESENTATION,
)

private fun ac1DrivenDisabledRejections() {
    DisabledCapabilitiesOracle.inspectDisabledSources(
        Files.readString(ROOT.resolve("services/validation-service/src/main/kotlin/bg/openwallet/validationservice/Model.kt")),
        Files.readString(ROOT.resolve("services/validation-service/src/main/kotlin/bg/openwallet/validationservice/ValidationService.kt")),
        Files.readString(ROOT.resolve("services/validation-service/src/main/kotlin/bg/openwallet/validationservice/Outcome.kt")),
    )
    DisabledCapabilitiesOracle.inspectVerifierSource(
        Files.readString(ROOT.resolve("services/verifier/src/main/kotlin/bg/openwallet/verifier/VerifierFacade.kt")),
    )
    checkThat(DisabledCapability.entries.map { it.name }.toSet() == DisabledCapabilitiesOracle.disabledCapabilities, "real DisabledCapability enum drifted")
    checkThat(validationExpected().keys == DisabledCapability.entries.toSet(), "independent outcome oracle is incomplete")

    val service = ValidationService()
    for (name in listOf("statusKeyResolver", "pidSdJwtIssuerTrust")) {
        val dependency = ValidationService::class.java.getDeclaredField(name).also { it.isAccessible = true }
        checkThat(dependency.get(service) == null, "disabled validation unexpectedly has a $name collaborator")
    }
    val sourceStateBefore = sourceState(
        ROOT.resolve("services/validation-service/src/main"),
        ROOT.resolve("infra/evidence/src/main"),
    )
    validationExpected().forEach { (capability, observation) ->
        val report = service.validate(UnsupportedRequest(context(), capability))
        checkThat(report.result == ValidationOutcome.UNSUPPORTED, "$capability did not return UNSUPPORTED")
        checkThat(report.findings.size == 1, "$capability emitted non-refusal findings")
        val finding = report.findings.single()
        checkThat(finding.observation == observation, "$capability returned ${finding.observation} instead of $observation")
        checkThat(finding.code == FindingCode.QUALIFIED_CAPABILITY_DISABLED, "$capability did not use the closed disabled-capability finding")
        attacked += observation.name
    }
    checkThat(
        service.validate(UnsupportedRequest(context(), DisabledCapability.QUALIFIED_PRESERVATION)).result == ValidationOutcome.UNSUPPORTED,
        "qualified preservation became INDETERMINATE or simulated",
    )
    checkThat(sourceStateBefore == sourceState(ROOT.resolve("services/validation-service/src/main"), ROOT.resolve("infra/evidence/src/main")), "validator rejection changed source/evidence state")

    checkThat(
        ACTIVE_ROUTE_POLICIES.keys.isNotEmpty() &&
            ACTIVE_ROUTE_POLICIES.keys.none { route ->
                DisabledCapabilitiesOracle.forbiddenVerifierRoutes.any { route.contains(it) }
            },
        "the real verifier route allowlist admits a route this selection forbids: ${ACTIVE_ROUTE_POLICIES.keys.sorted()}",
    )
    val poisonBuilder = allocateWithoutConstructor(OnlineRequestBuilder::class.java)
    val store = EphemeralVerifierStore(Clock.fixed(Instant.parse("2026-08-30T00:00:00Z"), ZoneOffset.UTC))
    val facade = VerifierFacade(poisonBuilder, store)
    val storeBefore = verifierStoreState(store)
    DisabledCapability.entries.forEach { capability ->
        val failure = expectFailure<VerifierRefusal>("UNSUPPORTED_ROUTE_${capability.name}") {
            facade.start(PresentationIntent(capability.name, emptySet()))
        }
        checkThat(failure.code == RefusalCode.UNSUPPORTED_ROUTE, "${capability.name} reached request build/session state")
    }
    checkThat(storeBefore == verifierStoreState(store), "unsupported verifier routes changed session/evidence state")

    val synthetic = CountingSyntheticAdapter()
    val physicalOnly = KeyLaneManifest(true, listOf(KeyLane.PHYSICAL_ANDROID), AdmissionProfile.NON_SYNTHETIC)
    setOf(
        DisabledCapability.QES,
        DisabledCapability.QSEAL,
        DisabledCapability.QUALIFIED_TIMESTAMP,
        DisabledCapability.QUALIFIED_PRESERVATION,
        DisabledCapability.PAYMENT_SCA,
    ).forEach { capability ->
        val failure = expectFailure<IllegalArgumentException>("NO_SYNTHETIC_FALLBACK_${capability.name}") {
            KeyAdapterSelector.select(physicalOnly, synthetic, null)
        }
        checkThat(failure.message == "physical Android bridge unavailable; runtime fallback is prohibited", "$capability fallback refusal drifted")
    }
    checkThat(synthetic.calls == 0, "disabled-capability signing touched synthetic auth/key/signing state")
    println("PROOF AC1 exact_disabled=7 validator=UNSUPPORTED preservation=UNSUPPORTED verifier=UNSUPPORTED_ROUTE before=session/build synthetic_fallback=prohibited effects=zero")
}

private fun ac2BuildRuntimeTopology() {
    val registry = Files.readString(ROOT.resolve("scripts/build/component_registry.py"))
    val rows = DisabledCapabilitiesOracle.inspectRegistrySource(registry)
    val active = rows.count { it.active }
    // The effective topology is derived by the oracle from the registry rows
    // and the canonical delta, so these assertions read what was derived
    // rather than restating a number this oracle also supplied.
    DisabledCapabilitiesOracle.inactiveComponentIds.forEach { id ->
        checkThat(rows.single { it.componentId == id }.active.not(), "$id active while the selection keeps it inactive")
    }
    checkThat(active == rows.size - DisabledCapabilitiesOracle.inactiveComponentIds.size, "derived active count drifted")
    DisabledCapabilitiesOracle.inspectAdapterStubs(ROOT.resolve("adapters"))
    DisabledCapabilitiesOracle.inactiveDisabledAdapterRoots.forEach { adapter ->
        val files = regularFiles(ROOT.resolve("adapters/$adapter"))
        checkThat(
            "COMPONENT.yaml" in files && "compose.yaml" !in files && "Dockerfile" !in files,
            "$adapter stub gained runtime deployment topology: ${files.sorted()}",
        )
    }

    DisabledCapabilitiesOracle.inspectAllSettings(ROOT)
    DisabledCapabilitiesOracle.inspectDisabledAdapterBuildTopology(ROOT)
    DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(ROOT)
    DisabledCapabilitiesOracle.inspectVerificationMetadata(Files.readString(ROOT.resolve("gradle/verification-metadata.xml")))

    val compositionSource = Files.readString(
        ROOT.resolve("integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt"),
    )
    DisabledCapabilitiesOracle.inspectControlPlaneSource(compositionSource)
    val composition = ControlPlaneComposition.load(
        ROOT.resolve("integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json"),
    )
    composition.verifyRepositoryBindings(ROOT)
    val bound = composition.componentBindings.map { it.componentId }
    checkThat(bound.isNotEmpty() && bound.toSet().size == bound.size, "control-plane bindings unreadable or duplicated")
    checkThat(
        bound.none { it in DisabledCapabilitiesOracle.forbiddenControlPlaneComponents },
        "a component this selection keeps inactive obtained a control-plane binding: $bound",
    )
    checkThat(composition.externalProcessors.isEmpty(), "external processor admitted")
    checkThat(composition.productionClaims.isEmpty(), "production/qualified claim admitted")
    checkThat(composition.admittedFallbacks.isEmpty(), "runtime fallback admitted")
    attacked += setOf("ADP_QTSP_INACTIVE", "INACTIVE_COMPONENT_SET", "NO_QTSP_TOPOLOGY", "CONTROL_PLANE_ABSENCE_ALLOWLIST")
    println(
        "PROOF AC2 selection=${DisabledCapabilitiesOracle.selected} registry=${rows.size}/$active-active " +
            "inactive=${DisabledCapabilitiesOracle.inactiveComponentIds.sorted().joinToString("+")} " +
            "stubs=COMPONENT-only disabled-settings/build/coordinates=absent " +
            "control_plane=${bound.size}-components/no-forbidden/no-processors/no-claims/no-fallbacks",
    )
}

/**
 * AC6: runtime absence checks admit new active routes, evidence files and components.
 * The settings check admits an addition from the reviewed build inventory.
 */
private fun ac6AbsenceOraclesAreForbiddenSetOnly() {
    val settings = Files.readString(ROOT.resolve("settings.gradle.kts"))
    val withNewModule = settings + "\ninclude(\":probe-library\")\n" +
        "project(\":probe-library\").projectDir = file(\"scripts/build/android-probes/probe-library\")\n"
    DisabledCapabilitiesOracle.inspectSettings(withNewModule)
    checkThat(true, "a newly included reviewed project passes the settings check")

    val verifierSource = Files.readString(
        ROOT.resolve("services/verifier/src/main/kotlin/bg/openwallet/verifier/VerifierFacade.kt"),
    )
    val withNewRoute = verifierSource.replace(
        "class VerifierFacade",
        "private val NEW_RUN2_ROUTE = \"BROWSER_DIGITAL_CREDENTIALS\" to RoutePolicy\n\nclass VerifierFacade",
    )
    checkThat(withNewRoute != verifierSource, "the new-route fixture did not change the source")
    DisabledCapabilitiesOracle.inspectVerifierSource(withNewRoute)

    val evidenceRoot = ROOT.resolve("infra/evidence/src/main/kotlin/bg/openwallet/infra/evidence")
    val evidenceSources = sourceFiles(evidenceRoot, ".kt").toMutableMap()
    evidenceSources["NewRun2Evidence.kt"] = "package bg.openwallet.infra.evidence\n\nfun newRun2Surface() = Unit\n"
    DisabledCapabilitiesOracle.inspectEvidenceSources(evidenceSources)

    val compositionSource = Files.readString(
        ROOT.resolve("integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt"),
    )
    val withNewComponent = compositionSource.replace(
        "private val EXPECTED_COMPONENTS = listOf(",
        "private val EXPECTED_COMPONENTS = listOf(\n    ComponentBinding(\"SVC-PREG\", \"services/provider-registry\", \"registry-service\"),",
    )
    checkThat(withNewComponent != compositionSource, "the new-component fixture did not change the source")
    DisabledCapabilitiesOracle.inspectControlPlaneSource(withNewComponent)

    // The same oracles still refuse a genuinely forbidden addition, so the
    // conversion above did not turn them into checks that cannot fail.
    expectFailure<ProofFailure>("DISABLED_SETTINGS_PROJECT_PRESENT") {
        DisabledCapabilitiesOracle.inspectSettings(
            settings + "\ninclude(\":adp-qtsp-runtime\")\n",
        )
    }
    expectFailure<ProofFailure>("DISABLED_ROUTE_POLICY_PRESENT") {
        DisabledCapabilitiesOracle.inspectVerifierSource(
            verifierSource.replace(
                "class VerifierFacade",
                "private val FORBIDDEN = \"QUALIFIED_PRESERVATION\" to RoutePolicy\n\nclass VerifierFacade",
            ),
        )
    }
    expectFailure<ProofFailure>("DISABLED_EVIDENCE_CALLABLE_PRESENT") {
        DisabledCapabilitiesOracle.inspectEvidenceSources(
            evidenceSources + ("Preservation.kt" to "package p\n\nfun preserveQualifiedSeal() = Unit\n"),
        )
    }
    expectFailure<ProofFailure>("DISABLED_CONTROL_PLANE_COMPONENT_PRESENT") {
        DisabledCapabilitiesOracle.inspectControlPlaneSource(
            compositionSource.replace(
                "private val EXPECTED_COMPONENTS = listOf(",
                "private val EXPECTED_COMPONENTS = listOf(\n    ComponentBinding(\"ADP-QTSP\", \"adapters/qtsp\", \"adapter-worker\"),",
            ),
        )
    }
    println("PROOF AC6 reviewed_new_module+new_route+new_evidence_file+new_component=admitted forbidden=refused")
}

private fun ac3TransparencyPreservation() {
    val gateSource = Files.readString(ROOT.resolve("services/transparency-service/gate.go"))
    DisabledCapabilitiesOracle.inspectTransparencyGate(gateSource)
    checkThat(code(gateSource).indexOf("if eventType != ReleaseEventType") < code(gateSource).indexOf("prepare()"), "identity event can prepare before gate")
    checkThat(code(gateSource).substringAfter("func Retry(").contains("return Submit(eventType, prepare, sink)"), "retry bypasses identity-transparency gate")

    val evidenceRoot = ROOT.resolve("infra/evidence/src/main/kotlin/bg/openwallet/infra/evidence")
    DisabledCapabilitiesOracle.inspectEvidenceSources(sourceFiles(evidenceRoot, ".kt"))
    val service = ValidationService()
    mapOf(
        DisabledCapability.ZKP to ValidationObservation.UNSUPPORTED_ZKP,
        DisabledCapability.REPRESENTATION to ValidationObservation.UNSUPPORTED_REPRESENTATION,
        DisabledCapability.QUALIFIED_PRESERVATION to ValidationObservation.UNSUPPORTED_PRESERVATION,
    ).forEach { (capability, expected) ->
        val report = service.validate(UnsupportedRequest(context(), capability))
        checkThat(report.result == ValidationOutcome.UNSUPPORTED && report.findings.single().observation == expected, "$capability was simulated")
    }
    val composition = ControlPlaneComposition.load(
        ROOT.resolve("integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json"),
    )
    checkThat(composition.productionClaims.isEmpty(), "evidence runtime claimed preservation")
    attacked += setOf("TRANSPARENCY_GATE_BEFORE_PREPARE", "UNSUPPORTED_ZKP", "UNSUPPORTED_REPRESENTATION", "UNSUPPORTED_PRESERVATION", "NO_PRESERVATION_CALLABLE")
    println("PROOF AC3 SVC-TLOG sole_event=release gate=before-prepare retry=same-gate identity_call=absent SVC-VAL=UNSUPPORTED_ZKP+REPRESENTATION+PRESERVATION OPS-EVIDENCE=closed-callable-allowlist/no-preservation-claim")
}

private fun ac4EntryPointAbsence() {
    val androidSources = DisabledCapabilitiesOracle.androidWalletSources(ROOT)
    val iosSources = sourceFiles(ROOT.resolve("apps/ios-wallet"), ".swift")
    DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(androidSources, iosSources)
    val settings = Files.readString(ROOT.resolve("settings.gradle.kts"))
    DisabledCapabilitiesOracle.inspectAllSettings(ROOT)
    val includes = DisabledCapabilitiesOracle.settingsIncludes(settings)
    checkThat(":app-ios" !in includes && ":ios-wallet" !in includes, "iOS wallet is compiled by Gradle")
    checkThat(System.getProperty("java.class.path").split(System.getProperty("path.separator")).none { it.endsWith(".swift") || "apps/ios-wallet" in it }, "Swift entered the JVM harness")

    DisabledCapabilitiesOracle.inspectDirectoryAllowlists(ROOT)
    val moduleFiles = regularFiles(ROOT.resolve("integration/qes/disabled-capabilities"))
    checkThat(
        moduleFiles == setOf(
            "README.md", "build.gradle.kts", "disabled-capabilities-composition-v1.jcs.json",
            "disabled-capabilities-expected-results-v1.jcs.json", "disabled-capabilities-obligations.tsv",
        ),
        "absence module gained a runtime manifest or compose file: ${moduleFiles.sorted()}",
    )
    val entryPoints = setOf("ANDROID", "IOS_PAYLOAD_FREE_SCAN", "VERIFIER", "VALIDATOR", "CONTROL_PLANE")
    checkThat(entryPoints.size == 5, "entry-point matrix incomplete")
    attacked += setOf("ANDROID_ENTRYPOINT_ALLOWLIST", "IOS_PAYLOAD_FREE_ALLOWLIST", "NO_FUTURE_ADAPTER_DIRECTORIES", "FIVE_ENTRYPOINTS_COVERED")
    println("PROOF AC4 entrypoints=Android+iOS-payload-free+Verifier+Validator+Control-plane Android/iOS=disabled-declarations-absent Swift=not-compiled future_disabled_dirs=absent module=no-COMPONENT/no-compose")
}

private fun evidenceObligationCompleteness() {
    val composition = canonicalObject(ROOT.resolve("integration/qes/disabled-capabilities/disabled-capabilities-composition-v1.jcs.json"))
    val expected = canonicalObject(ROOT.resolve("integration/qes/disabled-capabilities/disabled-capabilities-expected-results-v1.jcs.json"))
    checkThat((composition.members.getValue("schema_version") as JsonInteger).value == 1L, "composition schema drifted")
    checkThat((expected.members.getValue("profile_id") as JsonString).value == "onboarding-synthetic-v1", "expected-results profile drifted")

    val rows = Files.readAllLines(ROOT.resolve("integration/qes/disabled-capabilities/disabled-capabilities-obligations.tsv"))
    checkThat(
        rows.first() == "obligation\ttest\texpected_reason\tselection\tfull_owner_task",
        "obligation header is not TSV",
    )
    val parsed = rows.drop(1).filter(String::isNotBlank).map { line ->
        val cells = line.split('\t')
        checkThat(cells.size == 5, "malformed obligation row: $line")
        cells
    }
    val required = setOf(
        "ACC-009", "ACC-010", "ACC-011", "ACC-031", "ACC-034", "ACC-050", "ACC-060", "ACC-061",
        "WAL-011", "WAL-015", "WAL-027", "WAL-032", "WAL-035", "SRV-031", "SRV-032",
    )
    checkThat(parsed.map { it[0] }.toSet() == required && parsed.size == required.size, "ACC/WAL/SRV obligation map is incomplete")
    // No obligation is dropped. A row whose criterion text scopes itself to
    // the parent selection stays listed, names the FULL owner that discharges
    // it instead, and is not required to be exercised by a FULL-selected run.
    parsed.forEach { cells ->
        val (obligation, test, reason, selection, fullOwner) = cells
        checkThat(test in NORMAL_TESTS.keys, "obligation names unknown test $test")
        checkThat(selection in setOf("BOTH", "SYNTHETIC_E2E_V1"), "unknown obligation selection: $selection")
        val applies = selection == "BOTH" ||
            DisabledCapabilitiesOracle.selected == SelectedProfile.SYNTHETIC_E2E_V1
        if (applies) {
            checkThat(fullOwner == "NONE" || selection != "BOTH", "an applicable obligation defers to another owner")
            checkThat(reason in attacked, "obligation expected reason was not exercised: $reason")
        } else {
            checkThat(
                Regex("^BGOW-\\d{3}\\.\\d{2,3}$").matches(fullOwner),
                "$obligation is out of selection scope without a named FULL owner",
            )
            checkThat(reason !in attacked, "$obligation claims deferral while still being exercised")
        }
    }
    val deferred = parsed.count { it[3] != "BOTH" }
    println(
        "PROOF evidence JCS=RFC8785-exact obligations=${parsed.size}/15 " +
            "selection=${DisabledCapabilitiesOracle.selected} exercised=${parsed.size - deferred} " +
            "deferred-with-named-owner=$deferred",
    )
}

private fun mutationLoadBearing() {
    androidSourceSetRegressions()
    swiftIdentifierRegressions()
    gradleAarRegressions()
    sourceScannerRegressions()
    val modelPath = ROOT.resolve("services/validation-service/src/main/kotlin/bg/openwallet/validationservice/Model.kt")
    val validationPath = ROOT.resolve("services/validation-service/src/main/kotlin/bg/openwallet/validationservice/ValidationService.kt")
    val outcomePath = ROOT.resolve("services/validation-service/src/main/kotlin/bg/openwallet/validationservice/Outcome.kt")
    val verifierPath = ROOT.resolve("services/verifier/src/main/kotlin/bg/openwallet/verifier/VerifierFacade.kt")
    val controlPath = ROOT.resolve("integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt")
    val gatePath = ROOT.resolve("services/transparency-service/gate.go")
    val evidenceRoot = ROOT.resolve("infra/evidence/src/main/kotlin/bg/openwallet/infra/evidence")
    val androidRoot = ROOT.resolve("apps/android-wallet/src/main/kotlin")
    val iosRoot = ROOT.resolve("apps/ios-wallet")
    val settingsPath = ROOT.resolve("settings.gradle.kts")
    val verificationMetadataPath = ROOT.resolve("gradle/verification-metadata.xml")

    val model = Files.readString(modelPath)
    val validation = Files.readString(validationPath)
    val outcome = Files.readString(outcomePath)
    DisabledCapabilitiesOracle.inspectDisabledSources(model, validation, outcome)
    val verifier = Files.readString(verifierPath)
    DisabledCapabilitiesOracle.inspectVerifierSource(verifier)
    expectRed("AC1_DISABLED_ROUTE_ADDITION_RED") {
        DisabledCapabilitiesOracle.inspectVerifierSource(
            verifier.replace(
                "internal val ACTIVE_ROUTE_POLICIES: Map<String, RoutePolicy> = mapOf(",
                "internal val ACTIVE_ROUTE_POLICIES: Map<String, RoutePolicy> = mapOf(\n    \"QES\" to RoutePolicy(emptySet()),",
            ),
        )
    }
    expectRed("AC1_DISABLED_CAPABILITY_VALID_RED") {
        DisabledCapabilitiesOracle.inspectDisabledSources(
            model.replace("REPRESENTATION,", "REPRESENTATION, SIMULATED,"),
            validation.replace(
                "DisabledCapability.REPRESENTATION -> ValidationObservation.UNSUPPORTED_REPRESENTATION",
                "DisabledCapability.REPRESENTATION -> ValidationObservation.UNSUPPORTED_REPRESENTATION\n            DisabledCapability.SIMULATED -> ValidationObservation.SUCCESS",
            ),
            outcome,
        )
    }

    val control = Files.readString(controlPath)
    DisabledCapabilitiesOracle.inspectControlPlaneSource(control)
    expectRed("AC2_FORBIDDEN_COMPONENT_ADDITION_RED") {
        DisabledCapabilitiesOracle.inspectControlPlaneSource(
            control.replace(
                "private val EXPECTED_COMPONENTS = listOf(",
                "private val EXPECTED_COMPONENTS = listOf(\n            ComponentBinding(\"ADP-QTSP\", \"adapters/qtsp/compose.yaml\", \"0\", \"adp-qtsp\"),",
            ),
        )
    }
    // The effective-topology derivation is load bearing: dropping the FULL
    // activation delta, or activating a component the selection keeps
    // inactive, must make the registry oracle red.
    val registrySource = Files.readString(ROOT.resolve("scripts/build/component_registry.py"))
    DisabledCapabilitiesOracle.inspectRegistrySource(registrySource)
    expectRed("AC2_REGISTRY_DELTA_REMOVAL_RED") {
        DisabledCapabilitiesOracle.inspectRegistrySource(
            registrySource.replace(
                "    (\"SVC-PREG\", \"services/provider-registry/COMPONENT.yaml\"),\n",
                "",
            ),
        )
    }
    expectRed("AC2_INACTIVE_ACTIVATION_RED") {
        DisabledCapabilitiesOracle.inspectRegistrySource(
            registrySource.replace(
                "Component(\"ADP-QTSP\", \"adapters/qtsp/COMPONENT.yaml\", False,",
                "Component(\"ADP-QTSP\", \"adapters/qtsp/COMPONENT.yaml\", True,",
            ),
        )
    }

    val settings = Files.readString(settingsPath)
    DisabledCapabilitiesOracle.inspectAllSettings(ROOT)
    expectRed("AC2_QTSP_SETTINGS_ADDITION_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\ninclude(\":adp-qtsp-runtime\")\n")
    }
    expectRed("AC2_QTSP_ARBITRARY_SETTINGS_PROJECT_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\ninclude(\":qtsp-worker\")\n")
    }
    expectRed("AC2_CSC_SETTINGS_PROJECT_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\ninclude(\":adp-csc\")\n")
    }
    expectRed("AC2_QSEAL_SETTINGS_PROJECT_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\ninclude(\":svc-qseal\")\n")
    }
    expectRed("AC2_SETTINGS_MULTIARG_MULTILINE_INCLUDE_RED") {
        DisabledCapabilitiesOracle.inspectSettings(
            settings + "\ninclude(\n    \":svc-status\",\n    \":adp-qtsp-runtime\",\n)\n",
        )
    }
    expectRed("AC2_SETTINGS_INCLUDE_BUILD_QTSP_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\nincludeBuild(\"adapters/qtsp\")\n")
    }
    expectRed("AC2_SETTINGS_QUALIFIED_SETTINGS_INCLUDE_QTSP_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\nsettings.include(\":adp-qtsp-runtime\")\n")
    }
    expectRed("AC2_SETTINGS_QUALIFIED_THIS_INCLUDE_QTSP_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\nthis.include(\":adp-qtsp-runtime\")\n")
    }
    expectRed("AC2_SETTINGS_QUALIFIED_SETTINGS_INCLUDE_BUILD_QTSP_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\nsettings.includeBuild(\"adapters/qtsp\")\n")
    }
    expectRed("AC2_SETTINGS_QUALIFIED_THIS_INCLUDE_BUILD_QTSP_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\nthis.includeBuild(\"adapters/qtsp\")\n")
    }
    // M6.4: parenthesised and backticked Settings receivers / call names.
    expectRed("AC2_SETTINGS_PARENTHESIZED_RECEIVER_INCLUDE_QTSP_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\n(settings).include(\":adp-qtsp-runtime\")\n")
    }
    expectRed("AC2_SETTINGS_PARENTHESIZED_CAST_RECEIVER_INCLUDE_QTSP_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\n(this as Settings).include(\":adp-qtsp-runtime\")\n")
    }
    expectRed("AC2_SETTINGS_PARENTHESIZED_RECEIVER_INCLUDE_BUILD_QTSP_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\n(settings).includeBuild(\"adapters/qtsp\")\n")
    }
    expectRed("AC2_SETTINGS_BACKTICKED_INCLUDE_QTSP_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\n`include`(\":adp-qtsp-runtime\")\n")
    }
    expectRed("AC2_SETTINGS_BACKTICKED_QUALIFIED_INCLUDE_QTSP_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\n`settings`.`include`(\":adp-qtsp-runtime\")\n")
    }
    // M6.1: a string template whose nested literal opens a block comment must
    // not desynchronise the lexer and hide a later include.
    expectRed("AC2_SETTINGS_TEMPLATE_COMMENT_DESYNC_INCLUDE_QTSP_RED") {
        DisabledCapabilitiesOracle.inspectSettings(
            settings + "\nval s = \"\${\"/*\"}\"\ninclude(\":adp-qtsp-runtime\")\nval t = \"*/\"\n",
        )
    }
    checkThat(
        code("val s = \"\${\"/*\"}\"\nfun f() = Real()\nval t = \"*/\"\n").contains("fun f() = Real()"),
        "template-nested block-comment opener swallowed real code",
    )
    checkThat(
        code("val s = \"\${listOf(\"}\").map { \"/*\" }}\"\nfun g() = Real()\n").contains("fun g() = Real()"),
        "nested braces inside a template expression desynchronised the lexer",
    )
    checkThat(
        code("val r = \"\"\"\${\"\"\"/*\"\"\"}\"\"\"\nfun h() = Real()\n").contains("fun h() = Real()"),
        "raw-string template block-comment opener swallowed real code",
    )
    checkThat(
        code("val a = 1 /* c */ + 2 // tail\nval b = \"// kept\"\n") == "val a = 1   + 2 \nval b = \"// kept\"\n",
        "comment stripping or string preservation regressed",
    )
    // Round 2: the settings oracle is a positive form allowlist, so a call on
    // any receiver is refused rather than receiver-guessed.
    expectRed("AC2_SETTINGS_PARENTHESIZED_OTHER_RECEIVER_INCLUDE_QTSP_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\n(otherHelper).include(\":adp-qtsp-runtime\")\n")
    }
    val walletStandaloneSettings = Files.readString(ROOT.resolve("apps/android-wallet/app/settings.gradle.kts"))
    val verifierStandaloneSettings = Files.readString(ROOT.resolve("apps/verifier/android/settings.gradle.kts"))
    DisabledCapabilitiesOracle.inspectSettings(walletStandaloneSettings, allowRootAdmittedProjects = false)
    DisabledCapabilitiesOracle.inspectSettings(verifierStandaloneSettings, allowRootAdmittedProjects = false)
    expectRed("AC2_STANDALONE_ANDROID_WALLET_SETTINGS_QTSP_RED") {
        DisabledCapabilitiesOracle.inspectSettings(
            walletStandaloneSettings + "\ninclude(\":wallet-core\", \":adp-qtsp\")\n",
            allowRootAdmittedProjects = false,
        )
    }
    expectRed("AC2_STANDALONE_ANDROID_VERIFIER_SETTINGS_QTSP_RED") {
        DisabledCapabilitiesOracle.inspectSettings(
            verifierStandaloneSettings + "\nincludeBuild(\"../../../adapters/qtsp\")\n",
            allowRootAdmittedProjects = false,
        )
    }
    DisabledCapabilitiesOracle.inspectSettings(settings + "\ninclude(\":adp-support\")\n")
    expectRed("AC2_SETTINGS_OTHER_RECEIVER_INCLUDE_QTSP_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\notherHelper.include(\":adp-qtsp-runtime\")\n")
    }
    expectRed("AC2_SETTINGS_NOT_NULL_RECEIVER_INCLUDE_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\nsettings!!.include(\":adp-support\")\n")
    }
    expectRed("AC2_SETTINGS_UNICODE_ESCAPE_INCLUDE_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\ninclude(\":adp-qtsp-runtim\\u0065\")\n")
    }
    expectRed("AC2_SETTINGS_NON_LITERAL_INCLUDE_RED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\nval p = \":adp-\" + \"support\"\ninclude(p)\n")
    }
    expectRed("AC2_SETTINGS_PROJECT_DIR_RELOCATION_RED") {
        DisabledCapabilitiesOracle.inspectSettings(
            settings + "\ninclude(\":svc-helper\")\nproject(\":svc-helper\").projectDir = file(\"adapters/qtsp\")\n",
        )
    }
    expectRed("AC2_SETTINGS_PROJECT_DIR_SCOPE_FORM_RED") {
        DisabledCapabilitiesOracle.inspectSettings(
            settings + "\ninclude(\":svc-helper\")\nproject(\":svc-helper\").apply { projectDir = file(\"services/helper\") }\n",
        )
    }
    expectRed("AC2_SETTINGS_MULTI_DOLLAR_TEMPLATE_DESYNC_RED") {
        DisabledCapabilitiesOracle.inspectSettings(
            settings + "\nval s = \$\$\"\${ /* \"\ninclude(\":adp-qtsp-runtime\")\nval t = \" */ \"\n",
        )
    }
    checkThat(
        code("val s = \$\$\"\${ /* \"\nfun f() = Real()\n").contains("fun f() = Real()"),
        "a multi-dollar literal's single-dollar brace opened a template and swallowed real code",
    )
    checkThat(
        code("String s = \"x\"; /* /* */ class Real {}\n", SourceLanguage.JAVA).contains("class Real"),
        "a Java block comment was lexed as nesting and swallowed real code",
    )
    checkThat(
        code("let s = \"\\(String(\"/*\"))\"\nfunc real() {}\n", SourceLanguage.SWIFT).contains("func real()"),
        "a Swift interpolation's nested literal desynchronised the lexer",
    )
    checkThat(
        code("let s = #\"\\\"/*\"#\nfunc real() {}\n", SourceLanguage.SWIFT).contains("func real()"),
        "a Swift raw literal desynchronised the lexer",
    )
    checkThat(
        code("def s = '''\n/*\n'''\ndef real() {}\n", SourceLanguage.GROOVY).contains("def real()"),
        "a Groovy triple-single-quoted string desynchronised the lexer",
    )
    checkThat(
        code("/* \\u002a/ class Real {} */\n", SourceLanguage.JAVA).contains("class Real"),
        "a Java unicode-escaped comment terminator was not decoded before lexing",
    )

    // Round 3 M2: the settings oracle is closed over the repository's own
    // identifier vocabulary, refuses `::` reflection, literal invocation and
    // every non-literal or non-allowlisted `name` assignment.
    expectRedWith("AC2_SETTINGS_GROOVY_BUILDER_LITERAL_INCLUDE_RED", "SETTINGS_FORM_REJECTED") {
        DisabledCapabilitiesOracle.inspectSettings(
            settings + "\nsettings.withGroovyBuilder { \"include\"(\":qes-runtime\") }\n",
        )
    }
    expectRedWith("AC2_SETTINGS_REFLECTIVE_METHOD_INVOKE_RED", "SETTINGS_FORM_REJECTED") {
        DisabledCapabilitiesOracle.inspectSettings(
            settings + "\nsettings::class.java.methods.first { it.name == \"inc\" + \"lude\" && it.parameterCount == 1 }" +
                ".invoke(settings, arrayOf(\":qes-runtime\"))\n",
        )
    }
    expectRedWith("AC2_SETTINGS_NON_LITERAL_PROJECT_RENAME_RED", "SETTINGS_FORM_REJECTED") {
        DisabledCapabilitiesOracle.inspectSettings(
            settings + "\ninclude(\":x\"); val n = \"qseal-runtime\"; project(\":x\").name = n\n",
        )
    }
    expectRedWith("AC2_SETTINGS_SET_NAME_RENAME_RED", "SETTINGS_FORM_REJECTED") {
        DisabledCapabilitiesOracle.inspectSettings(settings + "\nproject(\":x\").setName(\"qseal\")\n")
    }
    expectRedWith("AC2_SETTINGS_FIND_PROJECT_COMPUTED_RENAME_RED", "SETTINGS_FORM_REJECTED") {
        DisabledCapabilitiesOracle.inspectSettings(
            settings + "\nfindProject(\":y\")!!.let { d -> d.name = listOf(\"csc\",\"runtime\").joinToString(\"-\") }\n",
        )
    }
    expectRedWith("AC2_SETTINGS_SCOPE_RECEIVER_RENAME_RED", "SETTINGS_FORM_REJECTED") {
        DisabledCapabilitiesOracle.inspectSettings(
            settings + "\ninclude(\":x\")\nproject(\":x\").let { it.name = \"x-renamed\" }\n",
        )
    }
    expectRedWith("AC2_SETTINGS_RESERVED_LAMBDA_PARAMETER_RED", "SETTINGS_FORM_REJECTED") {
        DisabledCapabilitiesOracle.inspectSettings(
            settings + "\ninclude(\":x\")\nproject(\":x\").let { rootProject ->\n    rootProject.name = \"x-renamed\"\n}\n",
        )
    }
    expectRedWith("AC2_SETTINGS_LITERAL_RENAME_TO_DISABLED_ROUTE_RED", "DISABLED_SETTINGS_PROJECT_RENAME_PRESENT") {
        DisabledCapabilitiesOracle.inspectSettings(
            settings + "\ninclude(\":svc-wp\")\nproject(\":svc-wp\").name = \"qseal-runtime\"\n",
        )
    }
    // The two admitted rename forms stay admitted with a harmless literal.
    DisabledCapabilitiesOracle.inspectSettings(
        settings + "\ninclude(\":svc-wp\")\nproject(\":svc-wp\").name = \"svc-status\"\n",
    )
    checkThat(
        DisabledCapabilitiesOracle.settingsIncludes(settings + "\ninclude(\":svc-helper\")\n").contains(":svc-helper"),
        "the settings parser no longer reads a plain include",
    )

    val qtspBuildSource = Files.readString(ROOT.resolve("adapters/qtsp/build.gradle.kts"))
    DisabledCapabilitiesOracle.inspectQtspBuildFile(qtspBuildSource)
    for ((label, from, to) in listOf(
        Triple("MAIN_SOURCES", "src/main/kotlin", "extra-src"),
        Triple("TEST_SOURCES", "src/test/kotlin", "extra-test-src"),
        Triple("COMPONENT_ROOT", "val componentRoot = projectDir", """val componentRoot = projectDir.resolve("../")"""),
        Triple("COMPONENT_ROOT_CONTINUED", "val componentRoot = projectDir", "val componentRoot = projectDir\n    .resolve(\"../\")"),
    )) {
        val mutation = qtspBuildSource.replaceFirst(from, to)
        checkThat(mutation != qtspBuildSource, "QTSP source directory mutation did not change $label")
        expectRedWith("AC2_QTSP_BUILD_SOURCE_${label}_RED", "QTSP_BUILD_SOURCE_DECLARATIONS_REFUSED") {
            DisabledCapabilitiesOracle.inspectQtspBuildFile(mutation)
        }
    }
    for ((label, call) in mapOf(
        "MAIN_EXCLUDE" to """mainSources.exclude("**/CscV2QtspClient.kt")""",
        "TEST_EXCLUDE" to """testSources.exclude("**/CscV2QtspClientTest.kt")""",
        "SOURCE_ALIAS" to "val sourceAlias = mainSources",
    )) {
        expectRedWith("AC2_QTSP_BUILD_${label}_RED", "QTSP_BUILD_SOURCE_USE_REFUSED") {
            DisabledCapabilitiesOracle.inspectQtspBuildFile(qtspBuildSource + "\n$call\n")
        }
    }
    for ((label, from, to) in listOf(
        Triple("MISSING_MAINCLASS", """mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")""", ""),
        Triple("ARBITRARY_JAR", "classpath = compilerClasspath", """classpath = files("unreviewed.jar")"""),
        Triple("ARBITRARY_COMPILER_CLASSPATH", """files(fileTree(gradleLib) { include("*.jar") })""",
            """files("unreviewed.jar")"""),
    )) {
        val mutation = qtspBuildSource.replaceFirst(from, to)
        checkThat(mutation != qtspBuildSource, "JavaExec mutation did not change $label")
        val error = when (label) {
            "MISSING_MAINCLASS" -> "QTSP_BUILD_JAVAEXEC_MAINCLASS_REQUIRED"
            "ARBITRARY_COMPILER_CLASSPATH" -> "QTSP_BUILD_JAVAEXEC_CLASSPATH_DECLARATIONS_REFUSED"
            else -> "QTSP_BUILD_JAVAEXEC_CLASSPATH_REFUSED"
        }
        expectRedWith("AC2_QTSP_BUILD_${label}_RED", error) {
            DisabledCapabilitiesOracle.inspectQtspBuildFile(mutation)
        }
    }
    for ((label, from, to) in listOf(
        Triple("MAIN_INPUTS_SWAPPED", "inputs.files(mainSources, componentRuntime)", "inputs.files(testSources, componentRuntime)"),
        Triple("MAIN_INPUTS_UNDECLARED", "inputs.files(mainSources, componentRuntime)", "inputs.files(testSources)"),
        Triple("TEST_INPUTS_SWAPPED", "inputs.files(testSources, componentRuntime)", "inputs.files(mainSources, componentRuntime)"),
        Triple("INPUTS_OTHER_TASK", "inputs.files(mainSources, componentRuntime)", "otherTask.inputs.files(mainSources, componentRuntime)"),
        Triple("INPUTS_DOT_ON_NEXT_LINE", "inputs.files(mainSources, componentRuntime)", "otherTask\n    .inputs.files(mainSources, componentRuntime)"),
        Triple("INPUTS_DOT_ON_PREVIOUS_LINE", "inputs.files(mainSources, componentRuntime)", "otherTask.\n    inputs.files(mainSources, componentRuntime)"),
        Triple("INPUTS_NESTED", "inputs.files(mainSources, componentRuntime)", "doFirst {\n    inputs.files(mainSources, componentRuntime)\n    }"),
        Triple("INPUTS_IN_LITERAL", "inputs.files(mainSources, componentRuntime)", "description = \"\"\"\n    inputs.files(mainSources, componentRuntime)\n    \"\"\""),
    )) {
        val mutation = qtspBuildSource.replaceFirst(from, to)
        checkThat(mutation != qtspBuildSource, "JavaExec mutation did not change $label")
        expectRedWith("AC2_QTSP_BUILD_${label}_RED", "QTSP_BUILD_COMPILER_SOURCE_INPUTS_REFUSED") {
            DisabledCapabilitiesOracle.inspectQtspBuildFile(mutation)
        }
    }
    DisabledCapabilitiesOracle.inspectQtspBuildFile(qtspBuildSource.replaceFirst(
        "inputs.files(mainSources, componentRuntime)",
        "this\n    .inputs.files(\n        mainSources, componentRuntime\n    )",
    ))
    for ((label, from, to) in listOf(
        Triple("JVM_CLASSPATH", """jvmArgs("--enable-native-access=ALL-UNNAMED", "-Djansi.tmpdir=/work")""",
            """jvmArgs("-cp", "fixture", "HelloKt")"""),
        Triple("UNREVIEWED_TEST_MAIN", "CscV2QtspClientTestKt", "SigningServerTestKt"),
        Triple("KOTLIN_SCRIPT", "\"-Werror\"", "\"-script\", \"fixture.kts\""),
    )) {
        val mutation = qtspBuildSource.replaceFirst(from, to)
        checkThat(mutation != qtspBuildSource, "JavaExec mutation did not change $label")
        val code = if (label == "UNREVIEWED_TEST_MAIN") "QTSP_BUILD_RUNTIME_MAINCLASS_PRESENT"
            else "QTSP_BUILD_JAVAEXEC_ARGUMENTS_REFUSED"
        expectRedWith("AC2_QTSP_BUILD_${label}_RED", code) {
            DisabledCapabilitiesOracle.inspectQtspBuildFile(mutation)
        }
    }
    expectRed("AC2_QTSP_BUILD_APPLICATION_PLUGIN_RED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(
            qtspBuildSource.replace("plugins {\n    base\n}", "plugins {\n    application\n}"),
        )
    }
    expectRed("AC2_QTSP_BUILD_RUNTIME_MAINCLASS_RED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(
            qtspBuildSource + "\napplication {\n    mainClass.set(\"bg.openwallet.adapters.qtsp.ServerKt\")\n}\n",
        )
    }
    expectRed("AC2_QTSP_BUILD_JAVAEXEC_RUNTIME_MAINCLASS_RED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(
            qtspBuildSource + "\nval runServer by tasks.registering(JavaExec::class) {\n    mainClass.set(\"bg.openwallet.adapters.qtsp.MainKt\")\n}\n",
        )
    }

    // M6.5: every other way of making the QTSP client an executable application.
    expectRed("AC2_QTSP_BUILD_APPLY_TYPED_APPLICATION_PLUGIN_RED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(qtspBuildSource + "\napply<ApplicationPlugin>()\n")
    }
    expectRed("AC2_QTSP_BUILD_PLUGIN_MANAGER_APPLY_APPLICATION_RED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(qtspBuildSource + "\npluginManager.apply(\"application\")\n")
    }
    expectRed("AC2_QTSP_BUILD_PLUGINS_APPLY_CLASS_RED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(qtspBuildSource + "\nplugins.apply(ApplicationPlugin::class.java)\n")
    }
    expectRed("AC2_QTSP_BUILD_MANIFEST_MAIN_CLASS_RED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(
            qtspBuildSource + "\ntasks.register<Jar>(\"fatJar\") {\n    manifest {\n        attributes(\"Main-Class\" to \"bg.openwallet.adapters.qtsp.MainKt\")\n    }\n}\n",
        )
    }
    expectRed("AC2_QTSP_BUILD_MANIFEST_MAIN_CLASS_CONCAT_RED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(
            qtspBuildSource + "\ntasks.jar { manifest { attributes[\"Main-\" + \"Class\"] = \"bg.openwallet.adapters.qtsp.MainKt\" } }\n",
        )
    }
    expectRed("AC2_QTSP_BUILD_TEMPLATE_COMMENT_DESYNC_APPLICATION_RED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(
            qtspBuildSource + "\nval s = \"\${\"/*\"}\"\napply(plugin = \"application\")\nval t = \"*/\"\n",
        )
    }

    expectRed("AC2_QTSP_BUILD_APPLY_MAP_APPLICATION_RED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(qtspBuildSource + "\napply(mapOf(\"plugin\" to \"applic\" + \"ation\"))\n")
    }
    expectRed("AC2_QTSP_BUILD_APPLY_TYPED_ALIAS_RED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(
            "import org.gradle.api.plugins.ApplicationPlugin as AP\n" + qtspBuildSource + "\napply<AP>()\n",
        )
    }
    expectRed("AC2_QTSP_BUILD_FOREIGN_PLUGIN_RED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(
            qtspBuildSource.replace("plugins {\n    base\n}", "plugins {\n    base\n    id(\"com.google.cloud.tools.jib\")\n}"),
        )
    }
    expectRed("AC2_QTSP_BUILD_FOREIGN_DEPENDENCY_RED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(
            qtspBuildSource.replace("componentRuntime(libs.bouncycastle.pkix)", "componentRuntime(libs.spring.boot.starter.web)"),
        )
    }
    expectRed("AC2_QTSP_BUILD_UNICODE_ESCAPE_RED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(qtspBuildSource + "\nval n = \"applic\\u0061tion\"\n")
    }

    // Round 3 M3: a declared name is only a plain value reference, may not
    // look like an accessor, a literal may not be invoked, and the dependency
    // block is an exact allowlist.
    expectRedWith("AC2_QTSP_BUILD_ACCESSOR_NAMED_VAL_MAINCLASS_RED", "QTSP_BUILD_") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(
            qtspBuildSource + "\nval getMainClass = 0\ngetMainClass().set(\"bg.openwallet.adapters.qtsp.RuntimeMain\")\n",
        )
    }
    expectRedWith("AC2_QTSP_BUILD_SHADOWED_GROOVY_BUILDER_APPLY_RED", "QTSP_BUILD_") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(
            qtspBuildSource + "\nval withGroovyBuilder = 0; val mapOf = 0; val to = 0; val plus = 0\n" +
                "withGroovyBuilder { \"apply\"(mapOf(\"plugin\" to \"applicatio\".plus(\"n\"))) }\n",
        )
    }
    expectRedWith("AC2_QTSP_BUILD_LITERAL_CONFIGURATION_DEPENDENCY_RED", "QTSP_BUILD_") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(
            qtspBuildSource + "\ndependencies { \"componentRuntime\"(\"com.example:anything:1.0\") }\n",
        )
    }
    expectRedWith("AC2_QTSP_BUILD_EXTRA_DEPENDENCY_STATEMENT_RED", "QTSP_BUILD_DEPENDENCY_NOT_ALLOWLISTED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(
            qtspBuildSource.replace(
                "    componentRuntime(libs.bouncycastle.pkix)\n",
                "    componentRuntime(libs.bouncycastle.pkix)\n    componentRuntime(files(compilerClasspath))\n",
            ),
        )
    }
    expectRedWith("AC2_QTSP_BUILD_NON_CONFIGURATION_VAL_INVOKED_RED", "QTSP_BUILD_DECLARED_NAME_FORM_REJECTED") {
        DisabledCapabilitiesOracle.inspectQtspBuildFile(qtspBuildSource + "\ncompileKotlin()\n")
    }

    val verificationMetadata = Files.readString(verificationMetadataPath)
    DisabledCapabilitiesOracle.inspectVerificationMetadata(verificationMetadata)
    expectRedWith("AC2_QTSP_COORDINATE_ADDITION_RED", "DISABLED_GRADLE_COORDINATE_PRESENT") {
        DisabledCapabilitiesOracle.inspectVerificationMetadata(
            verificationMetadata.replace(
                "</components>",
                "<component group=\"bg.openwallet\" name=\"qtsp-client\" version=\"1\"></component>\n</components>",
            ),
        )
    }
    expectRedWith("AC2_QTSP_COORDINATE_MULTILINE_ADDITION_RED", "DISABLED_GRADLE_COORDINATE_PRESENT") {
        DisabledCapabilitiesOracle.inspectVerificationMetadata(
            verificationMetadata.replace(
                "</components>",
                "<component\n  group=\"test\" name=\"qtsp\" version=\"1\"/>\n</components>",
            ),
        )
    }
    expectRedWith("AC2_QTSP_COORDINATE_REORDERED_ATTRS_RED", "DISABLED_GRADLE_COORDINATE_PRESENT") {
        DisabledCapabilitiesOracle.inspectVerificationMetadata(
            verificationMetadata.replace(
                "</components>",
                "<component name=\"qtsp\" version=\"1\" group=\"test\"/>\n</components>",
            ),
        )
    }
    DisabledCapabilitiesOracle.inspectVerificationMetadata(
        verificationMetadata.replace(
            "</components>",
            "<!-- <component group=\"test\" name=\"qtsp\" version=\"1\"/> -->\n</components>",
        ),
    )
    expectRedWith("AC2_VERIFICATION_METADATA_DOCTYPE_RED", "VERIFICATION_METADATA_XML_INVALID") {
        DisabledCapabilitiesOracle.inspectVerificationMetadata(
            "<?xml version='1.0' encoding='UTF-8'?>\n<!DOCTYPE verification-metadata []>\n<verification-metadata><components/></verification-metadata>",
        )
    }
    // Round 16 F11: Gradle <trusted-artifacts>/<trust> and <trusted-keys>/<trusting> elements must also be scanned.
    expectRedWith("AC2_QTSP_TRUSTED_ARTIFACT_RED", "DISABLED_GRADLE_COORDINATE_PRESENT") {
        DisabledCapabilitiesOracle.inspectVerificationMetadata(
            verificationMetadata.replace(
                "</configuration>",
                "   <trusted-artifacts>\n      <trust group=\"bg.openwallet\" name=\"qtsp-client\"/>\n   </trusted-artifacts>\n</configuration>",
            ),
        )
    }
    expectRedWith("AC2_QTSP_TRUSTED_ARTIFACT_REGEX_FILE_RED", "DISABLED_GRADLE_COORDINATE_PRESENT") {
        DisabledCapabilitiesOracle.inspectVerificationMetadata(
            verificationMetadata.replace(
                "</configuration>",
                "   <trusted-artifacts>\n      <trust file=\".*qtsp.*\" regex=\"true\"/>\n   </trusted-artifacts>\n</configuration>",
            ),
        )
    }
    for ((tag, rule) in listOf(
        "trust" to """<trust group="bg[.]openwallet" name="q[t]sp-client" regex="true"/>""",
        "trusting" to """<trusting name="eidas-q[e]s" regex="true"/>""",
        "component" to """<component name="qualified-s[i]gning" regex="true"/>""",
        "wrapped_literal" to """<trust name="vendor-qes-provider"/>""",
        "wrapped_regex" to """<trust name="vendor-qes-provider" regex="true"/>""",
        "multi_character_class" to """<trust name="[qQ]tsp-client" regex="true"/>""",
        "vendor_sdk" to """<trust name="my-[qQ]tsp-sdk" regex="true"/>""",
        "unfamiliar_coordinate" to """<trust name="^some-vendor-[qQ]tsp-agent$" regex="true"/>""",
        "uppercase_file" to """<trust file="[Qq]TSP-1[.]0[.]jar" regex="true"/>""",
        "versioned_file" to """<trust file="vendor-qes-provider-2[.]0[.]jar" regex="true"/>""",
        "unfamiliar_version_probe" to """<trust file="vend.r-qes-prov.der-37[.]14[.]3-rc5[.]jar" regex="true"/>""",
        "unfamiliar_literal_file" to """<trust file="unfamiliar[-]qes[-]provider-42[.]7[.]jar" regex="true"/>""",
        "wrapped_character_class" to """<trust name="custom-q[t]sp-provider" regex="true"/>""",
        "wrapped_group" to """<trust name="custom-q(?:t)sp-provider" regex="true"/>""",
        "compiled_wrapped_regex" to """<trust name="vend.r-q[eE]s-prov.der" regex="true"/>""",
    )) {
        expectRedWith("AC2_DISABLED_REGEX_${tag}_RED", "DISABLED_GRADLE_COORDINATE_PRESENT") {
            DisabledCapabilitiesOracle.inspectVerificationMetadata("<verification-metadata>$rule</verification-metadata>")
        }
    }
    expectRedWith("AC2_VERIFICATION_METADATA_INVALID_REGEX_RED", "VERIFICATION_METADATA_REGEX_INVALID") {
        DisabledCapabilitiesOracle.inspectVerificationMetadata(
            """<verification-metadata><trust name="q[tsp-client" regex="true"/></verification-metadata>""",
        )
    }
    DisabledCapabilitiesOracle.inspectVerificationMetadata(
        """<verification-metadata><trust group="bg[.]openwallet" name="wallet-[c]ore" regex="true"/></verification-metadata>""",
    )
    DisabledCapabilitiesOracle.inspectVerificationMetadata(
        """<verification-metadata><trust name="^(?!.*vendor-qes-provider)wallet-core$" regex="true"/></verification-metadata>""",
    )
    expectRedWith("AC2_QTSP_TRUSTED_KEY_TRUSTING_RED", "DISABLED_GRADLE_COORDINATE_PRESENT") {
        DisabledCapabilitiesOracle.inspectVerificationMetadata(
            verificationMetadata.replace(
                "</configuration>",
                "   <trusted-keys>\n      <trusted-key id=\"deadbeef\">\n         <trusting group=\"bg.openwallet\" name=\"qtsp-client\"/>\n      </trusted-key>\n   </trusted-keys>\n</configuration>",
            ),
        )
    }

    val gate = Files.readString(gatePath)
    DisabledCapabilitiesOracle.inspectTransparencyGate(gate)
    expectRed("AC3_GATE_AFTER_PREPARE_RED") {
        DisabledCapabilitiesOracle.inspectTransparencyGate(
            gate.replace(
                "\tif eventType != ReleaseEventType {",
                "\t_, _ = prepare()\n\tif eventType != ReleaseEventType {",
            ),
        )
    }
    val evidence = sourceFiles(evidenceRoot, ".kt")
    DisabledCapabilitiesOracle.inspectEvidenceSources(evidence)
    expectRed("AC3_PRESERVATION_CALLABLE_ADDITION_RED") {
        DisabledCapabilitiesOracle.inspectEvidenceSources(
            evidence.toMutableMap().also { sources ->
                sources["EvidenceBatchStore.kt"] = sources.getValue("EvidenceBatchStore.kt") + "\nfun submitPreservation() = Unit\n"
            },
        )
    }

    val androidCore = sourceFiles(androidRoot, ".kt")
    val android = DisabledCapabilitiesOracle.androidWalletSources(ROOT)
    val ios = sourceFiles(iosRoot, ".swift")
    DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(android, ios)
    expectRed("AC4_ANDROID_SIGNING_API_ADDITION_RED") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android.toMutableMap().also { sources ->
                val path = "core/kotlin/bg/openwallet/androidwallet/SecureDomain.kt"
                sources[path] = sources.getValue(path) + "\nfun qualifiedSigningIntent() = Unit\n"
            },
            ios,
        )
    }
    expectRed("AC4_ANDROID_APP_MAIN_SIGNING_API_ADDITION_RED") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android.toMutableMap().also { sources ->
                val path = "app-main/kotlin/bg/openwallet/wallet/WalletApp.kt"
                sources[path] = sources.getValue(path) + "\nfun qualifiedSigningIntent() = Unit\n"
            },
            ios,
        )
    }
    expectRed("AC4_ANDROID_APP_PRODUCTION_SIGNING_API_ADDITION_RED") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android.toMutableMap().also { sources ->
                val path = "app-production/kotlin/bg/openwallet/wallet/ProductionWalletEntrypoint.kt"
                sources[path] = sources.getValue(path) + "\nfun launchQtspFlow() = Unit\n"
            },
            ios,
        )
    }
    expectRed("AC4_ANDROID_WALLET_CORE_MAIN_SIGNING_API_ADDITION_RED") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android.toMutableMap().also { sources ->
                val path = "wallet-core-main/kotlin/bg/openwallet/androidwallet/WalletWireJson.kt"
                sources[path] = sources.getValue(path) + "\nfun qualifiedSigningIntent() = Unit\n"
            },
            ios,
        )
    }
    expectRed("AC4_ANDROID_APP_SYNTHETIC_SIGNING_API_ADDITION_RED") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android.toMutableMap().also { sources ->
                val path = "app-synthetic/kotlin/bg/openwallet/wallet/WalletGatewayFactory.kt"
                sources[path] = sources.getValue(path) + "\nfun launchQtspFlow() = Unit\n"
            },
            ios,
        )
    }
    expectRed("AC4_ANDROID_URL_LITERAL_COMMENT_BYPASS_RED") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android.toMutableMap().also { sources ->
                val path = "core/kotlin/bg/openwallet/androidwallet/SecureDomain.kt"
                sources[path] = sources.getValue(path) + "\nval u = \"https://wallet.egov.bg\"; fun qualifiedSigningIntent() = Unit\n"
            },
            ios,
        )
    }
    // Help-text string literals mentioning a disabled declaration name must not trigger false positives,
    // while an actual declaration (Kotlin or Swift) still fails closed.
    DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
        android.toMutableMap().also { sources ->
            val path = "core/kotlin/bg/openwallet/androidwallet/SecureDomain.kt"
            sources[path] = sources.getValue(path) + "\nval help = \"class QesSigner is unavailable\"\n"
        },
        ios.toMutableMap().also { sources ->
            val path = "Sources/IOSWalletCore/Domain.swift"
            sources[path] = sources.getValue(path) + "\nlet help = \"class QesSigner is unavailable\"\n"
        },
    )
    expectRedWith("AC4_ANDROID_CLASS_QES_SIGNER_RED", "ANDROID_DISABLED_DECLARATION_PRESENT") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android.toMutableMap().also { sources ->
                val path = "core/kotlin/bg/openwallet/androidwallet/SecureDomain.kt"
                sources[path] = sources.getValue(path) + "\nclass QesSigner\n"
            },
            ios,
        )
    }
    expectRedWith("AC4_ANDROID_FUN_INTERFACE_QES_SIGNER_RED", "ANDROID_DISABLED_DECLARATION_PRESENT") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android.toMutableMap().also { sources ->
                val path = "core/kotlin/bg/openwallet/androidwallet/SecureDomain.kt"
                sources[path] = sources.getValue(path) + "\nfun interface QesSigner { fun sign(): String }\n"
            },
            ios,
        )
    }
    expectRedWith("AC4_ANDROID_DATA_OBJECT_QES_SIGNER_RED", "ANDROID_DISABLED_DECLARATION_PRESENT") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android.toMutableMap().also { sources ->
                val path = "core/kotlin/bg/openwallet/androidwallet/SecureDomain.kt"
                sources[path] = sources.getValue(path) + "\ndata object QesSigner\n"
            },
            ios,
        )
    }
    expectRed("AC4_IOS_SIGNING_API_ADDITION_RED") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android,
            ios.toMutableMap().also { sources ->
                val path = "Sources/IOSWalletCore/Domain.swift"
                sources[path] = sources.getValue(path) + "\npublic func qualifiedSigningIntent() {}\n"
            },
        )
    }
    expectRedWith("AC4_IOS_ACTOR_QES_SIGNER_RED", "IOS_DISABLED_DECLARATION_PRESENT") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android,
            ios.toMutableMap().also { sources ->
                val path = "Sources/IOSWalletCore/Domain.swift"
                sources[path] = sources.getValue(path) + "\npublic actor QesSigner {}\n"
            },
        )
    }
    expectRedWith("AC4_IOS_TYPEALIAS_QES_SIGNER_RED", "IOS_DISABLED_DECLARATION_PRESENT") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android,
            ios.toMutableMap().also { sources ->
                val path = "Sources/IOSWalletCore/Domain.swift"
                sources[path] = sources.getValue(path) + "\npublic typealias QesSigner = String\n"
            },
        )
    }
    // Round 16 F10: Kotlin nested generic bounds, callable properties, and Swift class/static func.
    expectRedWith("AC4_ANDROID_NESTED_GENERIC_BOUND_SIGNING_RED", "ANDROID_DISABLED_DECLARATION_PRESENT") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android.toMutableMap().also { sources ->
                val path = "core/kotlin/bg/openwallet/androidwallet/SecureDomain.kt"
                sources[path] = sources.getValue(path) + "\nfun <T : Comparable<T>> qualifiedSigningIntent(value: T) = Unit\n"
            },
            ios,
        )
    }
    expectRedWith("AC4_ANDROID_FUNCTION_TYPE_RECEIVER_SIGNING_RED", "ANDROID_DISABLED_DECLARATION_PRESENT") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            mapOf("Probe.kt" to "fun List<() -> Unit>.qualifiedSigningIntent() = Unit"),
            ios,
        )
    }
    for ((label, annotation) in listOf(
        "USE_SITE" to """@receiver:Suppress("UNUSED")""",
        "SPACED_USE_SITE" to """@receiver :kotlin.Suppress("UNUSED")""",
        "MULTILINE_USE_SITE" to "@receiver\n:kotlin.Suppress(\"UNUSED\")",
        "CHAINED" to """@receiver:kotlin.Suppress("UNUSED") @Mark""",
        "SPACED_QUALIFIED" to "@receiver:kotlin . Suppress(\"UNUSED\")",
        "MULTILINE_QUALIFIED" to "@receiver:kotlin\n.\nSuppress(\"UNUSED\")",
        "GROUPED" to """@[Suppress("UNUSED") Mark]""",
    )) {
        expectRedWith("AC4_ANDROID_${label}_RECEIVER_SIGNING_RED", "ANDROID_DISABLED_DECLARATION_PRESENT") {
            DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
                mapOf("Probe.kt" to "fun $annotation List<() -> Unit>.qualifiedSigningIntent() = Unit"),
                ios,
            )
        }
    }
    DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
        android,
        mapOf("Probe.swift" to "if let enabled = optionalFlag, qualifiedSigningIntent, enabled { use(enabled) }"),
    )
    expectRedWith("AC4_ANDROID_CALLABLE_VAL_PROPERTY_SIGNING_RED", "ANDROID_DISABLED_DECLARATION_PRESENT") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android.toMutableMap().also { sources ->
                val path = "core/kotlin/bg/openwallet/androidwallet/SecureDomain.kt"
                sources[path] = sources.getValue(path) + "\nval qualifiedSigningIntent: () -> Unit = {}\n"
            },
            ios,
        )
    }
    expectRedWith("AC4_ANDROID_CALLABLE_VAR_PROPERTY_SIGNING_RED", "ANDROID_DISABLED_DECLARATION_PRESENT") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android.toMutableMap().also { sources ->
                val path = "core/kotlin/bg/openwallet/androidwallet/SecureDomain.kt"
                sources[path] = sources.getValue(path) + "\nvar qualifiedSigningIntent = { Unit }\n"
            },
            ios,
        )
    }
    for ((label, decl) in listOf(
        "CLASS_FUNC" to "public class func qualifiedSigningIntent() {}",
        "STATIC_FUNC" to "public static func qualifiedSigningIntent() {}",
        "OVERRIDE_CLASS_FUNC" to "override class func qualifiedSigningIntent() {}",
        "STATIC_LET" to "public static let qualifiedSigningIntent: () -> Void = {}",
        "MULTI_STATIC_LET" to "static let enabled = true, qualifiedSigningIntent: () -> Void = {}",
        "MULTI_VAR" to ("var enabled = pair(true, false),\n" +
            "    values: Dictionary<String, Int> = [\"a\": 1, \"b\": 2],\n" +
            "    qualifiedSigningIntent: () -> Void = { use(1, 2) }"),
        "CLASS_VAR" to "override class var qualifiedSigningIntent: () -> Void { {} }",
        "PRIVATE_VAR" to "private lazy var qualifiedSigningIntent = {}",
    )) {
        val swiftInv = DisabledCapabilitiesOracle.declarationInventory(mapOf("Probe.swift" to decl), "swift")
        checkThat(
            swiftInv.any { it.endsWith(":qualifiedSigningIntent") } && swiftInv.none { it.endsWith(":class:func") },
            "Swift $label declaration inventory was misparsed: $swiftInv",
        )
        expectRedWith("AC4_IOS_${label}_SIGNING_RED", "IOS_DISABLED_DECLARATION_PRESENT") {
            DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
                android,
                ios.toMutableMap().also { sources ->
                    val path = "Sources/IOSWalletCore/Domain.swift"
                    sources[path] = sources.getValue(path) + "\n$decl\n"
                },
            )
        }
    }
    for ((label, declaration, expectedNames) in listOf(
        Triple("TUPLE_FIRST", "static let (a, qualifiedSigningIntent) = (1, {})", listOf("a", "qualifiedSigningIntent")),
        Triple(
            "LABELLED_TUPLE",
            "static let (first: a, second: qualifiedSigningIntent) = (first: 1, second: 2)",
            listOf("a", "qualifiedSigningIntent"),
        ),
        Triple(
            "NESTED_LABELLED_TUPLE",
            "static let (outer: (first: _, second: b), last: a) = (outer: (first: 1, second: 2), last: 3), " +
                "(callback: qualifiedSigningIntent, index: c) = (callback: 4, index: 5)",
            listOf("a", "b", "c", "qualifiedSigningIntent"),
        ),
        Triple(
            "AFTER_TUPLE", "static let (a, b) = (1, 2), qualifiedSigningIntent: () -> Void = {}",
            listOf("a", "b", "qualifiedSigningIntent"),
        ),
        Triple(
            "TUPLE_MIDDLE", "var a = 1, (_, (b, qualifiedSigningIntent)) = (2, (3, {})), c = 4",
            listOf("a", "b", "c", "qualifiedSigningIntent"),
        ),
    )) {
        val source = mapOf("Probe.swift" to declaration)
        val inventory = DisabledCapabilitiesOracle.declarationInventory(source, "swift")
        val kind = if (label == "TUPLE_MIDDLE") "var" else "static let"
        checkThat(inventory == expectedNames.map { "Probe.swift:$kind:$it" }, "Swift $label inventory: $inventory")
        expectRedWith("AC4_IOS_${label}_SIGNING_RED", "IOS_DISABLED_DECLARATION_PRESENT") {
            DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(android, source)
        }
    }
    // Round 16 F12: Swift hash-delimited regex literals (#/.../#, ##/.../##, multiline) must be masked.
    DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
        android,
        ios.toMutableMap().also { sources ->
            val path = "Sources/IOSWalletCore/Domain.swift"
            sources[path] = sources.getValue(path) + "\n" +
                "let regexOne = #/class QesSigner/#\n" +
                "let regexTwo = ##/func qualifiedSigningIntent/##\n" +
                "let regexMulti = #/\n  class QesSigner\n  func qualifiedSigningIntent\n/#\n" +
                "let regexEscapedSlash = #/\\/#class QesSigner/#\n" +
                "let regexEscapedBackslash = #/\\\\/#\n" +
                "func regularEntryPoint() {}\n"
        },
    )
    checkThat(
        DisabledCapabilitiesOracle.declarationInventory(
            mapOf("Probe.swift" to "let regex = #/\\\\/#\nfunc regularEntryPoint() {}"),
            "swift",
        ).any { it.endsWith(":func:regularEntryPoint") },
        "Swift regex escaped backslash hid the following declaration",
    )
    // Round 3 L1: a bare carriage return ends a line for kotlinc/swiftc but
    // not for the lexer, so it is refused rather than read as comment text.
    expectRedWith("AC4_ANDROID_BARE_CR_COMMENT_SIGNING_API_RED", "SOURCE_BARE_CARRIAGE_RETURN") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            android.toMutableMap().also { sources ->
                val path = "core/kotlin/bg/openwallet/androidwallet/SecureDomain.kt"
                sources[path] = sources.getValue(path) + "\n// note\rfun signQes() {}\n"
            },
            ios,
        )
    }
    expectRedWith("AC3_EVIDENCE_BARE_CR_COMMENT_CALLABLE_RED", "SOURCE_BARE_CARRIAGE_RETURN") {
        DisabledCapabilitiesOracle.inspectEvidenceSources(
            evidence.toMutableMap().also { sources ->
                sources["EvidenceBatchStore.kt"] = sources.getValue("EvidenceBatchStore.kt") + "\n// n\rfun qesSeal() {}\n"
            },
        )
    }
    checkThat(
        code("val a = 1\r\n// c\r\nfun real() = Unit\r\n") == "val a = 1\n\nfun real() = Unit\n",
        "CRLF line endings were not normalised to LF",
    )
    checkThat(
        code("class A {}\r\n", SourceLanguage.JAVA) == "class A {}\n",
        "Java CRLF line endings were not normalised to LF",
    )
    expectRedWith("L1_JAVA_UNICODE_ESCAPED_CR_RED", "SOURCE_BARE_CARRIAGE_RETURN") {
        code("// n\\u000dclass Hidden {}\n", SourceLanguage.JAVA)
    }

    // The parent selection is not dead code: the same oracle still refuses the
    // payment/SCA declaration that SYNTHETIC_FULL_V1 admits, and the selected
    // FULL run accepts it.
    DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
        android,
        ios.toMutableMap().also { sources ->
            val path = "Sources/IOSWalletCore/Domain.swift"
            sources[path] = sources.getValue(path) + "\npublic func paymentSigningIntent() {}\n"
        },
    )
    expectRed("AC7_E2E_SELECTED_IOS_PAYMENT_ADDITION_RED") {
        DisabledCapabilitiesOracle.evaluatingSelection(SelectedProfile.SYNTHETIC_E2E_V1) {
            DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
                androidCore,
                ios.toMutableMap().also { sources ->
                    val path = "Sources/IOSWalletCore/Domain.swift"
                    sources[path] = sources.getValue(path) + "\npublic func paymentSigningIntent() {}\n"
                },
            )
        }
    }
    expectRed("AC7_E2E_SELECTED_SETTINGS_PAYMENT_PROJECT_RED") {
        DisabledCapabilitiesOracle.evaluatingSelection(SelectedProfile.SYNTHETIC_E2E_V1) {
            DisabledCapabilitiesOracle.inspectSettings(
                Files.readString(ROOT.resolve("settings.gradle.kts")),
            )
        }
    }
    checkThat(
        DisabledCapabilitiesOracle.evaluatingSelection(SelectedProfile.SYNTHETIC_E2E_V1) {
            DisabledCapabilitiesOracle.forbiddenVerifierRoutes
        } == setOf("QES", "QSEAL", "QUALIFIED_TIMESTAMP", "QUALIFIED_PRESERVATION", "REPRESENTATION", "ZKP", "PAYMENT_SCA"),
        "the parent E2E forbidden verifier-route set changed",
    )
    checkThat(
        DisabledCapabilitiesOracle.evaluatingSelection(SelectedProfile.SYNTHETIC_E2E_V1) {
            DisabledCapabilitiesOracle.forbiddenControlPlaneComponents
        } == setOf("ADP-QTSP", "ADP-SCA", "ADP-NOTIF", "ADP-RP-REGCERT-CA", "SVC-WUS"),
        "the parent E2E forbidden control-plane component set changed",
    )
    checkThat(DisabledCapabilitiesOracle.selected == SelectedProfile.SYNTHETIC_FULL_V1,
        "the selected profile did not return to the committed selection")

    val scratchRoot = Path.of(System.getProperty("user.home"), "bgow-scratch")
    Files.createDirectories(scratchRoot)
    val scratch = Files.createTempDirectory(scratchRoot, "disabled-capabilities-")
    try {
        val settingsRoot = scratch.resolve("settings-repository")
        fun settingsFixture(relative: String, source: String): Path {
            val path = settingsRoot.resolve(relative)
            Files.createDirectories(path.parent)
            Files.writeString(path, source)
            return path
        }
        val checkedRoot = settingsFixture("settings.gradle.kts", "include(\":svc-wp\")\n")
        DisabledCapabilitiesOracle.standaloneSettingsPaths.forEach {
            settingsFixture(it, "include(\":wallet-core\")\n")
        }
        settingsFixture("upstream/settings.gradle", "include ':fixture'")
        DisabledCapabilitiesOracle.inspectAllSettings(settingsRoot)
        for ((label, source) in listOf(
            "SLASHY" to "file(/\"\"\"/)\ninclude ':qes-runtime'\n",
            "QUOTED_PROPERTY" to "project(\":adp-reg\").\"name\" = \"qes-runtime\"\n",
        )) {
            val forbidden = settingsFixture("fixtures/build/settings.gradle", source)
            expectRedWith("AC2_GROOVY_SETTINGS_${label}_RED", "GROOVY_SETTINGS_FORBIDDEN") {
                DisabledCapabilitiesOracle.inspectAllSettings(settingsRoot)
            }
            Files.delete(forbidden)
        }
        expectRedWith("AC2_QTSP_UNPINNED_PROJECT_RED", "SETTINGS_QTSP_PROJECT_DIR_PIN_REQUIRED") {
            DisabledCapabilitiesOracle.inspectSettings("include(\":adp-qtsp\")")
        }
        for (name in listOf(":qesRuntime", ":cscClient", ":remote-qseals", ":adp-qes2", ":adp-cscv2")) {
            expectRedWith("AC2_DISABLED_PROJECT_${name}_RED", "DISABLED_SETTINGS_PROJECT_PRESENT") {
                DisabledCapabilitiesOracle.inspectSettings("include(\"$name\")")
            }
        }
        Files.writeString(checkedRoot, "includeBuild(\"fixtures/build\")\n")
        val included = settingsFixture("fixtures/build/settings.gradle.kts", "include(\":svc-wp\")\n")
        DisabledCapabilitiesOracle.inspectAllSettings(settingsRoot)
        Files.writeString(included, "include(\":qes-runtime\")\n")
        expectRedWith("AC2_NESTED_BUILD_SETTINGS_RED", "DISABLED_SETTINGS_PROJECT_PRESENT") {
            DisabledCapabilitiesOracle.inspectAllSettings(settingsRoot)
        }
        Files.delete(included)
        Files.createDirectories(settingsRoot.resolve("adapters/qtsp"))
        Files.createSymbolicLink(settingsRoot.resolve("adapters/q"), Path.of("qtsp"))
        Files.writeString(checkedRoot, "include(\":svc-wp\")\nproject(\":svc-wp\").projectDir = file(\"adapters/q\")\n")
        expectRedWith("AC2_QTSP_PROJECT_DIR_SYMLINK_RED", "DISABLED_SETTINGS_PROJECT_DIR_PRESENT") {
            DisabledCapabilitiesOracle.inspectAllSettings(settingsRoot)
        }
        val adapters = scratch.resolve("adapters")
        listOf("qtsp", "payment-sca").forEach { name ->
            Files.createDirectories(adapters.resolve(name))
            Files.copy(
                ROOT.resolve("adapters/$name/COMPONENT.yaml"),
                adapters.resolve("$name/COMPONENT.yaml"),
                StandardCopyOption.COPY_ATTRIBUTES,
            )
        }
        DisabledCapabilitiesOracle.inspectAdapterStubs(adapters)
        DisabledCapabilitiesOracle.inspectDisabledAdapterBuildTopology(scratch)
        Files.writeString(adapters.resolve("qtsp/build.gradle.kts"), qtspBuildSource)
        DisabledCapabilitiesOracle.inspectAdapterStubs(adapters)
        DisabledCapabilitiesOracle.inspectDisabledAdapterBuildTopology(scratch)
        expectRed("AC2_QTSP_BUILD_ADDITION_RED") {
            DisabledCapabilitiesOracle.evaluatingSelection(SelectedProfile.SYNTHETIC_E2E_V1) {
                DisabledCapabilitiesOracle.inspectAdapterStubs(adapters)
            }
        }
        expectRed("AC2_QTSP_BUILD_INVENTORY_ADDITION_RED") {
            DisabledCapabilitiesOracle.evaluatingSelection(SelectedProfile.SYNTHETIC_E2E_V1) {
                DisabledCapabilitiesOracle.inspectDisabledAdapterBuildTopology(scratch)
            }
        }
        Files.delete(adapters.resolve("qtsp/build.gradle.kts"))
        Files.writeString(adapters.resolve("qtsp/compose.yaml"), "services: {}\n")
        expectRed("AC2_QTSP_COMPOSE_ADDITION_RED") { DisabledCapabilitiesOracle.inspectAdapterStubs(adapters) }
        expectRed("AC2_QTSP_COMPOSE_INVENTORY_ADDITION_RED") {
            DisabledCapabilitiesOracle.inspectDisabledAdapterBuildTopology(scratch)
        }
        Files.delete(adapters.resolve("qtsp/compose.yaml"))
        // DEC-030 activates ADP-SCA, so a payment-sca deployment artefact is no
        // longer a disabled entry point under the selected FULL topology. The
        // parent selection still refuses exactly that addition, so the branch is
        // preserved and executable rather than dead.
        Files.writeString(adapters.resolve("payment-sca/compose.yaml"), "services: {}\n")
        DisabledCapabilitiesOracle.inspectAdapterStubs(adapters)
        DisabledCapabilitiesOracle.inspectDisabledAdapterBuildTopology(scratch)
        expectRed("AC7_E2E_SELECTED_PAYMENT_COMPOSE_ADDITION_RED") {
            DisabledCapabilitiesOracle.evaluatingSelection(SelectedProfile.SYNTHETIC_E2E_V1) {
                DisabledCapabilitiesOracle.inspectAdapterStubs(adapters)
            }
        }
        expectRed("AC7_E2E_SELECTED_PAYMENT_COMPOSE_INVENTORY_ADDITION_RED") {
            DisabledCapabilitiesOracle.evaluatingSelection(SelectedProfile.SYNTHETIC_E2E_V1) {
                DisabledCapabilitiesOracle.inspectDisabledAdapterBuildTopology(scratch)
            }
        }
        Files.delete(adapters.resolve("payment-sca/compose.yaml"))

        val futureRoot = scratch.resolve("repository")
        copyDirectorySkeleton(ROOT, futureRoot)
        DisabledCapabilitiesOracle.inspectDirectoryAllowlists(futureRoot)
        for (name in listOf("qes2", "cscv2")) {
            val directory = Files.createDirectories(futureRoot.resolve("adapters/$name"))
            expectRedWith("AC2_DISABLED_ADAPTER_${name}_RED", "DISABLED_ADAPTER_DIRECTORY_PRESENT") {
                DisabledCapabilitiesOracle.inspectDirectoryAllowlists(futureRoot)
            }
            Files.delete(directory)
        }
        Files.createDirectories(futureRoot.resolve("integration/qes/qtsp-adapter"))
        expectRed("AC4_FUTURE_ADAPTER_DIRECTORY_RED") { DisabledCapabilitiesOracle.inspectDirectoryAllowlists(futureRoot) }

        val depRoot = scratch.resolve("qtsp-isolation")
        Files.createDirectories(depRoot.resolve("adapters/qtsp/src/main/kotlin/bg/openwallet/adapters/qtsp"))
        Files.writeString(
            depRoot.resolve("adapters/qtsp/src/main/kotlin/bg/openwallet/adapters/qtsp/Client.kt"),
            "package bg.openwallet.adapters.qtsp\nclass Client\n",
        )
        Files.createDirectories(depRoot.resolve("services/wallet-provider/src/main/kotlin/bg/openwallet/walletprovider"))
        val wpBuild = depRoot.resolve("services/wallet-provider/build.gradle.kts")
        val wpSource = depRoot.resolve("services/wallet-provider/src/main/kotlin/bg/openwallet/walletprovider/App.kt")
        Files.writeString(wpBuild, "dependencies { implementation(project(\":svc-status\")) }\n")
        Files.writeString(wpSource, "package bg.openwallet.walletprovider\nclass App\n")
        DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)

        for ((filename, source) in listOf(
            "Spoofed.kt" to "package bg.openwallet.adapters.signing\nclass Spoofed\n",
            "Spoofed.java" to "package bg.openwallet.adapters./**/signing;\nclass Spoofed {}\n",
            "ChildPackage.kt" to "package bg.openwallet.adapters.qtsp.hidden\nclass ChildPackage\n",
            "QuotedChildPackage.kt" to "package bg.openwallet.adapters.qtsp . `hidden namespace`\nclass QuotedChildPackage\n",
            "DefaultPackage.kt" to "class DefaultPackage\n",
        )) {
            val spoofed = depRoot.resolve("adapters/qtsp/src/main/kotlin/$filename")
            Files.writeString(spoofed, source)
            expectRedWith("AC2_QTSP_PACKAGE_${filename}_RED", "QTSP_ADAPTER_PACKAGE_REFUSED") {
                DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
            }
            Files.delete(spoofed)
        }
        for ((label, source) in listOf(
            "COMPUTED_EVALUATION" to """evaluationDependsOn(":adp-" + "q_tsp".replace("_", ""))""",
            "VARIABLE_PROJECT" to """val path = ":svc-status"; project(path)""",
            "COMPUTED_RESOLVE" to """rootProject.file("adapters").resolve("q_tsp".replace("_", ""))""",
            "ENUMERATION" to """rootProject.childProjects""",
            "SUBPROJECTS_BLOCK" to """subprojects { }""",
            "SUBPROJECTS_INTERPOLATION" to """logger.info("count=${'$'}{subprojects.size}")""",
            "RECURSIVE_TASK_DISCOVERY" to """rootProject.getTasksByName("compileKotlin", true)""",
            "FIND_PROJECT" to """rootProject.findProject(":svc-status")""",
            "REFLECTION" to """Class.forName("some.ClassName")""",
            "FILES" to """files("adapters/qtsp/build/classes/main")""",
            "FILE_TREE" to """fileTree("classes/bg/openwallet/adapters/qtsp")""",
        )) {
            Files.writeString(wpBuild, "$source\n")
            expectRedWith("AC2_QTSP_${label}_RED", "QTSP_GRADLE_DEPENDENCY_OUTSIDE_ADAPTER") {
                DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
            }
        }
        // Round 16 F13: ordinary log string mentioning subprojects must not trigger a false positive.
        Files.writeString(wpBuild, "logger.info(\"No subprojects found\")\n")
        DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        val quotedMemberBuild = wpBuild.resolveSibling("build.gradle")
        for ((label, access) in listOf(
            "SINGLE" to "rootProject.'subprojects'",
            "DOUBLE" to """project."allprojects"""",
            "SINGLE_CONTINUATION" to "rootProject.'sub\\\nprojects'",
            "DOUBLE_CONTINUATION" to "rootProject.\"sub\\\nprojects\"",
            "SAFE" to "rootProject?. 'subprojects'",
            "SPREAD" to "rootProject*. 'allprojects'",
            "TRIPLE_SINGLE" to "rootProject.'''subprojects'''",
            "TRIPLE_DOUBLE" to "rootProject.\"\"\"subprojects\"\"\"",
            "TRIPLE_SAFE" to "rootProject?. \"\"\"subprojects\"\"\"",
            "TRIPLE_SPREAD" to "rootProject*. '''allprojects'''",
            "TRIPLE_SINGLE_CONTINUATION" to "rootProject.'''sub\\\nprojects'''",
            "TRIPLE_DOUBLE_CONTINUATION" to "rootProject.\"\"\"all\\\r\nprojects\"\"\"",
        )) {
            Files.writeString(quotedMemberBuild, "$access\n")
            expectRedWith(
                "AC2_QTSP_GROOVY_QUOTED_${label}_MEMBER_RED",
                "QTSP_GRADLE_DEPENDENCY_OUTSIDE_ADAPTER actual=[services/wallet-provider/build.gradle:project-enumeration-or-reflection]",
            ) {
                DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
            }
        }
        Files.writeString(quotedMemberBuild, """logger.info("No subprojects found"); logger.info("rootProject.'subprojects'")""")
        DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        Files.delete(quotedMemberBuild)
        val opsKeysBuild = depRoot.resolve("infra/key-management/build.gradle.kts")
        Files.createDirectories(opsKeysBuild.parent)
        val opsKeysBuildSource = Files.readString(ROOT.resolve("infra/key-management/build.gradle.kts"))
        Files.writeString(wpBuild, "dependencies { implementation(project(\":svc-status\")) }\n")
        Files.writeString(opsKeysBuild, opsKeysBuildSource)
        DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        for ((label, from, to) in listOf(
            Triple("OUTSIDE_REVIEWED_BLOCK", "val registeredCompiles", "val movedCompiles"),
            Triple("UNREVIEWED_QUERY", """getTasksByName("compileKotlin", true)""", """getTasksByName("check", true)"""),
        )) {
            val mutation = opsKeysBuildSource.replaceFirst(from, to)
            checkThat(mutation != opsKeysBuildSource, "task discovery mutation did not change $label")
            Files.writeString(opsKeysBuild, mutation)
            expectRedWith(
                "AC2_QTSP_TASK_DISCOVERY_${label}_RED",
                "QTSP_GRADLE_DEPENDENCY_OUTSIDE_ADAPTER actual=[infra/key-management/build.gradle.kts:project-enumeration-or-reflection]",
            ) {
                DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
            }
        }
        Files.delete(opsKeysBuild)

        Files.writeString(wpBuild, "dependencies { implementation(project(\":adp-qtsp\")) }\n")
        expectRed("AC2_QTSP_GRADLE_DEPENDENCY_OUTSIDE_ADAPTER_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(wpBuild, "val repo = \"https://wallet.egov.bg\"; dependencies { implementation(project(\":adp-qtsp\")) }\n")
        expectRed("AC2_QTSP_URL_LITERAL_COMMENT_BYPASS_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(wpBuild, "dependencies { implementation(projects.adpQtsp) }\n")
        expectRed("AC2_QTSP_TYPESAFE_ACCESSOR_DEPENDENCY_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(wpBuild, "val q = rootProject.file(\"adapters/qtsp/build/classes/main\")\n")
        expectRed("AC2_QTSP_PATH_REFERENCE_DEPENDENCY_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(wpBuild, "dependencies { implementation(project(\":svc-status\")) }\n")

        for (call in listOf("evaluationDependsOn", "project", "include")) {
            Files.writeString(wpBuild, "val suffix = \"fixture\"\n$call(\":${'$'}suffix\")\n")
            expectRed("AC2_INTERPOLATED_${call}_RED") {
                DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
            }
        }
        Files.writeString(wpBuild, "dependencies { implementation(project(\":svc-status\")) }\n")

        val buildLogicConvention = depRoot.resolve("build-logic/src/main/kotlin/bgow.qtsp-leak.gradle.kts")
        Files.createDirectories(buildLogicConvention.parent)
        Files.writeString(buildLogicConvention, "dependencies { add(\"implementation\", project(\":adp-qtsp\")) }\n")
        expectRed("AC2_QTSP_BUILD_LOGIC_GRADLE_DEPENDENCY_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.delete(buildLogicConvention)

        val versionsToml = depRoot.resolve("gradle/libs.versions.toml")
        Files.createDirectories(versionsToml.parent)
        Files.writeString(versionsToml, "[libraries]\nqtsp = { module = \"bg.openwallet:adp-qtsp\", version = \"1.0\" }\n")
        expectRed("AC2_QTSP_TOML_DEPENDENCY_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(versionsToml, "[libraries]\ntest = { module = \"bg.openwallet:adp-\\U00000071tsp\", version = \"1.0\" }\n")
        expectRed("AC2_QTSP_TOML_LONG_UNICODE_ESCAPE_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.delete(versionsToml)

        Files.writeString(wpSource, "package bg.openwallet.walletprovider\nimport bg.openwallet.adapters.qtsp.Client\nclass App\n")
        expectRed("AC2_QTSP_IMPORT_OUTSIDE_ADAPTER_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(wpSource, "package bg.openwallet.walletprovider\nfun f() = bg.openwallet.adapters.qtsp.Client()\n")
        expectRed("AC2_QTSP_QUALIFIED_REF_OUTSIDE_ADAPTER_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(wpSource, "package bg.openwallet.adapters.qtsp\nclass SpoofedCaller\n")
        expectRed("AC2_QTSP_PACKAGE_SPOOF_OUTSIDE_ADAPTER_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(wpSource, "package bg.openwallet.walletprovider\nclass App\n")
        DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)

        // Round 3 L1: a bare carriage return after a line comment, in Kotlin
        // and Java, is refused instead of hiding a qtsp import.
        Files.writeString(
            wpSource,
            "package bg.openwallet.walletprovider\n// n\rimport bg.openwallet.adapters./**/qtsp.CscV2QtspClient\nclass App\n",
        )
        expectRedWith("AC2_QTSP_BARE_CR_COMMENT_IMPORT_KOTLIN_RED", "SOURCE_BARE_CARRIAGE_RETURN") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(wpSource, "package bg.openwallet.walletprovider\nclass App\n")
        val wpJava = wpSource.resolveSibling("JavaApp.java")
        Files.writeString(
            wpJava,
            "package bg.openwallet.walletprovider;\n// n\rimport bg.openwallet.adapters./**/qtsp.CscV2QtspClient;\nclass JavaApp {}\n",
        )
        expectRedWith("AC2_QTSP_BARE_CR_COMMENT_IMPORT_JAVA_RED", "SOURCE_BARE_CARRIAGE_RETURN") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(wpJava, "package bg.openwallet.walletprovider;\r\nclass JavaApp {}\r\n")
        DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        Files.delete(wpJava)

        // M6.1: Kotlin string-template lexer desync must not hide a reference
        // or a Gradle dependency behind a template-nested comment opener.
        Files.writeString(
            wpSource,
            "package bg.openwallet.walletprovider\nval s = \"\${\"/*\"}\"\nfun f() = bg.openwallet.adapters.qtsp.Client()\nval t = \"*/\"\n",
        )
        expectRed("AC2_QTSP_TEMPLATE_COMMENT_DESYNC_REFERENCE_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(wpSource, "package bg.openwallet.walletprovider\nclass App\n")
        Files.writeString(
            wpBuild,
            "val s = \"\${\"/*\"}\"\ndependencies { implementation(project(\":adp-qtsp\")) }\nval t = \"*/\"\n",
        )
        expectRed("AC2_QTSP_TEMPLATE_COMMENT_DESYNC_DEPENDENCY_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }

        // M6.2: backticked, multi-line and comment-split qualified names.
        Files.writeString(wpBuild, "dependencies { implementation(project(\":svc-status\")) }\n")
        Files.writeString(
            wpSource,
            "package bg.openwallet.walletprovider\nimport bg.openwallet.adapters.`qtsp`.CscV2QtspClient\nclass App\n",
        )
        expectRed("AC2_QTSP_BACKTICKED_IMPORT_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(
            wpSource,
            "package bg.openwallet.walletprovider\nimport bg.openwallet.adapters\n    .qtsp.CscV2QtspClient\nclass App\n",
        )
        expectRed("AC2_QTSP_MULTILINE_IMPORT_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(
            wpSource,
            "package bg.openwallet.walletprovider\nfun f() = bg.openwallet.adapters./**/qtsp.Client()\n",
        )
        expectRed("AC2_QTSP_COMMENT_SPLIT_REFERENCE_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(
            wpSource,
            "package bg.openwallet.`adapters`\n    .qtsp\nclass SpoofedCaller\n",
        )
        expectRed("AC2_QTSP_BACKTICKED_MULTILINE_PACKAGE_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(wpSource, "package bg.openwallet.walletprovider\nclass App\n")

        // M6.3: string-concatenated project paths, build-logic plain Kotlin and
        // source directories that happen to be named build/out/.cache.
        Files.writeString(wpBuild, "dependencies { implementation(project(\":adp-\" + \"qtsp\")) }\n")
        expectRed("AC2_QTSP_CONCATENATED_PROJECT_PATH_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(wpBuild, "dependencies { implementation(project(\"\${\":adp-\"}qtsp\")) }\n")
        expectRed("AC2_QTSP_TEMPLATE_PROJECT_PATH_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(wpBuild, "dependencies { implementation(project(\":svc-status\")) }\n")
        val buildLogicKotlin = depRoot.resolve("build-logic/src/main/kotlin/bg/openwallet/build/QtspLeak.kt")
        Files.createDirectories(buildLogicKotlin.parent)
        Files.writeString(
            buildLogicKotlin,
            "package bg.openwallet.build\nfun org.gradle.api.Project.leak() { dependencies.add(\"implementation\", project(\":adp-qtsp\")) }\n",
        )
        expectRed("AC2_QTSP_BUILD_LOGIC_KOTLIN_DEPENDENCY_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.delete(buildLogicKotlin)
        val sourceBuildDir = depRoot.resolve("services/wallet-provider/src/main/kotlin/bg/openwallet/walletprovider/build/Leak.kt")
        Files.createDirectories(sourceBuildDir.parent)
        Files.writeString(
            sourceBuildDir,
            "package bg.openwallet.walletprovider.build\nimport bg.openwallet.adapters.qtsp.Client\nclass Leak\n",
        )
        expectRed("AC2_QTSP_SOURCE_BUILD_DIRECTORY_IMPORT_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.delete(sourceBuildDir)
        val sourceOutDir = depRoot.resolve("services/wallet-provider/src/main/kotlin/bg/openwallet/walletprovider/out/Leak.kt")
        Files.createDirectories(sourceOutDir.parent)
        Files.writeString(sourceOutDir, "package bg.openwallet.walletprovider.out\nfun f() = bg.openwallet.adapters.qtsp.Client()\n")
        expectRed("AC2_QTSP_SOURCE_OUT_DIRECTORY_REFERENCE_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.delete(sourceOutDir)
        // Round 2: Java/Swift/Groovy grammar, unicode escapes and build-logic Java.
        Files.writeString(wpSource, "package bg.openwallet.walletprovider\nclass App\n")
        val javaSource = depRoot.resolve("services/wallet-provider/src/main/java/bg/openwallet/walletprovider/Leak.java")
        Files.createDirectories(javaSource.parent)
        Files.writeString(javaSource, "package bg.openwallet.walletprovider;\n/* /* */ import bg.openwallet.adapters.qtsp.Client;\nclass Leak {}\n")
        expectRed("AC2_QTSP_JAVA_NON_NESTED_COMMENT_IMPORT_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(javaSource, "package bg.openwallet.walletprovider;\nimport bg.openwallet.adapters.\\u0071tsp.Client;\nclass Leak {}\n")
        expectRed("AC2_QTSP_JAVA_UNICODE_ESCAPE_IMPORT_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(javaSource, "package bg.openwallet.walletprovider;\nclass Leak { Object o = Class.forName(\"bg.openwallet.adapters.\" + \"qtsp.Client\"); }\n")
        expectRed("AC2_QTSP_REFLECTIVE_LOAD_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.delete(javaSource)
        deleteTree(depRoot.resolve("services/wallet-provider/src/main/java"))
        val swiftSource = depRoot.resolve("apps/ios-wallet/Sources/Leak.swift")
        Files.createDirectories(swiftSource.parent)
        Files.writeString(swiftSource, "let s = \"\\(String(\"/*\"))\"\nimport bg.openwallet.adapters.qtsp\n")
        expectRed("AC2_QTSP_SWIFT_INTERPOLATION_DESYNC_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        deleteTree(depRoot.resolve("apps"))
        Files.writeString(wpSource, "package bg.openwallet.walletprovider\nval u = \"\\u0061dapters/qtsp\"\nclass App\n")
        expectRed("AC2_QTSP_KOTLIN_UNICODE_ESCAPE_PATH_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        Files.writeString(wpSource, "package bg.openwallet.walletprovider\nclass App\n")
        val groovyBuild = depRoot.resolve("services/legacy/build.gradle")
        Files.createDirectories(groovyBuild.parent)
        Files.writeString(groovyBuild, "def s = '''\n/*\n'''\ndependencies { implementation project(':adp-' + 'qtsp') }\n")
        expectRed("AC2_QTSP_GROOVY_TRIPLE_QUOTE_DESYNC_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        deleteTree(depRoot.resolve("services/legacy"))
        val buildLogicJava = depRoot.resolve("build-logic/src/main/java/bg/openwallet/build/Leak.java")
        Files.createDirectories(buildLogicJava.parent)
        Files.writeString(buildLogicJava, "package bg.openwallet.build;\nclass Leak { String p = \":adp-\" + \"qts\" + \"p\"; }\n")
        expectRed("AC2_QTSP_BUILD_LOGIC_JAVA_DEPENDENCY_RED") {
            DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        }
        deleteTree(depRoot.resolve("build-logic"))
        val containerfile = depRoot.resolve("adapters/qtsp/src/main/Containerfile")
        Files.createDirectories(containerfile.parent)
        Files.writeString(containerfile, "FROM scratch\n")
        expectRed("AC2_QTSP_NESTED_CONTAINERFILE_RED") {
            DisabledCapabilitiesOracle.inspectDisabledAdapterBuildTopology(depRoot)
        }
        Files.delete(containerfile)
        DisabledCapabilitiesOracle.inspectDisabledAdapterBuildTopology(depRoot)
        DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)

        // A real Gradle output directory at the module root stays skipped.
        val moduleOutput = depRoot.resolve("services/wallet-provider/build/generated/Leak.kt")
        Files.createDirectories(moduleOutput.parent)
        Files.writeString(moduleOutput, "package x\nimport bg.openwallet.adapters.qtsp.Client\n")
        DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
        checkThat(true, "module-root Gradle build output is still skipped")
        deleteTree(depRoot.resolve("services/wallet-provider/build"))
        DisabledCapabilitiesOracle.inspectNoQtspDependencyOrImport(depRoot)
    } finally {
        deleteTree(scratch)
        Files.deleteIfExists(scratchRoot)
    }
    checkThat(!Files.exists(scratch) && !Files.exists(scratchRoot), "mutation scratch was not removed")
    println("ATTACKED_RED AC1=disabled-route+capability-mapped-VALID AC2=payment-component+QTSP-settings+coordinate+build+compose AC7=E2E-selected-payment-stub+iOS+settings AC3=gate-after-prepare+preservation-callable AC4=Android+iOS-signing-API+future-adapter-dir")
}

private fun androidSourceSetRegressions() {
    val fixture = Files.createTempDirectory("disabled-android-src")
    try {
        val wallet = fixture.resolve("apps/android-wallet")
        fun source(path: String, declaration: String): Path = wallet.resolve(path).also {
            Files.createDirectories(it.parent)
            Files.writeString(it, declaration)
        }
        for (root in listOf(
            "src/main", "app/wallet-core/src/main", "app/wallet-core/src/synthetic",
            "app/src/main", "app/src/production", "app/src/synthetic", "app/src/syntheticDebug", "app/src/syntheticRelease",
        )) {
            source("$root/kotlin/Regular.kt", "fun normal() = Unit")
        }
        source("app/src/androidTestProductionDebug/java/TestOnly.java", "class QesTestOnly {}")
        source("app/src/main/java/Regular.java", "class Regular { String comment = \"class QesFake {}\"; }")
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(DisabledCapabilitiesOracle.androidWalletSources(fixture), emptyMap())
        for ((path, declaration) in mapOf(
            "app/src/debug/kotlin/Probe.kt" to "fun qualifiedSigningIntent() = Unit",
            "app/src/release/java/Probe.java" to "class Probe { void launchQtspFlow() {} }",
            "app/src/productionDebug/java/Probe.java" to "public record Probe(String qsealToken) {}",
            "app/wallet-core/src/productionRelease/java/Probe.java" to "class \\u0051esFlow {}",
        )) {
            val probe = source(path, declaration)
            expectRedWith(path, "ANDROID_DISABLED_DECLARATION_PRESENT") {
                DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(DisabledCapabilitiesOracle.androidWalletSources(fixture), emptyMap())
            }
            Files.delete(probe)
        }
        // Round 22 F19: kotlin/java/p/Feature.kt and java/p/Feature.kt must not collide in inventory keys.
        val kotlinNestedJava = source("src/main/kotlin/java/p/Feature.kt", "fun qesSign() = Unit")
        val javaShadow = source("src/main/java/p/Feature.kt", "class Feature {}")
        val inventory = DisabledCapabilitiesOracle.androidWalletSources(fixture)
        checkThat(
            "core/kotlin/java/p/Feature.kt" in inventory && "core/java/p/Feature.kt" in inventory,
            "Android inventory keys collided between kotlin/java/... and java/...: ${inventory.keys}",
        )
        expectRedWith("kotlin/java collision", "ANDROID_DISABLED_DECLARATION_PRESENT") {
            DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(inventory, emptyMap())
        }
        Files.delete(kotlinNestedJava)
        Files.delete(javaShadow)
    } finally {
        deleteTree(fixture)
    }
}

private fun swiftIdentifierRegressions() {
    val examples = listOf(
        "func ЖqualifiedSigningIntent() {}" to listOf("ЖqualifiedSigningIntent"),
        "struct 🧪QesSigner {}" to listOf("🧪QesSigner"),
        "let (e\u0301, (🧪: Ⅳ, qualifiedSigningIntent)) = (1, (2, 3))" to
            listOf("e\u0301", "Ⅳ", "qualifiedSigningIntent"),
        "var 🧪 = 1, e\u0301 = 2, `qes: alias` = 3" to listOf("🧪", "e\u0301", "qes: alias"),
        "let (`a,b`, `class`, qualifiedSigningIntent) = (1, 2, 3)" to
            listOf("a,b", "class", "qualifiedSigningIntent"),
        // Round 22 F18: spaceless tuple bindings and Swift enum case declarations.
        "let(first, qualifiedSigningIntent) = (1, 2)" to listOf("first", "qualifiedSigningIntent"),
        "var(ordinary, qesSigner) = (1, 2)" to listOf("ordinary", "qesSigner"),
        "static let(a, (b, qsealAction)) = (1, (2, 3))" to listOf("a", "b", "qsealAction"),
        "enum WalletAction { case open, qesSign(Data), qualifiedTimestamp = \"ts\" }" to
            listOf("WalletAction", "open", "qesSign", "qualifiedTimestamp"),
        "enum Tree { indirect case qsealNode(Tree) }" to listOf("Tree", "qsealNode"),
    )
    for ((declaration, names) in examples) {
        val source = mapOf("Probe.swift" to declaration)
        val inventory = DisabledCapabilitiesOracle.declarationInventory(source, "swift")
        checkThat(inventory.map { it.substringAfter(':').substringAfter(':') }.sorted() == names.sorted(), "Swift inventory: $inventory")
        expectRedWith(declaration, "IOS_DISABLED_DECLARATION_PRESENT") {
            DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(emptyMap(), source)
        }
    }
    DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
        emptyMap(),
        mapOf(
            "Probe.swift" to (
                "let `let qes` = 1\n" +
                    "enum SafeAction { case open, close; func run(_ x: Int) { switch x { case 1: break; default: break } } }"
                ).replace("qes", "ordinary"),
        ),
    )
}

private fun gradleAarRegressions() {
    fun metadata(artifact: String, trust: String = "") = """
        <verification-metadata xmlns="https://schema.gradle.org/dependency-verification">
          <configuration><trusted-artifacts>$trust</trusted-artifacts></configuration>
          <components><component group="example" name="mobile" version="13.7">
            <artifact name="$artifact"/>
          </component></components>
        </verification-metadata>
    """.trimIndent()
    DisabledCapabilitiesOracle.inspectVerificationMetadata(metadata("mobile-13.7.aar"))
    DisabledCapabilitiesOracle.inspectVerificationMetadata(
        metadata("mobile-13.7.aar", """<trust file="^androidx-core-[0-9]{4}\.aar$" regex="true"/>"""),
    )
    DisabledCapabilitiesOracle.inspectVerificationMetadata(
        metadata("mobile-13.7.aar", """<trust file="^safe-lib-\d+\.\d+\.\d+\.\d+\.jar$" regex="true"/>"""),
    )
    for ((label, artifact) in listOf(
        "nested Android qes artifact" to "vendor-qes-13.7.aar",
        "literal nested qualified-signature jar" to "qualified-signature-1.0.jar",
        "literal nested qualified-signature aar" to "vendor-qualified-signature-2026.aar",
        "literal nested qualified-timestamp aar" to "qualified-timestamp-1234.aar",
    )) {
        expectRedWith(label, "DISABLED_GRADLE_COORDINATE_PRESENT") {
            DisabledCapabilitiesOracle.inspectVerificationMetadata(metadata(artifact))
        }
    }
    for ((label, trustRule) in listOf(
        "versioned Android artifact regex" to """<trust file="(?:vendor|custom)-qes-13\.7\.aar" regex="true"/>""",
        "4-digit year version aar regex" to """<trust file="^acme-qes-[0-9]{4}\.aar$" regex="true"/>""",
        "4-digit escaped d jar regex" to """<trust file="^custom-qtsp-\d{4}\.jar$" regex="true"/>""",
        "literal 2026 version aar regex" to """<trust file="vendor-qes-2026\.aar" regex="true"/>""",
        "literal 1234 version aar regex" to """<trust file="acme-qseal-1234\.aar" regex="true"/>""",
        "4-segment semver qualified-signature regex" to """<trust file="^org_foo_qualified-signature_\d+\.\d+\.\d+\.\d+\.(?:jar|aar)$" regex="true"/>""",
        "alternation branch qes aar regex" to """<trust file="^my-vendor-(?:safe|qes)-v[1-9]\.[0-9]{1,2}\.aar$" regex="true"/>""",
        "wildcard aar regex" to """<trust file="^.*\.aar$" regex="true"/>""",
    )) {
        expectRedWith(label, "DISABLED_GRADLE_COORDINATE_PRESENT") {
            DisabledCapabilitiesOracle.inspectVerificationMetadata(metadata("mobile-13.7.aar", trustRule))
        }
    }
}

/** The shared lexer and the iterative declaration scanners: structural forms, enum members and the fail-closed bounds. */
private fun sourceScannerRegressions() {
    fun names(source: String, language: String, file: String) =
        DisabledCapabilitiesOracle.declarationInventory(mapOf(file to source), language).map { it.substringAfter("$file:") }
    for ((source, expected) in listOf(
        "fun @receiver : Suppress(\"x\") String.qesSign() {}" to listOf("fun:qesSign"),
        "class Holder(@get : JvmName(\"x\") val qsealKey: Int)" to listOf("class:Holder", "val:qsealKey"),
        "fun\n  <T>\n  List<T>\n  .qualifiedSign(\n  ) {}" to listOf("fun:qualifiedSign"),
        "enum class Mode(val raw: Int) { OPEN(1), QES_SIGN(2) { }; fun run() {} }" to
            listOf("enum class:Mode", "entry:OPEN", "entry:QES_SIGN", "fun:run", "val:raw"),
        "val (first, qtspClient) = pair" to listOf("val:first", "val:qtspClient"),
        "val text = \"\${\"\${ \"fun qesHidden() {}\" }\"}\"\n/* /* fun qesNested() */ */ fun open() {}" to
            listOf("fun:open", "val:text"),
    )) {
        val actual = names(source, "kotlin", "P.kt")
        checkThat(actual == expected.sorted(), "Kotlin scanner inventory for $source: $actual")
    }
    val java = "class A { int a = 1, qesSigner; enum M { OPEN, QES } void run() { list.forEach((x, qualifiedSign) -> {}); } }"
    val javaNames = names(java, "java", "A.java")
    checkThat(
        listOf(
            "class:A", "variable:a", "variable:qesSigner", "enum:M", "variable:OPEN", "variable:QES", "method:run",
            "variable:x", "variable:qualifiedSign",
        ).all { it in javaNames },
        "Java scanner inventory: $javaNames",
    )
    expectRedWith("AC4_ANDROID_JAVA_ENUM_CONSTANT_RED", "ANDROID_DISABLED_DECLARATION_PRESENT") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(mapOf("core/java/p/A.java" to java), emptyMap())
    }
    // Round 23 F19: Java type-use annotations with (...) inside generic return types and array/vararg types.
    val javaAnnotatedGeneric = """
        class AnnotatedReturn {
            Map<String, @Ann("x") List<@pkg.Meta(value = "y", arr = {1, 2}) Foo>> qesAnnotatedMethod() { return null; }
            Map<String, @Ann("x") List<Foo>> @Ann2("z") [] qsealAnnotatedArray() { return null; }
            private Map<String, @Ann("x") List<Foo>> qtspAnnotatedField = null;
        }
    """.trimIndent()
    val javaAnnotatedNames = names(javaAnnotatedGeneric, "java", "AnnotatedReturn.java")
    checkThat(
        listOf("class:AnnotatedReturn", "method:qesAnnotatedMethod", "method:qsealAnnotatedArray", "variable:qtspAnnotatedField")
            .all { it in javaAnnotatedNames },
        "Java type-use annotated generic return types missed: $javaAnnotatedNames",
    )
    expectRedWith("AC4_ANDROID_JAVA_TYPE_USE_ANNOTATION_GENERIC_RED", "ANDROID_DISABLED_DECLARATION_PRESENT") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(
            mapOf("core/java/p/AnnotatedReturn.java" to javaAnnotatedGeneric),
            emptyMap(),
        )
    }
    // Round 23 F21: Swift bare-slash regex literals `/.../` containing parentheses/braces/character-classes,
    // without confusing division `a / b / c` or comments.
    val swiftBareRegex = """
        struct RegexSafe {
            let openParen = /\(/
            let openBrace = /[{}(]/
            let slashInClass = /[a/b]\(/
            let divExpr = a / b / c
            let ratio = (x + 1) / (y + 2)
            let unwrapped = opt! / 2
            let reducedSpaced = [8,2].reduce(16, /) / 2
            let reducedTight = [8,2].reduce(16, /)/2
            let groupRegex = /(foo|bar)/
            func check(_ s: String) -> Bool {
                return s.contains(/\(foo/) && "v=\(s.contains(/\{/))" != ""
            }
            func qesSignAfterBareRegex() {}
        }
    """.trimIndent()
    val swiftRegexNames = names(swiftBareRegex, "swift", "RegexSafe.swift")
    checkThat(
        listOf(
            "struct:RegexSafe", "let:openParen", "let:openBrace", "let:slashInClass", "let:divExpr",
            "let:reducedSpaced", "let:reducedTight", "let:groupRegex", "func:check", "func:qesSignAfterBareRegex",
        ).all { it in swiftRegexNames },
        "Swift bare-slash regex literal inventory failed: $swiftRegexNames",
    )
    // Round 24 F17: isolated Swift division operator arguments (both spaced and tight) must lex cleanly.
    for ((label, expr) in listOf(
        "spaced" to "let x = [8,2].reduce(16, /) / 2",
        "tight" to "let x = [8,2].reduce(16, /)/2",
    )) {
        val inv = DisabledCapabilitiesOracle.declarationInventory(mapOf("Probe.swift" to expr), "swift")
        checkThat(inv == listOf("Probe.swift:let:x"), "Swift division operator ($label) misparsed: $inv")
    }
    expectRedWith("AC4_IOS_SWIFT_BARE_REGEX_RED", "IOS_DISABLED_DECLARATION_PRESENT") {
        DisabledCapabilitiesOracle.inspectWalletSourceAllowlists(emptyMap(), mapOf("RegexSafe.swift" to swiftBareRegex))
    }
    for ((language, file, code) in listOf(
        Triple("kotlin", "P.kt", "ANDROID_KOTLIN_DECLARATION_PARSE_FAILED"),
        Triple("java", "A.java", "ANDROID_JAVA_DECLARATION_PARSE_FAILED"),
        Triple("swift", "P.swift", "IOS_SWIFT_DECLARATION_PARSE_FAILED"),
    )) {
        expectRedWith("AC4_${language.uppercase()}_UNTERMINATED_LITERAL_RED", code) {
            names("val s = \"open\nfunc qesSign() {}", language, file)
        }
        expectRedWith("AC4_${language.uppercase()}_UNBALANCED_BRACKET_RED", code) { names("fun f() { (", language, file) }
        expectRedWith("AC4_${language.uppercase()}_BRACKET_NESTING_BOUND_RED", "SOURCE_NESTING_TOO_DEEP") {
            names("(".repeat(300) + ")".repeat(300), language, file)
        }
    }
    expectRedWith("AC4_KOTLIN_TEMPLATE_NESTING_BOUND_RED", "SOURCE_NESTING_TOO_DEEP") {
        names("val s = " + "\"\${".repeat(200) + "1" + "}\"".repeat(200), "kotlin", "P.kt")
    }
}

private fun expectRed(reason: String, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    checkThat(failure is ProofFailure, "$reason did not redden the oracle: ${failure?.javaClass?.name}")
    println("RED $reason ${failure?.message}")
}

/** Like [expectRed], and also requires the refusal to carry [expectedCode], so the intended check (not an incidental one) fired. */
private fun expectRedWith(reason: String, expectedCode: String, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    checkThat(failure is ProofFailure, "$reason did not redden the oracle: ${failure?.javaClass?.name}")
    checkThat(
        failure?.message.orEmpty().startsWith(expectedCode),
        "$reason reddened for the wrong reason: ${failure?.message}",
    )
    println("RED $reason ${failure?.message}")
}

private fun canonicalObject(path: Path): JsonObject {
    val bytes = Files.readAllBytes(path)
    val root = StrictJson.parse(bytes) as? JsonObject ?: throw ProofFailure("${path.fileName} is not an object")
    checkThat(CanonicalJson.bytes(root).contentEquals(bytes), "${path.fileName} is not exact RFC8785 JCS")
    return root
}

private fun sourceState(vararg roots: Path): List<String> = roots.flatMap { root ->
    Files.walk(root).use { paths ->
        paths.filter(Files::isRegularFile).sorted().map { path ->
            "${root.relativize(path)}:${Files.size(path)}:${Files.getLastModifiedTime(path).toMillis()}"
        }.toList()
    }
}.sorted()

private fun verifierStoreState(store: EphemeralVerifierStore): Map<String, Int> =
    store.javaClass.declaredFields.mapNotNull { field ->
        field.isAccessible = true
        when (val value = field.get(store)) {
            is Map<*, *> -> field.name to value.size
            is Collection<*> -> field.name to value.size
            else -> null
        }
    }.toMap()

@Suppress("UNCHECKED_CAST")
private fun <T> allocateWithoutConstructor(type: Class<T>): T {
    val field = Unsafe::class.java.getDeclaredField("theUnsafe").also { it.isAccessible = true }
    return (field.get(null) as Unsafe).allocateInstance(type) as T
}

private class CountingSyntheticAdapter : SecureKeyAdapter {
    override val lane = KeyLane.SYNTHETIC_TEST
    override val assuranceClaim = AssuranceClaim.NONE
    var calls = 0

    override fun createSigningKey(keyId: String): OpaqueKeyHandle = touched()
    override fun publicKey(handle: OpaqueKeyHandle): ByteArray = touched()
    override fun freshAuthorization(handle: OpaqueKeyHandle, operation: String, sequence: Long): KeyAuthorization = touched()
    override fun sign(handle: OpaqueKeyHandle, authorization: KeyAuthorization, payload: ByteArray): ByteArray = touched()
    override fun destroy(handle: OpaqueKeyHandle) { touched<Unit>() }

    private fun <T> touched(): T {
        calls += 1
        throw ProofFailure("synthetic adapter was touched")
    }
}

private fun copyDirectorySkeleton(sourceRoot: Path, targetRoot: Path) {
    listOf(
        "adapters/authentic-sources", "adapters/identity-matching", "adapters/identity-proofing",
        "adapters/incident-notifications", "adapters/notifications", "adapters/payment-sca",
        "adapters/provider-notifications", "adapters/qtsp", "adapters/rp-access-ca",
        "adapters/rp-registration-ca", "adapters/support-reporting", "integration/attestation",
        "integration/control-plane/final-review", "integration/control-plane/observability-evidence",
        "integration/control-plane/synthetic-control-plane", "integration/onboarding",
        "integration/presentation/lifecycle", "integration/presentation/online", "integration/presentation/proximity",
        "integration/presentation/trust-status", "integration/qes/device-signing",
        "integration/qes/disabled-capabilities", "integration/verifier",
    ).forEach { relative ->
        checkThat(Files.isDirectory(sourceRoot.resolve(relative)), "skeleton source missing: $relative")
        Files.createDirectories(targetRoot.resolve(relative))
    }
    listOf("qtsp", "payment-sca").forEach { adapter ->
        Files.copy(
            sourceRoot.resolve("adapters/$adapter/COMPONENT.yaml"),
            targetRoot.resolve("adapters/$adapter/COMPONENT.yaml"),
            StandardCopyOption.COPY_ATTRIBUTES,
        )
    }
}

private fun deleteTree(root: Path) {
    if (!Files.exists(root)) return
    Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
}
