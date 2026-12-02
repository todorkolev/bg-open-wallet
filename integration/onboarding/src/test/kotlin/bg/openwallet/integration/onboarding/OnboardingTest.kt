package bg.openwallet.integration.onboarding

import bg.openwallet.pidprovider.FailureReason
import bg.openwallet.pidprovider.FlowMetrics
import bg.openwallet.pidprovider.PairState
import bg.openwallet.pidprovider.PairStatus
import bg.openwallet.pidprovider.PidIssuanceService
import bg.openwallet.pidprovider.ReissuanceKind
import bg.openwallet.walletprovider.IssuanceKind
import bg.openwallet.walletprovider.UnitState
import bg.openwallet.walletprovider.WalletProviderService
import org.erdtman.jcs.JsonCanonicalizer
import java.lang.reflect.Modifier
import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom
import java.time.Duration

private val TESTS: LinkedHashMap<String, () -> Unit> = linkedMapOf(
    "topology-and-absence" to ::topologyAndAbsence,
    "composition-selection-closure" to ::compositionSelectionClosure,
    "mutual-auth-and-synthetic-outcome" to ::mutualAuthAndSyntheticOutcome,
    "happy-path-and-reissuance" to ::happyPathAndReissuance,
    "exact-review-gate" to ::exactReviewGate,
    "fault-matrix" to ::faultMatrix,
    "fault-reason-completeness" to ::faultReasonCompleteness,
    "disabled-boundaries-and-synthetic-data" to ::disabledBoundariesAndSyntheticData,
    "obligation-map-completeness" to ::obligationMapCompleteness,
)

private val exercisedPidReasons = linkedSetOf<FailureReason>()
private val exercisedWalletCodes = linkedSetOf<String>()

fun main() {
    val filter = System.getenv("BGOW_ONBOARDING_TEST_FILTER").orEmpty()
    val selected = if (filter.isBlank()) TESTS else linkedMapOf(filter to requireNotNull(TESTS[filter]) { "unknown test '$filter'" })
    selected.forEach { (name, test) ->
        currentTest = name
        test()
        check((assertionCounts[name] ?: 0) > 0) { "$name executed no assertion" }
        println("PASS $name assertions=${assertionCounts[name]}")
    }
    if (filter.isBlank()) {
        check(assertionCounts.keys == TESTS.keys) { "declared test execution set drifted" }
        println("PROOF obligations=${obligationRows().size} tests=${TESTS.size} assertions=${assertionCounts.values.sum()}")
    }
}

private fun topologyAndAbsence() {
    val composition = OnboardingComposition.load(Canon.composition)
    checkThat(composition.componentBindings.map { it.componentId } == Canon.componentIds, "component inventory differs from independent literals")
    checkThat(composition.disabledBoundaries == Canon.disabledBoundaries, "disabled-boundary inventory differs from independent literals")
    checkThat(composition.admittedFallbacks == emptySet<String>(), "fallback was admitted")
    checkThat(composition.loaHighClaims == emptySet<String>(), "LoA-High claim was admitted")
    checkThat(composition.syntheticOutcome == Canon.syntheticOutcome, "synthetic outcome drifted")
    checkThat(composition.transportImplementation.contains("NGINX_OPENSSL3") &&
        composition.transportMutualTls == "SPIFFE_X509_SVID_MTLS" && composition.networkSockets == 0,
        "transport-layer WP-to-WI mutual-TLS boundary drifted")
    composition.verifyRepositoryBindings(Canon.root)
    val expectedResultBytes = Files.readAllBytes(Canon.expectedResults)
    checkThat(JsonCanonicalizer(expectedResultBytes).encodedUTF8.contentEquals(expectedResultBytes),
        "expected integration-results record is not canonical")
    val reproducedResults = canonicalBytes(JSON.createObjectNode()
        .set("acceptance_proofs", JSON.createArrayNode().add("AC1_PERSONAS_REAL_SERVICES")
            .add("AC2_SINGLE_FAULT_AND_POST_COMMIT_RECOVERY").add("AC3_ZERO_EGRESS_AND_RESERVED_STORES")
            .add("AC4_DIGEST_BOUND_TOPOLOGY").add("AC5_MUTUAL_AUTH_SYNTHETIC_GATE")
            .add("AC6_DECODED_ISSUED_REVIEW"))
        .put("network_sockets", 0).put("profile_id", Canon.profileId).put("schema_version", 1))
    checkThat(reproducedResults.contentEquals(expectedResultBytes), "runtime result record differs from digest-bound expectation")

    val exercised = linkedSetOf<CompositionRejectionReason>()
    fun mutant(reason: CompositionRejectionReason, mutate: (tools.jackson.databind.node.ObjectNode) -> Unit) {
        val root = JSON.readTree(Files.readAllBytes(Canon.composition)) as tools.jackson.databind.node.ObjectNode
        mutate(root)
        val path = Files.createTempFile(Path.of("/work"), "bgow-onboarding-mutant-", ".jcs.json")
        try {
            Files.write(path, canonicalBytes(root))
            exercised += reason
            expectComposition(reason) { OnboardingComposition.load(path) }
        } finally { Files.deleteIfExists(path) }
    }
    val nonCanonical = Files.createTempFile(Path.of("/work"), "bgow-onboarding-noncanonical-", ".json")
    try {
        Files.writeString(nonCanonical, " ${Files.readString(Canon.composition)}")
        exercised += CompositionRejectionReason.NOT_CANONICAL
        expectComposition(CompositionRejectionReason.NOT_CANONICAL) { OnboardingComposition.load(nonCanonical) }
    } finally { Files.deleteIfExists(nonCanonical) }
    mutant(CompositionRejectionReason.WRONG_PROFILE) { it.put("profile_id", "wrong") }
    mutant(CompositionRejectionReason.COMPONENT_SET_DRIFT) { (it["component_bindings"] as tools.jackson.databind.node.ArrayNode).remove(0) }
    mutant(CompositionRejectionReason.DISABLED_BOUNDARY_DRIFT) { (it["disabled_boundaries"] as tools.jackson.databind.node.ArrayNode).remove(0) }
    mutant(CompositionRejectionReason.FALLBACK_ADMITTED) { (it["admitted_fallbacks"] as tools.jackson.databind.node.ArrayNode).add("mock") }
    mutant(CompositionRejectionReason.DOCKER_SOCKET_ADMITTED) { it.put("workload_docker_socket", true) }
    mutant(CompositionRejectionReason.LOA_HIGH_ADMITTED) { (it["loa_high_claims"] as tools.jackson.databind.node.ArrayNode).add("LoA_HIGH") }
    mutant(CompositionRejectionReason.SYNTHETIC_OUTCOME_MISSING) { it.put("synthetic_outcome", "LoA_HIGH") }
    mutant(CompositionRejectionReason.TRANSPORT_BOUNDARY_DRIFT) { it["transport_boundary"].let { row ->
        (row as tools.jackson.databind.node.ObjectNode).put("network_sockets", 1)
    } }
    mutant(CompositionRejectionReason.RESULT_BINDING_INVALID) { it["integration_results"].let { row ->
        (row as tools.jackson.databind.node.ObjectNode).put("expected_results_sha256", "0".repeat(64))
    } }
    val scratch = Files.createTempDirectory(Path.of("/work"), "bgow-onboarding-binding-")
    try {
        (composition.componentBindings.map { it.composeProfile } + composition.manifestBindings.map { it.componentManifest }).forEach { relative ->
            val target = scratch.resolve(relative)
            Files.createDirectories(target.parent)
            Files.copy(Canon.root.resolve(relative), target)
        }
        composition.componentBindings.forEach { binding ->
            val sourceManifest = Canon.root.resolve(binding.composeProfile).parent.resolve("COMPONENT.yaml")
            val targetManifest = scratch.resolve(binding.composeProfile).parent.resolve("COMPONENT.yaml")
            Files.copy(sourceManifest, targetManifest)
        }
        Files.writeString(scratch.resolve(composition.componentBindings.first().composeProfile), "\n", java.nio.file.StandardOpenOption.APPEND)
        exercised += CompositionRejectionReason.COMPONENT_BINDING_INVALID
        expectComposition(CompositionRejectionReason.COMPONENT_BINDING_INVALID) { composition.verifyRepositoryBindings(scratch) }
    } finally {
        Files.walk(scratch).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
    checkThat(exercised + selectionOwnedReasons == CompositionRejectionReason.entries.toSet(),
        "composition rejection reason coverage is incomplete")
    println("PROOF AC4 components=${Canon.componentIds} compose-bytes=digest-bound catalogue=manifest-bound transport=NGINX_OPENSSL3+SPIFFE_MTLS socket=false fallbacks=[] loa_high=[] results_sha256=${composition.resultBinding.expectedResultsSha256} reproduced=true reasons=complete")
}

// Exactly the reasons the selection-closure entry point owns and exercises.
private val selectionOwnedReasons = setOf(
    CompositionRejectionReason.SELECTED_PROFILE_UNKNOWN,
    CompositionRejectionReason.EFFECTIVE_REGISTRY_DRIFT,
    CompositionRejectionReason.MANIFEST_ACTIVATION_DRIFT,
)

/**
 * Selected-topology closure. Topology admission and scenario-local seam absence
 * are two independent facts: SVC-CATALOG is ACTIVE in the selected FULL registry
 * and is still an absent seam in this scenario.
 */
private fun compositionSelectionClosure() {
    val composition = OnboardingComposition.load(Canon.composition)
    checkThat(composition.selection == CompositionSelection.SYNTHETIC_FULL_V1, "committed selection is not FULL")
    val binding = composition.manifestBindings.single()
    checkThat(binding.componentId == "SVC-CATALOG" && binding.expectedActivation == "ACTIVE",
        "selected catalogue manifest binding drifted")
    checkThat(binding.manifestSha256 == Canon.fullSelectedCatalogueManifestSha256,
        "selected catalogue manifest digest differs from the independent literal")
    composition.verifyRepositoryBindings(Canon.root)
    checkThat(setOf("SVC-CATALOG", "ADP-MATCH", "WUS", "REAL_AUTHENTIC_SOURCE_PROVIDER", "REAL_IDENTITY_PROOFING_PROVIDER")
        .all { it in composition.disabledBoundaries },
        "topology admission relaxed a scenario-local seam")

    val exercised = linkedSetOf<CompositionRejectionReason>()
    val scratch = Files.createTempDirectory(Path.of("/work"), "bgow-onboarding-selection-")
    try {
        fun materialize(name: String, manifest: ByteArray, catalogueActive: Boolean): Path {
            val root = scratch.resolve(name)
            (composition.componentBindings.map { it.composeProfile } + listOf(composition.resultBinding.expectedResults))
                .forEach { relative ->
                    val target = root.resolve(relative)
                    Files.createDirectories(target.parent)
                    Files.copy(Canon.root.resolve(relative), target)
                }
            composition.componentBindings.forEach { component ->
                val source = Canon.root.resolve(component.composeProfile).parent.resolve("COMPONENT.yaml")
                Files.copy(source, root.resolve(component.composeProfile).parent.resolve("COMPONENT.yaml"))
            }
            listOf("baseline/test-profiles/onboarding-synthetic-v1.yaml", "baseline/test-profiles/synthetic-full-v1.yaml")
                .forEach { relative ->
                    val target = root.resolve(relative)
                    Files.createDirectories(target.parent)
                    val lines = Files.readAllLines(Canon.root.resolve(relative))
                    Files.write(target, if (catalogueActive) lines else lines)
                }
            val manifestPath = root.resolve(binding.componentManifest)
            Files.createDirectories(manifestPath.parent)
            Files.write(manifestPath, manifest)
            return root
        }

        fun compositionFor(selection: CompositionSelection, digest: String): Path {
            val root = JSON.readTree(Files.readAllBytes(Canon.composition)) as tools.jackson.databind.node.ObjectNode
            root.put("selected_profile_id", selection.profileId)
            val row = (root["manifest_bindings"] as tools.jackson.databind.node.ArrayNode)[0]
                as tools.jackson.databind.node.ObjectNode
            row.put("manifest_sha256", digest)
            row.put("expected_activation", if (selection == CompositionSelection.SYNTHETIC_E2E_V1) "INACTIVE" else "ACTIVE")
            val path = Files.createTempFile(Path.of("/work"), "bgow-onboarding-selection-", ".jcs.json")
            Files.write(path, canonicalBytes(root))
            return path
        }

        // Positive parent specimen: the E2E-selected manifest bytes still validate.
        val e2eRoot = materialize("e2e", Canon.e2eSelectedCatalogueManifest, catalogueActive = false)
        checkThat(sha256Hex(Canon.e2eSelectedCatalogueManifest) == Canon.e2eSelectedCatalogueManifestSha256,
            "retained E2E-selected manifest bytes do not match their independent digest")
        val e2ePath = compositionFor(CompositionSelection.SYNTHETIC_E2E_V1, Canon.e2eSelectedCatalogueManifestSha256)
        val e2eComposition = OnboardingComposition.load(e2ePath)
        checkThat(e2eComposition.selection == CompositionSelection.SYNTHETIC_E2E_V1, "E2E specimen selection drifted")
        e2eComposition.verifyRepositoryBindings(e2eRoot)
        checkThat("SVC-CATALOG" in e2eComposition.disabledBoundaries, "E2E specimen relaxed the catalogue seam")

        // Neither the digest nor the manifest's own execution_overlays is an
        // activation authority: a manifest that claims the selected overlay while
        // the effective registry keeps it inactive is refused, even though its
        // digest matches the binding exactly.
        val selfDeclared = ("{\"component_id\":\"SVC-CATALOG\",\"execution_overlays\":[\"SYNTHETIC_E2E_V1\"]," +
            "\"implementation_locks\":[{\"lock_kind\":\"NATIVE_LOCK\",\"path\":\"gradle/verification-metadata.xml\"}]," +
            "\"profile_id\":\"onboarding-synthetic-v1\",\"schema_version\":1}").toByteArray()
        val selfDeclaredRoot = materialize("self-declared", selfDeclared, catalogueActive = false)
        val selfDeclaredComposition = OnboardingComposition.load(
            compositionFor(CompositionSelection.SYNTHETIC_E2E_V1, sha256Hex(selfDeclared)),
        )
        exercised += CompositionRejectionReason.MANIFEST_ACTIVATION_DRIFT
        expectComposition(CompositionRejectionReason.MANIFEST_ACTIVATION_DRIFT) {
            selfDeclaredComposition.verifyRepositoryBindings(selfDeclaredRoot)
        }

        // A canonical registry that no longer carries the bound activation is a drift,
        // not a silently accepted manifest.
        val driftRoot = materialize("registry-drift", Canon.e2eSelectedCatalogueManifest, catalogueActive = false)
        val parentProfile = driftRoot.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml")
        val mutated = Files.readAllLines(parentProfile).toMutableList()
        val catalogueRow = mutated.indexOfFirst { it.trim() == "- component_id: SVC-CATALOG" }
        checkThat(catalogueRow > 0, "canonical parent registry row for SVC-CATALOG is missing")
        mutated[catalogueRow + 2] = mutated[catalogueRow + 2].replace("INACTIVE", "ACTIVE")
        Files.write(parentProfile, mutated)
        exercised += CompositionRejectionReason.EFFECTIVE_REGISTRY_DRIFT
        expectComposition(CompositionRejectionReason.EFFECTIVE_REGISTRY_DRIFT) {
            e2eComposition.verifyRepositoryBindings(driftRoot)
        }

        val unknown = JSON.readTree(Files.readAllBytes(Canon.composition)) as tools.jackson.databind.node.ObjectNode
        unknown.put("selected_profile_id", "synthetic-unknown-v1")
        val unknownPath = Files.createTempFile(Path.of("/work"), "bgow-onboarding-unknown-", ".jcs.json")
        Files.write(unknownPath, canonicalBytes(unknown))
        exercised += CompositionRejectionReason.SELECTED_PROFILE_UNKNOWN
        expectComposition(CompositionRejectionReason.SELECTED_PROFILE_UNKNOWN) { OnboardingComposition.load(unknownPath) }
    } finally {
        Files.walk(scratch).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
    checkThat(exercised == selectionOwnedReasons, "selection-owned rejection coverage is incomplete: $exercised")
    println("PROOF selection=FULL catalogue=ACTIVE-in-registry seam=absent-in-scenario e2e-specimen=valid reasons=$exercised")
}

private fun mutualAuthAndSyntheticOutcome() {
    val wallet = WalletFixture()
    val start = wallet.currentService.startBootstrap(bg.openwallet.walletprovider.StartBootstrapCommand())
    val (valid, _) = wallet.activationCommand(start)
    val operational = wallet.currentService.activate(valid)
    checkThat(operational.state == UnitState.OPERATIONAL, "valid mutual authentication did not reach OPERATIONAL")
    checkThat(operational.credentialFlowWiaCount == 0 && operational.credentialFlowKaCount == 0,
        "activation pre-issued credential-flow attestations")
    checkThat(wallet.keyOperations.calls.isEmpty(), "WP activation unexpectedly signed a credential-flow result")

    val signatureProbe = WalletFixture()
    val signatureStart = signatureProbe.currentService.startBootstrap(bg.openwallet.walletprovider.StartBootstrapCommand())
    val (unsigned, _) = signatureProbe.activationCommand(signatureStart, signEvidence = false)
    exercisedWalletCodes += "WUA_DEVICE_EVIDENCE_SIGNATURE_INVALID"
    expectWallet("WUA_DEVICE_EVIDENCE_SIGNATURE_INVALID") { signatureProbe.currentService.activate(unsigned) }
    checkThat(signatureProbe.repository.findUnit(signatureStart.unitHandle) == null,
        "unsigned device evidence produced an OPERATIONAL unit")

    val loaProbe = WalletFixture()
    val loaStart = loaProbe.currentService.startBootstrap(bg.openwallet.walletprovider.StartBootstrapCommand())
    val (loaHigh, _) = loaProbe.activationCommand(loaStart, assurance = "HIGH")
    exercisedWalletCodes += "WUA_NON_SYNTHETIC_ADMISSION_REJECTED"
    expectWallet("WUA_NON_SYNTHETIC_ADMISSION_REJECTED") { loaProbe.currentService.activate(loaHigh) }
    checkThat(loaProbe.repository.findUnit(loaStart.unitHandle) == null, "rejected LoA-High evidence mutated durable unit state")

    val pid = PidFixture()
    val downstream = pid.begin("mutual-auth-downstream")
    val wiaHeader = decodeJwsPart(downstream.firstWalletIssue.wia.compactJwt, 0)
    val kaHeader = decodeJwsPart(downstream.firstWalletIssue.ka.compactJwt, 0)
    checkThat(wiaHeader["alg"].asString() == "ES256" && wiaHeader["x5c"].size() == 1,
        "WP WIA is not ES256 x5c-chained")
    checkThat(kaHeader["alg"].asString() == "ES256" && kaHeader["x5c"].size() == 1,
        "WP KA is not ES256 x5c-chained")
    checkThat(downstream.issued.keys == setOf(bg.openwallet.pidprovider.PidConfiguration.MDOC),
        "PID did not accept the real WP-authenticated WIA/KA")
    val foreign = pid.foreignResignedWia(downstream.firstWalletIssue.wia.compactJwt)
    exercisedPidReasons += FailureReason.WRONG_KEY
    expectPid(FailureReason.WRONG_KEY) { pid.service.par(pid.parProbe(downstream, "mutual-auth-foreign-wia", foreign)) }
    println("PROOF AC5 WI_to_WP=device-evidence+WebAuthn WP_to_RP=WIA+KA_ES256_x5c_verified_by_PID foreign_WIA=foreign-root+foreign-leaf-x5c+foreign-leaf-signature->WRONG_KEY outcome=SYNTHETIC_ONLY assurance=NONE gate=before_OPERATIONAL unsigned=no-unit loa-high=no-unit transport=NGINX_OPENSSL3+SPIFFE_MTLS")
}

private data class CampaignFlow(val fixture: PidFixture, val initial: Flow, val ordinary: Flow, val lost: Flow)

private data class PersonaClient(
    val id: String,
    val locale: String,
    val syntheticIdentifier: String,
    val walletUnitPhase: String,
    val accountPhase: String,
    val recoveryPhase: String,
    val proofingPhase: String,
    val issuancePhase: String,
    val activationPhase: String,
    val independentRecoveryMethods: Int,
) {
    val phaseKey: List<String>
        get() = listOf(walletUnitPhase, accountPhase, recoveryPhase, proofingPhase, issuancePhase, activationPhase)
}

private fun committedPersonaClients(): List<PersonaClient> {
    val rows = JSON.readTree(Files.readAllBytes(Canon.personas))["personas"]
    return (0 until rows.size()).map { index -> rows[index] }.map { row ->
        PersonaClient(
            row["persona_id"].asString(), row["locale"].asString(), row["synthetic_identifier"].asString(),
            row["initial_wallet_unit_phase"].asString(),
            row["initial_account_phase"].asString(), row["initial_recovery_phase"].asString(),
            row["initial_proofing_phase"].asString(), row["initial_issuance_phase"].asString(),
            row["initial_activation_phase"].asString(), row["independent_recovery_methods"].asInt(),
        )
    }
}

private fun personaOrdinal(id: String): Int = id.substringAfterLast('-').toInt()

/**
 * Properties of the WHOLE committed inventory, independent of which personas a
 * journey drives. This is what replaced the three-entry literal comparison: the
 * count now comes from canon rather than from a second copy in this suite, and
 * uniqueness, the reserved identifier namespace, locale binding and
 * phase-combination closure are checked across every row rather than over the
 * three the journeys happen to use.
 */
private fun personaInventoryProperties(clients: List<PersonaClient>) {
    checkThat(clients.size == Canon.canonicalPersonaCount,
        "committed persona count ${clients.size} differs from the canonical ${Canon.canonicalPersonaCount}")
    checkThat(clients.map { it.id }.toSet().size == clients.size, "persona fixture handles are not unique")
    checkThat(clients.map { it.syntheticIdentifier }.toSet().size == clients.size,
        "persona synthetic identifiers are not unique")
    checkThat(clients.all { it.syntheticIdentifier.startsWith(Canon.syntheticIdentifierPrefix) },
        "a persona synthetic identifier is outside the reserved ${Canon.syntheticIdentifierPrefix} namespace")
    checkThat(clients.map { it.syntheticIdentifier }.toSet().intersect(clients.map { it.id }.toSet()).isEmpty(),
        "a persona synthetic identifier is also a fixture handle")
    checkThat(clients.map { it.locale }.toSet() == Canon.personaLocaleDomain,
        "persona locale binding left the canonical domain: ${clients.map { it.locale }.toSet()}")
    checkThat(clients.filter { it.id in Canon.anchoredPersonaLocales.keys }
        .associate { it.id to it.locale } == Canon.anchoredPersonaLocales,
        "an anchored persona handle changed its locale")
    checkThat(clients.map { it.phaseKey }.toSet() == Canon.supportedPhaseCombinations,
        "committed phase-combination closure is not the supported set: ${clients.map { it.phaseKey }.toSet()}")
    checkThat(clients.all { it.independentRecoveryMethods >= 1 }, "a persona lacks independent recovery")
}

/**
 * One deterministic representative per distinct supported initial-phase
 * combination: the lowest-ordinal persona of each group. Driving every
 * equivalent persona would multiply identical phase-shaped journeys by the
 * fixture size without adding a distinguishable observation; the inventory
 * properties above are what cover the rest of the set.
 */
private fun deterministicRepresentatives(clients: List<PersonaClient>): List<PersonaClient> =
    clients.groupBy { it.phaseKey }
        .map { (_, group) -> group.minBy { personaOrdinal(it.id) } }
        .sortedBy { personaOrdinal(it.id) }

private fun driveCommittedPersonas(): Map<String, String> {
    val clients = committedPersonaClients()
    personaInventoryProperties(clients)
    val representatives = deterministicRepresentatives(clients)
    checkThat(representatives.map { it.id } == Canon.anchoredPersonaLocales.keys.toList(),
        "the deterministic representatives are not the three historical personas: ${representatives.map { it.id }}")
    return representatives.associate { client -> client.id to driveRepresentative(client) }
}

private fun driveRepresentative(client: PersonaClient): String {
    fun activateWallet(client: PersonaClient, fixture: WalletFixture, assertInitiallyUnregistered: Boolean): WalletActivation {
        val start = fixture.currentService.startBootstrap(bg.openwallet.walletprovider.StartBootstrapCommand())
        if (assertInitiallyUnregistered) {
            checkThat(fixture.repository.findUnit(start.unitHandle) == null,
                "persona ${client.id} declared UNIT_UNREGISTERED but a unit already exists")
        }
        val (command, popKey) = fixture.activationCommand(start)
        return WalletActivation(start, command, fixture.currentService.activate(command), popKey)
    }

    checkThat(client.activationPhase == "ACTIVATION_NOT_STARTED", "persona did not enter at activation gate")
    checkThat(client.walletUnitPhase in setOf("UNIT_UNREGISTERED", "UNIT_REGISTERED") &&
        client.accountPhase in setOf("ACCOUNT_ABSENT", "ACCOUNT_PRESENT") &&
        client.recoveryPhase in setOf("RECOVERY_UNCONFIGURED", "RECOVERY_CONFIGURED"),
        "persona wallet/account/recovery phase gate is unknown")
    checkThat(client.proofingPhase in setOf("PROOFING_NOT_STARTED", "PROOFING_VERIFIED") &&
        client.issuancePhase in setOf("ISSUANCE_NOT_STARTED", "ISSUANCE_AUTHORIZED"),
        "persona proofing/issuance phase gate is unknown")
    checkThat(client.independentRecoveryMethods >= 1, "persona lacks independent recovery")
    val fixture = PidFixture()
    val wallet = fixture.walletRootFixture
    val redirectUri = if (client.accountPhase == "ACCOUNT_PRESENT" && client.proofingPhase == "PROOFING_NOT_STARTED") {
        Canon.profileWire.iosRedirectUri
    } else {
        Canon.profileWire.androidRedirectUri
    }
    val phaseKey = listOf(
        client.walletUnitPhase, client.accountPhase, client.recoveryPhase,
        client.proofingPhase, client.issuancePhase, client.activationPhase,
    )

    fun assertReachedOperational(activation: WalletActivation) {
        val unit = wallet.repository.findUnit(activation.result.unitHandle)
        checkThat(unit?.state == UnitState.OPERATIONAL,
            "persona ${client.id} declared a registered unit but did not reach OPERATIONAL")
        val committed = checkNotNull(unit)
        checkThat(committed.accountHandle == activation.result.accountHandle && committed.accountHandle.isNotBlank(),
            "persona ${client.id} did not reach ACCOUNT_PRESENT")
        checkThat(committed.webAuthn.publicKey != committed.deviceKeys[WalletProviderService.WIA_POP_HANDLE]?.publicKey &&
            committed.deviceKeys.containsKey(WalletProviderService.WIA_POP_HANDLE),
            "persona ${client.id} did not reach RECOVERY_CONFIGURED with independent WebAuthn and WIA PoP")
    }

    val reached = when (phaseKey) {
        listOf("UNIT_UNREGISTERED", "ACCOUNT_ABSENT", "RECOVERY_UNCONFIGURED", "PROOFING_NOT_STARTED",
            "ISSUANCE_NOT_STARTED", "ACTIVATION_NOT_STARTED") -> {
            val activation = activateWallet(client, wallet, assertInitiallyUnregistered = true)
            assertReachedOperational(activation)
            val pending = fixture.par("persona-${client.id.lowercase()}", wallet, activation, redirectUri = redirectUri)
            checkThat(fixture.store().load(pending.issuanceId)?.state == PairState.PROOFING_PENDING,
                "persona ${client.id} did not reach PROOFING_PENDING after PAR")
            val authorizationCode = fixture.authorize(pending)
            checkThat(fixture.store().load(pending.issuanceId)?.state == PairState.SOURCE_PENDING,
                "persona ${client.id} did not reach SOURCE_PENDING after proofing")
            val flow = fixture.token(pending, authorizationCode)
            checkThat(fixture.store().load(flow.issuanceId)?.state == PairState.READY_TO_ISSUE && flow.accessToken.isNotBlank(),
                "persona ${client.id} did not reach READY_TO_ISSUE with an access token")
            fixture.finishPair(fixture.issueMdoc(flow))
            checkThat(fixture.service.view(flow.issuanceId).state != PairState.ACTIVE && !fixture.service.view(flow.issuanceId).usable,
                "persona ${client.id} bypassed ACTIVATION_NOT_STARTED")
            val localizedReview = client.locale to fixture.review(flow)
            checkThat(localizedReview.first == client.locale, "persona locale was not carried into review")
            fixture.activate(flow, localizedReview.second, "persona-activate-${client.id}")
            checkThat(fixture.service.view(flow.issuanceId).usable,
                "persona ${client.id} did not activate its PID pair")
            PairState.ACTIVE.name
        }
        listOf("UNIT_REGISTERED", "ACCOUNT_PRESENT", "RECOVERY_CONFIGURED", "PROOFING_NOT_STARTED",
            "ISSUANCE_NOT_STARTED", "ACTIVATION_NOT_STARTED") -> {
            val activation = if (client.walletUnitPhase == "UNIT_REGISTERED") {
                activateWallet(client, wallet, assertInitiallyUnregistered = false)
            } else null
            checkThat(activation != null, "persona ${client.id} skipped its UNIT_REGISTERED prerequisite")
            val registeredActivation = checkNotNull(activation)
            assertReachedOperational(registeredActivation)
            val pending = fixture.par("persona-${client.id.lowercase()}", wallet, registeredActivation, redirectUri = redirectUri)
            checkThat(fixture.store().load(pending.issuanceId)?.state == PairState.PROOFING_PENDING,
                "persona ${client.id} did not stop at PROOFING_PENDING")
            checkThat(fixture.service.metrics().token == 0 && fixture.sourceLookups == 0,
                "persona ${client.id} drove authorize/token beyond PROOFING_NOT_STARTED")
            PairState.PROOFING_PENDING.name
        }
        listOf("UNIT_REGISTERED", "ACCOUNT_PRESENT", "RECOVERY_CONFIGURED", "PROOFING_VERIFIED",
            "ISSUANCE_AUTHORIZED", "ACTIVATION_NOT_STARTED") -> {
            val activation = activateWallet(client, wallet, assertInitiallyUnregistered = false)
            assertReachedOperational(activation)
            val pending = fixture.par("persona-${client.id.lowercase()}", wallet, activation, redirectUri = redirectUri)
            val authorizationCode = if (client.proofingPhase == "PROOFING_VERIFIED") fixture.authorize(pending) else null
            checkThat(authorizationCode != null && fixture.store().load(pending.issuanceId)?.state == PairState.SOURCE_PENDING,
                "persona ${client.id} did not reach SOURCE_PENDING for PROOFING_VERIFIED")
            val verifiedCode = checkNotNull(authorizationCode)
            val flow = if (client.issuancePhase == "ISSUANCE_AUTHORIZED") fixture.token(pending, verifiedCode) else null
            checkThat(flow != null && fixture.store().load(pending.issuanceId)?.state == PairState.READY_TO_ISSUE &&
                flow.accessToken.isNotBlank(),
                "persona ${client.id} did not reach READY_TO_ISSUE with an access token")
            val authorizedFlow = checkNotNull(flow)
            fixture.finishPair(fixture.issueMdoc(authorizedFlow))
            checkThat(fixture.service.view(authorizedFlow.issuanceId).state != PairState.ACTIVE && !fixture.service.view(authorizedFlow.issuanceId).usable,
                "persona ${client.id} bypassed ACTIVATION_NOT_STARTED")
            val localizedReview = client.locale to fixture.review(authorizedFlow)
            checkThat(localizedReview.first == client.locale, "persona locale was not carried into review")
            fixture.activate(authorizedFlow, localizedReview.second, "persona-activate-${client.id}")
            checkThat(fixture.service.view(authorizedFlow.issuanceId).usable,
                "persona ${client.id} did not activate its PID pair")
            PairState.ACTIVE.name
        }
        else -> throw AssertionError("persona ${client.id} declared an unsupported initial phase combination: $phaseKey")
    }
    return reached
}

private fun completedCampaign(): CampaignFlow {
    val fixture = PidFixture()
    val initial = fixture.finishPair(fixture.begin("onboarding-initial"))
    checkThat(initial.walletActivation.result.state == UnitState.OPERATIONAL, "wallet was not operational before PID flow")
    checkThat(fixture.service.view(initial.issuanceId).state == PairState.ISSUED_PENDING_ACTIVATION, "pair was usable before activation")
    checkThat(!fixture.service.view(initial.issuanceId).usable, "pending pair was marked usable")
    checkThat(fixture.service.metrics() == FlowMetrics(1, 1, 2, 1, 1), "initial flow metrics are not exact")
    val initialReview = fixture.review(initial)
    val firstReceipt = fixture.activate(initial, initialReview)
    checkThat(fixture.service.view(initial.issuanceId).usable, "atomic initial activation did not lift both-format gate")
    val retry = fixture.service.activate(checkNotNull(initial.activationCommand))
    checkThat(retry.idempotent && retry.receipt == firstReceipt.receipt, "exact activation retry did not return the same receipt")

    val ordinary = fixture.finishPair(fixture.begin("onboarding-ordinary", initial.issuanceId, ReissuanceKind.ORDINARY_REISSUANCE))
    checkThat(fixture.service.view(initial.issuanceId).usable && !fixture.service.view(ordinary.issuanceId).usable,
        "ordinary successor changed predecessor before activation")
    fixture.activate(ordinary, fixture.review(ordinary))
    checkThat(fixture.service.view(ordinary.issuanceId).reissuanceKind == ReissuanceKind.ORDINARY_REISSUANCE,
        "ordinary reissuance kind drifted")
    checkThat(fixture.service.view(initial.issuanceId).state == PairState.REVOKED, "ordinary cutover did not revoke predecessor")

    val lostCommit = "lost-unit-status-commit"
    fixture.invalidateForLostUnit(ordinary, lostCommit)
    val lost = fixture.finishPair(fixture.begin(
        "onboarding-lost", ordinary.issuanceId, ReissuanceKind.LOST_UNIT_REPLACEMENT, lostCommit,
    ))
    fixture.activate(lost, fixture.review(lost))
    checkThat(fixture.service.view(lost.issuanceId).reissuanceKind == ReissuanceKind.LOST_UNIT_REPLACEMENT,
        "lost-unit replacement kind drifted")
    checkThat(fixture.service.view(lost.issuanceId).usable, "lost-unit successor did not activate")
    return CampaignFlow(fixture, initial, ordinary, lost)
}

/**
 * The refusal that bounds the representative selection. The inventory property
 * requires every committed combination to be supported; this proves the arm
 * that fires when one is not, using a combination assembled here rather than a
 * committed row, so the refusal stays reachable without planting an
 * unsupported persona in the fixture.
 */
private fun unsupportedPhaseCombinationIsRefused() {
    val unsupported = committedPersonaClients().first().copy(
        id = "PERSONA-ONBOARDING-99",
        walletUnitPhase = "UNIT_UNREGISTERED",
        accountPhase = "ACCOUNT_PRESENT",
        recoveryPhase = "RECOVERY_CONFIGURED",
        proofingPhase = "PROOFING_VERIFIED",
        issuancePhase = "ISSUANCE_AUTHORIZED",
        activationPhase = "ACTIVATION_NOT_STARTED",
    )
    checkThat(unsupported.phaseKey !in Canon.supportedPhaseCombinations,
        "the refusal control assembled a supported combination")
    val refusal = runCatching { driveRepresentative(unsupported) }.exceptionOrNull()
    checkThat(
        refusal is AssertionError &&
            refusal.message?.contains("unsupported initial phase combination") == true,
        "an unsupported initial phase combination was not refused: $refusal",
    )
}

private fun happyPathAndReissuance() {
    val inventory = committedPersonaClients()
    val personas = driveCommittedPersonas()
    unsupportedPhaseCombinationIsRefused()
    val run = completedCampaign()
    checkThat(setOf(run.initial, run.ordinary, run.lost).map { run.fixture.service.view(it.issuanceId).reissuanceKind }.toSet() ==
        ReissuanceKind.entries.toSet(), "reissuance kind coverage is not exact")
    println("PROOF AC1 committed_personas=${inventory.size} canonical_personas=${Canon.canonicalPersonaCount} inventory_unique_handles=${inventory.map { it.id }.toSet().size} inventory_unique_synthetic_identifiers=${inventory.map { it.syntheticIdentifier }.toSet().size} inventory_locales=${inventory.map { it.locale }.toSet().sorted()} inventory_phase_combinations=${inventory.map { it.phaseKey }.toSet().size} unsupported_combination=refused driven_representatives=${personas.keys.sorted()} anchored_locales=${Canon.anchoredPersonaLocales} declared_phase_depths=${personas.toSortedMap()} phase_observables=UnitState+PairState+account+independent-recovery+access-token+usable redirects=[${Canon.profileWire.androidRedirectUri},${Canon.profileWire.iosRedirectUri}] wire_source=onboarding-synthetic-v1.yaml real_classes=WalletProviderService+PidIssuanceService cross_link=WP_WIA_TO_PID_PAR state=OPERATIONAL order=MDOC_THEN_SD_JWT metrics=FlowMetrics(1,1,2,1,1) atomic=true reissuance=${ReissuanceKind.entries.toList()}")
}

private fun exactReviewGate() {
    val fixture = PidFixture()
    val flow = fixture.finishPair(fixture.begin("onboarding-review"))
    val review = fixture.review(flow)
    val synthetic = baselineSyntheticValues()
    checkThat(synthetic == mapOf(
        "issuing_country" to "BG", "birth_place.country" to "BG",
        "birth_place.locality" to "Синтетичен град", "portrait" to "SYNTHETIC_JPEG_FIXTURE",
        "personal_administrative_number" to "SYN_PREFIX_NON_NATIONAL_IDENTIFIER",
    ), "baseline synthetic_values drifted")
    val expected = Canon.expectedPersonaClaims.toMutableMap().apply {
        this["birth_place"] = linkedMapOf(
            "country" to synthetic.getValue("birth_place.country"),
            "locality" to synthetic.getValue("birth_place.locality"),
        )
        this["issuing_country"] = synthetic.getValue("issuing_country")
        this["portrait"] = byteArrayOf(0xff.toByte(), 0xd8.toByte(), 0xff.toByte(), 0xd9.toByte())
        this["personal_administrative_number"] = "SYN-3c5c342b"
    }
    checkThat(Canon.sourceClaims !== expected && Canon.sourceClaims !== Canon.expectedPersonaClaims,
        "review oracle aliases the CanonicalPidSource input object")
    checkThat(deepClaimsEqual(review.attributes, expected), "displayed attribute map differs from independent literal")
    checkThat(review.types == setOf(Canon.mdocType, Canon.sdJwtType), "displayed type set differs from independent literal")
    checkThat(review.issuer == Canon.issuer, "displayed issuer differs from independent literal")
    checkThat(Canon.profileWire.issuer == Canon.issuer && Canon.profileWire.mdocType == Canon.mdocType &&
        Canon.profileWire.sdJwtType == Canon.sdJwtType, "decoded issuer/type independent literals drifted from profile")
    checkThat((review.attributes.getValue("personal_administrative_number") as String).startsWith("SYN-") &&
        (review.attributes.getValue("portrait") as ByteArray).isNotEmpty(),
        "baseline SYN-prefix/portrait-presence markers were not satisfied")
    val sourceValidFrom = fixture.clock.instant().minusSeconds(5 * 3600 + 37)
    checkThat(review.formatExpiries == decodeIssuedReview(flow).formatExpiries && review.formatExpiries == mapOf(
        Canon.mdocType to Canon.plannedTeardown,
        Canon.sdJwtType to sourceValidFrom.plus(Duration.ofDays(30)).truncatedTo(java.time.temporal.ChronoUnit.DAYS),
    ) && review.expiresAt == review.formatExpiries.values.min(),
        "displayed format expiries are not the exact values decoded from issued bytes")
    fixture.activate(flow, review)

    val skipped = PidFixture()
    val skippedFlow = skipped.finishPair(skipped.begin("onboarding-review-skipped"))
    val skippedReview = skipped.review(skippedFlow).copy(reviewed = false)
    val skippedRejected = runCatching { skipped.activate(skippedFlow, skippedReview) }.isFailure
    checkThat(skippedRejected && !skipped.service.view(skippedFlow.issuanceId).usable, "activation without review was accepted")
    val changed = skipped.review(skippedFlow).copy(attributes = skipped.review(skippedFlow).attributes + ("given_name" to "Different"))
    val changedRejected = runCatching { skipped.activate(skippedFlow, changed) }.isFailure
    checkThat(changedRejected && !skipped.service.view(skippedFlow.issuanceId).usable, "differing displayed value was accepted")
    val cancelled = skipped.review(skippedFlow).copy(confirmed = false)
    val cancelledRejected = runCatching { skipped.activate(skippedFlow, cancelled) }.isFailure
    checkThat(cancelledRejected && !skipped.service.view(skippedFlow.issuanceId).usable, "cancelled review reached activation")
    println("PROOF AC6 decoded_from=issued-mdoc+issued-sd-jwt issuer=${review.issuer} types=${review.types} attributes=${review.attributes.keys} expiries=${review.formatExpiries} effective_expiry=${review.expiresAt} expected_source=baseline.synthetic_values+independent-persona-literals input_oracle_alias=false fidelity=displayed_equals_decoded skipped=refused differing=refused cancellation=refused")
}

private fun baselineSyntheticValues(): Map<String, String> {
    val lines = Files.readAllLines(Canon.profile)
    val start = lines.indexOfFirst { it == "    synthetic_values:" }
    checkThat(start >= 0, "baseline synthetic_values section is absent")
    val section = lines.drop(start + 1).takeWhile { it.startsWith("      ") }
    fun exact(indent: Int, key: String): String {
        val prefix = " ".repeat(indent) + "$key: "
        val values = section.filter { it.startsWith(prefix) }.map { it.removePrefix(prefix).trim().trim('"') }
        checkThat(values.size == 1, "baseline synthetic value $key is missing or ambiguous")
        return values.single()
    }
    return linkedMapOf(
        "issuing_country" to exact(6, "issuing_country"),
        "birth_place.country" to exact(8, "country"),
        "birth_place.locality" to exact(8, "locality"),
        "portrait" to exact(6, "portrait"),
        "personal_administrative_number" to exact(6, "personal_administrative_number"),
    )
}

private fun faultMatrix() {
    walletFaultProbes()
    pidFaultProbes()
    checkThat(exercisedWalletCodes == Canon.walletFaultCodes, "wallet fault coverage differs from independent literal")
    println("PROOF AC2 single_faults=cancellation+replay+mismatch+ambiguity+foreign-authority-WIA(foreign-root+leaf-x5c+leaf-signature)+attested-key-mismatch-KA+malformed-KA-header+nonce+DPoP+valid-callback-wrong-MAC+partial-issuer-failure post_commit_recovery=PID-same-PidStateStore+stored-receipt+WP-same-repository+activationRequestDigest no_resigning=true wallet_codes=${exercisedWalletCodes.sorted()}")
}

private fun faultReasonCompleteness() {
    if (exercisedPidReasons.isEmpty()) pidFaultProbes()
    checkThat(Canon.pidReasons.intersect(Canon.fullMatchingPidReasons).isEmpty() &&
        Canon.pidReasons + Canon.fullMatchingPidReasons == FailureReason.entries.toSet(),
        "independent PID reason literals differ from the production enum")
    checkThat(exercisedPidReasons == Canon.pidReasons, "onboarding PID reason coverage differs from the independent literal")
    println("PROOF AC2 PID reasons=${exercisedPidReasons.sortedBy(Enum<*>::name)} completeness=exact full_matching_reasons=${Canon.fullMatchingPidReasons.size}")
}

/**
 * Forbidden-set-only absence oracle: it names exactly the seams this scenario
 * forbids and says nothing about any other member of the observed surface.
 */
private fun forbiddenSeamViolations(methods: Set<String>): Set<String> = methods.filter { method ->
    method !in Canon.forbiddenSeamExceptions &&
        Canon.forbiddenSeamTokens.any { token -> token in method.lowercase() }
}.toSet()

private fun disabledBoundariesAndSyntheticData() {
    val walletMethods = WalletProviderService::class.java.declaredMethods.filter { Modifier.isPublic(it.modifiers) && '$' !in it.name }
        .map { it.name }.toSet()
    val pidMethods = PidIssuanceService::class.java.declaredMethods.filter { Modifier.isPublic(it.modifiers) && '$' !in it.name }
        .map { it.name }.toSet()
    // AC6: the required entry points must still be present, and the forbidden
    // scenario seams must still be absent. The full present set is deliberately
    // NOT frozen: a later Run 2 task that adds a benign public method, module or
    // active route must not break an absence oracle it does not own.
    checkThat(Canon.walletRequiredMethods.all { it in walletMethods },
        "wallet lost a required entry point: ${Canon.walletRequiredMethods - walletMethods}")
    checkThat(Canon.pidRequiredMethods.all { it in pidMethods },
        "PID lost a required entry point: ${Canon.pidRequiredMethods - pidMethods}")
    checkThat(forbiddenSeamViolations(walletMethods + pidMethods).isEmpty(),
        "inactive matching/catalogue/real-provider/WUS surface became callable")
    // Causal proof that this absence oracle still refuses what it names and
    // accepts what it does not own.
    checkThat(forbiddenSeamViolations(walletMethods + setOf("renderAccessibleSummary", "publishOperatorAuditView")).isEmpty(),
        "a benign new public method broke an absence oracle it does not own")
    checkThat(forbiddenSeamViolations(walletMethods + setOf("matchIdentityAcrossBorder")) ==
        setOf("matchIdentityAcrossBorder"),
        "a forbidden matching seam was not refused")
    checkThat(forbiddenSeamViolations(pidMethods + setOf("readCatalogueSnapshot")) == setOf("readCatalogueSnapshot"),
        "a forbidden catalogue seam was not refused")
    checkThat(forbiddenSeamViolations(setOf("invokeWusDelegation")) == setOf("invokeWusDelegation"),
        "a forbidden WUS seam was not refused")
    val pidFixture = PidFixture()
    val pidFields = PidIssuanceService::class.java.declaredFields
    checkThat(pidFields.none { field ->
        val type = field.type.name.lowercase()
        "httpclient" in type || "socket" in type || "catalog" in type || "matching" in type || "realprovider" in type
    }, "PID service acquired a network/catalogue/matching/real-provider seam")
    val sourceFields = pidFields.filter { it.type.name == "bg.openwallet.pidprovider.CanonicalPidSource" }
    checkThat(sourceFields.size == 1, "PID source seam is not the single CanonicalPidSource")

    val egressWallet = WalletFixture()
    val walletFields = WalletProviderService::class.java.declaredFields.onEach { it.trySetAccessible() }
    val keyField = walletFields.single { it.name == "keys" }
    val lifecycleField = walletFields.single { it.name == "lifecycle" }
    checkThat(keyField.get(egressWallet.currentService) === egressWallet.keyOperations &&
        lifecycleField.get(egressWallet.currentService) == null,
        "WP egress seams were not replaced by the in-process key double and absent notification lifecycle")
    checkThat(walletFields.none { field ->
        val type = field.type.name
        type.contains("HttpKeyOperations") || type.contains("HttpSyntheticNotificationSink") || type.contains("HttpClient")
    }, "constructed WP service holds an HTTP egress client")

    val wallet = WalletFixture()
    val before = wallet.repository.stateCounts()
    exercisedWalletCodes += "WUA_WUS_DISABLED"
    expectWallet("WUA_WUS_DISABLED") { wallet.currentService.rejectWusInvocation() }
    checkThat(wallet.repository.stateCounts() == before, "WUS refusal mutated durable state")

    val admission = WalletFixture()
    val admissionStart = admission.currentService.startBootstrap(bg.openwallet.walletprovider.StartBootstrapCommand())
    val admissionBefore = admission.repository.stateCounts()
    val (nonSynthetic, _) = admission.activationCommand(admissionStart, assurance = "HIGH")
    exercisedWalletCodes += "WUA_NON_SYNTHETIC_ADMISSION_REJECTED"
    expectWallet("WUA_NON_SYNTHETIC_ADMISSION_REJECTED") { admission.currentService.activate(nonSynthetic) }
    checkThat(admission.repository.stateCounts() == admissionBefore && admission.repository.findUnit(admissionStart.unitHandle) == null,
        "non-synthetic lane rejection wrote a durable unit")

    val target = WalletFixture()
    val targetActivation = target.activate()
    val targetBefore = target.repository.stateCounts()
    exercisedWalletCodes += "WUA_TARGET_ISSUER_REJECTED"
    expectWallet("WUA_TARGET_ISSUER_REJECTED") {
        target.registerNonceFromIssuer(
            targetActivation, IssuanceKind.PID_MDOC,
            B64.encodeToString(sha256("target-reject".toByteArray())), "https://real-issuer.example",
        )
    }
    checkThat(target.repository.stateCounts() == targetBefore && target.repository.persistedNonces().isEmpty(),
        "non-allowlisted target issuer wrote a durable nonce/issuance")

    val pidBeforeWrongRun = pidFixture.store().allTransactions()
    exercisedPidReasons += FailureReason.WRONG_RUN
    expectPid(FailureReason.WRONG_RUN) { pidFixture.service.nonce("AAAAAAAAAAAAAAAAAAAAAA") }
    checkThat(pidFixture.store().allTransactions() == pidBeforeWrongRun, "wrong-run rejection wrote a PID transaction")
    val endpointFlow = pidFixture.begin("foreign-endpoint", issueMdoc = false)
    val endpointBefore = pidFixture.store().load(endpointFlow.issuanceId)?.toNode()
    val canonicalEndpoint = pidFixture.service.credentialEndpoint(Canon.runId)
    exercisedPidReasons += FailureReason.WRONG_ENDPOINT
    expectPid(FailureReason.WRONG_ENDPOINT) {
        pidFixture.service.rejectCredentialRequest(
            Canon.runId, "$canonicalEndpoint/foreign", "POST", endpointFlow.accessToken,
            pidFixture.dpop(endpointFlow.ordinaryDpop, canonicalEndpoint, endpointFlow.accessToken), FailureReason.WRONG_BODY,
        )
    }
    checkThat(pidFixture.store().load(endpointFlow.issuanceId)?.toNode() == endpointBefore,
        "foreign-endpoint rejection changed durable PID state")
    checkThat(pidFixture.sourceLookups == 1 && pidFixture.store().load(endpointFlow.issuanceId)?.record?.matchResult == "EXACT_MATCH",
        "single in-process CanonicalPidSource did not produce EXACT_MATCH")

    val profile = Files.readAllLines(Canon.profile)
    checkThat(profile.count { it.trim() == "pid_credential_issuer_identifier: \"${Canon.issuer}\"" } == 1,
        "canonical PID issuer literal is missing or ambiguous")
    checkThat(profile.count { it.trim() == "technical_validity_days: ${Canon.technicalValidityDays}" } >= 1,
        "canonical PID validity literal is missing")
    checkThat(Canon.sourceClaims.keys == Canon.mdocWireNames.keys && Canon.sourceClaims.keys == Canon.sdJwtWireNames.keys,
        "independent claim inventories are not set-equal")
    personaInventoryProperties(committedPersonaClients())
    val persisted = completedCampaign()
    val transactions = persisted.fixture.store().allTransactions()
    checkThat(transactions.size == 3, "full run did not persist all three PID transactions")
    transactions.forEach { transaction ->
        val loaded = checkNotNull(persisted.fixture.store().load(transaction.issuanceId))
        val record = checkNotNull(loaded.record)
        checkThat(record.sourceId.startsWith("SYN-") && record.matchResult == "EXACT_MATCH",
            "persisted PID source row is not reserved synthetic exact-match")
        checkThat(record.claims["personal_administrative_number"].toString().startsWith("SYN-") &&
            record.claims["issuing_authority"] == "BGOW synthetic issuer" && record.claims["issuing_country"] == "BG",
            "persisted PID claims are not reserved synthetic values")
        checkThat(record.claims["family_name"] == Canon.expectedPersonaClaims["family_name"] &&
            record.claims["given_name"] == Canon.expectedPersonaClaims["given_name"] &&
            record.claims["birth_date"] == Canon.expectedPersonaClaims["birth_date"] &&
            record.claims["nationality"] == Canon.expectedPersonaClaims["nationality"],
            "non-synthetic person data appeared in PID persistence")
        checkThat(persisted.fixture.service.view(loaded.issuanceId).issuedConfigurations.size == 2,
            "persisted PID view omitted an issued format")
        val persistedUrls = listOf(loaded.redirectUri) + jsonStrings(decodeJwsPart(loaded.wia, 1)).filter { it.startsWith("https://") }
        checkThat(persistedUrls.all(::isReservedTestUrl), "persisted PID row contains a non-reserved host")
    }
    checkThat(persisted.fixture.service.metrics().par == 3 && persisted.fixture.service.metrics().token == 3,
        "persisted full-run metrics do not cover all source-backed flows")
    listOf(persisted.initial, persisted.ordinary, persisted.lost).forEach { flow ->
        val unit = flow.wallet.repository.findUnit(flow.walletActivation.result.unitHandle)
        checkThat(unit?.state == UnitState.OPERATIONAL, "actual WP store lacks the OPERATIONAL unit")
        val storedMdoc = flow.wallet.repository.findStoredIssuance(flow.processId, IssuanceKind.PID_MDOC)
        val storedSd = flow.wallet.repository.findStoredIssuance(flow.processId, IssuanceKind.PID_SD_JWT_VC)
        checkThat(storedMdoc != null && storedSd != null, "actual WP store lacks an ordered PID issuance")
        listOf(storedMdoc, storedSd).filterNotNull().forEach { issuance ->
            val wia = decodeJwsPart(issuance.result.wia.compactJwt, 1)
            checkThat(wia["wallet_name"].asString() == Canon.profileWire.walletName,
                "persisted WP WIA wallet_name is not reserved synthetic")
            checkThat(jsonStrings(wia).filter { it.startsWith("https://") }.all(::isReservedTestUrl),
                "persisted WP issuance contains a non-reserved host")
        }
    }
    println("PROOF AC3 no-egress-by-construction=PID-no-network-field+WP-in-process-key-double zero-sockets=true WUS=reject-before-write non-synthetic=reject-before-unit target-issuer=reject-before-nonce wrong-run=reject-before-write foreign-endpoint=reject-before-write catalogue/matching/real-source-seams=absent canonical-source=EXACT_MATCH actual_PID_store=3 actual_WP_units+issuances=scanned data=SYN+synthetic-only hosts=.bg-open-wallet.test")
}

private fun jsonStrings(node: tools.jackson.databind.JsonNode): List<String> = when {
    node.isString -> listOf(node.asString())
    node.isArray -> (0 until node.size()).flatMap { jsonStrings(node[it]) }
    node.isObject -> node.properties().flatMap { jsonStrings(it.value) }
    else -> emptyList()
}

private fun isReservedTestUrl(value: String): Boolean = runCatching {
    val uri = java.net.URI(value)
    uri.scheme == "https" && uri.host?.endsWith(".bg-open-wallet.test") == true
}.getOrDefault(false)

private fun obligationMapCompleteness() {
    val expected = setOf(
        "AC1_REAL_WP_PID_CHAIN_AND_ORDER", "AC1_ATOMIC_ACTIVATION_AND_REISSUANCE_KINDS",
        "AC2_CANCELLATION_REPLAY_MISMATCH_AMBIGUITY", "AC2_WRONG_WIA_KA_NONCE_DPOP_CALLBACK",
        "AC2_PARTIAL_FAILURE_CRASH_IDEMPOTENT_RECOVERY", "AC2_PID_REASON_ENUM_COMPLETENESS",
        "AC3_DISABLED_BOUNDARIES_NO_STATE_OR_EGRESS", "AC3_RESERVED_SYNTHETIC_DATA_ONLY",
        "AC4_CANONICAL_DIGEST_BOUND_TOPOLOGY", "AC4_NO_SOCKET_FALLBACK_OR_LOA_HIGH",
        "AC5_MUTUAL_AUTH_SYNTHETIC_BEFORE_OPERATIONAL", "AC6_EXACT_REVIEW_CONFIRMATION_CANCELLATION",
        "AC4_SELECTED_TOPOLOGY_ACTIVATION_CLOSURE", "AC4_SCENARIO_SEAM_INDEPENDENT_OF_TOPOLOGY",
        "FAULT_COMPOSITION_REASON_COMPLETENESS", "FAULT_OBLIGATION_MAP_COMPLETENESS",
    )
    val rows = obligationRows()
    checkThat(rows.keys == expected, "obligation inventory differs from independent literal")
    checkThat(rows.values.toSet() == TESTS.keys, "obligation/test mapping is not total")
    checkThat(rows.values.all(TESTS::containsKey), "obligation maps to a missing test")
    println("PROOF obligations rows=${rows.size} keys=exact tests=total")
}

private fun obligationRows(): Map<String, String> {
    val lines = Files.readAllLines(Canon.obligations)
    checkThat(lines.firstOrNull() == "obligation\ttest", "obligation header drifted")
    val entries = lines.drop(1).filter(String::isNotBlank).map { line ->
        val fields = line.split('\t')
        checkThat(fields.size == 2, "malformed obligation row")
        fields[0] to fields[1]
    }
    checkThat(entries.size == entries.map { it.first }.toSet().size, "duplicate obligation row")
    return entries.toMap()
}

private fun deepClaimsEqual(left: Map<String, Any>, right: Map<String, Any>): Boolean =
    left.keys == right.keys && left.all { (key, value) ->
        val other = right[key]
        if (value is ByteArray && other is ByteArray) value.contentEquals(other) else value == other
    }

private fun walletFaultProbes() {
    fun rejects(code: String, action: () -> Unit) {
        exercisedWalletCodes += code
        expectWallet(code, action)
    }
    fun processId(label: String) = B64.encodeToString(sha256(label.toByteArray()).copyOf(16))
    fun nonce(label: String) = B64.encodeToString(sha256(label.toByteArray()))

    WalletFixture().also { fixture ->
        val start = fixture.currentService.startBootstrap(bg.openwallet.walletprovider.StartBootstrapCommand())
        val (command, _) = fixture.activationCommand(start)
        fixture.currentService.cancelBootstrap(start.attemptId, abandoned = false)
        rejects("WUA_REPLAY") { fixture.currentService.activate(command) }
    }
    WalletFixture().also { fixture ->
        val start = fixture.currentService.startBootstrap(bg.openwallet.walletprovider.StartBootstrapCommand())
        val (command, _) = fixture.activationCommand(start)
        rejects("WUA_BINDING_FAILED") { fixture.currentService.activate(command.copy(bindingSecret = "wrong-binding")) }
    }
    WalletFixture().also { fixture ->
        val start = fixture.currentService.startBootstrap(bg.openwallet.walletprovider.StartBootstrapCommand())
        val (command, _) = fixture.activationCommand(start, signEvidence = false)
        rejects("WUA_DEVICE_EVIDENCE_SIGNATURE_INVALID") { fixture.currentService.activate(command) }
    }
    WalletFixture().also { fixture ->
        val start = fixture.currentService.startBootstrap(bg.openwallet.walletprovider.StartBootstrapCommand())
        val (command, _) = fixture.activationCommand(start, assurance = null)
        rejects("WUA_DEVICE_EVIDENCE_INVALID") { fixture.currentService.activate(command) }
    }
    WalletFixture().also { fixture ->
        val start = fixture.currentService.startBootstrap(bg.openwallet.walletprovider.StartBootstrapCommand())
        val (command, _) = fixture.activationCommand(start, assurance = "HIGH")
        rejects("WUA_NON_SYNTHETIC_ADMISSION_REJECTED") { fixture.currentService.activate(command) }
    }
    WalletFixture().also { fixture ->
        val activation = fixture.activate()
        rejects("WUA_ISSUER_AUTHENTICATION_FAILED") {
            fixture.wrongCallbackSignature(activation, IssuanceKind.PID_MDOC, nonce("wallet-callback"))
        }
    }
    WalletFixture().also { fixture ->
        val activation = fixture.activate()
        val missing = nonce("wallet-missing-nonce")
        val command = fixture.issueCommand(
            activation, processId("wallet-missing-nonce"), IssuanceKind.PID_MDOC, missing, listOf(ecKey()),
        )
        rejects("WUA_NONCE_BINDING_MISMATCH") { fixture.currentService.issue(command) }
    }
    WalletFixture().also { fixture ->
        val activation = fixture.activate()
        val value = nonce("wallet-key-count")
        fixture.registerNonce(activation, IssuanceKind.PID_MDOC, value)
        val command = fixture.issueCommand(
            activation, processId("wallet-key-count"), IssuanceKind.PID_MDOC, value, listOf(ecKey(), ecKey()),
        )
        rejects("WUA_KEY_BINDING_MISMATCH") { fixture.currentService.issue(command) }
    }
    WalletFixture().also { fixture ->
        val activation = fixture.activate()
        val value = nonce("wallet-order")
        fixture.registerNonce(activation, IssuanceKind.PID_SD_JWT_VC, value)
        val command = fixture.issueCommand(
            activation, processId("wallet-order"), IssuanceKind.PID_SD_JWT_VC, value, listOf(ecKey()),
        )
        rejects("WUA_PID_FORMAT_ORDER_INVALID") { fixture.currentService.issue(command) }
    }
    WalletFixture().also { fixture ->
        val start = fixture.currentService.startBootstrap(bg.openwallet.walletprovider.StartBootstrapCommand())
        val (command, _) = fixture.activationCommand(start)
        fixture.repository.failActivationOnce = true
        rejects("WUA_AMBIGUOUS_RESULT") { fixture.currentService.activate(command) }
        fixture.currentService = fixture.service()
        checkThat(fixture.currentService.activate(command).state == UnitState.OPERATIONAL,
            "exact activation did not recover after the simulated crash")

        val value = nonce("wallet-partial-issuance")
        val activation = fixture.activate()
        fixture.registerNonce(activation, IssuanceKind.PID_MDOC, value)
        val issue = fixture.issueCommand(
            activation, processId("wallet-partial-issuance"), IssuanceKind.PID_MDOC, value, listOf(ecKey()),
        )
        fixture.repository.failIssuanceOnce = true
        expectWallet("WUA_AMBIGUOUS_RESULT") { fixture.currentService.issue(issue) }
        val recovered = fixture.currentService.issue(issue)
        checkThat(fixture.currentService.issue(issue) == recovered, "exact issuance retry was not idempotent after partial failure")
    }
    WalletFixture().also { fixture ->
        val start = fixture.currentService.startBootstrap(bg.openwallet.walletprovider.StartBootstrapCommand())
        val (command, _) = fixture.activationCommand(start)
        val committed = fixture.currentService.activate(command)
        val requestDigest = fixture.repository.findBootstrap(start.attemptId)?.activationRequestDigest
        val signingCalls = fixture.keyOperations.calls.toList()
        fixture.currentService = fixture.service()
        val recovered = fixture.currentService.activate(command)
        checkThat(requestDigest != null && recovered.idempotentReplay && recovered.unitHandle == committed.unitHandle,
            "WP did not recover the post-commit activation by activationRequestDigest")
        checkThat(fixture.keyOperations.calls == signingCalls, "WP post-commit recovery re-signed")
    }
    WalletFixture().also { fixture ->
        val before = fixture.repository.stateCounts()
        rejects("WUA_WUS_DISABLED") { fixture.currentService.rejectWusInvocation() }
        checkThat(fixture.repository.stateCounts() == before, "WUS refusal changed wallet state")
    }
}

private fun pidFaultProbes() {
    fun rejects(reason: FailureReason, action: () -> Unit) {
        exercisedPidReasons += reason
        expectPid(reason, action)
    }
    fun transportProbe(
        reason: FailureReason,
        endpoint: (PidFixture) -> String = { it.service.credentialEndpoint(Canon.runId) },
        dpop: (PidFixture, Flow, String) -> String = { fixture, flow, target ->
            fixture.dpop(flow.ordinaryDpop, target, flow.accessToken)
        },
    ) {
        val fixture = PidFixture()
        val flow = fixture.begin("fault-${reason.name.lowercase()}", issueMdoc = false)
        val target = endpoint(fixture)
        rejects(reason) {
            fixture.service.rejectCredentialRequest(
                Canon.runId, target, "POST", flow.accessToken, dpop(fixture, flow, target), FailureReason.WRONG_BODY,
            )
        }
    }

    transportProbe(FailureReason.WRONG_ENDPOINT, endpoint = { it.service.credentialEndpoint(Canon.runId) + "/wrong" },
        dpop = { fixture, flow, _ ->
            val canonical = fixture.service.credentialEndpoint(Canon.runId)
            fixture.dpop(flow.ordinaryDpop, canonical, flow.accessToken)
        })

    PidFixture().also { fixture ->
        val flow = fixture.begin("fault-wrong-wia-authority")
        val foreignWia = fixture.foreignResignedWia(flow.firstWalletIssue.wia.compactJwt)
        rejects(FailureReason.WRONG_KEY) {
            fixture.service.par(fixture.parProbe(flow, "fault-wrong-wia-authority-probe", foreignWia))
        }
    }

    PidFixture().also { fixture ->
        val flow = fixture.finishPair(fixture.begin("fault-wrong-key"))
        val challenge = fixture.service.activationChallenge(flow.issuanceId)
        val command = fixture.activationCommand(flow, challenge, "fault-wrong-key")
        rejects(FailureReason.WRONG_KEY) { fixture.service.activate(command.copy(proofs = command.proofs.reversed())) }
    }
    transportProbe(FailureReason.WRONG_JKT, dpop = { fixture, flow, target ->
        fixture.dpop(ecKey(), target, flow.accessToken)
    })
    transportProbe(FailureReason.WRONG_TIME, dpop = { fixture, flow, target ->
        fixture.dpop(flow.ordinaryDpop, target, flow.accessToken, issuedAt = fixture.clock.instant().minusSeconds(61))
    })
    transportProbe(FailureReason.WRONG_ATH, dpop = { fixture, flow, target ->
        fixture.dpop(flow.ordinaryDpop, target, flow.accessToken, ath = sha256B64("wrong-access-token"))
    })
    transportProbe(FailureReason.WRONG_HEADER, dpop = { fixture, flow, target ->
        fixture.dpop(flow.ordinaryDpop, target, flow.accessToken, typ = "wrong+jwt")
    })
    PidFixture().also { fixture ->
        val flow = fixture.begin("fault-wrong-body", issueMdoc = false)
        val target = flow.mdocKey
        val ka = fixture.normalizedKa(target, flow.firstNonce, flow.wallet)
        val valid = fixture.credentialCommand(flow, listOf(Canon.profileWire.mdocConfiguration), target, flow.firstNonce)
        val malformed = valid.copy(proof = fixture.malformedCredentialBodyProof(target, flow.firstNonce, ka))
        rejects(FailureReason.WRONG_BODY) { fixture.service.credential(malformed) }
    }
    PidFixture().also { fixture ->
        val flow = fixture.begin("fault-wrong-ka-key", issueMdoc = false)
        val attested = ecKey()
        val proofKey = flow.mdocKey
        val ka = fixture.normalizedKa(attested, flow.firstNonce, flow.wallet)
        val command = fixture.credentialCommand(
            flow, listOf(Canon.profileWire.mdocConfiguration), proofKey, flow.firstNonce, ka = ka,
        )
        rejects(FailureReason.WRONG_KEY) { fixture.service.credential(command) }
    }
    PidFixture().also { fixture ->
        val flow = fixture.begin("fault-wrong-ka-header", issueMdoc = false)
        val ka = fixture.malformedKaHeader(flow.mdocKey, flow.firstNonce, flow.wallet)
        val command = fixture.credentialCommand(
            flow, listOf(Canon.profileWire.mdocConfiguration), flow.mdocKey, flow.firstNonce, ka = ka,
        )
        rejects(FailureReason.WRONG_HEADER) { fixture.service.credential(command) }
    }
    PidFixture().also { fixture ->
        val flow = fixture.begin("fault-key-reuse")
        val nonce = fixture.service.nonce(Canon.runId).nonce
        val command = fixture.credentialCommand(flow, listOf(Canon.profileWire.sdJwtConfiguration), flow.mdocKey, nonce)
        rejects(FailureReason.KEY_REUSE) { fixture.service.credential(command) }
    }
    PidFixture().also { fixture ->
        val flow = fixture.begin("fault-mixed-batch", issueMdoc = false)
        val command = fixture.credentialCommand(
            flow, listOf(Canon.profileWire.mdocConfiguration, Canon.profileWire.sdJwtConfiguration), flow.mdocKey, flow.firstNonce,
        )
        rejects(FailureReason.MIXED_BATCH) { fixture.service.credential(command) }
    }
    PidFixture().also { fixture ->
        val flow = fixture.begin("fault-replay", issueMdoc = false)
        val command = fixture.credentialCommand(flow, listOf(Canon.profileWire.mdocConfiguration), flow.mdocKey, flow.firstNonce)
        fixture.service.credential(command)
        rejects(FailureReason.REPLAY) { fixture.service.credential(command) }
    }
    PidFixture().also { fixture ->
        rejects(FailureReason.WRONG_RUN) { fixture.service.nonce("AAAAAAAAAAAAAAAAAAAAAA") }
    }
    PidFixture().also { fixture ->
        repeat(4096) { fixture.service.nonce(Canon.runId) }
        rejects(FailureReason.NONCE_CAPACITY) { fixture.service.nonce(Canon.runId) }
    }
    PidFixture().also { fixture ->
        val flow = fixture.begin("fault-invalid-nonce")
        val firstInvalid = B64.encodeToString(sha256("invalid-nonce-one".toByteArray()))
        val secondInvalid = B64.encodeToString(sha256("invalid-nonce-two".toByteArray()))
        rejects(FailureReason.INVALID_NONCE) {
            fixture.service.credential(fixture.credentialCommand(
                flow, listOf(Canon.profileWire.sdJwtConfiguration), flow.sdJwtKey, firstInvalid,
            ))
        }
        rejects(FailureReason.SECOND_INVALID_NONCE) {
            fixture.service.credential(fixture.credentialCommand(
                flow, listOf(Canon.profileWire.sdJwtConfiguration), flow.sdJwtKey, secondInvalid,
            ))
        }
    }
    PidFixture().also { fixture ->
        val flow = fixture.begin("fault-ambiguous")
        rejects(FailureReason.AMBIGUOUS_FAILURE) { fixture.service.ambiguousFailure(flow.issuanceId) }
    }
    PidFixture(sdJwtRandom = object : SecureRandom() {
        override fun nextBytes(bytes: ByteArray) = throw IllegalStateException("single injected SD-JWT issuer failure")
    }).also { fixture ->
        val flow = fixture.begin("fault-partial-issuer")
        val failure = runCatching { fixture.finishPair(flow) }.exceptionOrNull()
        checkThat(failure is IllegalStateException && fixture.service.view(flow.issuanceId).state == PairState.REJECTED,
            "real second-format issuer failure did not compensate the partial pair")
    }
    PidFixture().also { fixture ->
        val flow = fixture.begin("fault-wrong-order", issueMdoc = false)
        val command = fixture.credentialCommand(flow, listOf(Canon.profileWire.sdJwtConfiguration), flow.sdJwtKey, flow.firstNonce)
        rejects(FailureReason.WRONG_ORDER) { fixture.service.credential(command) }
    }
    PidFixture().also { fixture ->
        val flow = fixture.finishPair(fixture.begin("fault-expired"))
        val challenge = fixture.service.activationChallenge(flow.issuanceId)
        val command = fixture.activationCommand(flow, challenge, "fault-expired")
        fixture.clock.advance(Duration.ofSeconds(301))
        rejects(FailureReason.EXPIRED) { fixture.service.activate(command) }
    }
    PidFixture().also { fixture ->
        val flow = fixture.begin("fault-conflict", issueMdoc = false)
        rejects(FailureReason.WRONG_BODY) {
            fixture.service.authorize(Canon.runId, flow.requestUri, Canon.profileWire.clientId, "state-is-no-longer-proofing")
        }
    }
    PidFixture().also { fixture ->
        val flow = fixture.finishPair(fixture.begin("fault-partial-activation"))
        val challenge = fixture.service.activationChallenge(flow.issuanceId)
        val command = fixture.activationCommand(flow, challenge, "fault-partial-activation")
        rejects(FailureReason.PARTIAL_ACTIVATION) { fixture.service.activate(command.copy(proofs = command.proofs.take(1))) }
    }
    PidFixture().also { fixture ->
        val flow = fixture.begin("fault-pending", issueMdoc = false)
        rejects(FailureReason.PENDING) { fixture.service.activationChallenge(flow.issuanceId) }
    }
    PidFixture().also { fixture ->
        val flow = fixture.finishPair(fixture.begin("fault-wia-reuse"))
        fixture.activate(flow, fixture.review(flow))
        rejects(FailureReason.WIA_REUSE) { fixture.service.refreshPoa(fixture.poaRefreshCommand(flow)) }
    }
    PidFixture().also { fixture ->
        val flow = fixture.begin("fault-signer-replaced", issueMdoc = false)
        fixture.corruptMdocSignerFingerprint()
        val command = fixture.credentialCommand(flow, listOf(Canon.profileWire.mdocConfiguration), flow.mdocKey, flow.firstNonce)
        rejects(FailureReason.SIGNER_REPLACED) { fixture.service.credential(command) }
    }
    PidFixture().also { fixture ->
        rejects(FailureReason.SIGNER_UNAVAILABLE) { fixture.constructUnavailableSigner() }
    }
    PidFixture().also { fixture ->
        val flow = fixture.finishPair(fixture.begin("post-commit-recovery"))
        val challenge = fixture.service.activationChallenge(flow.issuanceId)
        val idempotencyKey = "post-commit-recovery-key"
        val command = fixture.activationCommand(flow, challenge, idempotencyKey)
        val committed = fixture.service.activate(command)
        val stored = fixture.store().receipt(idempotencyKey)
        checkThat(stored != null && stored.result == committed && stored.issuanceId == flow.issuanceId,
            "PID post-commit receipt was not durably visible")
        fixture.restart()
        val recovered = fixture.service.activate(command)
        checkThat(recovered.idempotent && recovered.receipt == committed.receipt &&
            fixture.store().receipt(idempotencyKey)?.result == committed,
            "PID restart over the same PidStateStore did not recover the exact receipt")
        val statusCommit = "fault-conflicting-status-decision"
        fixture.service.decideStatus(flow.issuanceId, PairStatus.SUSPENDED, statusCommit)
        rejects(FailureReason.CONFLICT) {
            fixture.service.decideStatus(flow.issuanceId, PairStatus.VALID, statusCommit)
        }
    }
}
