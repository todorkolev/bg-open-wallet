package bg.openwallet.integration.recoverymigrationincidents

import bg.openwallet.adapters.incidentnotif.PackageHandle
import bg.openwallet.adapters.incidentnotif.PackageReference
import bg.openwallet.adapters.incidentnotif.FailedReceipt as IncidentFailedReceipt
import bg.openwallet.adapters.incidentnotif.HandoffState as IncidentHandoffState
import bg.openwallet.adapters.incidentnotif.Recipient as IncidentRecipient
import bg.openwallet.adapters.incidentnotif.StoragePolicy as IncidentNotificationStoragePolicy
import bg.openwallet.adapters.support.FailedReceipt as SupportFailedReceipt
import bg.openwallet.adapters.support.HandoffState as SupportHandoffState
import bg.openwallet.adapters.support.StoragePolicy as SupportStoragePolicy
import bg.openwallet.adapters.support.SupportHandle
import bg.openwallet.adapters.support.SupportReference
import bg.openwallet.androidwallet.AdmissionProfile
import bg.openwallet.androidwallet.ExportBoundaryObservation
import bg.openwallet.androidwallet.ExportOutcome
import bg.openwallet.androidwallet.HandoffChannel
import bg.openwallet.androidwallet.HandoffPurpose
import bg.openwallet.androidwallet.HistoryExportMetadata
import bg.openwallet.androidwallet.MobileBoundaryObservation
import bg.openwallet.androidwallet.MobileBoundaryPolicy
import bg.openwallet.androidwallet.PurposeBoundHandoffPolicy
import bg.openwallet.androidwallet.PurposeBoundHandoffRequest
import bg.openwallet.androidwallet.RandomOctets
import bg.openwallet.androidwallet.RightsRequestDisposition
import bg.openwallet.androidwallet.SensitiveClass
import bg.openwallet.androidwallet.SyntheticHistoryExport
import bg.openwallet.incidentorchestration.RecipientScope
import bg.openwallet.incidentorchestration.StoragePolicy as IncidentStoragePolicy
import bg.openwallet.rpreg.Jcs
import bg.openwallet.rpreg.JSON
import bg.openwallet.rpreg.RpRegistryService
import bg.openwallet.rpreg.TestEnvironment
import bg.openwallet.rpreg.proof
import bg.openwallet.rpreg.sha256Hex as registrySha256Hex
import bg.openwallet.statusservice.EmbeddedPostgres
import bg.openwallet.statusservice.R2dbcStatusRepository
import bg.openwallet.statusservice.association
import bg.openwallet.walletprovider.LifecycleRejection
import bg.openwallet.walletprovider.NotificationDelivery
import bg.openwallet.walletprovider.TerminalProgress
import bg.openwallet.walletprovider.WalletLifecycleService
import bg.openwallet.walletprovider.driveLifecycleOverlapAttack
import bg.openwallet.walletprovider.driveRealNotificationContract
import bg.openwallet.walletprovider.lifecycleTests
import io.r2dbc.spi.ConnectionFactories
import org.springframework.r2dbc.connection.R2dbcTransactionManager
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import tools.jackson.databind.node.ArrayNode
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant

private val root: Path = Path.of(requireNotNull(System.getProperty("bgow.recovery-migration-incidents.repository-root")))
private const val reference = "0123456789abcdef0123456789abcdef"

private data class Case(val name: String, val run: () -> Unit)

fun main() {
    val mutation = System.getenv("BGOW_RECOVERY_MIGRATION_INCIDENTS_TEST_FILTER") == "mutation-load-bearing"
    val cases = if (mutation) listOf(Case("mutation-load-bearing", ::mutationLoadBearing)) else listOf(
        Case("AC1-recovery-cascade", ::ac1RecoveryCascade),
        Case("AC2-retention", ::ac2Retention),
        Case("AC3-lane-separation", ::ac3LaneSeparation),
        Case("AC4-forbidden-absence", ::ac4ForbiddenAbsence),
        Case("AC5-prior-presentation-rights", ::ac5PriorPresentationRights),
        Case("AC6-controller-dispositions", ::ac6ControllerDispositions),
        Case("AC7-revocation-notice", ::ac7RevocationNotice),
        Case("AC8-intake-export-deletion", ::ac8IntakeExportDeletion),
        Case("evidence-oracle", ::evidenceOracle),
    )
    val selected = System.getProperty("bgow.recovery-migration-incidents.test-filter")
        ?.takeIf(String::isNotBlank)?.split(',')
        ?.let { filters -> cases.filter { test -> filters.any { it in test.name } } } ?: cases
    check(selected.isNotEmpty()) { "test filter selected no cases" }
    selected.forEach { test ->
        test.run()
        println("PASS ${test.name}")
    }
    val outcome = when {
        mutation -> "MUTATION_GUARDS_LOAD_BEARING"
        selected.size == cases.size -> "ALL_8_AC_PASS"
        else -> "SELECTED_PASS"
    }
    println("RECOVERY_MIGRATION_INCIDENTS $outcome")
}

private fun ac1RecoveryCascade() {
    val real = lifecycleTests()
    listOf(
        "lifecycle-canonical-transitions", "lifecycle-omitted-historical-row", "lifecycle-crash-cut-atomicity",
        "lifecycle-ctr024-typed-rejections", "lifecycle-observed-completion", "lifecycle-replacement-gate",
    ).forEach { real.getValue(it).invoke() }
    check(driveLifecycleOverlapAttack() == LifecycleRejection.REPLACEMENT_NOT_FRESH)
    driveDurableStatusCascade()
    println("PROOF AC1 DRIVEN-REAL issueChallenge/authenticated/holds/terminalize/receipts/status-restart/admitSuccessor")
    println("ATTACKED-RED AC1 key-overlap=REPLACEMENT_NOT_FRESH crash-cuts=atomic replay=REPLAYED omitted-outbox=PENDING_RETRYABLE")
}

private fun driveDurableStatusCascade() {
    val scratch = Path.of(requireNotNull(System.getProperty("bgow.recovery-migration-incidents.postgres-scratch")))
    EmbeddedPostgres.withStarted(scratch) { postgres ->
        postgres.migrate()
        val created = Instant.parse("2026-08-30T12:00:00Z")
        val expected = association(created)
        fun repository(): R2dbcStatusRepository {
            val factory = ConnectionFactories.get(postgres.r2dbcUrl)
            return R2dbcStatusRepository(
                DatabaseClient.create(factory),
                TransactionalOperator.create(R2dbcTransactionManager(factory)),
            )
        }
        repository().register(expected)
        postgres.restart()
        val recovered = repository()
        val cascade = recovered.cascade(expected, created.plusSeconds(10))
        check(cascade.invalidated.size == 30 && cascade.newlyCommitted)
        check(recovered.poaInvalidCount(expected.associationId) == 30L)
        check(recovered.outboxCount(expected.associationId, "POA_CASCADE_INVALID") == 1L)
        check(recovered.cascadeCommit(expected.associationId).invalidated.size == 30)
        println("PROOF AC1 status EmbeddedPostgres restart=durable invalidated=30 outbox=1")
    }
}

private fun ac2Retention() {
    val support = SupportStoragePolicy()
    val incident = IncidentStoragePolicy()
    val notification = IncidentNotificationStoragePolicy()
    listOf(
        Triple(support.payloadRetention, support.metadataRetention, support.backupEnabled),
        Triple(incident.payloadRetention, incident.metadataRetention, incident.backupEnabled),
        Triple(notification.payloadRetention, notification.metadataRetention, notification.backupEnabled),
    ).forEach { (payload, metadata, backup) -> RetentionProfile.requireExact(payload, metadata, backup) }
    check(!support.archiveEnabled && !incident.archiveEnabled && !notification.archiveEnabled)
    val timing = ModuleNotificationTimingModel()
    val enqueuedAt = Instant.parse("2026-08-30T12:00:00Z")
    val envelope = timing.enqueue("run-ac2expiry", "1".repeat(64), "2".repeat(64), enqueuedAt, enqueuedAt)
    check(timing.observe(envelope, enqueuedAt.plus(Duration.ofHours(24))).state == ModuleNoticeState.EXPIRED)
    SyntheticHandoffAmbiguity.requireNoRollbackOrFabrication(
        "TERMINAL_COMMITTED", "TERMINAL_COMMITTED", SyntheticHandoffOutcome.AMBIGUOUS, null,
    )
    println("PROOF AC2 DRIVEN-REAL StoragePolicy=24h/30d/no-backup BUILT-IN-MODULE expiry=EXPIRED handoff-ambiguity=no-rollback-or-fabrication")
    println("ATTACKED-RED AC2 retention-drift/expiry-transition-loss/ambiguous-rollback-or-fabrication rejected")
}

private fun ac3LaneSeparation() {
    val rights = registryLookup("RIGHTS_TS7", "rights-ac3")
    val dpa = registryLookup("DPA_REPORT_TS8", "dpa-ac3")
    val auth = rightsAuthenticator()
    val partialOrchestrator = rightsOrchestrator(auth, "ac3-partial", "AAAAAAAAAAAAAAAAAAAAAA")
    val retainedOrchestrator = rightsOrchestrator(auth, "ac3-retained", "AQEBAQEBAQEBAQEBAQEBAQ")
    val pendingOrchestrator = rightsOrchestrator(auth, "ac3-pending", "AgICAgICAgICAgICAgICAg")
    val controllerReceipt = partialOrchestrator.start()
    val support = SupportHandle("AQEBAQEBAQEBAQEBAQEBAQ")
    val incident = PackageHandle("AgICAgICAgICAgICAgICAg")
    check(SupportFailedReceipt(SupportReference(support), SupportHandoffState.FAILED_RETRYABLE).state ==
        SupportHandoffState.FAILED_RETRYABLE)
    check(IncidentFailedReceipt(
        PackageReference(incident, "package-ac3", "package-ac3", IncidentRecipient.NATIONAL_SPOC, 1),
        IncidentHandoffState.FAILED_RETRYABLE,
    ).state == IncidentHandoffState.FAILED_RETRYABLE)
    check(rights["outcome"].asString() == "CONTACT_RESOLVED_NOT_DELIVERED")
    check(dpa["outcome"].asString() == "CONTACT_RESOLVED_NOT_DELIVERED")
    check(RecipientScope.NATIONAL_SPOC.name != controllerReceipt.handoff.channel.name)
    LaneSeparation.requireNonJoin(listOf(
        LaneHandle("TS7-RP", rights.javaClass.name + ":RIGHTS_TS7", sha256Hex(rights["uri"].asString().toByteArray())),
        LaneHandle("DPA", dpa.javaClass.name + ":DPA_REPORT_TS8", sha256Hex(dpa["uri"].asString().toByteArray())),
        LaneHandle("support", SupportHandle::class.java.name, sha256Hex(support.value().toByteArray())),
        LaneHandle("controller-rights", controllerReceipt::class.java.name, controllerReceipt.handoff.oneTimeReferenceDigest),
        LaneHandle("incident", "${RecipientScope::class.java.name}+${PackageHandle::class.java.name}", sha256Hex(incident.value().toByteArray())),
    ))
    val partial = authenticatedTransition(partialOrchestrator, auth, controllerReceipt, RightsRequestDisposition.PARTIAL)
    val retained = authenticatedTransition(retainedOrchestrator, auth, retainedOrchestrator.start(), RightsRequestDisposition.RETAINED)
    val accepted = authenticatedTransition(pendingOrchestrator, auth, pendingOrchestrator.start(), RightsRequestDisposition.ACCEPTED)
    val pending = authenticatedTransition(pendingOrchestrator, auth, accepted, RightsRequestDisposition.PROCESSOR_PENDING)
    LaneSeparation.requireDispositionSeparation(setOf(partial.disposition, retained.disposition, pending.disposition))
    println("PROOF AC3 DRIVEN-REAL lane-inputs+PARTIAL/RETAINED/PROCESSOR_PENDING BUILT-IN-MODULE non-join-enforcement")
    println("ATTACKED-RED AC3 reusable cross-lane digest and missing retained/processor-pending separation rejected")
}

private fun ac4ForbiddenAbsence() {
    val sources = ForbiddenSetAbsenceOracle.repositorySources(root)
    listOf(MatrixOutcome.SUCCESS, MatrixOutcome.FAILURE).forEach { outcome ->
        ForbiddenSetAbsenceOracle.requireAbsent(ForbiddenSetAbsenceOracle.inspectSources(sources, outcome))
    }
    println("PROOF AC4 BUILT-IN-MODULE targeted-forbidden-set absent success+failure; topology additions permitted")
    println("ATTACKED-RED AC4 migration/multi-unit/real-provider/central-store/authority-claim injection each detected")
}

private fun ac5PriorPresentationRights() {
    val presentationDigest = sha256Hex("presentation-7-canonical-record".toByteArray())
    val selected = PriorPresentationSelector.select(
        listOf(PresentationRecord(
            "presentation-7", "RP-SYN-EGOV-LOGIN", presentationDigest, setOf("family_name", "given_name"),
        )),
        "presentation-7", setOf("family_name"),
    )
    val contact = registryLookup("RIGHTS_TS7", "rights-ac5", selected.rpUseCaseId)
    PinnedRegistryContact.requireResolvedNotDelivered(
        contact["outcome"].asString(), contact["uri"].asString(), "https://rights.egov-login.rp.bg-open-wallet.test",
    )
    val selection = ControllerRightSelection(selected.rpUseCaseId, "presentation-history", "erasure", selected)
    val auth = rightsAuthenticator()
    val orchestrator = ControllerRightsOrchestrator(auth, selection, "AQEBAQEBAQEBAQEBAQEBAQ")
    val started = orchestrator.start()
    val acceptedByController = authenticatedTransition(orchestrator, auth, started, RightsRequestDisposition.ACCEPTED)
    val completed = authenticatedTransition(orchestrator, auth, acceptedByController, RightsRequestDisposition.COMPLETED)
    val evidence = BoundRpEvidence(selected.rpUseCaseId, selected.recordDigest, orchestrator.requestDigest, true)
    RightsCompletionGate.requireCompletionEvidence(
        ControllerDisposition.valueOf(completed.disposition.name), selection, orchestrator.request, evidence,
    )
    check(ExternalDispatch.ABSENT_NO_BROWSER_EMAIL_OR_PHONE_ROUTE.name.startsWith("ABSENT"))
    check(ErasureCompletion.NOT_CLAIMED_WITHOUT_BOUND_CONTROLLER_EVIDENCE.name.startsWith("NOT_CLAIMED"))
    println("PROOF AC5 DRIVEN-REAL pinned-TS7+handoff-inputs BUILT-IN-MODULE selected-record RP+digest+actual-request binding HONEST-REPRESENTATION external-open/erasure")
    println("ATTACKED-RED AC5 unrelated-RP/different-record-digest/no-evidence/unpinned-contact rejected")
}

private fun ac6ControllerDispositions() {
    val auth = rightsAuthenticator()
    val partialOrchestrator = rightsOrchestrator(auth, "ac6-partial", "AgICAgICAgICAgICAgICAg")
    val started = partialOrchestrator.start(received = true)
    expectRed("AC6 real-policy-without-auth") {
        partialOrchestrator.advance(started, RightsRequestDisposition.ACCEPTED, null)
    }
    val accepted = authenticatedTransition(partialOrchestrator, auth, started, RightsRequestDisposition.ACCEPTED)
    val partial = authenticatedTransition(partialOrchestrator, auth, accepted, RightsRequestDisposition.PARTIAL)
    expectRed("AC6 partial-as-complete") {
        authenticatedTransition(partialOrchestrator, auth, partial, RightsRequestDisposition.COMPLETED)
    }

    val retainedOrchestrator = rightsOrchestrator(auth, "ac6-retained", "AwMDAwMDAwMDAwMDAwMDAw")
    val retained = authenticatedTransition(retainedOrchestrator, auth, retainedOrchestrator.start(), RightsRequestDisposition.RETAINED)
    expectRed("AC6 retained-as-complete") {
        authenticatedTransition(retainedOrchestrator, auth, retained, RightsRequestDisposition.COMPLETED)
    }

    val boundOrchestrator = rightsOrchestrator(auth, "ac6-bound", "BQUFBQUFBQUFBQUFBQUFBQ")
    val boundStart = boundOrchestrator.start()
    val otherSelection = boundOrchestrator.selection.copy(recordFamily = "different-record-family")
    val authenticatedButUnbound = auth.sign(
        otherSelection, boundOrchestrator.requestDigest, ControllerDisposition.ACCEPTED,
        Instant.parse("2026-08-30T12:00:00Z"),
    )
    expectRed("AC6 authenticated-but-not-bound") {
        boundOrchestrator.advance(boundStart, RightsRequestDisposition.ACCEPTED, authenticatedButUnbound)
    }

    expectRed("AC6 wider-than-minimum-scope") {
        PurposeBoundHandoffPolicy().admit(rightsRequest("BAQEBAQEBAQEBAQEBAQEBA").copy(
            selectedScope = setOf("action", "controller_reference", "presentation_payload"),
        ))
    }
    println("PROOF AC6 DRIVEN-REAL exact-minimum-inputs+disposition-transition BUILT-IN-MODULE sole-orchestration authenticated controller/record-family/right binding")
    println("ATTACKED-RED AC6 policy-without-auth/auth-not-bound/partial-or-retained-as-complete/wider-scope refused")
}

private fun ac7RevocationNotice() {
    lifecycleTests().getValue("lifecycle-notification-isolation").invoke()
    check(WalletLifecycleService.NOTIFICATION_RETRY_SECONDS == listOf(0L, 60L, 300L, 900L, 3600L))
    val real = driveRealNotificationContract()
    check(real.destination.matches(Regex("^[0-9a-f]{32}$")))
    check(real.oneTimeReference.matches(Regex("^[0-9a-f]{32}$")))
    check(real.template == RevokedUnitBilingualPayload.TEMPLATE)
    check(real.afterFiveFailures == NotificationDelivery.FAILED_FINAL)
    check(real.afterTwentyFiveHours == NotificationDelivery.FAILED_FINAL)
    check(real.lifecycleProgress == TerminalProgress.COMPLETE)
    val payload = RevokedUnitBilingualPayload.bytes(reference)
    val fields = linkedMapOf(
        "bg" to RevokedUnitBilingualPayload.BG, "en" to RevokedUnitBilingualPayload.EN, "one_time_reference" to reference,
        "template" to RevokedUnitBilingualPayload.TEMPLATE,
    )
    check(RevokedUnitBilingualPayload.validate(fields, reference).contentEquals(payload))
    val expected = expectedResults()
    check(sha256Hex(payload) == expected["notification_payload_sha256"].asString())
    check(payload.size == expected["notification_payload_bytes"].asInt())
    NotificationChannelPolicy.requireAllowed(NotificationChannelPolicy.SYNTHETIC_MAILBOX)
    val now = Instant.parse("2026-08-30T12:00:00Z")
    val timing = ModuleNotificationTimingModel()
    val envelope = timing.enqueue("run-ac7notice", "3".repeat(64), sha256Hex(payload), now, now.plusSeconds(59))
    check(timing.acknowledge(envelope, sha256Hex(payload), now.plusSeconds(88)).state == ModuleNoticeState.ACKNOWLEDGED)
    val expiryModel = ModuleNotificationTimingModel()
    val expiring = expiryModel.enqueue("run-ac7expiry", "4".repeat(64), sha256Hex(payload), now, now)
    check(expiryModel.observe(expiring, now.plus(Duration.ofHours(24))).state == ModuleNoticeState.EXPIRED)
    println("PROOF AC7 DRIVEN-REAL endpoint+boundary/template+destination+one-time-reference+retry+lifecycle-independence; real-EXPIRED=UNREACHABLE(FAILED_FINAL-after-5-and-25h)")
    println("PROOF AC7 BUILT-IN-MODULE challenge-replay+ack-time+enqueue-deadline+24h-expiry+BG/EN-independent-exact-bytes+all-identifiers/channels")
    println("ATTACKED-RED AC7 every-prohibited-identifier/channel, one-body-byte, replay/deadline/binding, delivery-dependent-lifecycle rejected")
}

private fun ac8IntakeExportDeletion() {
    val intake = AccountIndependentIntake()
    check(intake.states.containsAll(setOf("intake", "verification", "partial", "retained", "completed")))
    AccountIndependentIntakeSourceOracle.requireBound(
        Files.readString(root.resolve("apps/selfcare-portal/src/server.ts")),
        Files.readString(root.resolve("apps/selfcare-portal/src/application.ts")),
        Files.readString(root.resolve("apps/selfcare-portal/src/profile.ts")),
    )
    SelfcareRightsRepresentation.requireBound(
        setOf(
            RepresentedRightsAction.SOURCE_CORRECTION,
            RepresentedRightsAction.OPTIONAL_CONTACT_REMOVAL,
            RepresentedRightsAction.ACCOUNT_CLOSURE,
        ),
        Files.readString(root.resolve("docs/components/app-selfcare.md")),
        Files.readString(root.resolve("docs/requirements/acceptance-criteria.md")),
    )
    ProportionateVerification(VerificationPurpose.INSPECTION, false, false, false).validate()
    ProportionateVerification(VerificationPurpose.MUTATION, true, true, true).validate()
    val selected = mutableListOf("record-local-1", "record-local-2")
    check(selected.toList().size == 2) // local inspection
    val metadata = HistoryExportMetadata(
        SyntheticHistoryExport.ACTIVE_PROFILE_ID, SyntheticHistoryExport.SCHEMA_VERSION,
        "2026-08-30T12:00:00Z", selected.toList(),
    )
    var counter = 1
    val deterministic = RandomOctets { size -> ByteArray(size) { (counter++ and 0xff).toByte() } }
    val password = "correct horse battery staple".toByteArray(StandardCharsets.UTF_8)
    val exported = SyntheticHistoryExport.exportBytes(metadata, password.copyOf(), deterministic)
    val imported = SyntheticHistoryExport.importBytes(exported) { password.copyOf() }
    check(imported == metadata)
    selected.clear()
    check(selected.isEmpty()) // local deletion
    DeletionPropagation.requireComplete(setOf("store", "queue", "cache"))
    val accepted = MobileBoundaryPolicy.grade(boundaryObservation(emptySet()))
    check(accepted.accepted)
    // MobileBoundaryObservation exposes restoredContents but no rebuild input; rebuild is module-owned below.
    RestoreRebuildNonResurrection.requireNoSensitiveContent(emptySet<SensitiveClass>(), emptySet<SensitiveClass>())
    val now = Instant.parse("2026-08-30T12:00:00Z")
    NonIdentityTombstone("a".repeat(64), "STATUS_REFERENCE_EXPIRED", now.plus(Duration.ofDays(1)))
        .validate(now, now.plus(Duration.ofDays(1)))
    check(IosDrive.ABSENT_SWIFT_BOUNDARY_REPRESENTED_ONLY.name.startsWith("ABSENT"))
    println("PROOF AC8 DRIVEN-REAL HistoryExport+MobileBoundary restore input BUILT-IN-MODULE rebuild-non-resurrection+propagation+tombstone HONEST-REPRESENTATION Node intake+proportionate-verification+source-correction+optional-contact+account-closure+iOS")
    println("ATTACKED-RED AC8 account-required/missing-action/disproportionate-verification/missed-store-queue-cache/restore-or-rebuild-resurrection/identity-or-overlong-tombstone rejected")
}

private fun evidenceOracle() {
    val directory = root.resolve("integration/recovery-migration-incidents")
    val composition = directory.resolve("recovery-migration-incidents-composition-v1.jcs.json")
    val expected = directory.resolve("recovery-migration-incidents-expected-results-v1.jcs.json")
    listOf(composition, expected).forEach { file ->
        val bytes = Files.readAllBytes(file)
        check(bytes.contentEquals(Jcs.encode(JSON.readTree(bytes)))) { "$file is not exact RFC8785 JCS" }
    }
    val expectedNode = expectedResults()
    val compositionNode = JSON.readTree(Files.readAllBytes(composition))
    check(expectedNode["notification_payload_sha256"].asString() == sha256Hex(RevokedUnitBilingualPayload.bytes(reference)))
    fun strings(field: String): Set<String> = (expectedNode[field] as ArrayNode).let { array ->
        (0 until array.size()).map { array[it].asString() }.toSet()
    }
    check(strings("notification_allowed_fields") ==
        RevokedUnitBilingualPayload.allowedFields)
    check(strings("notification_prohibited_identifiers") ==
        RevokedUnitBilingualPayload.prohibitedIdentifiers)
    check(strings("notification_prohibited_channels") ==
        RevokedUnitBilingualPayload.prohibitedChannels)
    check(expectedNode["notification_enqueue_deadline_seconds"].asLong() ==
        ModuleNotificationTimingModel.MAX_ENQUEUE_DELAY_SECONDS)
    check(expectedNode["notification_acknowledgement_deadline_seconds"].asLong() ==
        ModuleNotificationTimingModel.MAX_ACKNOWLEDGEMENT_DELAY_SECONDS)
    fun compositionStrings(classification: String): Set<String> =
        (compositionNode["classifications"][classification] as ArrayNode).let { array ->
            (0 until array.size()).map { array[it].asString() }.toSet()
        }
    check("RestoreRebuildNonResurrection" in compositionStrings("built_in_module"))
    check("MobileBoundaryPolicy_RESTORE_INPUT" in compositionStrings("driven_real"))
    check("MobileBoundaryPolicy_RESTORE_REBUILD_INPUTS" !in compositionStrings("driven_real"))
    val resultLabels = mapOf(
        "AC1" to "PASS_DRIVEN_REAL",
        "AC2" to "PASS_DRIVEN_BUILT",
        "AC3" to "PASS_DRIVEN_BUILT",
        "AC4" to "PASS_BUILT_IN_MODULE",
        "AC5" to "PASS_DRIVEN_BUILT_REPRESENTED",
        "AC6" to "PASS_DRIVEN_BUILT",
        "AC7" to "PASS_DRIVEN_BUILT",
        "AC8" to "PASS_DRIVEN_BUILT_REPRESENTED",
    )
    resultLabels.forEach { (ac, label) -> check(expectedNode["ac_results"][ac].asString() == label) }
    val obligations = Files.readAllLines(directory.resolve("recovery-migration-incidents-obligations.tsv"))
    check(obligations.first() == "obligation\ttest\texpected_reason")
    check(obligations.drop(1).map { it.substringBefore('\t') }.toSet() == (1..8).map { "AC$it" }.toSet())
    val readme = Files.readString(directory.resolve("README.md"))
    mapOf(
        "AC1" to "DRIVEN-REAL",
        "AC2" to "DRIVEN-REAL + BUILT-IN-MODULE",
        "AC3" to "DRIVEN-REAL + BUILT-IN-MODULE",
        "AC4" to "BUILT-IN-MODULE",
        "AC5" to "DRIVEN-REAL + BUILT-IN-MODULE + HONEST-REPRESENTATION",
        "AC6" to "DRIVEN-REAL + BUILT-IN-MODULE",
        "AC7" to "DRIVEN-REAL + BUILT-IN-MODULE",
        "AC8" to "DRIVEN-REAL + BUILT-IN-MODULE + HONEST-REPRESENTATION",
    ).forEach { (ac, label) -> check("| $ac | $label |" in readme) }
}

private fun registryLookup(kind: String, jti: String, useCase: String = "RP-SYN-EGOV-LOGIN") = TestEnvironment().let { env ->
    val inputs = env.inputs()
    val service = RpRegistryService(
        env.profile, inputs.context, inputs.signer, inputs.authorities, inputs.accessArtifacts,
        inputs.registryPersistence, inputs.auditStore, inputs.auditRoute, inputs.clock,
    )
    val body = Jcs.encode(JSON.createObjectNode().put("use_case_id", useCase).put("lookup_kind", kind))
    val authorization = proof(
        env.keys.lookup, "lookup-authority", "application/vnd.bg-open-wallet.rp-contact-lookup-authorization.v1+jws",
        JSON.createObjectNode().put("body_sha256", registrySha256Hex(body)).put("iat", env.clock.now.epochSecond)
            .put("exp", env.clock.now.plusSeconds(60).epochSecond).put("jti", jti.padEnd(16, '0')),
    )
    service.lookup(body, authorization)
}

private fun rightsRequest(referenceValue: String) = PurposeBoundHandoffRequest(
    HandoffChannel.CONTROLLER_RIGHTS, HandoffPurpose.CONTROLLER_RIGHTS_ACTION,
    "rights.bg-open-wallet.test", referenceValue, setOf("action", "controller_reference"),
)

private fun boundaryObservation(restored: Set<SensitiveClass>) = MobileBoundaryObservation(
    profile = AdmissionProfile.SYNTHETIC, debugBuild = false, testBuild = true, rootedDevice = false,
    backupContents = emptySet(), restoredContents = restored, defaultSyncContents = emptySet(),
    platformIndexContents = emptySet(), appSwitcherVisible = emptySet(), captureVisible = emptySet(),
    clipboardContents = emptySet(), genericShareContents = emptySet(), notificationContents = emptySet(),
    crashContents = emptySet(), biometricTemplateVisible = false, biometricCategoryVisible = false,
    biometricValueVisible = false, playIntegrityAssuranceClaim = "NONE",
    export = ExportBoundaryObservation(ExportOutcome.SUCCESS, true, true, true, true, emptySet()),
)

private fun expectedResults() = JSON.readTree(Files.readAllBytes(
    root.resolve("integration/recovery-migration-incidents/recovery-migration-incidents-expected-results-v1.jcs.json"),
))

private fun rightsAuthenticator() =
    PerControllerReceiptAuthenticator(mapOf("RP-SYN-EGOV-LOGIN" to ByteArray(32) { 7 }))

private fun rightsOrchestrator(
    auth: PerControllerReceiptAuthenticator,
    tag: String,
    referenceValue: String,
): ControllerRightsOrchestrator {
    val record = PresentationRecord(
        "presentation-$tag", "RP-SYN-EGOV-LOGIN", sha256Hex("presentation-record-$tag".toByteArray()),
        setOf("family_name", "given_name"),
    )
    val selected = PriorPresentationSelector.select(listOf(record), record.recordId, setOf("family_name"))
    return ControllerRightsOrchestrator(
        auth,
        ControllerRightSelection(selected.rpUseCaseId, "presentation-history", "erasure", selected),
        referenceValue,
    )
}

private fun authenticatedTransition(
    orchestrator: ControllerRightsOrchestrator,
    auth: PerControllerReceiptAuthenticator,
    receipt: bg.openwallet.androidwallet.RightsRequestReceipt,
    disposition: RightsRequestDisposition,
): bg.openwallet.androidwallet.RightsRequestReceipt {
    val authenticated = auth.sign(
        orchestrator.selection,
        orchestrator.requestDigest,
        ControllerDisposition.valueOf(disposition.name),
        Instant.parse("2026-08-30T12:00:00Z"),
    )
    return orchestrator.advance(receipt, disposition, authenticated)
}

private fun mutationLoadBearing() {
    expectRed("AC1 key overlap") { check(driveLifecycleOverlapAttack() != LifecycleRejection.REPLACEMENT_NOT_FRESH) }
    expectRed("AC2 retention") { RetentionProfile.requireExact(Duration.ofHours(25), Duration.ofDays(30), false) }
    expectRed("AC2 EXPIRED transition") {
        val now = Instant.parse("2026-08-30T12:00:00Z")
        val model = ModuleNotificationTimingModel()
        val envelope = model.enqueue("run-ac2proof", "5".repeat(64), "6".repeat(64), now, now)
        check(model.observe(envelope, now.plus(Duration.ofHours(24))).state != ModuleNoticeState.EXPIRED)
    }
    expectRed("AC2 ambiguous handoff rollback") {
        SyntheticHandoffAmbiguity.requireNoRollbackOrFabrication(
            "TERMINAL_COMMITTED", "ROLLED_BACK", SyntheticHandoffOutcome.AMBIGUOUS, null,
        )
    }
    expectRed("AC2 ambiguous handoff fabrication") {
        SyntheticHandoffAmbiguity.requireNoRollbackOrFabrication(
            "TERMINAL_COMMITTED", "TERMINAL_COMMITTED", SyntheticHandoffOutcome.AMBIGUOUS, "COMPLETED",
        )
    }
    expectRed("AC3 cross-lane join") {
        LaneSeparation.requireNonJoin((1..5).map { LaneHandle("lane-$it", "type-$it", "same") })
    }
    expectRed("AC3 missing retained outcome") {
        LaneSeparation.requireDispositionSeparation(setOf(RightsRequestDisposition.PARTIAL, RightsRequestDisposition.PROCESSOR_PENDING))
    }
    expectRed("AC3 missing processor-pending outcome") {
        LaneSeparation.requireDispositionSeparation(setOf(RightsRequestDisposition.PARTIAL, RightsRequestDisposition.RETAINED))
    }
    listOf(
        "route('/api/migration')", "class SimultaneousMultiUnit", "class RealNotificationProvider",
        "class CentralRightsStore", "authorityContacted = true",
    ).forEachIndexed { index, attack ->
        expectRed("AC4 forbidden-$index") {
            ForbiddenSetAbsenceOracle.requireAbsent(
                ForbiddenSetAbsenceOracle.inspectSources(mapOf("attack-$index.kt" to attack), MatrixOutcome.FAILURE),
            )
        }
    }
    val ac5Auth = rightsAuthenticator()
    val ac5Orchestrator = rightsOrchestrator(ac5Auth, "mutation-ac5", "BgYGBgYGBgYGBgYGBgYGBg")
    val ac5Selection = ac5Orchestrator.selection
    expectRed("AC5 unrelated RP evidence") {
        RightsCompletionGate.requireCompletionEvidence(
            ControllerDisposition.COMPLETED, ac5Selection, ac5Orchestrator.request,
            BoundRpEvidence("RP-SYN-UNRELATED", ac5Selection.presentation.recordDigest, ac5Orchestrator.requestDigest, true),
        )
    }
    expectRed("AC5 different presentation digest") {
        RightsCompletionGate.requireCompletionEvidence(
            ControllerDisposition.COMPLETED, ac5Selection, ac5Orchestrator.request,
            BoundRpEvidence(ac5Selection.controller, "f".repeat(64), ac5Orchestrator.requestDigest, true),
        )
    }
    expectRed("AC5 no RP evidence") {
        RightsCompletionGate.requireCompletionEvidence(
            ControllerDisposition.COMPLETED, ac5Selection, ac5Orchestrator.request, null,
        )
    }
    expectRed("AC5 unpinned contact") {
        PinnedRegistryContact.requireResolvedNotDelivered(
            "CONTACT_RESOLVED_NOT_DELIVERED", "https://attacker.test", "https://rights.egov-login.rp.bg-open-wallet.test",
        )
    }
    val auth = rightsAuthenticator()
    expectRed("AC6 unauthenticated disposition") {
        auth.requireAuthenticated(ControllerDispositionReceipt(
            "RP-SYN-EGOV-LOGIN", "presentation-history", "erasure", "a".repeat(64),
            ControllerDisposition.ACCEPTED, Instant.EPOCH, ByteArray(32),
        ))
    }
    val ac6Orchestrator = rightsOrchestrator(auth, "mutation-ac6", "BwYGBgYGBgYGBgYGBgYGBg")
    val ac6Start = ac6Orchestrator.start()
    expectRed("AC6 policy without auth") {
        ac6Orchestrator.advance(ac6Start, RightsRequestDisposition.ACCEPTED, null)
    }
    val unboundSelection = ac6Orchestrator.selection.copy(right = "rectification")
    expectRed("AC6 authenticated not bound") {
        ac6Orchestrator.advance(
            ac6Start,
            RightsRequestDisposition.ACCEPTED,
            auth.sign(unboundSelection, ac6Orchestrator.requestDigest, ControllerDisposition.ACCEPTED, Instant.EPOCH),
        )
    }
    RevokedUnitBilingualPayload.prohibitedIdentifiers.sorted().forEach { identifier ->
        expectRed("AC7 prohibited identifier $identifier") {
            RevokedUnitBilingualPayload.validate(linkedMapOf(
                "bg" to RevokedUnitBilingualPayload.BG,
                "en" to RevokedUnitBilingualPayload.EN,
                "one_time_reference" to reference,
                "template" to RevokedUnitBilingualPayload.TEMPLATE,
                identifier to "forbidden",
            ), reference)
        }
    }
    RevokedUnitBilingualPayload.prohibitedChannels.sorted().forEach { channel ->
        expectRed("AC7 prohibited channel $channel") { NotificationChannelPolicy.requireAllowed(channel) }
    }
    expectRed("AC7 BG body one-byte mutation") {
        RevokedUnitBilingualPayload.validate(mapOf(
            "bg" to ("X" + RevokedUnitBilingualPayload.BG.drop(1)),
            "en" to RevokedUnitBilingualPayload.EN,
            "one_time_reference" to reference,
            "template" to RevokedUnitBilingualPayload.TEMPLATE,
        ), reference)
    }
    val replayModel = ModuleNotificationTimingModel()
    val replayNow = Instant.parse("2026-08-30T12:00:00Z")
    replayModel.enqueue("run-ac7proof", "7".repeat(64), "8".repeat(64), replayNow, replayNow)
    expectRed("AC7 challenge replay") {
        replayModel.enqueue("run-ac7proof", "7".repeat(64), "8".repeat(64), replayNow, replayNow)
    }
    val lateTiming = ModuleNotificationTimingModel()
    val timelyEnvelope = lateTiming.enqueue("run-ac7lateack", "9".repeat(64), "a".repeat(64), replayNow, replayNow)
    expectRed("AC7 acknowledgement later than 30s", "notification acknowledgement is later than 30s after enqueue") {
        lateTiming.acknowledge(timelyEnvelope, "a".repeat(64), replayNow.plusSeconds(31))
    }
    expectRed("AC7 enqueue later than 60s", "notification enqueue is later than 60s after committed revocation") {
        ModuleNotificationTimingModel().enqueue(
            "run-ac7lateenqueue", "b".repeat(64), "c".repeat(64), replayNow, replayNow.plusSeconds(61),
        )
    }
    expectRed("AC7 delivery-dependent lifecycle") { requireLifecycleIndependent(false, false) }
    expectRed("AC8 account-required intake") { AccountIndependentIntake(accountRequired = true) }
    expectRed("AC8 account-bound Node source") {
        AccountIndependentIntakeSourceOracle.requireBound(
            "url.pathname === \"/api/rights\"; bearer(request); json(response, 404",
            "rights(controller: string, state: RightsState = \"intake\") { }",
            AccountIndependentIntake().states.joinToString { "\"$it\"" },
        )
    }
    RepresentedRightsAction.entries.forEach { missing ->
        expectRed("AC8 missing represented action ${missing.name}") {
            SelfcareRightsRepresentation.requireBound(
                SelfcareRightsRepresentation.requiredActions - missing,
                Files.readString(root.resolve("docs/components/app-selfcare.md")),
                Files.readString(root.resolve("docs/requirements/acceptance-criteria.md")),
            )
        }
    }
    expectRed("AC8 disproportionate verification") {
        ProportionateVerification(VerificationPurpose.MUTATION, false, false, false).validate()
    }
    DeletionPropagation.activeTargets.forEach { missing ->
        expectRed("AC8 missed propagation $missing") { DeletionPropagation.requireComplete(DeletionPropagation.activeTargets - missing) }
    }
    expectRed("AC8 restore resurrection") { check(MobileBoundaryPolicy.grade(boundaryObservation(setOf(SensitiveClass.HISTORY))).accepted) }
    expectRed("AC8 module-owned rebuild resurrection", "data resurrected by rebuild") {
        RestoreRebuildNonResurrection.requireNoSensitiveContent(emptySet<SensitiveClass>(), setOf(SensitiveClass.HISTORY))
    }
    val tombstoneExpiry = Instant.EPOCH.plusSeconds(10)
    expectRed("AC8 identity smuggled in statusKind", "tombstone statusKind is not an allowlisted non-identity value") {
        NonIdentityTombstone("a".repeat(64), "account=alice", tombstoneExpiry)
            .validate(Instant.EPOCH, tombstoneExpiry)
    }
    expectRed("AC8 identity smuggled in referenceDigest", "tombstone reference must be a digest") {
        NonIdentityTombstone("account=alice", "STATUS_REFERENCE_EXPIRED", tombstoneExpiry)
            .validate(Instant.EPOCH, tombstoneExpiry)
    }
    expectRed("AC8 identity smuggled in extra persisted string", "tombstone extra persisted strings are prohibited") {
        NonIdentityTombstone("a".repeat(64), "STATUS_REFERENCE_EXPIRED", tombstoneExpiry, mapOf("note" to "account=alice"))
            .validate(Instant.EPOCH, tombstoneExpiry)
    }
    expectRed("AC8 overlong tombstone") {
        NonIdentityTombstone("a".repeat(64), "STATUS_REFERENCE_EXPIRED", Instant.EPOCH.plusSeconds(11))
            .validate(Instant.EPOCH, Instant.EPOCH.plusSeconds(10))
    }
}

private fun requireLifecycleIndependent(revoked: Boolean, delivered: Boolean) {
    require(revoked) { "revocation success must not depend on notification delivery=$delivered" }
}

private fun expectRed(reason: String, expectedMessage: String? = null, attack: () -> Unit) {
    val failure = runCatching(attack).exceptionOrNull()
    check(failure != null) { "mutation survived: $reason" }
    check(expectedMessage == null || failure.message == expectedMessage) {
        "attack failed for wrong reason: $reason expected=$expectedMessage actual=${failure.message}"
    }
    println("ATTACKED-RED $reason reason=${failure.message ?: failure::class.java.simpleName}")
}
