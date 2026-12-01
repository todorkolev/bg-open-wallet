package bg.openwallet.integration.controlplane

import bg.openwallet.infra.evidence.Dsse
import bg.openwallet.infra.evidence.EvidenceBatchClass
import bg.openwallet.infra.keys.Approval
import bg.openwallet.infra.keys.approvalSigningPayload
import bg.openwallet.infra.keys.CanonicalJson
import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonBoolean
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.KeyBrokerRefusalReason
import bg.openwallet.infra.keys.StrictJson
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Base64

private val obligationRows = listOf(
    "AC1 exact scoped approvals and separate roles" to "privileged-operation-matrix",
    "AC1 immutable operational-audit evidence" to "operational-audit-counterpart",
    "AC2 independent fail-closed failure and clean recovery matrix" to "failure-recovery-matrix",
    "AC3 restore and teardown exact absence allowlists" to "restore-teardown-absence-matrix",
    "AC4 exact committed startup chain" to "startup-chain",
    "AC4 exact direct-PKCS11 allowlist and no workload Docker socket" to "pkcs11-and-component-bindings",
)

private val testRows: List<Pair<String, () -> Unit>> = listOf(
    "startup-chain" to ::testStartupChain,
    "pkcs11-and-component-bindings" to ::testPkcs11AndComponentBindings,
    "privileged-operation-matrix" to ::testPrivilegedOperationMatrix,
    "operational-audit-counterpart" to ::testOperationalAuditCounterpart,
    "failure-recovery-matrix" to ::testFailureRecoveryMatrix,
    "restore-teardown-absence-matrix" to ::testRestoreTeardownAbsenceMatrix,
)

private fun load(): ControlPlaneComposition = ControlPlaneComposition.load(Canon.composition)

private fun mutatedComposition(change: (JsonObject) -> Unit): Path {
    val root = StrictJson.parse(Files.readAllBytes(Canon.composition)) as JsonObject
    change(root)
    val path = Files.createTempFile(Path.of("/work"), "bgow-control-plane-mutant-", ".jcs.json")
    Files.write(path, CanonicalJson.bytes(root))
    return path
}

private fun expectMutant(reason: CompositionRejectionReason, change: (JsonObject) -> Unit) {
    val path = mutatedComposition(change)
    try {
        expectComposition(reason) { ControlPlaneComposition.load(path) }
    } finally {
        Files.deleteIfExists(path)
    }
}

private fun array(root: JsonObject, name: String): JsonArray = root.members.getValue(name) as JsonArray

private fun testStartupChain() {
    val composition = load()
    checkThat(composition.startupChain.map { it.id } == Canon.startupIds, "startup chain differs from independent task literal")
    expectMutant(CompositionRejectionReason.STARTUP_CHAIN_DRIFT) { root ->
        val steps = array(root, "startup_chain").values
        val first = steps[0]
        steps[0] = steps[1]
        steps[1] = first
    }
    expectMutant(CompositionRejectionReason.STARTUP_CHAIN_DRIFT) { root ->
        val steps = array(root, "startup_chain").values.map { it as JsonObject }
        val cleanup = steps.single { (it.members.getValue("id") as JsonString).value == "DESTROY_BOOTSTRAP_AND_DISABLE_ENDPOINT" }
        val actions = cleanup.members.getValue("actions") as JsonArray
        actions.values.remove(JsonString("ATOMICALLY_DISABLE_BOOTSTRAP_ENDPOINT"))
    }
    println("PROOF AC4 startup steps=${composition.startupChain.size} reorder=refused bootstrap-disablement-removal=refused")
}

private fun testPkcs11AndComponentBindings() {
    val composition = load()
    checkThat(composition.componentBindings.map { it.componentId } == Canon.componentIds, "component set differs from independent task literal")
    checkThat(
        composition.directPkcs11Allowlist.map { it.boundaryId }.toSet() == Canon.pkcs11BoundaryIds,
        "direct-PKCS11 boundary set differs from independent profile literal",
    )
    composition.verifyRepositoryBindings(Canon.root)
    expectMutant(CompositionRejectionReason.PKCS11_ALLOWLIST_DRIFT) { root ->
        val values = array(root, "direct_pkcs11_allowlist").values
        values += values.first()
    }
    expectMutant(CompositionRejectionReason.PKCS11_ALLOWLIST_DRIFT) { root ->
        array(root, "direct_pkcs11_allowlist").values.removeAt(2)
    }
    expectMutant(CompositionRejectionReason.DOCKER_SOCKET_ADMITTED) { root ->
        root.members["workload_docker_socket"] = JsonBoolean(true)
    }
    println("PROOF AC4 pkcs11 exact=${composition.directPkcs11Allowlist.map { it.boundaryId }} added=refused removed=refused socket=refused profiles=digest-bound")
}

private fun testPrivilegedOperationMatrix() {
    val actualRoles = PrivilegedOperation.entries.associate { it.wireName to it.roles }
    checkThat(actualRoles == Canon.operationRoles, "privileged operation/role completeness derives from implementation")
    val actualScopes = PrivilegedOperation.entries.associate { it.wireName to it.scope }
    checkThat(actualScopes == Canon.operationScopes, "privileged operation/scope allowlist derives from implementation")
    val now = Instant.parse("2026-08-25T12:00:00Z")
    val exercisedReasons = mutableSetOf<PrivilegedRejectionReason>()
    PrivilegedOperation.entries.forEachIndexed { index, operation ->
        val roles = Canon.operationRoles.getValue(operation.wireName).sorted()
        val approvals = roles.mapIndexed { roleIndex, role ->
            ScopedApproval(role, "operator-$index-$roleIndex", Canon.operationScopes.getValue(operation.wireName), now.plusSeconds(300))
        }
        val record = PrivilegedOperationGate.execute(operation.wireName, approvals, "change-$index".toByteArray(), now)
        checkThat(record.roles == roles.toSet() && record.subjects.size == 2, "${operation.wireName} did not retain exact separate approvals")
        val wrongScope = approvals.map { it.copy(scope = Canon.operationScopes.getValue(operation.wireName) + ":wrong") }
        exercisedReasons += PrivilegedRejectionReason.WRONG_SCOPE
        expectPrivilege(PrivilegedRejectionReason.WRONG_SCOPE) {
            PrivilegedOperationGate.execute(operation.wireName, wrongScope, "change-$index".toByteArray(), now)
        }
        val mergedSubject = listOf(approvals[0], approvals[1].copy(subject = approvals[0].subject))
        exercisedReasons += PrivilegedRejectionReason.MERGED_ROLE_OR_SUBJECT
        expectPrivilege(PrivilegedRejectionReason.MERGED_ROLE_OR_SUBJECT) {
            PrivilegedOperationGate.execute(operation.wireName, mergedSubject, "change-$index".toByteArray(), now)
        }
        val mergedRole = listOf(approvals[0], approvals[1].copy(role = approvals[0].role))
        exercisedReasons += PrivilegedRejectionReason.WRONG_ROLE_SET
        expectPrivilege(PrivilegedRejectionReason.WRONG_ROLE_SET) {
            PrivilegedOperationGate.execute(operation.wireName, mergedRole, "change-$index".toByteArray(), now)
        }
        val expired = approvals.map { it.copy(expiresAt = now) }
        exercisedReasons += PrivilegedRejectionReason.EXPIRED_APPROVAL
        expectPrivilege(PrivilegedRejectionReason.EXPIRED_APPROVAL) {
            PrivilegedOperationGate.execute(operation.wireName, expired, "change-$index".toByteArray(), now)
        }
    }
    exercisedReasons += PrivilegedRejectionReason.UNKNOWN_OPERATION
    expectPrivilege(PrivilegedRejectionReason.UNKNOWN_OPERATION) {
        PrivilegedOperationGate.execute("SUPERADMIN", emptyList(), byteArrayOf(1), now)
    }
    checkThat(
        exercisedReasons == PrivilegedRejectionReason.entries.toSet(),
        "AC#1 matrix does not exercise every privileged rejection reason",
    )
    println("PROOF AC1 operations=${PrivilegedOperation.entries.size} exact-scopes=accepted wrong-scopes=refused merged-roles=refused expiry=refused reasons=complete superadmin=absent")
}

private fun testOperationalAuditCounterpart() {
    val now = Instant.parse("2026-08-25T12:00:00Z")
    val ecGen = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
    val makerKey = ecGen.generateKeyPair()
    val checkerKey = ecGen.generateKeyPair()
    val pipeline = OperationalAuditPipeline.provision(
        Canon.root,
        "control-plane-audit-run",
        operatorApprovalKeys = mapOf("maker" to makerKey.public, "checker" to checkerKey.public),
    )
    val approvals = listOf(
        ScopedApproval("MAKER", "operator-maker", PrivilegedOperation.SERVICE_RESTART.scope, now.plusSeconds(300)),
        ScopedApproval("CHECKER", "operator-checker", PrivilegedOperation.SERVICE_RESTART.scope, now.plusSeconds(300)),
    )
    val record = PrivilegedOperationGate.execute("SERVICE_RESTART", approvals, "exact-service-change".toByteArray(), now)
    val stored = pipeline.submit(OperationalAuditPipeline.submission(record))
    checkThat(stored.batchClass == EvidenceBatchClass.OPERATIONAL_AUDIT, "OPS-EVIDENCE stored the wrong batch class")
    val verified = Dsse.verify(EvidenceBatchClass.OPERATIONAL_AUDIT, stored.envelopeBytes, stored.signerSpki)
    checkThat(verified.payloadType == OperationalAuditPipeline.PAYLOAD_TYPE, "operational-audit payload type drift")
    val exposed = stored.payloadBytes
    exposed[0] = (exposed[0].toInt() xor 1).toByte()
    checkThat(!exposed.contentEquals(stored.payloadBytes), "stored audit payload retained a caller-mutable array")
    expectKey(KeyBrokerRefusalReason.WRONG_IDENTITY) {
        pipeline.broker.sign(
            pipeline.opsEvidenceSvid,
            OperationalAuditPipeline.KEY_ID,
            "OPERATIONAL_AND_SECURITY_AUDIT_BATCH_SIGNING",
            OperationalAuditPipeline.KEY_DOMAIN,
            Dsse.preAuthenticationEncoding(OperationalAuditPipeline.PAYLOAD_TYPE, stored.payloadBytes),
        )
    }
    val auditKeyVersionId = pipeline.broker.signingPublicKeys(OperationalAuditPipeline.KEY_ID).keys.single()
    val revokeExp = Instant.now().epochSecond + 600L
    fun signAuditApproval(role: String, subject: String, pair: KeyPair, jti: String): Approval {
        val payload = approvalSigningPayload(
            action = "REVOKE",
            domain = OperationalAuditPipeline.KEY_DOMAIN,
            keyId = OperationalAuditPipeline.KEY_ID,
            role = role,
            subject = subject,
            runId = "control-plane-audit-run",
            keyVersionId = auditKeyVersionId,
            jti = jti,
            expiresAtEpochSecond = revokeExp,
        )
        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(payload)
            sign()
        }
        return Approval(role, subject, Base64.getUrlEncoder().withoutPadding().encodeToString(sig), jti, revokeExp)
    }
    checkThat(
        pipeline.broker.revoke(
            pipeline.opsObsSvid,
            OperationalAuditPipeline.KEY_ID,
            OperationalAuditPipeline.KEY_DOMAIN,
            setOf(
                signAuditApproval("MAKER", "maker", makerKey, "audit-revoke-maker-1"),
                signAuditApproval("CHECKER", "checker", checkerKey, "audit-revoke-checker-1"),
            ),
        ),
        "audit signer revoke failed",
    )
    val nextRecord = PrivilegedOperationGate.execute("SERVICE_RESTART", approvals, "next-service-change".toByteArray(), now.plusSeconds(1))
    expectKey(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
        pipeline.submit(OperationalAuditPipeline.submission(nextRecord))
    }
    println("PROOF AC1/AC2 CTR-038 producer=OPS-OBS consumer=OPS-EVIDENCE identity=${OperationalAuditPipeline.WORKLOAD_IDENTITY} wrong-identity=refused revoked-key=refused immutable=true")
}

private fun testFailureRecoveryMatrix() {
    checkThat(FailureDomain.entries.map { it.name }.toSet() == Canon.failureDomains, "failure-domain completeness derives from implementation")
    FailureDomain.entries.forEachIndexed { index, failure ->
        val outcome = SyntheticRecoveryDrill.injectAndRecover(failure, "old-run-$index", "new-run-$index")
        checkThat(outcome.failedClosed, "$failure did not fail closed")
        checkThat(outcome.oldRunId != outcome.recoveredRunId, "$failure recovery reused the run")
        checkThat(RecoveryAction.REBUILD_RUN in outcome.actions, "$failure recovery did not rebuild")
        checkThat(RecoveryAction.REGENERATE_KEYS in outcome.actions, "$failure recovery did not regenerate keys")
        checkThat(!outcome.applicationBackupUsed && !outcome.keyBackupUsed, "$failure recovery used a prohibited backup")
    }
    println("PROOF AC2 failures=${FailureDomain.entries.map { it.name }} each=fail-closed recovery=clean-rebuild no-application-or-key-backup=true")
}

private fun baseSnapshot(): SyntheticPlaneSnapshot = SyntheticPlaneSnapshot(
    objects = mapOf("deleted-id" to "must-not-return", "public-release" to "retained"),
    deletedObjectIds = setOf("deleted-id"),
    stateClasses = setOf("DELETION_JOURNAL", "PUBLIC_RELEASE_HISTORY", "SECURITY_AUDIT_EVIDENCE", "SYNTHETIC_RESEED_INPUTS"),
    regions = setOf("LOCAL_SYNTHETIC"),
    processors = emptySet(),
    egressDestinations = setOf(
        "CTR-013:SVC-TLOG", "CTR-014:SVC-WIT", "CTR-035:OPS-IAM", "CTR-036:OPS-KEYS",
        "CTR-037:OPS-OBS", "CTR-038:OPS-EVIDENCE", "CTR-042:LOCAL_SYNTHETIC_STORES",
    ),
    productionClaims = emptySet(),
)

private fun testRestoreTeardownAbsenceMatrix() {
    val composition = load()
    val restored = SyntheticRestoreBoundary.restore(baseSnapshot())
    checkThat(restored == mapOf("public-release" to "retained"), "deleted state resurrected")
    expectRestore { SyntheticRestoreBoundary.restore(baseSnapshot().copy(stateClasses = baseSnapshot().stateClasses + "SHADOW_COPY")) }
    expectRestore { SyntheticRestoreBoundary.restore(baseSnapshot().copy(regions = setOf("LOCAL_SYNTHETIC", "OTHER_REGION"))) }
    expectRestore { SyntheticRestoreBoundary.restore(baseSnapshot().copy(processors = setOf("external-processor"))) }
    expectRestore { SyntheticRestoreBoundary.restore(baseSnapshot().copy(egressDestinations = baseSnapshot().egressDestinations + "https://external.invalid")) }
    expectRestore { SyntheticRestoreBoundary.restore(baseSnapshot().copy(productionClaims = setOf("RTO_15_MINUTES"))) }
    expectMutant(CompositionRejectionReason.ABSENCE_ALLOWLIST_DRIFT) { root ->
        array(root, "teardown_allowlist").values += JsonString("SHADOW_COPY")
    }
    expectMutant(CompositionRejectionReason.ABSENCE_ALLOWLIST_DRIFT) { root ->
        array(root, "external_processors").values += JsonString("processor")
    }
    checkThat(composition.productionClaims.isEmpty() && composition.externalProcessors.isEmpty(), "composition emitted production or processor claims")
    println("PROOF AC3 resurrection=false shadow-copy=refused cross-region=refused processor=refused external-egress=refused production-claims=refused")
}

fun main() {
    val obligationKeys = obligationRows.map { it.first }
    val obligationTests = obligationRows.map { it.second }
    check(obligationKeys.size == obligationKeys.toSet().size) { "duplicate obligation row" }
    check(obligationTests.toSet() == testRows.map { it.first }.toSet()) { "obligation/test mapping is not total" }
    val filter = System.getenv("BGOW_CONTROL_PLANE_TEST_FILTER").orEmpty()
    val selected = if (filter.isBlank()) testRows else testRows.filter { it.first == filter }
    check(selected.isNotEmpty()) { "unknown or empty test filter '$filter'" }
    selected.forEach { (name, test) ->
        currentTest = name
        test()
        check((assertionCounts[name] ?: 0) > 0) { "$name executed no assertion" }
        println("PASS $name assertions=${assertionCounts[name]}")
    }
    if (filter.isBlank()) {
        check(assertionCounts.keys == testRows.map { it.first }.toSet()) { "a declared test did not execute" }
        println("PROOF obligations=${obligationRows.size} tests=${testRows.size} assertions=${assertionCounts.values.sum()}")
    }
}
