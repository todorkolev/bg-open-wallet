package bg.openwallet.integration.lifecycle

import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ArrayNode
import org.springframework.r2dbc.core.DatabaseClient
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant

enum class ControllerRefusalReason {
    TRIGGER_IMMUTABLE,
    WRONG_FIRE_TIME,
    ALREADY_FIRED,
    INVENTORY_ALREADY_SEALED,
    INVENTORY_BINDING_INVALID,
    NOT_DISPOSABLE_FIXTURE,
    CAPABILITY_DESTROYED,
    RESURRECTION_DETECTED,
}

class ControllerRefused(val reason: ControllerRefusalReason) : RuntimeException(reason.name)

data class TriggerInstallation(
    val runId: String,
    val runStart: Instant,
    val expiresAt: Instant,
    val controllerDigest: String,
    val triggerId: String,
    val failSafeProjectScopeDigest: String,
    val installedAt: Instant,
)

data class ControllerResult(
    val sealed: Boolean,
    val failSafeInvoked: Boolean,
    val purgeReceiptBytes: ByteArray?,
    val purgeReceiptPath: String?,
    val internalAccessDestroyed: Boolean,
    val uploadCapabilityDestroyed: Boolean,
)

/**
 * A single-assignment trigger. There is deliberately no mutable scheduling
 * field after construction: postponement, disablement and replacement are
 * unrepresentable; the named methods exist only as refusal probes.
 */
data class DurableTriggerState(val inventoryBytes: ByteArray?, val fired: Boolean)

/** External durable state; implementations must provide one-way compare-and-set operations. */
interface TeardownTriggerStateStore {
    fun install(installation: TriggerInstallation)
    fun state(installation: TriggerInstallation): DurableTriggerState
    fun sealInventory(installation: TriggerInstallation, bytes: ByteArray): Boolean
    fun markFired(installation: TriggerInstallation): Boolean
}

class R2dbcTeardownTriggerStateStore(private val database: DatabaseClient) : TeardownTriggerStateStore {
    override fun install(installation: TriggerInstallation) {
        database.sql(
            """INSERT INTO teardown_trigger_state(profile_id,run_id,trigger_id,controller_digest,inventory_bytes,fired)
               VALUES(:profile,:run,:trigger,:controller,NULL,false) ON CONFLICT DO NOTHING""",
        ).bind("profile", PROFILE_ID).bind("run", installation.runId).bind("trigger", installation.triggerId)
            .bind("controller", installation.controllerDigest).fetch().rowsUpdated().block()
    }

    override fun state(installation: TriggerInstallation): DurableTriggerState = database.sql(
        """SELECT inventory_bytes,fired FROM teardown_trigger_state
           WHERE profile_id=:profile AND run_id=:run AND trigger_id=:trigger AND controller_digest=:controller""",
    ).bind("profile", PROFILE_ID).bind("run", installation.runId).bind("trigger", installation.triggerId)
        .bind("controller", installation.controllerDigest).map { row, _ ->
            DurableTriggerState(row.get("inventory_bytes", ByteArray::class.java), row.get("fired", Boolean::class.javaObjectType) == true)
        }.one().block() ?: refuse(ControllerRefusalReason.TRIGGER_IMMUTABLE)

    override fun sealInventory(installation: TriggerInstallation, bytes: ByteArray): Boolean = database.sql(
        """UPDATE teardown_trigger_state SET inventory_bytes=:inventory
           WHERE profile_id=:profile AND run_id=:run AND trigger_id=:trigger AND controller_digest=:controller
             AND inventory_bytes IS NULL""",
    ).bind("inventory", bytes).bind("profile", PROFILE_ID).bind("run", installation.runId)
        .bind("trigger", installation.triggerId).bind("controller", installation.controllerDigest)
        .fetch().rowsUpdated().block() == 1L

    override fun markFired(installation: TriggerInstallation): Boolean = database.sql(
        """UPDATE teardown_trigger_state SET fired=true
           WHERE profile_id=:profile AND run_id=:run AND trigger_id=:trigger AND controller_digest=:controller
             AND fired=false""",
    ).bind("profile", PROFILE_ID).bind("run", installation.runId).bind("trigger", installation.triggerId)
        .bind("controller", installation.controllerDigest).fetch().rowsUpdated().block() == 1L
}

class ImmutableTeardownTrigger private constructor(
    private val installation: TriggerInstallation,
    private val durableState: TeardownTriggerStateStore,
) {

    fun installationBytes(): ByteArray {
        val value = CanonicalJson.objectNode().put("schema_version", 1).put("profile_id", PROFILE_ID)
            .put("execution_overlay", EXECUTION_OVERLAY).put("run_id", installation.runId)
            .put("run_start", installation.runStart.toString()).put("expires_at", installation.expiresAt.toString())
            .put("teardown_controller_artifact_sha256", installation.controllerDigest).put("trigger_id", installation.triggerId)
            .put("inventory_seal_slot_state", "EMPTY_ONE_WAY_COMPARE_AND_SET")
            .put("fail_safe_project_scope_sha256", installation.failSafeProjectScopeDigest)
            .put("installed_at", installation.installedAt.toString()).put("outcome", "INSTALLED")
        return CanonicalJson.encode(value)
    }

    fun sealInventory(bytes: ByteArray) {
        CanonicalJson.parseExact(bytes)
        if (!durableState.sealInventory(installation, bytes.copyOf())) refuse(ControllerRefusalReason.INVENTORY_ALREADY_SEALED)
    }

    fun postpone(@Suppress("UNUSED_PARAMETER") next: Instant): Nothing = refuse(ControllerRefusalReason.TRIGGER_IMMUTABLE)
    fun backdate(@Suppress("UNUSED_PARAMETER") previous: Instant): Nothing = refuse(ControllerRefusalReason.TRIGGER_IMMUTABLE)
    fun disable(): Nothing = refuse(ControllerRefusalReason.TRIGGER_IMMUTABLE)
    fun replace(@Suppress("UNUSED_PARAMETER") digest: String): Nothing = refuse(ControllerRefusalReason.TRIGGER_IMMUTABLE)

    fun fire(
        at: Instant,
        fixtureClone: DisposableFixtureClone,
        inventory: TeardownInventory,
        context: EvidenceContext,
        adapterArtifactDigest: String,
        externalStore: ContentAddressedEvidenceStore,
    ): ControllerResult {
        if (at != installation.expiresAt) refuse(ControllerRefusalReason.WRONG_FIRE_TIME)
        if (!durableState.markFired(installation)) refuse(ControllerRefusalReason.ALREADY_FIRED)
        val sealedBytes = durableState.state(installation).inventoryBytes
        if (sealedBytes == null) {
            fixtureClone.failSafeStopAndDelete(installation.failSafeProjectScopeDigest)
            return ControllerResult(false, true, null, null, true, true)
        }
        val expectedBytes = TeardownArtifactTooling.generateInventory(inventory)
        if (!sealedBytes.contentEquals(expectedBytes) || inventory.controllerDigest != installation.controllerDigest ||
            context.teardown != installation.expiresAt
        ) refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
        inventory.purgeSurfaces.forEach { surface ->
            fixtureClone.delete(surface)
            fixtureClone.inspectAbsence(surface)
            fixtureClone.restartProbe(surface)
            fixtureClone.restoreProbe(surface)
        }
        val destroyedAt = at.plusSeconds(inventory.purgeSurfaces.maxOf(PurgeSurface::targetDeleteSeconds))
        fixtureClone.destroyInternalAccess(destroyedAt)
        val receipt = PurgeReceiptTool.generate(context, inventory, adapterArtifactDigest, destroyedAt)
        PurgeReceiptTool.verify(receipt, context, inventory, installation.controllerDigest, adapterArtifactDigest)
        val upload = OneShotUploadCapability(externalStore)
        val path = upload.create(receipt)
        val readBack = externalStore.get(path)
        if (!readBack.contentEquals(receipt)) refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
        upload.destroy()
        return ControllerResult(true, false, receipt, path, fixtureClone.internalAccessDestroyed(), upload.destroyed())
    }

    companion object {
        fun install(value: TriggerInstallation, durableState: TeardownTriggerStateStore): ImmutableTeardownTrigger {
            if (value.installedAt >= value.runStart || value.runStart >= value.expiresAt ||
                !value.controllerDigest.matches(Regex("^[0-9a-f]{64}$")) ||
                !value.failSafeProjectScopeDigest.matches(Regex("^[0-9a-f]{64}$")) ||
                !value.triggerId.matches(Regex("^[A-Za-z0-9_-]{43}$"))
            ) refuse(ControllerRefusalReason.TRIGGER_IMMUTABLE)
            durableState.install(value)
            durableState.state(value)
            return ImmutableTeardownTrigger(value, durableState)
        }
    }
}

/** Fixture-only state. This type cannot represent a real release project. */
class DisposableFixtureClone(
    val marker: String,
    surfaceIds: Collection<String>,
    private val exactProjectScopeDigest: String,
) {
    private val present = surfaceIds.associateWith { true }.toMutableMap()
    private val operationLog = mutableListOf<Pair<String, String>>()
    private var internalDestroyed = false
    private var stoppedAndDeleted = false

    init { if (marker != FIXTURE_CLONE_MARKER) refuse(ControllerRefusalReason.NOT_DISPOSABLE_FIXTURE) }

    fun delete(surface: PurgeSurface) = operate(surface, "DELETE") { present[surface.surfaceId] = false }
    fun inspectAbsence(surface: PurgeSurface) = operate(surface, "INSPECT_ABSENCE") {
        if (present[surface.surfaceId] != false) refuse(ControllerRefusalReason.RESURRECTION_DETECTED)
    }
    fun restartProbe(surface: PurgeSurface) = operate(surface, "RESTART_PROBE") {
        if (present[surface.surfaceId] != false) refuse(ControllerRefusalReason.RESURRECTION_DETECTED)
    }
    fun restoreProbe(surface: PurgeSurface) = operate(surface, "RESTORE_PROBE") {
        if (present[surface.surfaceId] != false) refuse(ControllerRefusalReason.RESURRECTION_DETECTED)
    }

    fun destroyInternalAccess(@Suppress("UNUSED_PARAMETER") at: Instant) { internalDestroyed = true }
    fun internalAccessDestroyed() = internalDestroyed
    fun operations(surfaceId: String) = operationLog.filter { it.first == surfaceId }.map(Pair<String, String>::second)
    fun isEmpty() = present.values.none { it }
    fun failSafeInvoked() = stoppedAndDeleted

    fun failSafeStopAndDelete(scopeDigest: String) {
        if (scopeDigest != exactProjectScopeDigest) refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
        present.keys.forEach { present[it] = false }
        internalDestroyed = true
        stoppedAndDeleted = true
    }

    private fun operate(surface: PurgeSurface, operation: String, block: () -> Unit) {
        if (internalDestroyed) refuse(ControllerRefusalReason.CAPABILITY_DESTROYED)
        if (surface.surfaceId !in present) refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
        block()
        operationLog += surface.surfaceId to operation
    }
}

object PurgeReceiptTool {
    fun generate(
        context: EvidenceContext,
        inventory: TeardownInventory,
        adapterArtifactDigest: String,
        internalDestroyedAt: Instant,
    ): ByteArray {
        val rows = CanonicalJson.arrayNode()
        inventory.purgeSurfaces.forEach { surface ->
            val completedAt = context.teardown.plusSeconds(surface.targetDeleteSeconds)
            val descriptor = surfaceDescriptor(surface)
            val absence = CanonicalJson.objectNode().put("controller_adapter_id", surface.controllerAdapterId)
                .put("adapter_artifact_sha256", adapterArtifactDigest).put("surface_descriptor_sha256", descriptor)
                .put("probe_kind", surface.surfaceKind).put("resource_present", false)
                .put("application_or_identity_value_observed", false).put("checked_at", completedAt.toString()).put("outcome", "PASS")
            val restart = CanonicalJson.objectNode().put("controller_adapter_id", surface.controllerAdapterId)
                .put("adapter_artifact_sha256", adapterArtifactDigest).put("surface_descriptor_sha256", descriptor)
                .put("restart_probe_executed", true).put("restore_probe_executed", true).put("resurrection_detected", false)
                .put("checked_at", completedAt.toString()).put("outcome", "PASS")
            rows.add(CanonicalJson.objectNode().put("surface_id", surface.surfaceId).put("component_id", surface.componentId)
                .put("surface_kind", surface.surfaceKind).put("target_delete_by", completedAt.toString())
                .put("hard_delete_by", context.teardown.plusSeconds(86_400).toString()).put("completed_at", completedAt.toString())
                .put("absent_verified_at", completedAt.toString()).set("absence_receipt", absence)
                .set("restart_restore_probe", restart).put("outcome", "PASS"))
        }
        val root = CanonicalJson.objectNode().put("schema_version", 1).put("profile_id", PROFILE_ID)
            .put("execution_overlay", EXECUTION_OVERLAY).put("run_id", context.runId).put("source_commit", context.sourceCommit)
            .put("producer", PURGE_PRODUCER).put("teardown_controller_artifact_sha256", inventory.controllerDigest)
            .put("planned_environment_teardown_at", context.teardown.toString()).put("teardown_inventory_sha256", context.inventoryDigest)
            .put("observed_at", context.observedAt.toString()).set("rows", rows)
            .put("one_shot_internal_access_destroyed_at", internalDestroyedAt.toString()).put("outcome", "PASS")
        return CanonicalJson.encode(root)
    }

    fun verify(
        bytes: ByteArray,
        context: EvidenceContext,
        inventory: TeardownInventory,
        controllerDigest: String,
        adapterArtifactDigest: String,
    ) {
        if (bytes.size > 4_194_304) refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
        val node = CanonicalJson.parseExact(bytes)
        validateClosedSchema(node)
        val rows = node["rows"]?.takeIf(JsonNode::isArray)?.toList() ?: refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
        if (node["producer"]?.asString() != PURGE_PRODUCER || node["teardown_controller_artifact_sha256"]?.asString() != controllerDigest ||
            node["teardown_inventory_sha256"]?.asString() != context.inventoryDigest || rows.size != inventory.purgeSurfaces.size
        ) refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
        inventory.purgeSurfaces.forEachIndexed { index, surface ->
            val row = rows[index]
            val absence = row["absence_receipt"]
            val restart = row["restart_restore_probe"]
            if (row["surface_id"]?.asString() != surface.surfaceId ||
                row["target_delete_by"]?.asString() != context.teardown.plusSeconds(surface.targetDeleteSeconds).toString() ||
                row["hard_delete_by"]?.asString() != context.teardown.plusSeconds(86_400).toString() ||
                absence?.get("resource_present")?.asBoolean() != false ||
                absence["application_or_identity_value_observed"]?.asBoolean() != false ||
                absence["adapter_artifact_sha256"]?.asString() != adapterArtifactDigest ||
                restart?.get("restart_probe_executed")?.asBoolean() != true || restart["restore_probe_executed"]?.asBoolean() != true ||
                restart["resurrection_detected"]?.asBoolean() != false
            ) refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
        }
        val destroyedAt = Instant.parse(node["one_shot_internal_access_destroyed_at"].asString())
        if (destroyedAt > context.teardown.plus(Duration.ofHours(24)) || destroyedAt < context.teardown) {
            refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
        }
    }

    private fun surfaceDescriptor(surface: PurgeSurface): String = sha256(CanonicalJson.encode(
        CanonicalJson.objectNode().put("component_id", surface.componentId).put("surface_id", surface.surfaceId)
            .put("surface_kind", surface.surfaceKind),
    ))

    private fun validateClosedSchema(node: JsonNode) {
        requireFields(node, setOf(
            "schema_version", "profile_id", "execution_overlay", "run_id", "source_commit", "producer",
            "teardown_controller_artifact_sha256", "planned_environment_teardown_at", "teardown_inventory_sha256",
            "observed_at", "rows", "one_shot_internal_access_destroyed_at", "outcome",
        ))
        if (node.integral("schema_version") != 1L || node.string("profile_id") != PROFILE_ID ||
            node.string("execution_overlay") != EXECUTION_OVERLAY || node.string("producer") != PURGE_PRODUCER ||
            node.string("outcome") != "PASS" || !RUN_ID_PATTERN.matches(node.string("run_id")) ||
            !COMMIT_PATTERN.matches(node.string("source_commit")) ||
            listOf("teardown_controller_artifact_sha256", "teardown_inventory_sha256").any { !DIGEST_PATTERN.matches(node.string(it)) } ||
            listOf("planned_environment_teardown_at", "observed_at", "one_shot_internal_access_destroyed_at").any { !TIME_PATTERN.matches(node.string(it)) }
        ) refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
        val rows = node["rows"]?.takeIf(JsonNode::isArray)?.toList()
            ?: refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
        if (rows.isEmpty() || rows.size > 100_000 || rows.distinctBy(JsonNode::toString).size != rows.size) {
            refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
        }
        rows.forEach { row ->
            requireFields(row, setOf(
                "surface_id", "component_id", "surface_kind", "target_delete_by", "hard_delete_by", "completed_at",
                "absent_verified_at", "absence_receipt", "restart_restore_probe", "outcome",
            ))
            if (!ID_PATTERN.matches(row.string("surface_id")) || !COMPONENT_PATTERN.matches(row.string("component_id")) ||
                row.string("surface_kind") !in SURFACE_KINDS || row.string("outcome") != "PASS" ||
                listOf("target_delete_by", "hard_delete_by", "completed_at", "absent_verified_at").any { !TIME_PATTERN.matches(row.string(it)) }
            ) refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
            val absence = row["absence_receipt"] ?: refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
            requireFields(absence, setOf(
                "controller_adapter_id", "adapter_artifact_sha256", "surface_descriptor_sha256", "probe_kind",
                "resource_present", "application_or_identity_value_observed", "checked_at", "outcome",
            ))
            if (!ADAPTER_PATTERN.matches(absence.string("controller_adapter_id")) ||
                !DIGEST_PATTERN.matches(absence.string("adapter_artifact_sha256")) ||
                !DIGEST_PATTERN.matches(absence.string("surface_descriptor_sha256")) ||
                absence.string("probe_kind") !in SURFACE_KINDS || absence.boolean("resource_present") ||
                absence.boolean("application_or_identity_value_observed") || !TIME_PATTERN.matches(absence.string("checked_at")) ||
                absence.string("outcome") != "PASS"
            ) refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
            val restart = row["restart_restore_probe"] ?: refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
            requireFields(restart, setOf(
                "controller_adapter_id", "adapter_artifact_sha256", "surface_descriptor_sha256", "restart_probe_executed",
                "restore_probe_executed", "resurrection_detected", "checked_at", "outcome",
            ))
            if (!ADAPTER_PATTERN.matches(restart.string("controller_adapter_id")) ||
                !DIGEST_PATTERN.matches(restart.string("adapter_artifact_sha256")) ||
                !DIGEST_PATTERN.matches(restart.string("surface_descriptor_sha256")) ||
                !restart.boolean("restart_probe_executed") || !restart.boolean("restore_probe_executed") ||
                restart.boolean("resurrection_detected") || !TIME_PATTERN.matches(restart.string("checked_at")) ||
                restart.string("outcome") != "PASS"
            ) refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
        }
    }

    private val DIGEST_PATTERN = Regex("^[0-9a-f]{64}$")
    private val RUN_ID_PATTERN = Regex("^[A-Za-z0-9_-]{22}$")
    private val COMMIT_PATTERN = Regex("^[0-9a-f]{40}$")
    private val ID_PATTERN = Regex("^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$")
    private val COMPONENT_PATTERN = Regex("^(?:APP|SVC|ADP|PKG|OPS)-[A-Z][A-Z0-9-]*$")
    private val ADAPTER_PATTERN = Regex("^[A-Z0-9_]{1,128}$")
    private val TIME_PATTERN = Regex("^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$")

    private fun requireFields(node: JsonNode, expected: Set<String>) {
        if (!node.isObject || node.propertyNames().toSet() != expected) refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
    }

    private fun JsonNode.string(name: String): String = this[name]?.takeIf(JsonNode::isString)?.asString()
        ?: refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
    private fun JsonNode.integral(name: String): Long = this[name]?.takeIf(JsonNode::isIntegralNumber)?.asLong()
        ?: refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
    private fun JsonNode.boolean(name: String): Boolean = this[name]?.takeIf(JsonNode::isBoolean)?.asBoolean()
        ?: refuse(ControllerRefusalReason.INVENTORY_BINDING_INVALID)
}

class OneShotUploadCapability(private val store: ContentAddressedEvidenceStore) {
    private var used = false
    private var gone = false

    fun create(bytes: ByteArray): String {
        if (used || gone) refuse(ControllerRefusalReason.CAPABILITY_DESTROYED)
        used = true
        return store.createIfAbsent("application/vnd.bg-open-wallet.release-application-identity-purge-receipt-set.v1+jcs", bytes)
    }

    fun destroy() { gone = true }
    fun destroyed() = gone
}

class FinalObserverUploadCapability(private val store: ContentAddressedEvidenceStore) {
    private val allowed = setOf(
        "application/vnd.bg-open-wallet.release-static-route-probe-set.v1+jcs",
        "application/vnd.bg-open-wallet.release-dynamic-gone-probe-set.v1+jcs",
        "application/vnd.bg-open-wallet.release-history-archive-reverification.v1+jcs",
    )
    private val used = linkedSetOf<String>()
    private var gone = false

    fun create(mediaType: String, bytes: ByteArray): String {
        if (gone || mediaType !in allowed || !used.add(mediaType)) refuse(ControllerRefusalReason.CAPABILITY_DESTROYED)
        return store.createIfAbsent(mediaType, bytes)
    }

    fun destroy() {
        if (used != allowed) refuse(ControllerRefusalReason.CAPABILITY_DESTROYED)
        gone = true
    }

    fun destroyed() = gone
}

fun main(arguments: Array<String>) {
    val repository = Path.of("").toAbsolutePath().normalize()
    when (arguments.toList()) {
        listOf("closure", "generate") -> {
            val bytes = TeardownArtifactTooling.generateClosure(repository)
            val output = repository.resolve(TeardownArtifactTooling.closurePath)
            Files.write(output, bytes)
            println("PASS TEARDOWN_CONTROLLER_CLOSURE_GENERATED sha256=${sha256(bytes)}")
        }
        listOf("closure", "verify") -> {
            val bytes = Files.readAllBytes(repository.resolve(TeardownArtifactTooling.closurePath))
            println("PASS TEARDOWN_CONTROLLER_CLOSURE_VERIFIED sha256=${TeardownArtifactTooling.verifyClosure(repository, bytes)}")
        }
        listOf("fixture", "verify-inventory") -> {
            val closure = Files.readAllBytes(repository.resolve(TeardownArtifactTooling.closurePath))
            val closureDigest = TeardownArtifactTooling.verifyClosure(repository, closure)
            val inventory = FixtureInventory.create(closureDigest)
            val path = repository.resolve("integration/presentation/lifecycle/fixtures/disposable-clone/teardown-inventory-v1.jcs.json")
            val digest = TeardownArtifactTooling.verifyFixtureInventory(Files.readAllBytes(path), inventory, closureDigest)
            println("PASS DISPOSABLE_FIXTURE_INVENTORY_VERIFIED sha256=$digest")
        }
        listOf("fixture", "generate-inventory") -> {
            val closure = Files.readAllBytes(repository.resolve(TeardownArtifactTooling.closurePath))
            val closureDigest = TeardownArtifactTooling.verifyClosure(repository, closure)
            val inventory = FixtureInventory.create(closureDigest)
            val path = repository.resolve("integration/presentation/lifecycle/fixtures/disposable-clone/teardown-inventory-v1.jcs.json")
            Files.createDirectories(path.parent)
            val bytes = TeardownArtifactTooling.generateInventory(inventory)
            Files.write(path, bytes)
            println("PASS DISPOSABLE_FIXTURE_INVENTORY_GENERATED sha256=${sha256(bytes)}")
        }
        listOf("composition", "generate") -> {
            val expected = LifecycleComposition.expectedResults()
            Files.write(repository.resolve(LifecycleComposition.expectedResultsPath), expected)
            val composition = LifecycleComposition.generate(repository)
            Files.write(repository.resolve(LifecycleComposition.compositionPath), composition)
            println("PASS LIFECYCLE_COMPOSITION_GENERATED sha256=${sha256(composition)}")
        }
        listOf("artifacts", "generate") -> {
            val closure = Files.readAllBytes(repository.resolve(TeardownArtifactTooling.closurePath))
            val closureDigest = TeardownArtifactTooling.verifyClosure(repository, closure)
            val inventoryPath = repository.resolve("integration/presentation/lifecycle/fixtures/disposable-clone/teardown-inventory-v1.jcs.json")
            Files.createDirectories(inventoryPath.parent)
            val inventory = TeardownArtifactTooling.generateInventory(FixtureInventory.create(closureDigest))
            Files.write(inventoryPath, inventory)
            val expected = LifecycleComposition.expectedResults()
            Files.write(repository.resolve(LifecycleComposition.expectedResultsPath), expected)
            val composition = LifecycleComposition.generate(repository)
            Files.write(repository.resolve(LifecycleComposition.compositionPath), composition)
            println("PASS LIFECYCLE_CANONICAL_ARTIFACTS_GENERATED closure=$closureDigest inventory=${sha256(inventory)} composition=${sha256(composition)}")
        }
        else -> error("usage: teardown-controller closure {generate|verify} | fixture {generate-inventory|verify-inventory} | composition generate | artifacts generate")
    }
}

private fun refuse(reason: ControllerRefusalReason): Nothing = throw ControllerRefused(reason)
