package bg.openwallet.integration.lifecycle

import org.erdtman.jcs.JsonCanonicalizer
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant

const val PROFILE_ID = "onboarding-synthetic-v1"
const val EXECUTION_OVERLAY = "SYNTHETIC_E2E_V1"
const val CONTROLLER_ID = "BGOW_SYNTHETIC_AUTOMATIC_TEARDOWN_CONTROLLER_V1"
const val CONTROLLER_ADAPTER_ID = "FIXTURE_FILESYSTEM_PURGE_ADAPTER"
const val PURGE_PRODUCER = "BGOW_001_50_AUTOMATIC_TEARDOWN_CONTROLLER"
const val FIXTURE_CLONE_MARKER = "DISPOSABLE_FIXTURE_CLONE_NEVER_ACCEPTED_BY_BGOW_001_47"
const val RETENTION_DAYS = 180L
val OPERATIONS = listOf("DELETE", "INSPECT_ABSENCE", "RESTART_PROBE", "RESTORE_PROBE")
val SURFACE_KINDS = listOf(
    "APPLICATION_STORE", "BACKUP_OR_RESTORE_SURFACE", "CACHE", "DEAD_LETTER_QUEUE",
    "IDENTITY_STORE", "PERSISTENT_VOLUME", "QUEUE",
)
val GONE_BODY = "{\"code\":\"GONE\",\"schema_version\":1}".toByteArray(StandardCharsets.UTF_8)

enum class ArtifactRefusalReason {
    NOT_CANONICAL,
    SCHEMA_INVALID,
    ORDER_OR_CARDINALITY,
    CLOSURE_MISMATCH,
    INVENTORY_MISMATCH,
    FIXED_GONE_MISMATCH,
    DEADLINE_INVALID,
    CONTENT_ADDRESS_MISMATCH,
    RETENTION_INVALID,
}

class ArtifactRefused(val reason: ArtifactRefusalReason) : RuntimeException(reason.name)

object CanonicalJson {
    val mapper = ObjectMapper()

    fun encode(node: JsonNode): ByteArray = JsonCanonicalizer(mapper.writeValueAsBytes(node)).encodedUTF8

    fun parseExact(bytes: ByteArray): ObjectNode {
        val node = runCatching { mapper.readTree(bytes) as? ObjectNode }.getOrNull()
            ?: refuse(ArtifactRefusalReason.NOT_CANONICAL)
        val canonical = runCatching { JsonCanonicalizer(bytes).encodedUTF8 }.getOrNull()
        if (canonical == null || !canonical.contentEquals(bytes)) refuse(ArtifactRefusalReason.NOT_CANONICAL)
        return node
    }

    fun objectNode(): ObjectNode = mapper.createObjectNode()
    fun arrayNode(): ArrayNode = mapper.createArrayNode()
}

data class StaticRoute(
    val routeId: String,
    val authority: String,
    val path: String,
    val getStatus: Int,
    val getBodySha256: String,
    val responseHeadersSha256: String,
)

data class DynamicRouteCase(
    val caseId: String,
    val routeId: String,
    val caseKind: String,
    val authority: String,
    val path: String,
    val method: String,
    val requestBodySha256: String,
)

data class PurgeSurface(
    val surfaceId: String,
    val componentId: String,
    val surfaceKind: String,
    val controllerAdapterId: String,
    val targetDeleteSeconds: Long,
    val hardDeleteSeconds: Long = 86_400,
    val restoreProbeRequired: Boolean = true,
)

data class TeardownInventory(
    val controllerDigest: String,
    val staticRoutes: List<StaticRoute>,
    val dynamicRouteCases: List<DynamicRouteCase>,
    val purgeSurfaces: List<PurgeSurface>,
)

object FixtureInventory {
    private val emptyDigest = sha256(ByteArray(0))
    private val staticBody = "fixture-final-status".toByteArray(StandardCharsets.UTF_8)
    private val staticHeaders = fixedHeaders("application/jose", staticBody.size)

    fun create(controllerDigest: String) = TeardownInventory(
        controllerDigest,
        staticRoutes = listOf(
            StaticRoute("final-status", "status.bg-open-wallet.test", "/final/status.jws", 200, sha256(staticBody), sha256(staticHeaders)),
            StaticRoute("release-history", "release.bg-open-wallet.test", "/history/index.json", 200, sha256("fixture-history".toByteArray()), sha256(fixedHeaders("application/json", 15))),
        ),
        dynamicRouteCases = listOf(
            DynamicRouteCase("declared-issuance", "credential", "DECLARED_DYNAMIC_ROUTE", "pid.bg-open-wallet.test", "/credential", "POST", emptyDigest),
            DynamicRouteCase("nonallowlisted-authority", "edge-default", "NONALLOWLISTED_AUTHORITY", "unknown.bg-open-wallet.test", "/final/status.jws", "GET", emptyDigest),
            DynamicRouteCase("nonallowlisted-method", "final-status", "NONALLOWLISTED_METHOD", "status.bg-open-wallet.test", "/final/status.jws", "POST", emptyDigest),
            DynamicRouteCase("nonallowlisted-path", "edge-default", "NONALLOWLISTED_PATH", "status.bg-open-wallet.test", "/private", "GET", emptyDigest),
        ),
        purgeSurfaces = listOf(
            PurgeSurface("application-store", "SVC-WP", "APPLICATION_STORE", CONTROLLER_ADAPTER_ID, 0),
            PurgeSurface("identity-store", "SVC-PID", "IDENTITY_STORE", CONTROLLER_ADAPTER_ID, 900),
            PurgeSurface("restore-surface", "OPS-EVIDENCE", "BACKUP_OR_RESTORE_SURFACE", CONTROLLER_ADAPTER_ID, 300),
        ),
    )
}

object TeardownArtifactTooling {
    val runtimePaths = listOf(
        "integration/presentation/lifecycle/bin/teardown-controller",
        "integration/presentation/lifecycle/build.gradle.kts",
        "integration/presentation/lifecycle/src/main/kotlin/bg/openwallet/integration/lifecycle/CanonicalArtifacts.kt",
        "integration/presentation/lifecycle/src/main/kotlin/bg/openwallet/integration/lifecycle/Composition.kt",
        "integration/presentation/lifecycle/src/main/kotlin/bg/openwallet/integration/lifecycle/TeardownController.kt",
    )
    val closurePath = Path.of("integration/presentation/lifecycle/teardown-controller-closure-v1.jcs.json")

    fun generateClosure(repositoryRoot: Path): ByteArray {
        val root = repositoryRoot.toAbsolutePath().normalize()
        val files = runtimePaths.map { relative ->
            val path = safeResolve(root, relative)
            val attributes = Files.readAttributes(path, "unix:nlink", LinkOption.NOFOLLOW_LINKS)
            val linkCount = (attributes["nlink"] as? Number)?.toLong()
                ?: refuse(ArtifactRefusalReason.CLOSURE_MISMATCH)
            val executable = Files.getPosixFilePermissions(path).any {
                it == PosixFilePermission.OWNER_EXECUTE ||
                    it == PosixFilePermission.GROUP_EXECUTE ||
                    it == PosixFilePermission.OTHERS_EXECUTE
            }
            val invalidEntrypoint = relative == runtimePaths.first() &&
                (Files.isSymbolicLink(path) || linkCount != 1L)
            if (!Files.isRegularFile(path) || invalidEntrypoint) {
                refuse(ArtifactRefusalReason.CLOSURE_MISMATCH)
            }
            val bytes = Files.readAllBytes(path)
            CanonicalJson.objectNode().put("path", relative).put("sha256", sha256(bytes)).put("size", bytes.size)
                .put("executable", executable)
        }
        if (runtimePaths != runtimePaths.sorted() || runtimePaths.distinct().size != runtimePaths.size) {
            refuse(ArtifactRefusalReason.ORDER_OR_CARDINALITY)
        }
        val entrypoint = files.single { it.text("path") == runtimePaths.first() }
        if (!entrypoint.boolean("executable")) refuse(ArtifactRefusalReason.CLOSURE_MISMATCH)
        val rootNode = CanonicalJson.objectNode().put("schema_version", 1).put("profile_id", PROFILE_ID)
            .put("execution_overlay", EXECUTION_OVERLAY).put("controller_id", CONTROLLER_ID)
        rootNode.set("executable_files", CanonicalJson.arrayNode().also { array -> files.forEach(array::add) })
        val adapter = CanonicalJson.objectNode().put("controller_adapter_id", CONTROLLER_ADAPTER_ID)
        adapter.set("supported_surface_kinds", strings(SURFACE_KINDS))
        adapter.set("operations", strings(OPERATIONS))
        adapter.put("entrypoint_path", entrypoint.text("path")).put("entrypoint_sha256", entrypoint.text("sha256"))
        rootNode.set("controller_adapters", CanonicalJson.arrayNode().add(adapter))
        return CanonicalJson.encode(rootNode)
    }

    fun verifyClosure(repositoryRoot: Path, bytes: ByteArray): String {
        if (bytes.size > 4_194_304) refuse(ArtifactRefusalReason.SCHEMA_INVALID)
        val node = CanonicalJson.parseExact(bytes)
        requireFields(node, setOf("schema_version", "profile_id", "execution_overlay", "controller_id", "executable_files", "controller_adapters"))
        if (node.long("schema_version") != 1L || node.text("profile_id") != PROFILE_ID ||
            node.text("execution_overlay") != EXECUTION_OVERLAY || node.text("controller_id") != CONTROLLER_ID
        ) refuse(ArtifactRefusalReason.SCHEMA_INVALID)
        val expected = generateClosure(repositoryRoot)
        if (!bytes.contentEquals(expected)) refuse(ArtifactRefusalReason.CLOSURE_MISMATCH)
        val adapters = node.array("controller_adapters")
        if (adapters.size != 1) refuse(ArtifactRefusalReason.ORDER_OR_CARDINALITY)
        val adapter = adapters.single()
        if (adapter.text("controller_adapter_id") != CONTROLLER_ADAPTER_ID || adapter.stringArray("operations") != OPERATIONS ||
            adapter.stringArray("supported_surface_kinds") != SURFACE_KINDS
        ) refuse(ArtifactRefusalReason.CLOSURE_MISMATCH)
        return sha256(bytes)
    }

    fun generateInventory(inventory: TeardownInventory): ByteArray {
        if (!isDigest(inventory.controllerDigest)) refuse(ArtifactRefusalReason.SCHEMA_INVALID)
        val node = CanonicalJson.objectNode().put("schema_version", 1).put("profile_id", PROFILE_ID)
            .put("execution_overlay", EXECUTION_OVERLAY).put("teardown_controller_artifact_sha256", inventory.controllerDigest)
        node.set("static_routes", CanonicalJson.arrayNode().also { array -> inventory.staticRoutes.forEach { row ->
            array.add(CanonicalJson.objectNode().put("route_id", row.routeId).put("authority", row.authority).put("path", row.path)
                .put("get_status", row.getStatus).put("get_body_sha256", row.getBodySha256)
                .put("response_headers_sha256", row.responseHeadersSha256))
        } })
        node.set("dynamic_route_cases", CanonicalJson.arrayNode().also { array -> inventory.dynamicRouteCases.forEach { row ->
            array.add(CanonicalJson.objectNode().put("case_id", row.caseId).put("route_id", row.routeId).put("case_kind", row.caseKind)
                .put("authority", row.authority).put("path", row.path).put("method", row.method)
                .put("request_body_sha256", row.requestBodySha256))
        } })
        node.set("purge_surfaces", CanonicalJson.arrayNode().also { array -> inventory.purgeSurfaces.forEach { row ->
            array.add(CanonicalJson.objectNode().put("surface_id", row.surfaceId).put("component_id", row.componentId)
                .put("surface_kind", row.surfaceKind).put("controller_adapter_id", row.controllerAdapterId)
                .put("target_delete_seconds", row.targetDeleteSeconds).put("hard_delete_seconds", row.hardDeleteSeconds)
                .put("restore_probe_required", row.restoreProbeRequired))
        } })
        return CanonicalJson.encode(node)
    }

    fun verifyFixtureInventory(bytes: ByteArray, expected: TeardownInventory, closureDigest: String): String {
        val node = CanonicalJson.parseExact(bytes)
        if (node.text("teardown_controller_artifact_sha256") != closureDigest || expected.controllerDigest != closureDigest) {
            refuse(ArtifactRefusalReason.CLOSURE_MISMATCH)
        }
        if (!bytes.contentEquals(generateInventory(expected))) refuse(ArtifactRefusalReason.INVENTORY_MISMATCH)
        if (expected.staticRoutes.isEmpty() || expected.dynamicRouteCases.size < 4 || expected.purgeSurfaces.isEmpty()) {
            refuse(ArtifactRefusalReason.ORDER_OR_CARDINALITY)
        }
        if (expected.staticRoutes != expected.staticRoutes.sortedWith(compareBy(StaticRoute::routeId, StaticRoute::authority, StaticRoute::path)) ||
            expected.dynamicRouteCases != expected.dynamicRouteCases.sortedWith(compareBy(DynamicRouteCase::caseId, DynamicRouteCase::routeId, DynamicRouteCase::authority, DynamicRouteCase::path, DynamicRouteCase::method)) ||
            expected.purgeSurfaces != expected.purgeSurfaces.sortedWith(compareBy(PurgeSurface::surfaceId, PurgeSurface::componentId, PurgeSurface::surfaceKind))
        ) refuse(ArtifactRefusalReason.ORDER_OR_CARDINALITY)
        if (expected.dynamicRouteCases.map(DynamicRouteCase::caseKind).toSet() != setOf(
                "DECLARED_DYNAMIC_ROUTE", "NONALLOWLISTED_AUTHORITY", "NONALLOWLISTED_PATH", "NONALLOWLISTED_METHOD",
            ) || expected.purgeSurfaces.any {
                it.controllerAdapterId != CONTROLLER_ADAPTER_ID || it.surfaceKind !in SURFACE_KINDS ||
                    it.targetDeleteSeconds !in 0..900 || it.hardDeleteSeconds != 86_400L || !it.restoreProbeRequired
            }
        ) refuse(ArtifactRefusalReason.INVENTORY_MISMATCH)
        return sha256(bytes)
    }

    fun generateStaticProbeSet(context: EvidenceContext, inventory: TeardownInventory, observations: Map<String, StaticObservation>): ByteArray {
        requireObservationTime(context)
        val rows = CanonicalJson.arrayNode()
        inventory.staticRoutes.forEach { route ->
            val observed = observations[route.routeId] ?: refuse(ArtifactRefusalReason.ORDER_OR_CARDINALITY)
            listOf("GET", "HEAD").forEach { method ->
                val body = if (method == "GET") route.getBodySha256 else sha256(ByteArray(0))
                rows.add(CanonicalJson.objectNode().put("route_id", route.routeId).put("authority", route.authority).put("path", route.path)
                    .put("method", method).put("expected_status", route.getStatus).put("actual_status", observed.status)
                    .put("expected_body_sha256", body).put("actual_body_sha256", if (method == "GET") sha256(observed.body) else sha256(ByteArray(0)))
                    .put("expected_headers_sha256", route.responseHeadersSha256).put("actual_headers_sha256", sha256(observed.headers))
                    .put("observed_at", context.observedAt.toString()).put("outcome", "PASS"))
            }
        }
        return CanonicalJson.encode(commonEvidence(context).put("teardown_inventory_sha256", context.inventoryDigest)
            .put("observed_at", context.observedAt.toString()).set("rows", rows).put("outcome", "PASS"))
    }

    fun verifyStaticProbeSet(bytes: ByteArray, context: EvidenceContext, inventory: TeardownInventory) {
        if (bytes.size > 4_194_304) refuse(ArtifactRefusalReason.SCHEMA_INVALID)
        val node = CanonicalJson.parseExact(bytes)
        validateEvidenceRoot(node, setOf("teardown_inventory_sha256", "observed_at", "rows", "outcome"))
        val rows = node.array("rows")
        if (rows.size !in 2..20_000 || rows.map(JsonNode::toString).distinct().size != rows.size) {
            refuse(ArtifactRefusalReason.SCHEMA_INVALID)
        }
        rows.forEach(::validateStaticRow)
        if (rows.size != inventory.staticRoutes.size * 2) refuse(ArtifactRefusalReason.ORDER_OR_CARDINALITY)
        inventory.staticRoutes.forEachIndexed { index, route ->
            listOf("GET", "HEAD").forEachIndexed { offset, method ->
                val row = rows[index * 2 + offset]
                if (row.text("route_id") != route.routeId || row.text("authority") != route.authority || row.text("path") != route.path ||
                    row.text("method") != method || row.long("expected_status") != route.getStatus.toLong() ||
                    row.long("actual_status") != route.getStatus.toLong() ||
                    row.text("expected_body_sha256") != (if (method == "GET") route.getBodySha256 else sha256(ByteArray(0))) ||
                    row.text("actual_body_sha256") != (if (method == "GET") route.getBodySha256 else sha256(ByteArray(0))) ||
                    row.text("expected_headers_sha256") != route.responseHeadersSha256 ||
                    row.text("actual_headers_sha256") != route.responseHeadersSha256 || row.text("observed_at") != context.observedAt.toString()
                ) refuse(ArtifactRefusalReason.INVENTORY_MISMATCH)
            }
        }
        verifyCommon(node, context)
    }

    fun generateDynamicGoneProbeSet(
        context: EvidenceContext,
        inventory: TeardownInventory,
        purgeDigest: String,
        stateMutationBefore: Long,
        stateMutationAfter: Long,
    ): ByteArray {
        requireObservationTime(context)
        if (stateMutationBefore != stateMutationAfter) refuse(ArtifactRefusalReason.FIXED_GONE_MISMATCH)
        val bodyDigest = sha256(GONE_BODY)
        val headersDigest = sha256(fixedGoneHeaders())
        val rows = CanonicalJson.arrayNode()
        inventory.dynamicRouteCases.forEach { route ->
            rows.add(CanonicalJson.objectNode().put("case_id", route.caseId).put("route_id", route.routeId)
                .put("case_kind", route.caseKind).put("authority", route.authority).put("path", route.path)
                .put("method", route.method).put("request_body_sha256", route.requestBodySha256)
                .put("expected_status", 410).put("actual_status", 410).put("expected_body_sha256", bodyDigest)
                .put("actual_body_sha256", bodyDigest).put("expected_headers_sha256", headersDigest)
                .put("actual_headers_sha256", headersDigest).put("observed_at", context.observedAt.toString()).put("outcome", "PASS"))
        }
        return CanonicalJson.encode(commonEvidence(context).put("teardown_inventory_sha256", context.inventoryDigest)
            .put("application_identity_purge_receipt_set_sha256", purgeDigest).put("observed_at", context.observedAt.toString())
            .set("rows", rows).put("outcome", "PASS"))
    }

    fun verifyDynamicGoneProbeSet(bytes: ByteArray, context: EvidenceContext, inventory: TeardownInventory, purgeDigest: String) {
        if (bytes.size > 4_194_304) refuse(ArtifactRefusalReason.SCHEMA_INVALID)
        val node = CanonicalJson.parseExact(bytes)
        validateEvidenceRoot(node, setOf(
            "teardown_inventory_sha256", "application_identity_purge_receipt_set_sha256", "observed_at", "rows", "outcome",
        ))
        val rows = node.array("rows")
        if (rows.size !in 4..100_000 || rows.map(JsonNode::toString).distinct().size != rows.size) {
            refuse(ArtifactRefusalReason.SCHEMA_INVALID)
        }
        rows.forEach(::validateDynamicRow)
        if (rows.size != inventory.dynamicRouteCases.size || node.text("application_identity_purge_receipt_set_sha256") != purgeDigest) {
            refuse(ArtifactRefusalReason.ORDER_OR_CARDINALITY)
        }
        val bodyDigest = sha256(GONE_BODY)
        val headersDigest = sha256(fixedGoneHeaders())
        inventory.dynamicRouteCases.forEachIndexed { index, route ->
            val row = rows[index]
            if (row.text("case_id") != route.caseId || row.text("route_id") != route.routeId ||
                row.text("case_kind") != route.caseKind || row.text("authority") != route.authority ||
                row.text("path") != route.path || row.text("method") != route.method ||
                row.text("request_body_sha256") != route.requestBodySha256 || row.long("expected_status") != 410L ||
                row.long("actual_status") != 410L || row.text("expected_body_sha256") != bodyDigest ||
                row.text("actual_body_sha256") != bodyDigest || row.text("expected_headers_sha256") != headersDigest ||
                row.text("actual_headers_sha256") != headersDigest || row.text("observed_at") != context.observedAt.toString()
            ) refuse(ArtifactRefusalReason.FIXED_GONE_MISMATCH)
        }
        verifyCommon(node, context)
    }

    fun generateHistoryReverification(
        context: EvidenceContext,
        anchorDigest: String,
        indexDigest: String,
        objects: List<ByteArray>,
        preFullRead: ByteArray,
        postFullRead: ByteArray,
    ): ByteArray {
        requireObservationTime(context)
        if (!preFullRead.contentEquals(postFullRead)) refuse(ArtifactRefusalReason.CONTENT_ADDRESS_MISMATCH)
        val digests = objects.map(::sha256).distinct().sorted()
        val digestSet = sha256(CanonicalJson.encode(strings(digests)))
        return CanonicalJson.encode(commonEvidence(context).put("release_history_anchor_sha256", anchorDigest)
            .put("release_history_index_sha256", indexDigest).put("release_count", 1).put("object_count", objects.size)
            .put("total_object_bytes", objects.sumOf(ByteArray::size)).put("object_digest_set_sha256", digestSet)
            .put("pre_teardown_second_full_read_sha256", sha256(preFullRead)).put("post_teardown_full_read_sha256", sha256(postFullRead))
            .put("verified_at", context.observedAt.toString()).put("outcome", "PASS"))
    }

    fun verifyHistoryReverification(bytes: ByteArray, context: EvidenceContext) {
        if (bytes.size > 4_194_304) refuse(ArtifactRefusalReason.SCHEMA_INVALID)
        val node = CanonicalJson.parseExact(bytes)
        validateEvidenceRoot(node, setOf(
            "release_history_anchor_sha256", "release_history_index_sha256", "release_count", "object_count",
            "total_object_bytes", "object_digest_set_sha256", "pre_teardown_second_full_read_sha256",
            "post_teardown_full_read_sha256", "verified_at", "outcome",
        ))
        listOf(
            "release_history_anchor_sha256", "release_history_index_sha256", "object_digest_set_sha256",
            "pre_teardown_second_full_read_sha256", "post_teardown_full_read_sha256",
        ).forEach { requirePattern(node.text(it), DIGEST_PATTERN) }
        requireRange(node.long("release_count"), 0, 10_000)
        requireRange(node.long("object_count"), 0, 1_000_000)
        requireRange(node.long("total_object_bytes"), 0, 9_007_199_254_740_991)
        requirePattern(node.text("verified_at"), TIME_PATTERN)
        if (node.text("pre_teardown_second_full_read_sha256") != node.text("post_teardown_full_read_sha256")) {
            refuse(ArtifactRefusalReason.CONTENT_ADDRESS_MISMATCH)
        }
        verifyCommon(node, context)
    }

    private fun commonEvidence(context: EvidenceContext) = CanonicalJson.objectNode().put("schema_version", 1)
        .put("profile_id", PROFILE_ID).put("execution_overlay", EXECUTION_OVERLAY).put("run_id", context.runId)
        .put("source_commit", context.sourceCommit).put("planned_environment_teardown_at", context.teardown.toString())

    private fun verifyCommon(node: ObjectNode, context: EvidenceContext) {
        if (node.long("schema_version") != 1L || node.text("profile_id") != PROFILE_ID ||
            node.text("execution_overlay") != EXECUTION_OVERLAY || node.text("run_id") != context.runId ||
            node.text("source_commit") != context.sourceCommit || node.text("planned_environment_teardown_at") != context.teardown.toString()
        ) refuse(ArtifactRefusalReason.SCHEMA_INVALID)
        requireObservationTime(context)
    }

    private fun validateEvidenceRoot(node: ObjectNode, schemaFields: Set<String>) {
        val common = setOf("schema_version", "profile_id", "execution_overlay", "run_id", "source_commit", "planned_environment_teardown_at")
        requireFields(node, common + schemaFields)
        if (node.long("schema_version") != 1L || node.text("profile_id") != PROFILE_ID ||
            node.text("execution_overlay") != EXECUTION_OVERLAY || node.text("outcome") != "PASS"
        ) refuse(ArtifactRefusalReason.SCHEMA_INVALID)
        requirePattern(node.text("run_id"), RUN_ID_PATTERN)
        requirePattern(node.text("source_commit"), COMMIT_PATTERN)
        requirePattern(node.text("planned_environment_teardown_at"), TIME_PATTERN)
        if ("teardown_inventory_sha256" in schemaFields) requirePattern(node.text("teardown_inventory_sha256"), DIGEST_PATTERN)
        if ("application_identity_purge_receipt_set_sha256" in schemaFields) {
            requirePattern(node.text("application_identity_purge_receipt_set_sha256"), DIGEST_PATTERN)
        }
        if ("observed_at" in schemaFields) requirePattern(node.text("observed_at"), TIME_PATTERN)
    }

    private fun validateStaticRow(row: JsonNode) {
        requireFields(row, setOf(
            "route_id", "authority", "path", "method", "expected_status", "actual_status", "expected_body_sha256",
            "actual_body_sha256", "expected_headers_sha256", "actual_headers_sha256", "observed_at", "outcome",
        ))
        requirePattern(row.text("route_id"), ID_PATTERN)
        requirePattern(row.text("authority"), AUTHORITY_PATTERN)
        requirePattern(row.text("path"), PATH_PATTERN)
        if (row.text("method") !in setOf("GET", "HEAD") || row.text("outcome") != "PASS") {
            refuse(ArtifactRefusalReason.SCHEMA_INVALID)
        }
        requireRange(row.long("expected_status"), 100, 599)
        requireRange(row.long("actual_status"), 100, 599)
        listOf("expected_body_sha256", "actual_body_sha256", "expected_headers_sha256", "actual_headers_sha256")
            .forEach { requirePattern(row.text(it), DIGEST_PATTERN) }
        requirePattern(row.text("observed_at"), TIME_PATTERN)
    }

    private fun validateDynamicRow(row: JsonNode) {
        requireFields(row, setOf(
            "case_id", "route_id", "case_kind", "authority", "path", "method", "request_body_sha256", "expected_status",
            "actual_status", "expected_body_sha256", "actual_body_sha256", "expected_headers_sha256", "actual_headers_sha256",
            "observed_at", "outcome",
        ))
        listOf("case_id", "route_id").forEach { requirePattern(row.text(it), ID_PATTERN) }
        requirePattern(row.text("authority"), AUTHORITY_PATTERN)
        requirePattern(row.text("path"), PATH_PATTERN)
        if (row.text("case_kind") !in setOf("DECLARED_DYNAMIC_ROUTE", "NONALLOWLISTED_AUTHORITY", "NONALLOWLISTED_PATH", "NONALLOWLISTED_METHOD") ||
            row.text("method") !in setOf("DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT") ||
            row.long("expected_status") != 410L || row.long("actual_status") != 410L || row.text("outcome") != "PASS"
        ) refuse(ArtifactRefusalReason.SCHEMA_INVALID)
        listOf("request_body_sha256", "expected_body_sha256", "actual_body_sha256", "expected_headers_sha256", "actual_headers_sha256")
            .forEach { requirePattern(row.text(it), DIGEST_PATTERN) }
        requirePattern(row.text("observed_at"), TIME_PATTERN)
    }

    private val DIGEST_PATTERN = Regex("^[0-9a-f]{64}$")
    private val RUN_ID_PATTERN = Regex("^[A-Za-z0-9_-]{22}$")
    private val COMMIT_PATTERN = Regex("^[0-9a-f]{40}$")
    private val TIME_PATTERN = Regex("^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$")
    private val ID_PATTERN = Regex("^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$")
    private val AUTHORITY_PATTERN = Regex("^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
    private val PATH_PATTERN = Regex("^/(?:[A-Za-z0-9._~!$&'()*+,;=:@%-]+/?)*$")

    private fun requirePattern(value: String, pattern: Regex) {
        if (!pattern.matches(value)) refuse(ArtifactRefusalReason.SCHEMA_INVALID)
    }

    private fun requireRange(value: Long, minimum: Long, maximum: Long) {
        if (value !in minimum..maximum) refuse(ArtifactRefusalReason.SCHEMA_INVALID)
    }
}

data class EvidenceContext(
    val runId: String,
    val sourceCommit: String,
    val teardown: Instant,
    val observedAt: Instant,
    val inventoryDigest: String,
)

data class StaticObservation(val status: Int, val body: ByteArray, val headers: ByteArray)

class ContentAddressedEvidenceStore(private val observedAt: Instant, private val retentionDays: Long = RETENTION_DAYS) {
    private val objects = linkedMapOf<String, ByteArray>()
    private val mediaTypes = linkedMapOf<String, String>()

    init { if (retentionDays < RETENTION_DAYS) refuse(ArtifactRefusalReason.RETENTION_INVALID) }

    fun createIfAbsent(mediaType: String, bytes: ByteArray): String {
        CanonicalJson.parseExact(bytes)
        val digest = sha256(bytes)
        if (objects.putIfAbsent(digest, bytes.copyOf()) != null) refuse(ArtifactRefusalReason.CONTENT_ADDRESS_MISMATCH)
        mediaTypes[digest] = mediaType
        return "objects/sha256/$digest"
    }

    fun get(path: String): ByteArray {
        val digest = path.substringAfterLast('/')
        val bytes = objects[digest]?.copyOf() ?: refuse(ArtifactRefusalReason.CONTENT_ADDRESS_MISMATCH)
        if (sha256(bytes) != digest) refuse(ArtifactRefusalReason.CONTENT_ADDRESS_MISMATCH)
        return bytes
    }

    fun retainedUntil(): Instant = observedAt.plus(Duration.ofDays(retentionDays))
    fun size(): Int = objects.size
}

fun fixedHeaders(contentType: String, contentLength: Int): ByteArray = CanonicalJson.encode(
    CanonicalJson.objectNode().put("cache-control", "public,max-age=900,must-revalidate")
        .put("content-length", contentLength.toString()).put("content-type", contentType)
        .put("etag", "fixture-etag").put("x-content-type-options", "nosniff"),
)

fun fixedGoneHeaders(): ByteArray = CanonicalJson.encode(
    CanonicalJson.objectNode().put("cache-control", "no-store").put("content-length", GONE_BODY.size.toString())
        .put("content-type", "application/problem+json").put("x-content-type-options", "nosniff"),
)

fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
    .joinToString("") { "%02x".format(it.toInt() and 0xff) }

private fun strings(values: List<String>): ArrayNode = CanonicalJson.arrayNode().also { array -> values.forEach(array::add) }
private fun safeResolve(root: Path, relative: String): Path = root.resolve(relative).normalize().also {
    if (!it.startsWith(root)) refuse(ArtifactRefusalReason.CLOSURE_MISMATCH)
}
private fun requireObservationTime(context: EvidenceContext) {
    if (context.observedAt < context.teardown || context.observedAt > context.teardown.plus(Duration.ofHours(24))) {
        refuse(ArtifactRefusalReason.DEADLINE_INVALID)
    }
}
private fun requireFields(node: JsonNode, expected: Set<String>) {
    if (!node.isObject || node.propertyNames().toSet() != expected) refuse(ArtifactRefusalReason.SCHEMA_INVALID)
}
private fun JsonNode.text(name: String): String = this[name]?.takeIf(JsonNode::isString)?.asString()
    ?: refuse(ArtifactRefusalReason.SCHEMA_INVALID)
private fun JsonNode.long(name: String): Long = this[name]?.takeIf(JsonNode::isIntegralNumber)?.asLong()
    ?: refuse(ArtifactRefusalReason.SCHEMA_INVALID)
private fun JsonNode.boolean(name: String): Boolean = this[name]?.takeIf(JsonNode::isBoolean)?.asBoolean()
    ?: refuse(ArtifactRefusalReason.SCHEMA_INVALID)
private fun JsonNode.array(name: String): List<JsonNode> = this[name]?.takeIf(JsonNode::isArray)?.toList()
    ?: refuse(ArtifactRefusalReason.SCHEMA_INVALID)
private fun JsonNode.stringArray(name: String): List<String> = array(name).map {
    it.takeIf(JsonNode::isString)?.asString() ?: refuse(ArtifactRefusalReason.SCHEMA_INVALID)
}
private fun isDigest(value: String) = value.matches(Regex("^[0-9a-f]{64}$"))
private fun refuse(reason: ArtifactRefusalReason): Nothing = throw ArtifactRefused(reason)
