package bg.openwallet.integration.lifecycle

import java.nio.file.Files
import java.nio.file.Path

object LifecycleComposition {
    val compositionPath = Path.of("integration/presentation/lifecycle/lifecycle-teardown-composition-v1.jcs.json")
    val expectedResultsPath = Path.of("integration/presentation/lifecycle/lifecycle-teardown-expected-results-v1.jcs.json")
    private val boundPaths = listOf(
        "services/status-service/compose.yaml",
        "services/trust-publication/compose.yaml",
        "services/wallet-provider/compose.yaml",
        "infra/key-management/compose.yaml",
        "packages/contracts/generated/evidence/release-teardown-controller-closure-v1.schema.json",
        "packages/contracts/generated/evidence/release-teardown-inventory-v1.schema.json",
        "packages/contracts/generated/evidence/release-teardown-trigger-installation-v1.schema.json",
        "packages/contracts/generated/evidence/release-static-route-probe-set-v1.schema.json",
        "packages/contracts/generated/evidence/release-dynamic-gone-probe-set-v1.schema.json",
        "packages/contracts/generated/evidence/release-application-identity-purge-receipt-set-v1.schema.json",
        "packages/contracts/generated/evidence/release-history-archive-reverification-v1.schema.json",
        "integration/presentation/lifecycle/teardown-controller-closure-v1.jcs.json",
        "integration/presentation/lifecycle/fixtures/disposable-clone/teardown-inventory-v1.jcs.json",
    ).sorted()

    fun expectedResults(): ByteArray {
        val proofs = listOf(
            "AC1_EXACT_TEARDOWN_ATOMIC_COMPLETE_PUBLICATION",
            "AC2_PREPARE_OUTBOX_HEAD_CAS_CRASH_RECOVERY",
            "AC3_HTTP_200_UNTIL_SIGNED_HEAD_EXPIRY_THEN_CHAIN_INVALID_AND_IDENTITY_PURGE",
            "AC4_SEALED_WRITE_ALLOCATION_PUBLISH_REFUSALS_AND_PLUS_31_DAY_TERMINATION",
            "AC5_IMMUTABLE_AUTOMATIC_CONTROLLER_CLOSURE",
            "AC6_INVENTORY_AND_FOUR_EVIDENCE_OBJECT_TOOLING",
        )
        return CanonicalJson.encode(CanonicalJson.objectNode().put("schema_version", 1)
            .put("profile_id", "synthetic-lifecycle-teardown-e2e-v1")
            .set("acceptance_proofs", CanonicalJson.arrayNode().also { array -> proofs.forEach(array::add) }))
    }

    fun generate(repositoryRoot: Path): ByteArray {
        val root = repositoryRoot.toAbsolutePath().normalize()
        val modulePath = Path.of("integration/presentation/lifecycle")
        var sourceRoot = root.resolve(modulePath).resolve("build.gradle.kts").toRealPath().parent
        repeat(modulePath.nameCount) { sourceRoot = sourceRoot.parent }
        val bindings = CanonicalJson.arrayNode()
        boundPaths.forEach { relative ->
            val path = sourceRoot.resolve(relative).normalize()
            if (!path.startsWith(sourceRoot) || !Files.isRegularFile(path)) throw ArtifactRefused(ArtifactRefusalReason.CLOSURE_MISMATCH)
            bindings.add(CanonicalJson.objectNode().put("path", relative).put("sha256", sha256(Files.readAllBytes(path))))
        }
        val expected = expectedResults()
        return CanonicalJson.encode(CanonicalJson.objectNode().put("schema_version", 1)
            .put("profile_id", "synthetic-lifecycle-teardown-e2e-v1").put("execution_overlay", EXECUTION_OVERLAY)
            .put("fixture_boundary", FIXTURE_CLONE_MARKER).put("network_sockets", 0)
            .set("digest_bindings", bindings)
            .put("expected_results", expectedResultsPath.toString().replace('\\', '/'))
            .put("expected_results_sha256", sha256(expected)))
    }

    fun verify(repositoryRoot: Path, composition: ByteArray, expected: ByteArray) {
        CanonicalJson.parseExact(composition)
        CanonicalJson.parseExact(expected)
        if (!expected.contentEquals(expectedResults()) || !composition.contentEquals(generate(repositoryRoot))) {
            throw ArtifactRefused(ArtifactRefusalReason.CLOSURE_MISMATCH)
        }
    }
}
