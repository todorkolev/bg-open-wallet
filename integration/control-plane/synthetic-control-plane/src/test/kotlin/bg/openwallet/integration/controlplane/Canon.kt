package bg.openwallet.integration.controlplane

import java.nio.file.Files
import java.nio.file.Path

internal object Canon {
    private val sealedWorkspace = Path.of("/workspace")
    val root: Path =
        if (Files.isRegularFile(sealedWorkspace.resolve("settings.gradle.kts"))) sealedWorkspace
        else Path.of("../../..").toAbsolutePath().normalize()
    val composition: Path = Path.of("control-plane-composition-v1.jcs.json").toAbsolutePath().normalize()

    // Independent literals from the committed task/profile. These do not read
    // the implementation constants they judge.
    val componentIds = listOf("OPS-PLATFORM", "OPS-IAM", "OPS-KEYS", "OPS-OBS", "OPS-EVIDENCE", "SVC-TLOG", "SVC-WIT")
    val startupIds = listOf(
        "MANAGER_SEAL_TOKEN_INITIALIZATION",
        "OPENBAO_READY",
        "OPS_KEYS_BOOTSTRAP_MODE",
        "SPIRE_UPSTREAM_CA_ONE_USE_CREDENTIAL",
        "SPIRE_AND_FIRST_BROKER_SVID",
        "DESTROY_BOOTSTRAP_AND_DISABLE_ENDPOINT",
        "NORMAL_SPIFFE_BOOTSTRAPS",
        "KEYCLOAK_READY",
        "NGINX_OPENSSL3_EDGE_READY",
        "ALL_COMPONENTS_READY",
    )
    val pkcs11BoundaryIds = setOf(
        "OPS_KEYS_TYPED_BROKER",
        "OPENBAO_SEAL_BOUNDARY",
        "TLS_EDGE_CERTIFICATE_VERIFY",
    )
    val failureDomains = setOf("KEY", "TOKEN", "IAM", "DATABASE", "TELEMETRY", "EVIDENCE", "WITNESS")
    val operationRoles = mapOf(
        "SERVICE_RESTART" to setOf("MAKER", "CHECKER"),
        "KEY_REVOKE" to setOf("MAKER", "CHECKER"),
        "KEY_DESTROY" to setOf("KEY_CUSTODIAN", "CHECKER"),
        "WITNESS_RELEASE_OPERATOR_ADMIN" to setOf("WITNESS_RELEASE_OPERATOR_ADMIN", "CHECKER"),
        "WITNESS_INDEPENDENT_REVIEW_ADMIN" to setOf("WITNESS_INDEPENDENT_REVIEW_ADMIN", "CHECKER"),
        "WITNESS_AUDIT_ADMIN" to setOf("WITNESS_AUDIT_ADMIN", "CHECKER"),
    )
    val operationScopes = mapOf(
        "SERVICE_RESTART" to "service:OPS-PLATFORM:restart",
        "KEY_REVOKE" to "key:operations-audit:audit-dsse-signer:revoke",
        "KEY_DESTROY" to "key:operations-audit:audit-dsse-signer:destroy",
        "WITNESS_RELEASE_OPERATOR_ADMIN" to "witness:release-operator:admin",
        "WITNESS_INDEPENDENT_REVIEW_ADMIN" to "witness:independent-review:admin",
        "WITNESS_AUDIT_ADMIN" to "witness:audit:admin",
    )
}
