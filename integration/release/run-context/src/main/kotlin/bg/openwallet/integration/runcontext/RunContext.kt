package bg.openwallet.integration.runcontext

import bg.openwallet.integration.finalreview.ActivatedRunContext
import bg.openwallet.integration.finalreview.ActivationTimeline
import bg.openwallet.integration.finalreview.Base64Url
import bg.openwallet.integration.finalreview.Digests
import bg.openwallet.integration.finalreview.Jcs
import bg.openwallet.integration.finalreview.JsonArray
import bg.openwallet.integration.finalreview.JsonBoolean
import bg.openwallet.integration.finalreview.JsonInteger
import bg.openwallet.integration.finalreview.JsonObject
import bg.openwallet.integration.finalreview.JsonSchema
import bg.openwallet.integration.finalreview.JsonString
import bg.openwallet.integration.finalreview.JsonValue
import bg.openwallet.integration.finalreview.NonceLedger
import bg.openwallet.integration.finalreview.PreactivationTransaction
import bg.openwallet.integration.finalreview.ReservedRunHorizon
import bg.openwallet.integration.finalreview.Rfc3339
import bg.openwallet.integration.finalreview.StrictJson
import bg.openwallet.trustpublication.BootstrapVerifier
import bg.openwallet.trustpublication.CanonicalTrustProfile
import bg.openwallet.trustpublication.TrustRefusal
import bg.openwallet.trustpublication.VerifiedBootstrap
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.KeyFactory
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Duration
import java.time.Instant

enum class RunContextRejectionReason {
    NOT_EXACT_JCS,
    SCHEMA_VIOLATION,
    WRONG_SCHEMA,
    OVERSIZE_ARTEFACT,
    RESERVATION_NOT_FIRST,
    RUN_ID_REUSED,
    WRONG_PROFILE,
    WRONG_MATERIAL,
    BACKDATING,
    HORIZON_EXTENSION,
    PRE_START_TRAFFIC,
    PRE_START_CREDENTIAL_ISSUANCE,
    PRE_START_CURRENT_HEAD_PUBLICATION,
    PRE_START_CONSUMER_ACCEPTANCE,
    UNREACHABLE,
    MUTABLE,
    WRONG_ROOT,
    WRONG_DIGEST,
    WRONG_RETENTION,
    OVERBROAD,
    MISSING_CAPABILITY,
    SECRET_PERSISTING_CAPABILITY,
    KEY_PROVIDER_LOCK_MISSING,
    TRANSPORT_LOCK_MISSING,
    BOOTSTRAP_MATERIAL_MISSING,
    EXTERNAL_HANDOFF_STORE_MISSING,
    DURABLE_SCHEDULER_MISSING,
    EXTERNAL_KEYHOLDERS_MISSING,
    UNRESOLVED_DIGEST,
    HORIZON_CHANGED,
    TRUST_SET_CHANGED,
    NONCE_REPLAYED,
    SUPERSEDED_PROOF,
    CONTROLLER_CLOSURE_MISMATCH,
    CONTROLLER_MEMBER_MISMATCH,
    INSTALLATION_ORDER,
    TRIGGER_IMMUTABLE,
    HORIZON_LOST,
    SIGNER_LOST,
    TRANSPORT_LOST,
    BOOTSTRAP_LOST,
    TRUST_SET_LOST,
    READINESS_LOST,
    CAPABILITY_LOST,
    CLOSURE_LOST,
    INSTALLATION_LOST,
    SEAL_OR_EXPORT_LOST,
    CONTEXT_LOST,
    INVENTORY_UNSEALED,
    BOOTSTRAP_SIGNATURE_INVALID,
    BOOTSTRAP_HORIZON_MISMATCH,
    INITIAL_TRUST_PROJECTION_INVALID,
    TRANSPORT_ROOT_INVALID,
    BASELINE_LOCK_BINDING_MISMATCH,
    TRANSPORT_LOCK_BINDING_MISMATCH,
    KEY_PROVIDER_LOCK_BINDING_MISMATCH,
    REVIEWER_TRUST_SET_BINDING_MISMATCH,
    HANDOFF_READINESS_BINDING_MISMATCH,
    OWNER_LOCK_BINDING_MISMATCH,
    TRIGGER_RUN_HORIZON_MISMATCH,
    TRIGGER_CONTROLLER_MISMATCH,
}

class RunContextRejection(val reason: RunContextRejectionReason, val detail: String) :
    RuntimeException("release run context rejected: ${reason.name} ($detail)")

private fun reject(reason: RunContextRejectionReason, detail: String): Nothing =
    throw RunContextRejection(reason, detail)

private fun requireRule(condition: Boolean, reason: RunContextRejectionReason, detail: String) {
    if (!condition) reject(reason, detail)
}

private val digestGrammar = Regex("^[0-9a-f]{64}$")

private fun obj(vararg members: Pair<String, JsonValue>): JsonObject =
    JsonObject(linkedMapOf(*members))

private fun JsonObject.text(name: String): String =
    (members[name] as? JsonString)?.value ?: reject(RunContextRejectionReason.NOT_EXACT_JCS, "$name is absent")

private fun exactSchemaObject(bytes: ByteArray, schemaBytes: ByteArray, schemaId: String): JsonObject {
    val octets = bytes.copyOf()
    val schema = JsonSchema.parse(schemaBytes)
    requireRule(schema.id == schemaId, RunContextRejectionReason.WRONG_SCHEMA, "expected $schemaId, got ${schema.id}")
    requireRule(
        octets.size.toLong() <= (schema.maximumBytes ?: Long.MAX_VALUE),
        RunContextRejectionReason.OVERSIZE_ARTEFACT,
        "${octets.size} bytes exceed ${schema.maximumBytes}",
    )
    val parsed = try {
        StrictJson.parse(octets)
    } catch (failure: IllegalArgumentException) {
        reject(RunContextRejectionReason.NOT_EXACT_JCS, failure.message ?: "parse failure")
    }
    requireRule(Jcs.bytes(parsed).contentEquals(octets), RunContextRejectionReason.NOT_EXACT_JCS, "bytes are not RFC 8785 JCS")
    val violations = schema.validate(parsed)
    requireRule(violations.isEmpty(), RunContextRejectionReason.SCHEMA_VIOLATION, violations.joinToString())
    return parsed as? JsonObject ?: reject(RunContextRejectionReason.SCHEMA_VIOLATION, "root is not an object")
}

data class Reservation(val horizon: ReservedRunHorizon, val operations: List<String>)

class ReservationService(private val random: SecureRandom = SecureRandom()) {
    private val used = linkedSetOf<String>()

    @Synchronized
    fun reserve(runStart: Instant, expiresAt: Instant): Reservation {
        val id = Base64Url.encode(ByteArray(16).also(random::nextBytes))
        requireRule(used.add(id), RunContextRejectionReason.RUN_ID_REUSED, "CSPRNG repeated a reserved run_id")
        val horizon = ReservedRunHorizon.of(id, Rfc3339.format(runStart), Rfc3339.format(expiresAt))
        return Reservation(horizon, listOf("RESERVE_RUN_ID_AND_HORIZON"))
    }
}

data class IsolatedRunInput(
    val profileId: String,
    val materialMatchesBootstrap: Boolean,
    val requestedStart: Instant,
    val reserved: ReservedRunHorizon,
    val previouslyUsedRunIds: Set<String> = emptySet(),
)

class IsolatedRunGuard {
    fun admit(input: IsolatedRunInput) {
        requireRule(input.profileId == "onboarding-synthetic-v1", RunContextRejectionReason.WRONG_PROFILE, input.profileId)
        requireRule(input.materialMatchesBootstrap, RunContextRejectionReason.WRONG_MATERIAL, "runtime material differs from bootstrap")
        requireRule(input.requestedStart == input.reserved.runStart, RunContextRejectionReason.BACKDATING, "start differs from reservation")
        requireRule(input.reserved.runId !in input.previouslyUsedRunIds, RunContextRejectionReason.RUN_ID_REUSED, input.reserved.runId)
    }

    fun requireStarted(now: Instant, horizon: ReservedRunHorizon, operation: PreStartOperation) {
        if (now.isBefore(horizon.runStart)) {
            reject(operation.reason, "$operation attempted at $now before ${horizon.runStart}")
        }
    }

    fun rejectExtension(reserved: ReservedRunHorizon, presented: ReservedRunHorizon) {
        requireRule(
            reserved.runId == presented.runId && reserved.runStart == presented.runStart && reserved.expiresAt == presented.expiresAt,
            RunContextRejectionReason.HORIZON_EXTENSION,
            "presented horizon differs from reserved horizon",
        )
    }
}

enum class PreStartOperation(val reason: RunContextRejectionReason) {
    TRAFFIC(RunContextRejectionReason.PRE_START_TRAFFIC),
    CREDENTIAL_ISSUANCE(RunContextRejectionReason.PRE_START_CREDENTIAL_ISSUANCE),
    CURRENT_HEAD_PUBLICATION(RunContextRejectionReason.PRE_START_CURRENT_HEAD_PUBLICATION),
    CONSUMER_ACCEPTANCE(RunContextRejectionReason.PRE_START_CONSUMER_ACCEPTANCE),
}

data class HandoffPolicy(
    val authority: String,
    val runAuthority: String,
    val reachable: Boolean,
    val separateDnsAndTlsRoot: Boolean,
    val transportRootSpki: ByteArray,
    val runTransportRootSpki: ByteArray,
    val storageConfiguration: ByteArray,
    val readinessObject: ByteArray,
    val publicReadback: ByteArray,
    val digestPath: String,
    val createIfAbsent: Boolean,
    val immutableDays: Int,
    val overwriteRejected: Boolean,
    val deleteRejected: Boolean,
    val listRejected: Boolean,
    val retentionMutationRejected: Boolean,
    val controllerOperations: Set<String>,
    val separateWriteOnceUploadLifecycle: Boolean,
    val finalObserverTypes: Set<String>,
    val finalObserverCreateIfAbsent: Boolean,
    val controllerCapabilityPresent: Boolean,
    val finalObserverCapabilityIssuable: Boolean,
    val capabilitySecretPersisted: Boolean,
    val controllerCapabilityPolicy: ByteArray,
    val finalObserverCapabilityPolicy: ByteArray,
)

object HandoffReadiness {
    const val SCHEMA_ID = "urn:bgow:generated:release-final-evidence-handoff-readiness-v1:1"
    const val AUTHORITY = "final-evidence.external.bg-open-wallet.test"
    private val finalTypes = setOf("STATIC", "GONE", "ARCHIVE")

    fun verifyAndProduce(
        runId: String,
        policy: HandoffPolicy,
        verifiedAt: Instant,
        bootstrapSignatureAt: Instant,
        proofExpiries: List<Instant>,
        schemaBytes: ByteArray,
    ): ByteArray {
        requireRule(policy.reachable, RunContextRejectionReason.UNREACHABLE, "public object store cannot be reached")
        requireRule(
            policy.authority == AUTHORITY && policy.authority != policy.runAuthority && policy.separateDnsAndTlsRoot &&
                !policy.transportRootSpki.contentEquals(policy.runTransportRootSpki),
            RunContextRejectionReason.WRONG_ROOT,
            "handoff DNS/TLS root is not separate from the run authority",
        )
        requireRule(policy.createIfAbsent, RunContextRejectionReason.MUTABLE, "digest path is not create-if-absent")
        val storedDigest = Digests.sha256(policy.readinessObject)
        requireRule(
            policy.digestPath == "/objects/sha256/$storedDigest" &&
                Digests.sha256(policy.publicReadback) == storedDigest &&
                policy.publicReadback.contentEquals(policy.readinessObject),
            RunContextRejectionReason.WRONG_DIGEST,
            "path/read-back digest differs before parse",
        )
        requireRule(policy.immutableDays >= 180, RunContextRejectionReason.WRONG_RETENTION, "${policy.immutableDays} days")
        requireRule(
            policy.overwriteRejected && policy.deleteRejected && policy.listRejected && policy.retentionMutationRejected,
            RunContextRejectionReason.MUTABLE,
            "a mutating storage operation is admitted",
        )
        requireRule(
            policy.controllerOperations == setOf("PURGE_INVENTORY") && policy.separateWriteOnceUploadLifecycle &&
                policy.finalObserverTypes == finalTypes && policy.finalObserverCreateIfAbsent,
            RunContextRejectionReason.OVERBROAD,
            "capability policy exceeds its exact purpose",
        )
        requireRule(
            policy.controllerCapabilityPresent && policy.finalObserverCapabilityIssuable,
            RunContextRejectionReason.MISSING_CAPABILITY,
            "required capability is absent",
        )
        requireRule(
            !policy.capabilitySecretPersisted,
            RunContextRejectionReason.SECRET_PERSISTING_CAPABILITY,
            "capability secret entered persistent state",
        )
        requireRule(
            verifiedAt.isBefore(bootstrapSignatureAt) && proofExpiries.all(verifiedAt::isBefore),
            RunContextRejectionReason.INSTALLATION_ORDER,
            "readiness verification misses a preactivation deadline",
        )
        val bytes = Jcs.bytes(
            obj(
                "schema_version" to JsonInteger(1),
                "profile_id" to JsonString("onboarding-synthetic-v1"),
                "execution_overlay" to JsonString("SYNTHETIC_E2E_V1"),
                "run_id" to JsonString(runId),
                "authority" to JsonString(AUTHORITY),
                "transport_root_spki_sha256" to JsonString(Digests.sha256(policy.transportRootSpki)),
                "storage_configuration_sha256" to JsonString(Digests.sha256(policy.storageConfiguration)),
                "readiness_object_sha256" to JsonString(storedDigest),
                "controller_capability_policy_sha256" to JsonString(Digests.sha256(policy.controllerCapabilityPolicy)),
                "final_observer_capability_policy_sha256" to JsonString(Digests.sha256(policy.finalObserverCapabilityPolicy)),
                "verified_at" to JsonString(Rfc3339.format(verifiedAt)),
                "outcome" to JsonString("PASS"),
            ),
        )
        exactSchemaObject(bytes, schemaBytes, SCHEMA_ID)
        return bytes
    }
}

class ActivationEnvironment private constructor(
    val repositoryRoot: Path,
    val externalInputRoot: Path,
    internal val handoffEndpoint: InetSocketAddress,
    internal val schedulerEndpoint: InetSocketAddress,
) {
    companion object {
        private const val HANDOFF_AUTHORITY = "final-evidence.external.bg-open-wallet.test"
        private const val SCHEDULER_AUTHORITY = "release-scheduler.external.bg-open-wallet.test"

        fun production(repositoryRoot: Path, externalInputRoot: Path): ActivationEnvironment =
            ActivationEnvironment(
                repositoryRoot.toAbsolutePath().normalize(),
                externalInputRoot.toAbsolutePath().normalize(),
                InetSocketAddress(HANDOFF_AUTHORITY, 443),
                InetSocketAddress(SCHEDULER_AUTHORITY, 443),
            )

        internal fun observedForTest(
            repositoryRoot: Path,
            externalInputRoot: Path,
            handoffEndpoint: InetSocketAddress,
            schedulerEndpoint: InetSocketAddress,
        ): ActivationEnvironment = ActivationEnvironment(
            repositoryRoot.toAbsolutePath().normalize(),
            externalInputRoot.toAbsolutePath().normalize(),
            handoffEndpoint,
            schedulerEndpoint,
        )
    }
}

internal class VerifiedActivationInputs internal constructor(
    val horizon: ReservedRunHorizon,
    val baselineVersionsLock: ByteArray,
    val bootstrapCompactJws: ByteArray,
    val bootstrapSignerSpkiDer: ByteArray,
    val initialTrustProjectionJws: ByteArray,
    val transportTlsRootDer: ByteArray,
    val keyProviderLock: ByteArray,
    val transportLock: ByteArray,
    val finalReviewerTrustSet: ByteArray,
    val verifiedTrustSetSha256: String,
    val externalHandoffReadiness: ByteArray,
    val teardownControllerClosure: ByteArray,
    val teardownTriggerInstallation: ByteArray,
    internal val environment: ActivationEnvironment,
    internal val transaction: PreactivationTransaction,
) {
    internal fun snapshot(): VerifiedActivationInputs = VerifiedActivationInputs(
        horizon,
        baselineVersionsLock.copyOf(),
        bootstrapCompactJws.copyOf(),
        bootstrapSignerSpkiDer.copyOf(),
        initialTrustProjectionJws.copyOf(),
        transportTlsRootDer.copyOf(),
        keyProviderLock.copyOf(),
        transportLock.copyOf(),
        finalReviewerTrustSet.copyOf(),
        verifiedTrustSetSha256,
        externalHandoffReadiness.copyOf(),
        teardownControllerClosure.copyOf(),
        teardownTriggerInstallation.copyOf(),
        environment,
        transaction,
    )

    companion object {
        internal fun inspect(
            environment: ActivationEnvironment,
            transaction: PreactivationTransaction,
            schemas: OwnerLockSchemas,
        ): VerifiedActivationInputs {
            fun read(path: Path, reason: RunContextRejectionReason, label: String): ByteArray {
                if (!Files.isRegularFile(path)) reject(reason, "$label is absent at $path")
                return try {
                    Files.readAllBytes(path)
                } catch (failure: Exception) {
                    reject(reason, "$label cannot be read: ${failure.message}")
                }
            }

            fun connect(endpoint: InetSocketAddress, reason: RunContextRejectionReason, label: String) {
                if (endpoint.isUnresolved) reject(reason, "$label authority does not resolve: ${endpoint.hostString}")
                try {
                    Socket().use { socket -> socket.connect(endpoint, 1_000) }
                } catch (failure: Exception) {
                    reject(reason, "$label is not reachable at $endpoint: ${failure.message}")
                }
            }

            val repository = environment.repositoryRoot
            val external = environment.externalInputRoot
            val provider = read(
                repository.resolve("infra/key-management/locks/synthetic-key-provider-v1.lock.json"),
                RunContextRejectionReason.KEY_PROVIDER_LOCK_MISSING,
                "accepted provider lock",
            )
            exactSchemaObject(provider, schemas.keyProviderLock, OwnerLockWriter.PROVIDER_SCHEMA_ID)
            val transport = read(
                repository.resolve("infra/platform/local/locks/synthetic-run-transport-v1.lock.json"),
                RunContextRejectionReason.TRANSPORT_LOCK_MISSING,
                "accepted transport lock",
            )
            exactSchemaObject(transport, schemas.transportLock, OwnerLockWriter.TRANSPORT_SCHEMA_ID)

            val bootstrap = read(
                external.resolve("bootstrap/trust-synthetic-run-bootstrap.compact.jws"),
                RunContextRejectionReason.BOOTSTRAP_MATERIAL_MISSING,
                "bootstrap compact JWS",
            )
            val signer = read(
                external.resolve("bootstrap/bootstrap-signer.spki.der"),
                RunContextRejectionReason.BOOTSTRAP_MATERIAL_MISSING,
                "bootstrap signer SPKI",
            )
            val projection = read(
                external.resolve("bootstrap/initial-trust-projection.compact.jws"),
                RunContextRejectionReason.BOOTSTRAP_MATERIAL_MISSING,
                "initial trust projection",
            )
            val rootDer = read(
                external.resolve("bootstrap/transport-root.der"),
                RunContextRejectionReason.BOOTSTRAP_MATERIAL_MISSING,
                "transport TLS root DER",
            )

            val readiness = read(
                external.resolve("handoff/release-final-evidence-handoff-readiness-v1.jcs.json"),
                RunContextRejectionReason.EXTERNAL_HANDOFF_STORE_MISSING,
                "external handoff readiness",
            )
            val readinessObject = exactSchemaObject(readiness, schemas.externalHandoffReadiness, OwnerLockWriter.READINESS_SCHEMA_ID)
            requireRule(
                readinessObject.text("outcome") == "PASS",
                RunContextRejectionReason.EXTERNAL_HANDOFF_STORE_MISSING,
                "handoff readiness outcome is not PASS",
            )
            connect(environment.handoffEndpoint, RunContextRejectionReason.EXTERNAL_HANDOFF_STORE_MISSING, "external handoff authority")

            val installation = read(
                external.resolve("scheduler/release-teardown-trigger-installation-v1.jcs.json"),
                RunContextRejectionReason.DURABLE_SCHEDULER_MISSING,
                "external scheduler installation receipt",
            )
            val trigger = exactSchemaObject(installation, schemas.teardownTriggerInstallation, OwnerLockWriter.TRIGGER_SCHEMA_ID)
            requireRule(
                trigger.text("outcome") == "INSTALLED",
                RunContextRejectionReason.DURABLE_SCHEDULER_MISSING,
                "scheduler installation outcome is not INSTALLED",
            )
            connect(environment.schedulerEndpoint, RunContextRejectionReason.DURABLE_SCHEDULER_MISSING, "external durable scheduler")

            val trust = read(
                repository.resolve("integration/release/run-context/final-reviewer-trust-set-v1.jcs.json"),
                RunContextRejectionReason.EXTERNAL_KEYHOLDERS_MISSING,
                "external reviewer trust set",
            )
            exactSchemaObject(trust, schemas.finalReviewerTrustSet, OwnerLockWriter.TRUST_SCHEMA_ID)
            transaction.proofs.forEach { proof ->
                val proofBytes = read(
                    external.resolve("keyholders/${proof.scope.name.lowercase()}.proof.jcs.json"),
                    RunContextRejectionReason.EXTERNAL_KEYHOLDERS_MISSING,
                    "${proof.scope} external keyholder proof",
                )
                requireRule(
                    Digests.sha256(proofBytes) == proof.sha256,
                    RunContextRejectionReason.EXTERNAL_KEYHOLDERS_MISSING,
                    "${proof.scope} stored proof differs from the verified proof",
                )
            }

            val baseline = read(
                repository.resolve("baseline/versions.lock"),
                RunContextRejectionReason.UNRESOLVED_DIGEST,
                "baseline versions lock",
            )
            val closure = read(
                repository.resolve("integration/presentation/lifecycle/teardown-controller-closure-v1.jcs.json"),
                RunContextRejectionReason.DURABLE_SCHEDULER_MISSING,
                "controller closure",
            )
            return VerifiedActivationInputs(
                transaction.horizon,
                baseline,
                bootstrap,
                signer,
                projection,
                rootDer,
                provider,
                transport,
                trust,
                transaction.trustSet.sha256,
                readiness,
                closure,
                installation,
                environment,
                transaction,
            )
        }
    }
}

internal object ActivationPreflight {
    fun inspect(
        environment: ActivationEnvironment,
        transaction: PreactivationTransaction,
        schemas: OwnerLockSchemas,
    ): VerifiedActivationInputs = VerifiedActivationInputs.inspect(environment, transaction, schemas)
}

data class ProjectScope(
    val runId: String,
    val composeProjectName: String,
    val staticEdgeExclusions: List<String>,
    val stopDeleteResourceKindAllowlist: List<String>,
) {
    fun bytes(): ByteArray = Jcs.bytes(
        obj(
            "run_id" to JsonString(runId),
            "compose_project_name" to JsonString(composeProjectName),
            "static_edge_exclusions" to JsonArray(staticEdgeExclusions.map(::JsonString)),
            "stop_delete_resource_kind_allowlist" to JsonArray(stopDeleteResourceKindAllowlist.map(::JsonString)),
        ),
    )
}

object ControllerClosure {
    val ACCEPTED_SHA256 = "d6a4669bd0c38b2824d3dea287c309d9e0f974156273289c7bb78d675d033ea8"

    fun verify(repositoryRoot: Path, closureBytes: ByteArray): String {
        val parsed = StrictJson.parse(closureBytes)
        requireRule(Jcs.bytes(parsed).contentEquals(closureBytes), RunContextRejectionReason.CONTROLLER_CLOSURE_MISMATCH, "closure is not exact JCS")
        val closure = parsed as? JsonObject ?: reject(RunContextRejectionReason.CONTROLLER_CLOSURE_MISMATCH, "closure root")
        val files = closure.members["executable_files"] as? JsonArray
            ?: reject(RunContextRejectionReason.CONTROLLER_CLOSURE_MISMATCH, "executable_files is absent")
        requireRule(files.values.size == 5, RunContextRejectionReason.CONTROLLER_CLOSURE_MISMATCH, "closure does not bind five files")
        files.values.forEach { value ->
            val row = value as? JsonObject ?: reject(RunContextRejectionReason.CONTROLLER_CLOSURE_MISMATCH, "closure row")
            val path = repositoryRoot.resolve(row.text("path")).normalize()
            requireRule(path.startsWith(repositoryRoot) && Files.isRegularFile(path), RunContextRejectionReason.CONTROLLER_MEMBER_MISMATCH, row.text("path"))
            val bytes = Files.readAllBytes(path)
            val expectedSize = (row.members["size"] as? JsonInteger)?.value
                ?: reject(RunContextRejectionReason.CONTROLLER_CLOSURE_MISMATCH, "size missing")
            requireRule(
                bytes.size.toLong() == expectedSize && Digests.sha256(bytes) == row.text("sha256"),
                RunContextRejectionReason.CONTROLLER_MEMBER_MISMATCH,
                row.text("path"),
            )
        }
        val digest = Digests.sha256(closureBytes)
        requireRule(
            digest == ACCEPTED_SHA256,
            RunContextRejectionReason.CONTROLLER_CLOSURE_MISMATCH,
            "accepted closure digest pin",
        )
        return digest
    }
}

class ImmutableTeardownTrigger internal constructor(val receipt: ByteArray, val expiresAt: Instant) {
    fun postpone(): Nothing = reject(RunContextRejectionReason.TRIGGER_IMMUTABLE, "postpone")
    fun backdate(): Nothing = reject(RunContextRejectionReason.TRIGGER_IMMUTABLE, "backdate")
    fun disable(): Nothing = reject(RunContextRejectionReason.TRIGGER_IMMUTABLE, "disable")
    fun replace(): Nothing = reject(RunContextRejectionReason.TRIGGER_IMMUTABLE, "replace")

    fun fire(at: Instant, lost: LostActivationInput? = null, inventorySealed: Boolean): TeardownOutcome {
        requireRule(at == expiresAt, RunContextRejectionReason.TRIGGER_IMMUTABLE, "fire time differs from expires_at")
        val refusal = lost?.reason ?: if (!inventorySealed) RunContextRejectionReason.INVENTORY_UNSEALED else null
        return TeardownOutcome(teardownRan = true, acceptableFinalPurgeReceipt = refusal == null, runAccepted = refusal == null, refusal)
    }
}

data class TeardownOutcome(
    val teardownRan: Boolean,
    val acceptableFinalPurgeReceipt: Boolean,
    val runAccepted: Boolean,
    val refusal: RunContextRejectionReason?,
)

enum class LostActivationInput(val reason: RunContextRejectionReason) {
    HORIZON(RunContextRejectionReason.HORIZON_LOST),
    SIGNER(RunContextRejectionReason.SIGNER_LOST),
    TRANSPORT(RunContextRejectionReason.TRANSPORT_LOST),
    BOOTSTRAP(RunContextRejectionReason.BOOTSTRAP_LOST),
    TRUST_SET(RunContextRejectionReason.TRUST_SET_LOST),
    READINESS(RunContextRejectionReason.READINESS_LOST),
    CAPABILITY(RunContextRejectionReason.CAPABILITY_LOST),
    CLOSURE(RunContextRejectionReason.CLOSURE_LOST),
    INSTALLATION(RunContextRejectionReason.INSTALLATION_LOST),
    SEAL_OR_EXPORT(RunContextRejectionReason.SEAL_OR_EXPORT_LOST),
    CONTEXT(RunContextRejectionReason.CONTEXT_LOST),
}

object TriggerInstaller {
    const val SCHEMA_ID = "urn:bgow:generated:release-teardown-trigger-installation-v1:1"

    fun install(
        horizon: ReservedRunHorizon,
        controllerDigest: String,
        projectScope: ProjectScope,
        installedAt: Instant,
        bootstrapSignatureAt: Instant,
        proofExpiries: List<Instant>,
        schemaBytes: ByteArray,
        random: SecureRandom = SecureRandom(),
    ): ImmutableTeardownTrigger {
        requireRule(controllerDigest == ControllerClosure.ACCEPTED_SHA256, RunContextRejectionReason.CONTROLLER_CLOSURE_MISMATCH, controllerDigest)
        requireRule(
            !installedAt.isBefore(bootstrapSignatureAt) && installedAt.isBefore(horizon.runStart) && proofExpiries.all(installedAt::isBefore),
            RunContextRejectionReason.INSTALLATION_ORDER,
            "installed_at violates bootstrap/run/proof ordering",
        )
        val triggerId = Base64Url.encode(ByteArray(32).also(random::nextBytes))
        val bytes = Jcs.bytes(
            obj(
                "schema_version" to JsonInteger(1),
                "profile_id" to JsonString("onboarding-synthetic-v1"),
                "execution_overlay" to JsonString("SYNTHETIC_E2E_V1"),
                "run_id" to JsonString(horizon.runId),
                "run_start" to JsonString(Rfc3339.format(horizon.runStart)),
                "expires_at" to JsonString(Rfc3339.format(horizon.expiresAt)),
                "teardown_controller_artifact_sha256" to JsonString(controllerDigest),
                "trigger_id" to JsonString(triggerId),
                "inventory_seal_slot_state" to JsonString("EMPTY_ONE_WAY_COMPARE_AND_SET"),
                "fail_safe_project_scope_sha256" to JsonString(Digests.sha256(projectScope.bytes())),
                "installed_at" to JsonString(Rfc3339.format(installedAt)),
                "outcome" to JsonString("INSTALLED"),
            ),
        )
        exactSchemaObject(bytes, schemaBytes, SCHEMA_ID)
        return ImmutableTeardownTrigger(bytes, horizon.expiresAt)
    }
}

data class OwnerLockSchemas(
    val ownerLock: ByteArray,
    val keyProviderLock: ByteArray,
    val transportLock: ByteArray,
    val finalReviewerTrustSet: ByteArray,
    val externalHandoffReadiness: ByteArray,
    val teardownTriggerInstallation: ByteArray,
)

data class WrittenOwnerLock(val path: Path, val bytes: ByteArray, val sha256: String)

object OwnerLockWriter {
    const val SCHEMA_ID = "urn:bgow:generated:synthetic-release-run-context-v1:1"
    internal const val PROVIDER_SCHEMA_ID = "urn:bgow:generated:synthetic-key-provider-v1:1"
    internal const val TRANSPORT_SCHEMA_ID = "urn:bgow:generated:synthetic-run-transport-v1:1"
    internal const val TRUST_SCHEMA_ID = "urn:bgow:generated:final-reviewer-trust-set-v1:1"
    internal const val READINESS_SCHEMA_ID = "urn:bgow:generated:release-final-evidence-handoff-readiness-v1:1"
    internal const val TRIGGER_SCHEMA_ID = "urn:bgow:generated:release-teardown-trigger-installation-v1:1"
    private const val RELATIVE_PATH = "infra/platform/local/locks/synthetic-release-run-context-v1.lock.json"
    private const val RUN_HORIZON_RULE = "RUN_ID_AND_HORIZON_EQUAL_THE_RESERVED_SIGNED_AND_TRIGGER_VALUES"
    private const val EXACT_CONTEXT_RULE =
        "CONTEXT_BINDS_EXACT_BOOTSTRAP_SEQUENCE_ZERO_TRANSPORT_KEY_PROVIDER_REVIEWER_HANDOFF_CONTROLLER_AND_TRIGGER_BYTES"
    private val OWNER_DIGEST_FIELDS = setOf(
        "baseline_versions_lock_sha256",
        "bootstrap_compact_jws_sha256",
        "bootstrap_signer_spki_sha256",
        "initial_trust_projection_jws_sha256",
        "transport_tls_root_der_sha256",
        "key_provider_lock_sha256",
        "transport_lock_sha256",
        "final_reviewer_trust_set_sha256",
        "external_handoff_readiness_sha256",
        "teardown_controller_artifact_sha256",
        "teardown_trigger_installation_sha256",
    )

    internal fun qualify(input: VerifiedActivationInputs, schemas: OwnerLockSchemas): QualifiedOwnerLock {
        val baseline = input.baselineVersionsLock.copyOf()
        val bootstrap = input.bootstrapCompactJws.copyOf()
        val signer = input.bootstrapSignerSpkiDer.copyOf()
        val projection = input.initialTrustProjectionJws.copyOf()
        val rootDer = input.transportTlsRootDer.copyOf()
        val provider = input.keyProviderLock.copyOf()
        val transport = input.transportLock.copyOf()
        val trust = input.finalReviewerTrustSet.copyOf()
        val readiness = input.externalHandoffReadiness.copyOf()
        val closure = input.teardownControllerClosure.copyOf()
        val installation = input.teardownTriggerInstallation.copyOf()
        val digests = listOf(baseline, bootstrap, signer, projection, rootDer, provider, transport, trust, readiness, closure, installation).map(Digests::sha256)
        requireRule(digests.none { it == "0".repeat(64) || !digestGrammar.matches(it) }, RunContextRejectionReason.UNRESOLVED_DIGEST, "zero or malformed digest")
        requireRule(
            Digests.sha256(baseline) == BASELINE_SHA256,
            RunContextRejectionReason.BASELINE_LOCK_BINDING_MISMATCH,
            "baseline versions lock digest",
        )

        val profile = CanonicalTrustProfile.load()
        val signerKey = try {
            KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(signer))
        } catch (failure: Exception) {
            reject(RunContextRejectionReason.BOOTSTRAP_SIGNATURE_INVALID, failure.message ?: "bootstrap signer SPKI")
        }
        compact(bootstrap, RunContextRejectionReason.BOOTSTRAP_SIGNATURE_INVALID)
        val verified = try {
            BootstrapVerifier(profile).verify(bootstrap, Digests.sha256(signer), signerKey)
        } catch (_: TrustRefusal) {
            reject(RunContextRejectionReason.BOOTSTRAP_SIGNATURE_INVALID, "bootstrap compact JWS cryptographic verification")
        }
        val derived = ReservedRunHorizon.of(
            verified.context.runId,
            Rfc3339.format(verified.context.runStart),
            Rfc3339.format(verified.context.teardown),
        )
        requireRule(
            derived.runId == input.horizon.runId && derived.runStart == input.horizon.runStart && derived.expiresAt == input.horizon.expiresAt,
            RunContextRejectionReason.BOOTSTRAP_HORIZON_MISMATCH,
            "$RUN_HORIZON_RULE: reserved horizon differs from verified bootstrap",
        )
        verifyInitialProjection(projection, verified, profile)
        val certificate = verifyTransportRoot(rootDer, verified, profile)

        val transportObject = exactSchemaObject(transport, schemas.transportLock, TRANSPORT_SCHEMA_ID)
        requireRule(
            transportObject.text("baseline_versions_lock_sha256") == BASELINE_SHA256 &&
                transportObject.text("transport_root_der_sha256") == Digests.sha256(rootDer) &&
            transportObject.text("transport_root_spki_sha256") == Digests.sha256(certificate.publicKey.encoded),
            RunContextRejectionReason.TRANSPORT_LOCK_BINDING_MISMATCH,
            "$EXACT_CONTEXT_RULE: transport lock does not bind verified baseline/root bytes",
        )
        val providerObject = exactSchemaObject(provider, schemas.keyProviderLock, PROVIDER_SCHEMA_ID)
        requireRule(
            providerObject.text("baseline_versions_lock_sha256") == BASELINE_SHA256 &&
                providerObject.text("transport_lock_sha256") == Digests.sha256(transport),
            RunContextRejectionReason.KEY_PROVIDER_LOCK_BINDING_MISMATCH,
            "key-provider lock does not bind verified baseline/transport bytes",
        )
        val trustObject = exactSchemaObject(trust, schemas.finalReviewerTrustSet, TRUST_SCHEMA_ID)
        requireRule(
            trustObject.text("run_id") == derived.runId && Digests.sha256(trust) == input.verifiedTrustSetSha256,
            RunContextRejectionReason.REVIEWER_TRUST_SET_BINDING_MISMATCH,
            "reviewer trust-set run/caller pin",
        )
        val readinessObject = exactSchemaObject(readiness, schemas.externalHandoffReadiness, READINESS_SCHEMA_ID)
        requireRule(
            readinessObject.text("run_id") == derived.runId && readinessObject.text("outcome") == "PASS",
            RunContextRejectionReason.HANDOFF_READINESS_BINDING_MISMATCH,
            "handoff readiness run/outcome",
        )
        val closureDigest = ControllerClosure.verify(input.environment.repositoryRoot, closure)
        val trigger = exactSchemaObject(installation, schemas.teardownTriggerInstallation, TRIGGER_SCHEMA_ID)
        requireRule(
            trigger.text("run_id") == derived.runId &&
                trigger.text("run_start") == Rfc3339.format(derived.runStart) &&
                trigger.text("expires_at") == Rfc3339.format(derived.expiresAt),
            RunContextRejectionReason.TRIGGER_RUN_HORIZON_MISMATCH,
            "trigger receipt differs from verified bootstrap horizon",
        )
        requireRule(
            trigger.text("teardown_controller_artifact_sha256") == closureDigest,
            RunContextRejectionReason.TRIGGER_CONTROLLER_MISMATCH,
            "trigger receipt differs from verified controller closure",
        )
        val bytes = Jcs.bytes(
            obj(
                "schema_version" to JsonInteger(1),
                "profile_id" to JsonString("onboarding-synthetic-v1"),
                "execution_overlay" to JsonString("SYNTHETIC_E2E_V1"),
                "owner_task" to JsonString("BGOW-001.50"),
                "status" to JsonString("ACCEPTED_RELEASE_RUN_CONTEXT"),
                "baseline_versions_lock_sha256" to JsonString(Digests.sha256(baseline)),
                "run_id" to JsonString(derived.runId),
                "bootstrap_compact_jws_sha256" to JsonString(Digests.sha256(bootstrap)),
                "bootstrap_signer_spki_sha256" to JsonString(Digests.sha256(signer)),
                "initial_trust_projection_jws_sha256" to JsonString(Digests.sha256(projection)),
                "transport_tls_root_der_sha256" to JsonString(Digests.sha256(rootDer)),
                "key_provider_lock_sha256" to JsonString(Digests.sha256(provider)),
                "transport_lock_sha256" to JsonString(Digests.sha256(transport)),
                "final_reviewer_trust_set_sha256" to JsonString(Digests.sha256(trust)),
                "external_handoff_readiness_sha256" to JsonString(Digests.sha256(readiness)),
                "teardown_controller_artifact_sha256" to JsonString(Digests.sha256(closure)),
                "teardown_trigger_installation_sha256" to JsonString(Digests.sha256(installation)),
                "run_start" to JsonString(Rfc3339.format(derived.runStart)),
                "expires_at" to JsonString(Rfc3339.format(derived.expiresAt)),
            ),
        )
        exactSchemaObject(bytes, schemas.ownerLock, SCHEMA_ID)
        return QualifiedOwnerLock(derived, bytes, schemas.ownerLock, input, schemas)
    }

    internal fun write(root: Path, qualified: QualifiedOwnerLock): WrittenOwnerLock {
        val bytes = qualified.bytes.copyOf()
        val reobserved = ActivationPreflight.inspect(
            qualified.input.environment,
            qualified.input.transaction,
            qualified.schemas,
        )
        val requalified = qualify(reobserved, qualified.schemas)
        val proposed = exactSchemaObject(bytes, qualified.ownerSchema, SCHEMA_ID)
        requireRule(
            proposed.members.keys.containsAll(OWNER_DIGEST_FIELDS) && OWNER_DIGEST_FIELDS.all { field ->
                val digest = (proposed.members[field] as? JsonString)?.value
                digest != null && digestGrammar.matches(digest) && digest != "0".repeat(64)
            },
            RunContextRejectionReason.UNRESOLVED_DIGEST,
            "owner lock contains a zero or malformed digest",
        )
        requireRule(
            bytes.contentEquals(requalified.bytes),
            RunContextRejectionReason.OWNER_LOCK_BINDING_MISMATCH,
            "owner lock bytes differ from writer-side re-derivation",
        )
        val target = root.resolve(RELATIVE_PATH)
        Files.createDirectories(target.parent)
        requireRule(!Files.exists(target), RunContextRejectionReason.MUTABLE, "owner lock already exists")
        val staging = target.resolveSibling("synthetic-release-run-context-v1.candidate.json")
        Files.write(staging, bytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
        Files.move(staging, target, StandardCopyOption.ATOMIC_MOVE)
        val readback = Files.readAllBytes(target)
        requireRule(readback.contentEquals(bytes), RunContextRejectionReason.WRONG_DIGEST, "owner-lock read-back differs")
        exactSchemaObject(readback, qualified.ownerSchema, SCHEMA_ID)
        return WrittenOwnerLock(target, readback, Digests.sha256(readback))
    }

    private fun verifyInitialProjection(bytes: ByteArray, bootstrap: VerifiedBootstrap, profile: CanonicalTrustProfile) {
        try {
            val compact = compact(bytes, RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID)
            val header = exactObject(compact.header, RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID) as JsonObject
            requireFields(header, setOf("alg", "kid", "typ"), RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID)
            requireRule(
                header.text("alg") == "ES256" && header.text("typ") == profile.projection.typ &&
                    header.text("kid") == bootstrap.initialProjectionSignerKeyVersionId,
                RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID,
                "projection protected header",
            )
            val history = exactObject(bootstrap.keyHistory.bytes(), RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID, arrayAllowed = true) as JsonArray
            val signerRow = history.values.map { it as? JsonObject }.singleOrNull {
                it?.members?.get("key_version_id") == JsonString(bootstrap.initialProjectionSignerKeyVersionId)
            } ?: reject(RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID, "projection signer missing from verified bootstrap history")
            val publicKey = ecJwk(signerRow.members["public_jwk"] as? JsonObject
                ?: reject(RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID, "projection signer JWK"))
            verifyP1363(compact, publicKey, RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID)
            val payload = exactObject(compact.payload, RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID) as JsonObject
            requireFields(payload, profile.projection.payloadFields.toSet(), RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID)
            requireRule(
                payload.text("profile_id") == bootstrap.context.profileId && payload.text("run_id") == bootstrap.context.runId &&
                    (payload.members["sequence"] as? JsonInteger)?.value == 0L &&
                    payload.text("issued_at") == Rfc3339.format(bootstrap.context.runStart) &&
                    payload.text("expires_at") == Rfc3339.format(bootstrap.context.runStart.plus(Duration.ofHours(profile.projection.signedValidityHours))) &&
                    payload.text("previous_digest") == profile.emptyChainValue,
                RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID,
                "sequence-zero envelope",
            )
            val decision = payload.members["payload"] as? JsonObject
                ?: reject(RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID, "projection decision")
            requireFields(decision, profile.projectionDecisionFields.toSet(), RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID)
            requireRule(
                payload.text("payload_digest") == Digests.sha256(Jcs.bytes(decision)) &&
                    decision.text("profile_id") == bootstrap.context.profileId && decision.text("run_id") == bootstrap.context.runId &&
                    decision.text("bootstrap_digest") == bootstrap.compactDigest &&
                    Jcs.bytes(requireNotNull(decision.members["trust_domains"])).contentEquals(bootstrap.trustRoots.bytes()) &&
                    decision.text("final_teardown_publication") == "NONE",
                RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID,
                "sequence-zero decision bindings",
            )
        } catch (failure: RunContextRejection) {
            if (failure.reason == RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID) throw failure
            reject(RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID, failure.message ?: "projection")
        } catch (failure: Exception) {
            reject(RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID, failure.message ?: "projection")
        }
    }

    private fun verifyTransportRoot(bytes: ByteArray, bootstrap: VerifiedBootstrap, profile: CanonicalTrustProfile): X509Certificate {
        try {
            val certificate = CertificateFactory.getInstance("X.509").generateCertificate(bytes.inputStream()) as X509Certificate
            requireRule(certificate.encoded.contentEquals(bytes), RunContextRejectionReason.TRANSPORT_ROOT_INVALID, "non-exact certificate DER")
            try {
                certificate.verify(certificate.publicKey)
            } catch (_: Exception) {
                reject(RunContextRejectionReason.TRANSPORT_ROOT_INVALID, "transport root self-signature does not verify")
            }
            val ec = certificate.publicKey as? ECPublicKey ?: reject(RunContextRejectionReason.TRANSPORT_ROOT_INVALID, "root is not EC")
            val usage = certificate.keyUsage
            requireRule(
                certificate.version == 3 && ec.params.curve.field.fieldSize == 256 && certificate.basicConstraints == 0 &&
                    usage != null && usage.size > 6 && usage[5] && usage[6] &&
                    certificate.notBefore.toInstant() == bootstrap.context.runStart &&
                    certificate.notAfter.toInstant() == bootstrap.context.teardown.plus(Duration.ofDays(31)),
                RunContextRejectionReason.TRANSPORT_ROOT_INVALID,
                "transport root certificate policy",
            )
            val roots = StrictJson.parse(bootstrap.trustRoots.bytes()) as? JsonArray
                ?: reject(RunContextRejectionReason.TRANSPORT_ROOT_INVALID, "bootstrap trust roots")
            val row = roots.values.map { it as? JsonObject }.singleOrNull {
                it?.members?.get("trust_domain_id") == JsonString("TRANSPORT_TLS")
            } ?: reject(RunContextRejectionReason.TRANSPORT_ROOT_INVALID, "TRANSPORT_TLS root absent")
            val template = profile.trustRootTemplates.getValue("TRANSPORT_TLS")
            val purposes = (row.members["purposes"] as? JsonArray)?.values?.map { (it as JsonString).value }
            requireRule(
                row.text("root_artifact_id") == template.rootArtifactId && row.text("root_logical_key_id") == template.rootLogicalKeyId &&
                    row.text("root_der_sha256") == Digests.sha256(bytes) && row.text("root_spki_sha256") == Digests.sha256(certificate.publicKey.encoded) &&
                    row.text("valid_from") == Rfc3339.format(bootstrap.context.runStart) &&
                    row.text("valid_until") == Rfc3339.format(bootstrap.context.teardown.plus(Duration.ofDays(31))) &&
                    purposes == template.purposes,
                RunContextRejectionReason.TRANSPORT_ROOT_INVALID,
                "bootstrap TRANSPORT_TLS binding",
            )
            return certificate
        } catch (failure: RunContextRejection) {
            throw failure
        } catch (failure: Exception) {
            reject(RunContextRejectionReason.TRANSPORT_ROOT_INVALID, failure.message ?: "transport root")
        }
    }

    private data class Compact(val left: String, val right: String, val signature: ByteArray, val header: ByteArray, val payload: ByteArray)

    private fun compact(bytes: ByteArray, reason: RunContextRejectionReason): Compact {
        requireRule(bytes.all { it.toInt() in 0..127 }, reason, "compact JWS is not ASCII")
        val segments = bytes.toString(Charsets.US_ASCII).split('.')
        requireRule(segments.size == 3, reason, "compact JWS segment count")
        val decoded = segments.map { Base64Url.decodeOrNull(it) ?: reject(reason, "invalid base64url") }
        requireRule(decoded.indices.all { Base64Url.encode(decoded[it]) == segments[it] }, reason, "non-canonical base64url")
        return Compact(segments[0], segments[1], decoded[2], decoded[0], decoded[1])
    }

    private fun verifyP1363(compact: Compact, key: PublicKey, reason: RunContextRejectionReason) {
        val halfOrder = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16).shiftRight(1)
        requireRule(compact.signature.size == 64 && BigInteger(1, compact.signature.copyOfRange(32, 64)) <= halfOrder, reason, "non-canonical ES256 signature")
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(key)
        verifier.update("${compact.left}.${compact.right}".toByteArray(Charsets.US_ASCII))
        requireRule(verifier.verify(compact.signature), reason, "ES256 signature mismatch")
    }

    private fun ecJwk(jwk: JsonObject): PublicKey {
        requireFields(jwk, setOf("kty", "crv", "x", "y"), RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID)
        requireRule(jwk.text("kty") == "EC" && jwk.text("crv") == "P-256", RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID, "projection JWK type")
        val x = Base64Url.decodeOrNull(jwk.text("x")) ?: reject(RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID, "projection JWK x")
        val y = Base64Url.decodeOrNull(jwk.text("y")) ?: reject(RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID, "projection JWK y")
        requireRule(x.size == 32 && y.size == 32, RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID, "projection JWK coordinates")
        val parameters = java.security.AlgorithmParameters.getInstance("EC").also { it.init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java)
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(BigInteger(1, x), BigInteger(1, y)), parameters))
    }

    private fun requireFields(value: JsonObject, fields: Set<String>, reason: RunContextRejectionReason) =
        requireRule(value.members.keys == fields, reason, "expected exact fields $fields")

    private fun exactObject(bytes: ByteArray, reason: RunContextRejectionReason, arrayAllowed: Boolean = false): JsonValue {
        val parsed = try { StrictJson.parse(bytes.copyOf()) } catch (failure: IllegalArgumentException) { reject(reason, failure.message ?: "JSON") }
        requireRule(Jcs.bytes(parsed).contentEquals(bytes), reason, "bytes are not exact JCS")
        requireRule(parsed is JsonObject || arrayAllowed && parsed is JsonArray, reason, "wrong JSON root")
        return parsed
    }

    /**
     * Exact SHA-256 of the tracked `baseline/versions.lock` this run context is
     * accepted against. It stays a frozen binding on purpose: deriving it from
     * the same file the activation reads would make the check tautological and
     * would silently accept an unaccepted canon change. It is re-derived from
     * the tracked bytes whenever canon is accepted, never widened.
     */
    private const val BASELINE_SHA256 = "bed14270f5423c62769d8dcb5d3e3bec210c4f6a45573a99dd4a594d74d88e2b"
}

class QualifiedOwnerLock internal constructor(
    val horizon: ReservedRunHorizon,
    sourceBytes: ByteArray,
    sourceOwnerSchema: ByteArray,
    sourceInput: VerifiedActivationInputs,
    sourceSchemas: OwnerLockSchemas,
) {
    internal val bytes: ByteArray = sourceBytes.copyOf()
    internal val ownerSchema: ByteArray = sourceOwnerSchema.copyOf()
    internal val input: VerifiedActivationInputs = sourceInput.snapshot()
    internal val schemas: OwnerLockSchemas = sourceSchemas.snapshot()
}

private fun OwnerLockSchemas.snapshot(): OwnerLockSchemas = OwnerLockSchemas(
    ownerLock.copyOf(),
    keyProviderLock.copyOf(),
    transportLock.copyOf(),
    finalReviewerTrustSet.copyOf(),
    externalHandoffReadiness.copyOf(),
    teardownTriggerInstallation.copyOf(),
)

/**
 * Durable, fail-closed compare-and-set nonce consumption. The journal is
 * persisted before activation work runs: a crash can force a fresh run, but
 * can never make a consumed challenge replayable.
 */
class DurableNonceLedger(private val directory: Path) {
    private val statePath = directory.resolve("nonce-ledger-v1.jcs.json")
    private val guardPath = directory.resolve("nonce-ledger-v1.guard")

    fun <T> consumeThen(transaction: PreactivationTransaction, action: () -> T): T {
        Files.createDirectories(directory)
        FileChannel.open(guardPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE).use { channel ->
            channel.lock().use {
                val state = readState()
                val runId = transaction.horizon.runId
                val horizon = "${transaction.horizon.runStart}|${transaction.horizon.expiresAt}"
                val prior = state.runs[runId]
                if (prior != null) {
                    requireRule(prior.trustSet == transaction.trustSet.sha256, RunContextRejectionReason.TRUST_SET_CHANGED, runId)
                    requireRule(prior.horizon == horizon, RunContextRejectionReason.HORIZON_CHANGED, runId)
                }
                val nonceKeys = transaction.proofs.map { "$runId|${transaction.trustSet.sha256}|${it.nonceSha256}" }
                val slots = transaction.proofs.map { "$runId|${transaction.trustSet.sha256}|${it.scope}" }
                requireRule(nonceKeys.none(state.nonces::contains), RunContextRejectionReason.NONCE_REPLAYED, "nonce already consumed")
                requireRule(slots.none(state.slots::contains), RunContextRejectionReason.SUPERSEDED_PROOF, "scope slot already consumed")
                val next = LedgerState(
                    state.nonces + nonceKeys,
                    state.slots + slots,
                    state.runs + (runId to RunBinding(transaction.trustSet.sha256, horizon)),
                )
                writeState(next)
                return action()
            }
        }
    }

    private data class RunBinding(val trustSet: String, val horizon: String)
    private data class LedgerState(
        val nonces: Set<String>,
        val slots: Set<String>,
        val runs: Map<String, RunBinding>,
    )

    private fun readState(): LedgerState {
        if (!Files.exists(statePath)) return LedgerState(emptySet(), emptySet(), emptyMap())
        val bytes = Files.readAllBytes(statePath)
        val root = StrictJson.parse(bytes) as? JsonObject ?: reject(RunContextRejectionReason.NOT_EXACT_JCS, "ledger root")
        requireRule(Jcs.bytes(root).contentEquals(bytes), RunContextRejectionReason.NOT_EXACT_JCS, "ledger bytes")
        fun strings(name: String): Set<String> =
            ((root.members[name] as? JsonArray)?.values ?: emptyList()).map { (it as JsonString).value }.toSet()
        val runs = ((root.members["runs"] as? JsonArray)?.values ?: emptyList()).associate { value ->
            val row = value as JsonObject
            row.text("run_id") to RunBinding(row.text("trust_set_sha256"), row.text("horizon"))
        }
        return LedgerState(strings("nonces"), strings("slots"), runs)
    }

    private fun writeState(state: LedgerState) {
        val bytes = Jcs.bytes(
            obj(
                "nonces" to JsonArray(state.nonces.sorted().map(::JsonString)),
                "runs" to JsonArray(state.runs.toSortedMap().map { (runId, binding) ->
                    obj(
                        "run_id" to JsonString(runId),
                        "trust_set_sha256" to JsonString(binding.trustSet),
                        "horizon" to JsonString(binding.horizon),
                    )
                }),
                "schema_version" to JsonInteger(1),
                "slots" to JsonArray(state.slots.sorted().map(::JsonString)),
            ),
        )
        val staging = directory.resolve("nonce-ledger-v1.next.json")
        FileChannel.open(
            staging,
            StandardOpenOption.CREATE,
            StandardOpenOption.TRUNCATE_EXISTING,
            StandardOpenOption.WRITE,
        ).use { channel ->
            channel.write(ByteBuffer.wrap(bytes))
            channel.force(true)
        }
        Files.move(staging, statePath, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        FileChannel.open(directory, StandardOpenOption.READ).use { channel -> channel.force(true) }
    }
}

data class ActivatedAndWritten(val context: ActivatedRunContext, val ownerLock: WrittenOwnerLock)

object ActivationCoordinator {
    fun activate(
        transaction: PreactivationTransaction,
        durableLedger: DurableNonceLedger,
        timeline: ActivationTimeline,
        environment: ActivationEnvironment,
        ownerRoot: Path,
        schemas: OwnerLockSchemas,
    ): ActivatedAndWritten {
        val observed = ActivationPreflight.inspect(environment, transaction, schemas)
        val qualified = OwnerLockWriter.qualify(observed, schemas)
        return durableLedger.consumeThen(transaction) {
            val context = transaction.activate(NonceLedger(), timeline, qualified.horizon)
            ActivatedAndWritten(context, OwnerLockWriter.write(ownerRoot, qualified))
        }
    }
}
