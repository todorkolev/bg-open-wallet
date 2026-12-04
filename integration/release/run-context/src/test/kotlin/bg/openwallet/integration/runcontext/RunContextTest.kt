package bg.openwallet.integration.runcontext

import bg.openwallet.integration.controlplane.CompositionRejection
import bg.openwallet.integration.controlplane.CompositionRejectionReason
import bg.openwallet.integration.controlplane.ControlPlaneComposition
import bg.openwallet.integration.finalreview.ActivationStep
import bg.openwallet.integration.finalreview.ActivationTimeline
import bg.openwallet.integration.finalreview.Base64Url
import bg.openwallet.integration.finalreview.Digests
import bg.openwallet.integration.finalreview.FinalReviewerTrustSet
import bg.openwallet.integration.finalreview.Jcs
import bg.openwallet.integration.finalreview.JsonArray
import bg.openwallet.integration.finalreview.JsonInteger
import bg.openwallet.integration.finalreview.JsonObject
import bg.openwallet.integration.finalreview.JsonString
import bg.openwallet.integration.finalreview.JsonValue
import bg.openwallet.integration.finalreview.KeyholderChallengeProof
import bg.openwallet.integration.finalreview.KeyholderChallengeVerifier
import bg.openwallet.integration.finalreview.PreactivationTransaction
import bg.openwallet.integration.finalreview.ReservedRunHorizon
import bg.openwallet.integration.finalreview.ReviewScope
import bg.openwallet.integration.finalreview.Rfc3339
import bg.openwallet.integration.finalreview.RunKeyRegister
import bg.openwallet.integration.finalreview.StrictJson
import bg.openwallet.infra.keys.TransportRootCustody
import bg.openwallet.trustpublication.CanonicalTrustProfile
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import kotlin.concurrent.thread

private val root: Path = Path.of(requireNotNull(System.getProperty("bgow.run-context.repository-root")))

/**
 * Digest of the tracked canon baseline, re-derived from the bytes it describes.
 * Fixtures use this so an accepted canon change never has to be retyped into a
 * fixture; the accepted binding itself stays a frozen pin in production code and
 * in the independent oracle below, which is what makes drift fail loudly.
 */
private fun trackedBaselineSha256(): String =
    Digests.sha256(Files.readAllBytes(root.resolve("baseline/versions.lock")))

private const val RUN_ID = "AxQlNkdYYXpLXI2er8DR4g"
private const val EXACT_CONTEXT_RULE_FOR_TEST =
    "CONTEXT_BINDS_EXACT_BOOTSTRAP_SEQUENCE_ZERO_TRANSPORT_KEY_PROVIDER_REVIEWER_HANDOFF_CONTROLLER_AND_TRIGGER_BYTES"
private val runStart: Instant = Instant.parse("2026-09-01T00:00:00Z")
private val expiresAt: Instant = Instant.parse("2026-09-03T00:00:00Z")
private val issuedAt: Instant = Instant.parse("2026-08-31T23:50:00Z")
private val verifiedAt: Instant = issuedAt.plusSeconds(30)
private val proofExpiry: Instant = issuedAt.plusSeconds(300)
private val bootstrapAt: Instant = issuedAt.plusSeconds(70)
private val installedAt: Instant = issuedAt.plusSeconds(80)

private var currentTest = "<none>"
private var assertions = 0

private fun checkThat(condition: Boolean, label: String) {
    assertions++
    if (!condition) throw AssertionError("[$currentTest] $label")
}

private fun expectReason(expected: RunContextRejectionReason, operation: () -> Unit) {
    val actual = try {
        operation()
        null
    } catch (failure: RunContextRejection) {
        failure.reason
    }
    checkThat(actual == expected, "expected $expected, got ${actual ?: "no refusal"}")
}

private fun expectReasonDetail(expected: RunContextRejectionReason, expectedDetail: String, operation: () -> Unit) {
    val actual = try {
        operation()
        null
    } catch (failure: RunContextRejection) {
        failure
    }
    checkThat(actual?.reason == expected, "expected $expected, got ${actual?.reason ?: "no refusal"}")
    checkThat(actual?.detail == expectedDetail, "expected detail '$expectedDetail', got '${actual?.detail}'")
}

private fun expectReasonDetailContains(expected: RunContextRejectionReason, expectedDetail: String, operation: () -> Unit) {
    val actual = try {
        operation()
        null
    } catch (failure: RunContextRejection) {
        failure
    }
    checkThat(actual?.reason == expected, "expected $expected, got ${actual?.reason ?: "no refusal"}")
    checkThat(actual?.detail?.contains(expectedDetail) == true, "expected detail containing '$expectedDetail', got '${actual?.detail}'")
}

private fun expectComposition(expected: CompositionRejectionReason, operation: () -> Unit) {
    val actual = try {
        operation()
        null
    } catch (failure: CompositionRejection) {
        failure.reason
    }
    checkThat(actual == expected, "expected $expected, got ${actual ?: "no refusal"}")
}

private fun objectOf(vararg members: Pair<String, JsonValue>): JsonObject = JsonObject(linkedMapOf(*members))

private data class Keyholder(val scope: ReviewScope, val pair: KeyPair, val reviewerId: String) {
    val spki: ByteArray = pair.public.encoded
    val keyId: String = Digests.sha256(spki)

    fun sign(bytes: ByteArray): ByteArray = Signature.getInstance("Ed25519").run {
        initSign(pair.private)
        update(bytes)
        sign()
    }
}

private data class Ceremony(
    val horizon: ReservedRunHorizon,
    val holders: List<Keyholder>,
    val trustBytes: ByteArray,
    val trustSet: FinalReviewerTrustSet,
    val proofBytes: List<ByteArray>,
    val proofs: List<KeyholderChallengeProof>,
    val transaction: PreactivationTransaction,
)

private fun schema(path: String): ByteArray = Files.readAllBytes(root.resolve(path))

private fun scratchDirectory(prefix: String): Path {
    val parent = Path.of(System.getProperty("user.home"), "bgow-scratch", "bgow-050", "scratch")
    Files.createDirectories(parent)
    return Files.createTempDirectory(parent, prefix)
}

private fun runKeyRegister(): RunKeyRegister {
    val catalogue = Files.readAllBytes(root.resolve("infra/key-management/catalogue.json"))
    val ids = Regex("\"key_id\":\"([^\"]+)\"").findAll(catalogue.toString(Charsets.UTF_8))
        .map { it.groupValues[1] }
        .toList()
    val rows = ids.associateWith { id -> Digests.sha256("independent-synthetic-$id".toByteArray()) }
    return RunKeyRegister.of(catalogue, Digests.sha256(catalogue), rows)
}

private fun ceremony(): Ceremony {
    val horizon = ReservedRunHorizon.of(RUN_ID, Rfc3339.format(runStart), Rfc3339.format(expiresAt))
    val holders = ReviewScope.entries.map { scope ->
        Keyholder(
            scope,
            KeyPairGenerator.getInstance("Ed25519").generateKeyPair(),
            "urn:bgow-keyholder:${scope.name.lowercase()}-institutional-role",
        )
    }
    val trustBytes = Jcs.bytes(
        objectOf(
            "schema_version" to JsonInteger(1),
            "profile_id" to JsonString("onboarding-synthetic-v1"),
            "execution_overlay" to JsonString("SYNTHETIC_E2E_V1"),
            "run_id" to JsonString(RUN_ID),
            "reviewers" to JsonArray(holders.map { holder ->
                objectOf(
                    "scope" to JsonString(holder.scope.name),
                    "reviewer_id" to JsonString(holder.reviewerId),
                    "key_id" to JsonString(holder.keyId),
                    "algorithm" to JsonString("Ed25519"),
                    "public_key_spki_der_b64" to JsonString(Base64Url.encode(holder.spki)),
                    "valid_from" to JsonString("2026-08-30T00:00:00Z"),
                    "valid_until" to JsonString("2026-10-01T00:00:00Z"),
                )
            }),
        ),
    )
    val trustSet = FinalReviewerTrustSet.accept(
        trustBytes,
        schema("packages/contracts/generated/evidence/final-reviewer-trust-set-v1.schema.json"),
        Digests.sha256(trustBytes),
        horizon,
        runKeyRegister(),
    )
    val proofObjects = holders.mapIndexed { index, holder ->
        val projection = objectOf(
            "schema_version" to JsonInteger(1),
            "domain" to JsonString("BGOW_FINAL_REVIEW_KEYHOLDER_CHALLENGE_V1"),
            "profile_id" to JsonString("onboarding-synthetic-v1"),
            "execution_overlay" to JsonString("SYNTHETIC_E2E_V1"),
            "run_id" to JsonString(RUN_ID),
            "reserved_run_start" to JsonString(Rfc3339.format(runStart)),
            "reserved_expires_at" to JsonString(Rfc3339.format(expiresAt)),
            "final_reviewer_trust_set_sha256" to JsonString(trustSet.sha256),
            "review_scope" to JsonString(holder.scope.name),
            "reviewer_id" to JsonString(holder.reviewerId),
            "key_id" to JsonString(holder.keyId),
            "nonce" to JsonString(Base64Url.encode(ByteArray(32).also(SecureRandom()::nextBytes))),
            "issued_at" to JsonString(Rfc3339.format(issuedAt)),
            "expires_at" to JsonString(Rfc3339.format(proofExpiry)),
        )
        val signed = holder.sign(KeyholderChallengeVerifier.signedProjection(projection))
        objectOf(
            *projection.members.entries.map { it.key to it.value }.toTypedArray(),
            "signature_b64" to JsonString(Base64Url.encode(signed)),
            "verified_at" to JsonString(Rfc3339.format(verifiedAt.plusSeconds(index.toLong()))),
            "outcome" to JsonString("PASS"),
        )
    }
    val proofBytes = proofObjects.map(Jcs::bytes)
    val proofSchema = schema("packages/contracts/generated/evidence/final-review-keyholder-challenge-proof-v1.schema.json")
    val proofs = proofBytes.map { KeyholderChallengeVerifier.verify(it, proofSchema, trustSet, horizon) }
    return Ceremony(horizon, holders, trustBytes, trustSet, proofBytes, proofs, PreactivationTransaction.of(trustSet, horizon, proofs))
}

private fun transactionWithFreshNonces(c: Ceremony): PreactivationTransaction {
    val proofSchema = schema("packages/contracts/generated/evidence/final-review-keyholder-challenge-proof-v1.schema.json")
    val proofs = c.holders.mapIndexed { index, holder ->
        val projection = objectOf(
            "schema_version" to JsonInteger(1),
            "domain" to JsonString("BGOW_FINAL_REVIEW_KEYHOLDER_CHALLENGE_V1"),
            "profile_id" to JsonString("onboarding-synthetic-v1"),
            "execution_overlay" to JsonString("SYNTHETIC_E2E_V1"),
            "run_id" to JsonString(RUN_ID),
            "reserved_run_start" to JsonString(Rfc3339.format(runStart)),
            "reserved_expires_at" to JsonString(Rfc3339.format(expiresAt)),
            "final_reviewer_trust_set_sha256" to JsonString(c.trustSet.sha256),
            "review_scope" to JsonString(holder.scope.name),
            "reviewer_id" to JsonString(holder.reviewerId),
            "key_id" to JsonString(holder.keyId),
            "nonce" to JsonString(Base64Url.encode(ByteArray(32).also(SecureRandom()::nextBytes))),
            "issued_at" to JsonString(Rfc3339.format(issuedAt)),
            "expires_at" to JsonString(Rfc3339.format(proofExpiry)),
        )
        val complete = objectOf(
            *projection.members.entries.map { it.key to it.value }.toTypedArray(),
            "signature_b64" to JsonString(Base64Url.encode(holder.sign(KeyholderChallengeVerifier.signedProjection(projection)))),
            "verified_at" to JsonString(Rfc3339.format(verifiedAt.plusSeconds(index.toLong()))),
            "outcome" to JsonString("PASS"),
        )
        KeyholderChallengeVerifier.verify(Jcs.bytes(complete), proofSchema, c.trustSet, c.horizon)
    }
    return PreactivationTransaction.of(c.trustSet, c.horizon, proofs)
}

private fun timeline(): ActivationTimeline = ActivationTimeline.of(
    mapOf(
        ActivationStep.EXTERNAL_HANDOFF_READINESS_VERIFIED to issuedAt.plusSeconds(69),
        ActivationStep.BOOTSTRAP_SIGNED to bootstrapAt,
        ActivationStep.TEARDOWN_TRIGGER_INSTALLED to installedAt,
        ActivationStep.NONCES_CONSUMED to issuedAt.plusSeconds(90),
        ActivationStep.RUN_ACTIVATED to issuedAt.plusSeconds(90),
        ActivationStep.CONTEXT_LOCK_WRITTEN to issuedAt.plusSeconds(90),
    ),
)

private fun validPolicy(): HandoffPolicy {
    val readiness = Jcs.bytes(objectOf("run_id" to JsonString(RUN_ID), "purpose" to JsonString("READINESS")))
    val digest = Digests.sha256(readiness)
    return HandoffPolicy(
        authority = HandoffReadiness.AUTHORITY,
        runAuthority = "run-$RUN_ID.bg-open-wallet.test",
        reachable = true,
        separateDnsAndTlsRoot = true,
        transportRootSpki = "external-root-spki".toByteArray(),
        runTransportRootSpki = "run-root-spki".toByteArray(),
        storageConfiguration = Jcs.bytes(objectOf("retention_days" to JsonInteger(180))),
        readinessObject = readiness,
        publicReadback = readiness.copyOf(),
        digestPath = "/objects/sha256/$digest",
        createIfAbsent = true,
        immutableDays = 180,
        overwriteRejected = true,
        deleteRejected = true,
        listRejected = true,
        retentionMutationRejected = true,
        controllerOperations = setOf("PURGE_INVENTORY"),
        separateWriteOnceUploadLifecycle = true,
        finalObserverTypes = setOf("STATIC", "GONE", "ARCHIVE"),
        finalObserverCreateIfAbsent = true,
        controllerCapabilityPresent = true,
        finalObserverCapabilityIssuable = true,
        capabilitySecretPersisted = false,
        controllerCapabilityPolicy = Jcs.bytes(objectOf("operation" to JsonString("PURGE_INVENTORY"))),
        finalObserverCapabilityPolicy = Jcs.bytes(objectOf("types" to JsonArray(listOf("ARCHIVE", "GONE", "STATIC").map(::JsonString)))),
    )
}

private fun readiness(policy: HandoffPolicy = validPolicy()): ByteArray = HandoffReadiness.verifyAndProduce(
    RUN_ID,
    policy,
    issuedAt.plusSeconds(60),
    bootstrapAt,
    listOf(proofExpiry, proofExpiry, proofExpiry),
    schema("packages/contracts/generated/evidence/release-final-evidence-handoff-readiness-v1.schema.json"),
)

private fun closureBytes(): ByteArray =
    Files.readAllBytes(root.resolve("integration/presentation/lifecycle/teardown-controller-closure-v1.jcs.json"))

private fun trigger(horizon: ReservedRunHorizon): ImmutableTeardownTrigger {
    val digest = ControllerClosure.verify(root, closureBytes())
    return TriggerInstaller.install(
        horizon,
        digest,
        ProjectScope(
            RUN_ID,
            "bgow-${RUN_ID.lowercase()}",
            listOf("PUBLIC_STATIC_EDGE"),
            listOf("CONTAINER", "NETWORK", "NON_STATIC_VOLUME", "TRANSIENT_SECRET"),
        ),
        installedAt,
        bootstrapAt,
        listOf(proofExpiry, proofExpiry, proofExpiry),
        schema("packages/contracts/generated/evidence/release-teardown-trigger-installation-v1.schema.json"),
        SecureRandom(),
    )
}

private val trustProfile: CanonicalTrustProfile by lazy(CanonicalTrustProfile::load)

private fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

private fun fixed32(value: BigInteger): ByteArray {
    val bytes = value.toByteArray()
    return when {
        bytes.size == 32 -> bytes
        bytes.size == 33 && bytes[0] == 0.toByte() -> bytes.copyOfRange(1, 33)
        bytes.size < 32 -> ByteArray(32 - bytes.size) + bytes
        else -> error("P-256 integer does not fit 32 octets")
    }
}

private fun signP1363(key: PrivateKey, bytes: ByteArray): ByteArray {
    val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(key)
        update(bytes)
        sign()
    }
    val order = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
    val r = BigInteger(1, signature.copyOfRange(0, 32))
    var s = BigInteger(1, signature.copyOfRange(32, 64))
    if (s > order.shiftRight(1)) s = order.subtract(s)
    return fixed32(r) + fixed32(s)
}

private fun compactJws(pair: KeyPair, kid: String, typ: String, payload: JsonObject): ByteArray {
    val header = Jcs.bytes(objectOf("alg" to JsonString("ES256"), "kid" to JsonString(kid), "typ" to JsonString(typ)))
    val left = Base64Url.encode(header)
    val right = Base64Url.encode(Jcs.bytes(payload))
    val input = "$left.$right".toByteArray(Charsets.US_ASCII)
    return "$left.$right.${Base64Url.encode(signP1363(pair.private, input))}".toByteArray(Charsets.US_ASCII)
}

private fun coordinate(value: BigInteger): String = Base64Url.encode(fixed32(value))

private fun keyVersion(logical: String, publicKey: PublicKey): String =
    "$logical.${Base64Url.encode(hexBytes(Digests.sha256(publicKey.encoded)))}"

private fun keyVersion(logical: String, pair: KeyPair): String = keyVersion(logical, pair.public)

private fun hexBytes(value: String): ByteArray =
    ByteArray(value.length / 2) { index -> value.substring(index * 2, index * 2 + 2).toInt(16).toByte() }

private fun keyRow(
    logical: String,
    publicKey: PublicKey,
    artifacts: List<String>,
    state: String = "CURRENT",
    sequence: Long = 1,
    validFrom: Instant = runStart,
    validUntil: Instant = expiresAt.plus(Duration.ofDays(31)),
    certificateDerSha256: String = "NONE",
    purpose: String = "SIGN_${logical.uppercase().replace('-', '_')}",
): JsonObject {
    val spki = publicKey.encoded
    val (algorithm, publicJwk) = if (publicKey is ECPublicKey) {
        "ES256" to objectOf(
            "kty" to JsonString("EC"),
            "crv" to JsonString("P-256"),
            "x" to JsonString(coordinate(publicKey.w.affineX)),
            "y" to JsonString(coordinate(publicKey.w.affineY)),
        )
    } else {
        "ED25519" to objectOf(
            "kty" to JsonString("OKP"),
            "crv" to JsonString("Ed25519"),
            "x" to JsonString(Base64Url.encode(spki.copyOfRange(spki.size - 32, spki.size))),
        )
    }
    return objectOf(
        "logical_key_id" to JsonString(logical),
        "key_version_id" to JsonString(keyVersion(logical, publicKey)),
        "artifact_ids" to JsonArray(artifacts.sorted().map(::JsonString)),
        "purpose" to JsonString(purpose),
        "algorithm" to JsonString(algorithm),
        "public_jwk" to publicJwk,
        "spki_sha256" to JsonString(Digests.sha256(spki)),
        "certificate_der_sha256" to JsonString(certificateDerSha256),
        "valid_from" to JsonString(Rfc3339.format(validFrom)),
        "valid_until" to JsonString(Rfc3339.format(validUntil)),
        "signing_not_before" to JsonString(Rfc3339.format(validFrom)),
        "signing_not_after" to JsonString(Rfc3339.format(validUntil)),
        "state" to JsonString(state),
        "activation_sequence" to JsonInteger(sequence),
    )
}

private fun keyRow(
    logical: String,
    pair: KeyPair,
    artifacts: List<String>,
    state: String = "CURRENT",
    sequence: Long = 1,
    validFrom: Instant = runStart,
    validUntil: Instant = expiresAt.plus(Duration.ofDays(31)),
    certificateDerSha256: String = "NONE",
    purpose: String = "SIGN_${logical.uppercase().replace('-', '_')}",
): JsonObject = keyRow(logical, pair.public, artifacts, state, sequence, validFrom, validUntil, certificateDerSha256, purpose)

private fun withMembers(source: JsonObject, vararg replacements: Pair<String, JsonValue>): JsonObject =
    JsonObject(source.members + replacements)

private fun referenceArtifact(schemaPath: String): JsonObject {
    val fixture = StrictJson.parse(Files.readAllBytes(root.resolve("packages/testkit/onboarding/reference-traces/canonical-delta-positive-fixtures-v1.json"))) as JsonObject
    val bundle = fixture.members.getValue("bundle") as JsonObject
    val artifacts = bundle.members.getValue("artifacts") as JsonObject
    return artifacts.members.getValue(schemaPath) as JsonObject
}

private data class ActivationMaterial(
    val transaction: PreactivationTransaction,
    val proofBytes: List<ByteArray>,
    val baselineVersionsLock: ByteArray,
    val bootstrapCompactJws: ByteArray,
    val bootstrapSignerSpkiDer: ByteArray,
    val initialTrustProjectionJws: ByteArray,
    val transportTlsRootDer: ByteArray,
    val keyProviderLock: ByteArray,
    val transportLock: ByteArray,
    val finalReviewerTrustSet: ByteArray,
    val externalHandoffReadiness: ByteArray,
    val teardownControllerClosure: ByteArray,
    val teardownTriggerInstallation: ByteArray,
)

private data class OwnerMaterial(
    val inputs: ActivationMaterial,
    val bootstrapSigner: KeyPair,
    val projectionSigner: KeyPair,
)

private fun ownerMaterial(c: Ceremony, installed: ByteArray): OwnerMaterial {
    val profile = trustProfile
    val bootstrapSigner = p256()
    val projectionSigner = p256()
    val bootstrapKid = keyVersion(profile.bootstrapLogicalKeyId, bootstrapSigner)
    val projectionKid = keyVersion(profile.projection.logicalKeyId, projectionSigner)
    val transportRoot = TransportRootCustody(runStart, expiresAt).root
    val transportDer = transportRoot.certificateDer()
    val transportPublicKey = (CertificateFactory.getInstance("X.509")
        .generateCertificate(transportDer.inputStream()) as X509Certificate).publicKey
    val horizonValidUntil = expiresAt.plus(Duration.ofDays(31))
    val rootKeyRows = mutableListOf<JsonObject>()
    val roots = JsonArray(profile.activeTrustDomainIds.mapIndexed { index, domain ->
        val template = profile.trustRootTemplates.getValue(domain)
        val transport = domain == "TRANSPORT_TLS"
        val rootPublic = if (transport) transportPublicKey else p256().public
        val rootDerDigest = if (transport) transportRoot.derSha256 else "%064x".format(index + 1)
        val rootSpkiDigest = if (transport) transportRoot.spkiSha256 else Digests.sha256(rootPublic.encoded)
        val rootKeyVersion = keyVersion(template.rootLogicalKeyId, rootPublic)
        rootKeyRows += keyRow(
            logical = template.rootLogicalKeyId,
            publicKey = rootPublic,
            artifacts = profile.keyArtifactIds.getValue(template.rootLogicalKeyId),
            validFrom = runStart,
            validUntil = horizonValidUntil,
            certificateDerSha256 = rootDerDigest,
            purpose = template.purposes.first(),
        )
        objectOf(
            "trust_domain_id" to JsonString(domain),
            "root_artifact_id" to JsonString(template.rootArtifactId),
            "root_logical_key_id" to JsonString(template.rootLogicalKeyId),
            "root_key_version_id" to JsonString(rootKeyVersion),
            "root_der_sha256" to JsonString(rootDerDigest),
            "root_spki_sha256" to JsonString(rootSpkiDigest),
            "purposes" to JsonArray(template.purposes.map(::JsonString)),
            "status" to JsonString("CURRENT"),
            "valid_from" to JsonString(Rfc3339.format(runStart)),
            "valid_until" to JsonString(Rfc3339.format(horizonValidUntil)),
        )
    })
    val coveredIds = setOf(profile.bootstrapLogicalKeyId, profile.projection.logicalKeyId) +
        rootKeyRows.map { (it.members.getValue("logical_key_id") as JsonString).value }
    val remainingCatalogueRows = profile.requiredKeyHistoryIds
        .filter { it !in coveredIds }
        .sorted()
        .map { keyId ->
            val publicKey = if (keyId in profile.ed25519KeyHistoryIds) {
                KeyPairGenerator.getInstance("Ed25519").generateKeyPair().public
            } else {
                p256().public
            }
            val expectedArtifacts = requireNotNull(profile.expectedKeyArtifactIds(keyId)) {
                "missing canonical artifacts for $keyId"
            }
            keyRow(
                logical = keyId,
                publicKey = publicKey,
                artifacts = expectedArtifacts,
                validFrom = runStart,
                validUntil = horizonValidUntil,
            )
        }
    val bootstrapSignerRow = keyRow(
        logical = profile.bootstrapLogicalKeyId,
        pair = bootstrapSigner,
        artifacts = listOf(profile.bootstrapArtifactId),
        validFrom = runStart.minusSeconds(600),
        validUntil = expiresAt,
    )
    val projectionSignerRow = keyRow(
        logical = profile.projection.logicalKeyId,
        pair = projectionSigner,
        artifacts = listOf(profile.projection.artifactId),
        validFrom = runStart,
        validUntil = expiresAt,
    )
    val bootstrapHistory = JsonArray(
        (listOf(bootstrapSignerRow, projectionSignerRow) + rootKeyRows + remainingCatalogueRows)
            .sortedBy { (it.members.getValue("logical_key_id") as JsonString).value },
    )
    val bootstrapPayload = objectOf(
        "schema_version" to JsonInteger(1),
        "profile_id" to JsonString(profile.profileId),
        "execution_overlay" to JsonString(profile.executionOverlay),
        "run_id" to JsonString(RUN_ID),
        "generated_at" to JsonString(Rfc3339.format(runStart.minusSeconds(300))),
        "run_start" to JsonString(Rfc3339.format(runStart)),
        "expires_at" to JsonString(Rfc3339.format(expiresAt)),
        "bootstrap_signer_spki_sha256" to JsonString(Digests.sha256(bootstrapSigner.public.encoded)),
        "initial_trust_projection_signer_key_version_id" to JsonString(projectionKid),
        "trust_roots" to roots,
        "key_history" to bootstrapHistory,
        "initial_monotonic_chain_genesis_digests" to JsonObject(
            profile.genesisDigestFields.associateWith { JsonString(Digests.sha256("genesis-$it".toByteArray())) },
        ),
    )
    val bootstrap = compactJws(bootstrapSigner, bootstrapKid, profile.bootstrapTyp, bootstrapPayload)
    val retiredBootstrapRow = keyRow(
        logical = profile.bootstrapLogicalKeyId,
        pair = bootstrapSigner,
        artifacts = listOf(profile.bootstrapArtifactId),
        state = "RETIRED_VALIDATION_ONLY",
        validFrom = runStart.minusSeconds(600),
        validUntil = expiresAt,
    )
    val projectionHistory = JsonArray(
        (listOf(retiredBootstrapRow, projectionSignerRow) + rootKeyRows + remainingCatalogueRows)
            .sortedBy { (it.members.getValue("logical_key_id") as JsonString).value },
    )
    val decision = objectOf(
        "schema_version" to JsonInteger(1),
        "profile_id" to JsonString(profile.profileId),
        "run_id" to JsonString(RUN_ID),
        "bootstrap_digest" to JsonString(Digests.sha256(bootstrap)),
        "trust_domains" to roots,
        "key_history" to projectionHistory,
        "final_teardown_publication" to JsonString("NONE"),
    )
    val projectionPayload = objectOf(
        "profile_id" to JsonString(profile.profileId),
        "run_id" to JsonString(RUN_ID),
        "sequence" to JsonInteger(0),
        "issued_at" to JsonString(Rfc3339.format(runStart)),
        "expires_at" to JsonString(Rfc3339.format(runStart.plus(Duration.ofHours(profile.projection.signedValidityHours)))),
        "previous_digest" to JsonString(profile.emptyChainValue),
        "payload_digest" to JsonString(Digests.sha256(Jcs.bytes(decision))),
        "payload" to decision,
    )
    val projection = compactJws(projectionSigner, projectionKid, profile.projection.typ, projectionPayload)
    val transportFixture = referenceArtifact("packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json")
    val transportLock = Jcs.bytes(withMembers(
        transportFixture,
        "baseline_versions_lock_sha256" to JsonString(trackedBaselineSha256()),
        "transport_root_der_sha256" to JsonString(transportRoot.derSha256),
        "transport_root_spki_sha256" to JsonString(transportRoot.spkiSha256),
    ))
    val providerFixture = referenceArtifact("packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json")
    val providerLock = Jcs.bytes(withMembers(
        providerFixture,
        "baseline_versions_lock_sha256" to JsonString(trackedBaselineSha256()),
        "transport_lock_sha256" to JsonString(Digests.sha256(transportLock)),
    ))
    return OwnerMaterial(
        ActivationMaterial(
            transaction = c.transaction,
            proofBytes = c.proofBytes,
            baselineVersionsLock = Files.readAllBytes(root.resolve("baseline/versions.lock")),
            bootstrapCompactJws = bootstrap,
            bootstrapSignerSpkiDer = bootstrapSigner.public.encoded,
            initialTrustProjectionJws = projection,
            transportTlsRootDer = transportDer,
            keyProviderLock = providerLock,
            transportLock = transportLock,
            finalReviewerTrustSet = c.trustBytes,
            externalHandoffReadiness = readiness(),
            teardownControllerClosure = closureBytes(),
            teardownTriggerInstallation = installed,
        ),
        bootstrapSigner,
        projectionSigner,
    )
}

private fun ownerSchemas(): OwnerLockSchemas = OwnerLockSchemas(
    ownerLock = schema("packages/contracts/generated/implementation-locks/synthetic-release-run-context-v1.schema.json"),
    keyProviderLock = schema("packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json"),
    transportLock = schema("packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json"),
    finalReviewerTrustSet = schema("packages/contracts/generated/evidence/final-reviewer-trust-set-v1.schema.json"),
    externalHandoffReadiness = schema("packages/contracts/generated/evidence/release-final-evidence-handoff-readiness-v1.schema.json"),
    teardownTriggerInstallation = schema("packages/contracts/generated/evidence/release-teardown-trigger-installation-v1.schema.json"),
)

private enum class MissingActivationCondition {
    KEY_PROVIDER_LOCK,
    TRANSPORT_LOCK,
    BOOTSTRAP_MATERIAL,
    EXTERNAL_HANDOFF_STORE,
    DURABLE_SCHEDULER,
    EXTERNAL_KEYHOLDERS,
}

private class ListeningService : AutoCloseable {
    private val server = ServerSocket(0, 16, InetAddress.getLoopbackAddress())
    val endpoint: InetSocketAddress = InetSocketAddress(InetAddress.getLoopbackAddress(), server.localPort)
    private val acceptor = thread(isDaemon = true, name = "run-context-observed-service") {
        while (!server.isClosed) {
            try {
                server.accept().use { }
            } catch (_: Exception) {
                if (!server.isClosed) throw AssertionError("observed service stopped unexpectedly")
            }
        }
    }

    override fun close() {
        server.close()
        acceptor.join(1_000)
    }
}

private fun closedEndpoint(): InetSocketAddress = ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use {
    InetSocketAddress(InetAddress.getLoopbackAddress(), it.localPort)
}

private class ActivationFixture(
    private val material: ActivationMaterial,
    missing: MissingActivationCondition? = null,
) : AutoCloseable {
    private val directory = scratchDirectory("bgow-observed-activation-")
    private val repository = directory.resolve("repository")
    private val external = directory.resolve("external")
    val ownerRoot: Path = directory.resolve("owner")
    private val handoff = if (missing == MissingActivationCondition.EXTERNAL_HANDOFF_STORE) null else ListeningService()
    private val scheduler = if (missing == MissingActivationCondition.DURABLE_SCHEDULER) null else ListeningService()
    val environment: ActivationEnvironment

    init {
        fun stage(base: Path, relative: String, bytes: ByteArray) {
            val target = base.resolve(relative)
            Files.createDirectories(target.parent)
            Files.write(target, bytes)
        }

        stage(repository, "baseline/versions.lock", material.baselineVersionsLock)
        stage(
            repository,
            "integration/presentation/lifecycle/teardown-controller-closure-v1.jcs.json",
            material.teardownControllerClosure,
        )
        val closure = StrictJson.parse(material.teardownControllerClosure) as JsonObject
        val closureFiles = (closure.members.getValue("executable_files") as JsonArray).values.map { it as JsonObject }
        closureFiles.forEach { row ->
            val relative = (row.members.getValue("path") as JsonString).value
            stage(repository, relative, Files.readAllBytes(root.resolve(relative)))
        }
        if (missing != MissingActivationCondition.KEY_PROVIDER_LOCK) {
            stage(repository, "infra/key-management/locks/synthetic-key-provider-v1.lock.json", material.keyProviderLock)
        }
        if (missing != MissingActivationCondition.TRANSPORT_LOCK) {
            stage(repository, "infra/platform/local/locks/synthetic-run-transport-v1.lock.json", material.transportLock)
        }
        if (missing != MissingActivationCondition.BOOTSTRAP_MATERIAL) {
            stage(external, "bootstrap/trust-synthetic-run-bootstrap.compact.jws", material.bootstrapCompactJws)
        }
        stage(external, "bootstrap/bootstrap-signer.spki.der", material.bootstrapSignerSpkiDer)
        stage(external, "bootstrap/initial-trust-projection.compact.jws", material.initialTrustProjectionJws)
        stage(external, "bootstrap/transport-root.der", material.transportTlsRootDer)
        stage(
            external,
            "handoff/release-final-evidence-handoff-readiness-v1.jcs.json",
            material.externalHandoffReadiness,
        )
        stage(
            external,
            "scheduler/release-teardown-trigger-installation-v1.jcs.json",
            material.teardownTriggerInstallation,
        )
        stage(
            repository,
            "integration/release/run-context/final-reviewer-trust-set-v1.jcs.json",
            material.finalReviewerTrustSet,
        )
        material.transaction.proofs.zip(material.proofBytes).forEach { (proof, bytes) ->
            if (missing != MissingActivationCondition.EXTERNAL_KEYHOLDERS || proof.scope.name != "PRIVACY") {
                stage(external, "keyholders/${proof.scope.name.lowercase()}.proof.jcs.json", bytes)
            }
        }
        environment = ActivationEnvironment.observedForTest(
            repository,
            external,
            handoff?.endpoint ?: closedEndpoint(),
            scheduler?.endpoint ?: closedEndpoint(),
        )
    }

    fun inspect(): VerifiedActivationInputs =
        ActivationPreflight.inspect(environment, material.transaction, ownerSchemas())

    override fun close() {
        handoff?.close()
        scheduler?.close()
        directory.toFile().deleteRecursively()
    }
}

private fun testReservationAndHorizonBoundaries() {
    val service = ReservationService()
    val reservation = service.reserve(runStart, runStart.plusSeconds(86_401))
    checkThat(reservation.operations == listOf("RESERVE_RUN_ID_AND_HORIZON"), "reservation is the first and only operation")
    checkThat(reservation.horizon.runId.length == 22, "run_id is 22 chars")
    ReservedRunHorizon.of(RUN_ID, Rfc3339.format(runStart), Rfc3339.format(runStart.plus(Duration.ofDays(30))))
    expectFinalReviewHorizonRefusal(runStart.plus(Duration.ofHours(24)))
    expectFinalReviewHorizonRefusal(runStart.plus(Duration.ofDays(30)).plusSeconds(1))
}

private fun expectFinalReviewHorizonRefusal(end: Instant) {
    val rejected = try {
        ReservedRunHorizon.of(RUN_ID, Rfc3339.format(runStart), Rfc3339.format(end))
        false
    } catch (_: RuntimeException) {
        true
    }
    checkThat(rejected, "invalid reserved horizon rejects")
}

private fun testHorizonPlusOneSecondAccepted() {
    ReservedRunHorizon.of(RUN_ID, Rfc3339.format(runStart), Rfc3339.format(runStart.plusSeconds(86_401)))
}

private fun testHorizonExact24HoursRejected() = expectFinalReviewHorizonRefusal(runStart.plus(Duration.ofHours(24)))

private fun testHorizonExact30DaysAccepted() {
    ReservedRunHorizon.of(RUN_ID, Rfc3339.format(runStart), Rfc3339.format(runStart.plus(Duration.ofDays(30))))
}

private fun testHorizon30DaysPlusOneRejected() =
    expectFinalReviewHorizonRefusal(runStart.plus(Duration.ofDays(30)).plusSeconds(1))

private fun testAlternateHorizonRejected() {
    val guard = IsolatedRunGuard()
    val reserved = ReservedRunHorizon.of(RUN_ID, Rfc3339.format(runStart), Rfc3339.format(expiresAt))
    val alternate = ReservedRunHorizon.of(RUN_ID, Rfc3339.format(runStart), Rfc3339.format(expiresAt.plusSeconds(1)))
    expectReason(RunContextRejectionReason.HORIZON_EXTENSION) { guard.rejectExtension(reserved, alternate) }
}

private fun testBackdatingRejected() {
    val c = ceremony()
    expectReason(RunContextRejectionReason.BACKDATING) {
        IsolatedRunGuard().admit(IsolatedRunInput("onboarding-synthetic-v1", true, runStart.minusSeconds(1), c.horizon))
    }
}

private fun testTrustSetAndRealCeremony() {
    val c = ceremony()
    checkThat(c.holders.map { it.spki.size } == listOf(44, 44, 44), "three real RFC 8410 keys")
    checkThat(c.proofs.map { it.scope } == ReviewScope.entries, "three ordered real signatures verify")
    checkThat(c.proofBytes.all { it.isNotEmpty() }, "proof bytes produced")
}

private fun testDurableNonceRestartReplay() {
    val c = ceremony()
    val directory = scratchDirectory("bgow-nonce-")
    try {
        Files.write(directory.resolve("replay-trust-set.jcs.json"), c.trustBytes)
        c.proofs.zip(c.proofBytes).forEach { (proof, bytes) ->
            Files.write(directory.resolve("replay-${proof.scope.name.lowercase()}.proof.jcs.json"), bytes)
        }
        DurableNonceLedger(directory).consumeThen(c.transaction) { "activated" }
        val java = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val process = ProcessBuilder(
            java,
            "-Dbgow.run-context.repository-root=$root",
            "-Duser.home=${System.getProperty("user.home")}",
            "-cp",
            System.getProperty("java.class.path"),
            "bg.openwallet.integration.runcontext.RunContextTestKt",
            "--nonce-replay-child",
            directory.toString(),
        ).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().use { it.readText() }
        val exit = process.waitFor()
        checkThat(exit == 0, "separate JVM replay probe exited $exit: $output")
        val childPid = Regex("NONCE_REPLAYED pid=([0-9]+)").find(output)?.groupValues?.get(1)?.toLongOrNull()
        checkThat(childPid != null && childPid != ProcessHandle.current().pid(), "replay was declined by a distinct JVM: $output")
    } finally {
        directory.toFile().deleteRecursively()
    }
}

private fun runNonceReplayChild(directory: Path) {
    val horizon = ReservedRunHorizon.of(RUN_ID, Rfc3339.format(runStart), Rfc3339.format(expiresAt))
    val trustBytes = Files.readAllBytes(directory.resolve("replay-trust-set.jcs.json"))
    val trustSet = FinalReviewerTrustSet.accept(
        trustBytes,
        schema("packages/contracts/generated/evidence/final-reviewer-trust-set-v1.schema.json"),
        Digests.sha256(trustBytes),
        horizon,
        runKeyRegister(),
    )
    val proofSchema = schema("packages/contracts/generated/evidence/final-review-keyholder-challenge-proof-v1.schema.json")
    val proofs = ReviewScope.entries.map { scope ->
        val bytes = Files.readAllBytes(directory.resolve("replay-${scope.name.lowercase()}.proof.jcs.json"))
        KeyholderChallengeVerifier.verify(bytes, proofSchema, trustSet, horizon)
    }
    val transaction = PreactivationTransaction.of(trustSet, horizon, proofs)
    try {
        DurableNonceLedger(directory).consumeThen(transaction) { error("replayed nonce action ran") }
        error("separate JVM admitted a consumed nonce")
    } catch (failure: RunContextRejection) {
        check(failure.reason == RunContextRejectionReason.NONCE_REPLAYED) {
            "separate JVM declined at ${failure.reason}, not NONCE_REPLAYED"
        }
        println("NONCE_REPLAYED pid=${ProcessHandle.current().pid()}")
    }
}

private fun testSupersededProofRejected() {
    val c = ceremony()
    val directory = scratchDirectory("bgow-superseded-")
    try {
        DurableNonceLedger(directory).consumeThen(c.transaction) { Unit }
        expectReason(RunContextRejectionReason.SUPERSEDED_PROOF) {
            DurableNonceLedger(directory).consumeThen(transactionWithFreshNonces(c)) { Unit }
        }
    } finally {
        directory.toFile().deleteRecursively()
    }
}

private fun writeLedgerBinding(directory: Path, trustSet: String, horizon: String) {
    Files.createDirectories(directory)
    Files.write(
        directory.resolve("nonce-ledger-v1.jcs.json"),
        Jcs.bytes(
            objectOf(
                "nonces" to JsonArray(emptyList()),
                "runs" to JsonArray(
                    listOf(
                        objectOf(
                            "run_id" to JsonString(RUN_ID),
                            "trust_set_sha256" to JsonString(trustSet),
                            "horizon" to JsonString(horizon),
                        ),
                    ),
                ),
                "schema_version" to JsonInteger(1),
                "slots" to JsonArray(emptyList()),
            ),
        ),
    )
}

private fun testTrustSetChangeRejected() {
    val c = ceremony()
    val directory = scratchDirectory("bgow-trust-change-")
    try {
        writeLedgerBinding(directory, "0".repeat(64), "${c.horizon.runStart}|${c.horizon.expiresAt}")
        expectReason(RunContextRejectionReason.TRUST_SET_CHANGED) {
            DurableNonceLedger(directory).consumeThen(c.transaction) { Unit }
        }
    } finally {
        directory.toFile().deleteRecursively()
    }
}

private fun testHorizonChangeRejected() {
    val c = ceremony()
    val directory = scratchDirectory("bgow-horizon-change-")
    try {
        writeLedgerBinding(directory, c.trustSet.sha256, "${c.horizon.runStart}|${c.horizon.expiresAt.plusSeconds(1)}")
        expectReason(RunContextRejectionReason.HORIZON_CHANGED) {
            DurableNonceLedger(directory).consumeThen(c.transaction) { Unit }
        }
    } finally {
        directory.toFile().deleteRecursively()
    }
}

private fun testHandoffReadinessProduced() {
    val bytes = readiness()
    val parsed = StrictJson.parse(bytes) as JsonObject
    checkThat(parsed.members.size == 12, "readiness has exactly 12 members")
    checkThat((parsed.members["outcome"] as JsonString).value == "PASS", "readiness outcome")
}

private fun testHandoffUnreachableRejected() =
    expectReason(RunContextRejectionReason.UNREACHABLE) { readiness(validPolicy().copy(reachable = false)) }

private fun testHandoffMutableRejected() =
    expectReasonDetail(RunContextRejectionReason.MUTABLE, "a mutating storage operation is admitted") {
        readiness(validPolicy().copy(overwriteRejected = false))
    }

private fun testHandoffWrongRootRejected() =
    expectReason(RunContextRejectionReason.WRONG_ROOT) { readiness(validPolicy().copy(separateDnsAndTlsRoot = false)) }

private fun testHandoffWrongDigestRejected() =
    expectReasonDetail(RunContextRejectionReason.WRONG_DIGEST, "path/read-back digest differs before parse") {
        readiness(validPolicy().copy(digestPath = "/objects/sha256/${"0".repeat(64)}"))
    }

private fun testHandoffWrongRetentionRejected() =
    expectReason(RunContextRejectionReason.WRONG_RETENTION) { readiness(validPolicy().copy(immutableDays = 179)) }

private fun testHandoffOverbroadRejected() =
    expectReason(RunContextRejectionReason.OVERBROAD) { readiness(validPolicy().copy(controllerOperations = setOf("PURGE_INVENTORY", "LIST"))) }

private fun testHandoffMissingCapabilityRejected() =
    expectReason(RunContextRejectionReason.MISSING_CAPABILITY) { readiness(validPolicy().copy(controllerCapabilityPresent = false)) }

private fun testHandoffSecretPersistingRejected() =
    expectReason(RunContextRejectionReason.SECRET_PERSISTING_CAPABILITY) { readiness(validPolicy().copy(capabilitySecretPersisted = true)) }

private fun testActivationAbsentInputsNamed() {
    listOf(
        RunContextRejectionReason.KEY_PROVIDER_LOCK_MISSING,
        RunContextRejectionReason.TRANSPORT_LOCK_MISSING,
        RunContextRejectionReason.BOOTSTRAP_MATERIAL_MISSING,
        RunContextRejectionReason.EXTERNAL_HANDOFF_STORE_MISSING,
        RunContextRejectionReason.DURABLE_SCHEDULER_MISSING,
        RunContextRejectionReason.EXTERNAL_KEYHOLDERS_MISSING,
    ).forEach(::testOneMissingActivationInput)
}

private fun testOneMissingActivationInput(reason: RunContextRejectionReason) {
    val missing = when (reason) {
        RunContextRejectionReason.KEY_PROVIDER_LOCK_MISSING -> MissingActivationCondition.KEY_PROVIDER_LOCK
        RunContextRejectionReason.TRANSPORT_LOCK_MISSING -> MissingActivationCondition.TRANSPORT_LOCK
        RunContextRejectionReason.BOOTSTRAP_MATERIAL_MISSING -> MissingActivationCondition.BOOTSTRAP_MATERIAL
        RunContextRejectionReason.EXTERNAL_HANDOFF_STORE_MISSING -> MissingActivationCondition.EXTERNAL_HANDOFF_STORE
        RunContextRejectionReason.DURABLE_SCHEDULER_MISSING -> MissingActivationCondition.DURABLE_SCHEDULER
        RunContextRejectionReason.EXTERNAL_KEYHOLDERS_MISSING -> MissingActivationCondition.EXTERNAL_KEYHOLDERS
        else -> error("not an activation-availability reason: $reason")
    }
    val c = ceremony()
    val material = ownerMaterial(c, trigger(c.horizon).receipt).inputs
    ActivationFixture(material, missing).use { fixture ->
        val detail = when (reason) {
            RunContextRejectionReason.BOOTSTRAP_MATERIAL_MISSING -> "bootstrap compact JWS is absent"
            RunContextRejectionReason.EXTERNAL_HANDOFF_STORE_MISSING -> "external handoff authority is not reachable"
            RunContextRejectionReason.DURABLE_SCHEDULER_MISSING -> "external durable scheduler is not reachable"
            RunContextRejectionReason.EXTERNAL_KEYHOLDERS_MISSING -> "PRIVACY external keyholder proof is absent"
            RunContextRejectionReason.KEY_PROVIDER_LOCK_MISSING -> "accepted provider lock is absent"
            RunContextRejectionReason.TRANSPORT_LOCK_MISSING -> "accepted transport lock is absent"
        }
        expectReasonDetailContains(reason, detail) {
            ActivationCoordinator.activate(
                material.transaction,
                DurableNonceLedger(fixture.ownerRoot.resolve("ledger")),
                timeline(),
                fixture.environment,
                fixture.ownerRoot,
                ownerSchemas(),
            )
        }
    }
}

private fun testControlPlaneCompositionAndDockerRefusal() {
    val path = root.resolve("integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json")
    ControlPlaneComposition.load(path).verifyRepositoryBindings(root)
    val mutated = Files.readAllBytes(path).toString(Charsets.UTF_8)
        .replace("\"workload_docker_socket\":false", "\"workload_docker_socket\":true")
    checkThat(mutated.contains("\"workload_docker_socket\":true"), "mutation hit Docker socket member")
    val directory = scratchDirectory("bgow-composition-")
    try {
        val candidate = directory.resolve("composition.jcs.json")
        Files.writeString(candidate, mutated)
        expectComposition(CompositionRejectionReason.DOCKER_SOCKET_ADMITTED) { ControlPlaneComposition.load(candidate) }
    } finally {
        directory.toFile().deleteRecursively()
    }
}

private fun testIsolatedRunRejections() {
    val c = ceremony()
    val guard = IsolatedRunGuard()
    expectReason(RunContextRejectionReason.WRONG_PROFILE) {
        guard.admit(IsolatedRunInput("other", true, runStart, c.horizon))
    }
    expectReason(RunContextRejectionReason.WRONG_MATERIAL) {
        guard.admit(IsolatedRunInput("onboarding-synthetic-v1", false, runStart, c.horizon))
    }
    expectReasonDetail(RunContextRejectionReason.RUN_ID_REUSED, RUN_ID) {
        guard.admit(IsolatedRunInput("onboarding-synthetic-v1", true, runStart, c.horizon, setOf(RUN_ID)))
    }
    PreStartOperation.entries.forEach { operation ->
        expectReason(operation.reason) { guard.requireStarted(runStart.minusSeconds(1), c.horizon, operation) }
    }
}

private fun testClosureReverifiedAndTriggerProduced() {
    val c = ceremony()
    val installed = trigger(c.horizon)
    val parsed = StrictJson.parse(installed.receipt) as JsonObject
    checkThat(parsed.members.size == 12, "installation has 12 members")
    checkThat(Base64Url.decodeOrNull((parsed.members["trigger_id"] as JsonString).value)?.size == 32, "trigger id is 32 random octets")
}

private fun testClosureAcceptedDigestPinRefused() {
    val closure = StrictJson.parse(closureBytes()) as JsonObject
    val altered = Jcs.bytes(withMembers(closure, "controller_id" to JsonString("UNACCEPTED_CONTROLLER")))
    expectReasonDetail(
        RunContextRejectionReason.CONTROLLER_CLOSURE_MISMATCH,
        "accepted closure digest pin",
    ) {
        ControllerClosure.verify(root, altered)
    }
}

private fun testTriggerImmutable() {
    val installed = trigger(ceremony().horizon)
    listOf(
        "postpone" to installed::postpone,
        "backdate" to installed::backdate,
        "disable" to installed::disable,
        "replace" to installed::replace,
    ).forEach { (detail, operation) ->
        expectReasonDetail(RunContextRejectionReason.TRIGGER_IMMUTABLE, detail, operation)
    }
}

private fun testOneTriggerMutation(operation: String) {
    val installed = trigger(ceremony().horizon)
    expectReasonDetail(RunContextRejectionReason.TRIGGER_IMMUTABLE, operation) {
        when (operation) {
            "postpone" -> installed.postpone()
            "backdate" -> installed.backdate()
            "disable" -> installed.disable()
            "replace" -> installed.replace()
            else -> error(operation)
        }
    }
}

private fun testUnsealedFailsSafe() {
    val installed = trigger(ceremony().horizon)
    val result = installed.fire(expiresAt, inventorySealed = false)
    checkThat(result.teardownRan, "fail-safe teardown ran")
    checkThat(!result.acceptableFinalPurgeReceipt && !result.runAccepted, "unsealed run cannot produce acceptable purge evidence")
    checkThat(result.refusal == RunContextRejectionReason.INVENTORY_UNSEALED, "unsealed exact reason")
}

private fun testEveryLostInputStillTearsDown() {
    val installed = trigger(ceremony().horizon)
    LostActivationInput.entries.forEach { lost ->
        val result = installed.fire(expiresAt, lost, inventorySealed = true)
        checkThat(result.teardownRan, "$lost still tears down")
        checkThat(!result.runAccepted && !result.acceptableFinalPurgeReceipt, "$lost rejects acceptance")
        checkThat(result.refusal == lost.reason, "$lost exact reason")
    }
}

private fun testOneLostInputStillTearsDown(lost: LostActivationInput) {
    val result = trigger(ceremony().horizon).fire(expiresAt, lost, inventorySealed = true)
    checkThat(result.teardownRan, "$lost still tears down")
    checkThat(!result.runAccepted && !result.acceptableFinalPurgeReceipt, "$lost rejects acceptance")
    checkThat(result.refusal == lost.reason, "$lost exact reason")
}

private fun testOwnerLockWriterRealRoundTrip() {
    val c = ceremony()
    val installed = trigger(c.horizon)
    val material = ownerMaterial(c, installed.receipt).inputs
    ActivationFixture(material).use { fixture ->
        val result = ActivationCoordinator.activate(
            material.transaction,
            DurableNonceLedger(fixture.ownerRoot.resolve("ledger")),
            timeline(),
            fixture.environment,
            fixture.ownerRoot,
            ownerSchemas(),
        )
        val parsed = StrictJson.parse(result.ownerLock.bytes) as JsonObject
        checkThat(parsed.members.size == 19, "owner lock has exactly 19 members")
        checkThat(Jcs.bytes(parsed).contentEquals(result.ownerLock.bytes), "owner lock is exact JCS")
        checkThat(Digests.sha256(result.ownerLock.bytes) == result.ownerLock.sha256, "written-byte digest rechecks")
        checkThat((parsed.members["baseline_versions_lock_sha256"] as JsonString).value == trackedBaselineSha256(), "real baseline digest")
        checkThat((parsed.members["teardown_controller_artifact_sha256"] as JsonString).value == ControllerClosure.ACCEPTED_SHA256, "real closure digest")
    }
}

/**
 * The accepted baseline binding is a pin, not a derivation, so it has to fail
 * when the tracked canon file and that binding disagree. Staging a baseline the
 * activation actually reads is the only way to prove the pin is still load
 * bearing after it is re-derived.
 */
private fun testBaselineLockBindingMismatchRejected() {
    val c = ceremony()
    val material = ownerMaterial(c, trigger(c.horizon).receipt).inputs
    checkThat(
        Digests.sha256(material.baselineVersionsLock) == trackedBaselineSha256(),
        "control stages the tracked baseline bytes",
    )
    val drifted = material.baselineVersionsLock + "\n# unaccepted canon change\n".toByteArray()
    checkThat(Digests.sha256(drifted) != trackedBaselineSha256(), "drifted baseline has a different digest")
    ActivationFixture(material.copy(baselineVersionsLock = drifted)).use { fixture ->
        expectReasonDetail(
            RunContextRejectionReason.BASELINE_LOCK_BINDING_MISMATCH,
            "baseline versions lock digest",
        ) {
            ActivationCoordinator.activate(
                material.transaction,
                DurableNonceLedger(fixture.ownerRoot.resolve("ledger")),
                timeline(),
                fixture.environment,
                fixture.ownerRoot,
                ownerSchemas(),
            )
        }
    }
}

private fun testDirectWriterReverifiesHandAssembledInputs() {
    val c = ceremony()
    val material = ownerMaterial(c, trigger(c.horizon).receipt).inputs
    ActivationFixture(material).use { fixture ->
        val schemas = ownerSchemas()
        val observed = fixture.inspect()
        val valid = OwnerLockWriter.qualify(observed, schemas)
        val parsed = StrictJson.parse(valid.bytes) as JsonObject
        val zeroDigests = JsonObject(LinkedHashMap(parsed.members).also { members ->
            members.keys.filter { it.endsWith("_sha256") }.forEach { members[it] = JsonString("0".repeat(64)) }
        })
        val allZero = QualifiedOwnerLock(valid.horizon, Jcs.bytes(zeroDigests), schemas.ownerLock, observed, schemas)
        expectReasonDetail(
            RunContextRejectionReason.UNRESOLVED_DIGEST,
            "owner lock contains a zero or malformed digest",
        ) {
            OwnerLockWriter.write(fixture.ownerRoot, allZero)
        }

        val alteredRun = QualifiedOwnerLock(
            valid.horizon,
            Jcs.bytes(withMembers(parsed, "run_id" to JsonString("ByRmOleZZYqmYJ3fs9ES5w"))),
            schemas.ownerLock,
            observed,
            schemas,
        )
        expectReasonDetail(
            RunContextRejectionReason.OWNER_LOCK_BINDING_MISMATCH,
            "owner lock bytes differ from writer-side re-derivation",
        ) {
            OwnerLockWriter.write(fixture.ownerRoot, alteredRun)
        }

        val transport = StrictJson.parse(observed.transportLock) as JsonObject
        val alteredTransport = Jcs.bytes(withMembers(transport, "transport_root_der_sha256" to JsonString("2".repeat(64))))
        ActivationFixture(material.copy(transportLock = alteredTransport)).use { alteredFixture ->
            val handAssembled = VerifiedActivationInputs(
                observed.horizon,
                observed.baselineVersionsLock,
                observed.bootstrapCompactJws,
                observed.bootstrapSignerSpkiDer,
                observed.initialTrustProjectionJws,
                observed.transportTlsRootDer,
                observed.keyProviderLock,
                observed.transportLock,
                observed.finalReviewerTrustSet,
                observed.verifiedTrustSetSha256,
                observed.externalHandoffReadiness,
                observed.teardownControllerClosure,
                observed.teardownTriggerInstallation,
                alteredFixture.environment,
                material.transaction,
            )
            val forged = QualifiedOwnerLock(valid.horizon, valid.bytes, schemas.ownerLock, handAssembled, schemas)
            expectReasonDetail(
                RunContextRejectionReason.TRANSPORT_LOCK_BINDING_MISMATCH,
                "$EXACT_CONTEXT_RULE_FOR_TEST: transport lock does not bind verified baseline/root bytes",
            ) {
                OwnerLockWriter.write(alteredFixture.ownerRoot, forged)
            }
        }
        val directAvailabilityCases = listOf(
            Triple(MissingActivationCondition.KEY_PROVIDER_LOCK, RunContextRejectionReason.KEY_PROVIDER_LOCK_MISSING, "accepted provider lock is absent"),
            Triple(MissingActivationCondition.TRANSPORT_LOCK, RunContextRejectionReason.TRANSPORT_LOCK_MISSING, "accepted transport lock is absent"),
            Triple(MissingActivationCondition.BOOTSTRAP_MATERIAL, RunContextRejectionReason.BOOTSTRAP_MATERIAL_MISSING, "bootstrap compact JWS is absent"),
            Triple(MissingActivationCondition.EXTERNAL_HANDOFF_STORE, RunContextRejectionReason.EXTERNAL_HANDOFF_STORE_MISSING, "external handoff authority is not reachable"),
            Triple(MissingActivationCondition.DURABLE_SCHEDULER, RunContextRejectionReason.DURABLE_SCHEDULER_MISSING, "external durable scheduler is not reachable"),
            Triple(MissingActivationCondition.EXTERNAL_KEYHOLDERS, RunContextRejectionReason.EXTERNAL_KEYHOLDERS_MISSING, "PRIVACY external keyholder proof is absent"),
        )
        directAvailabilityCases.forEach { (missing, reason, detail) ->
            ActivationFixture(material, missing).use { missingFixture ->
                val handAssembled = VerifiedActivationInputs(
                    observed.horizon,
                    observed.baselineVersionsLock,
                    observed.bootstrapCompactJws,
                    observed.bootstrapSignerSpkiDer,
                    observed.initialTrustProjectionJws,
                    observed.transportTlsRootDer,
                    observed.keyProviderLock,
                    observed.transportLock,
                    observed.finalReviewerTrustSet,
                    observed.verifiedTrustSetSha256,
                    observed.externalHandoffReadiness,
                    observed.teardownControllerClosure,
                    observed.teardownTriggerInstallation,
                    missingFixture.environment,
                    material.transaction,
                )
                val forged = QualifiedOwnerLock(valid.horizon, valid.bytes, schemas.ownerLock, handAssembled, schemas)
                expectReasonDetailContains(reason, detail) {
                    OwnerLockWriter.write(missingFixture.ownerRoot, forged)
                }
            }
        }
        checkThat(!Files.exists(fixture.ownerRoot.resolve("infra/platform/local/locks/synthetic-release-run-context-v1.lock.json")), "direct refusals write no owner lock")
    }
}

private fun testOwnerWriterAbsentInputsNamed() {
    testActivationAbsentInputsNamed()
}

private fun expectOwnerRefusal(reason: RunContextRejectionReason, input: ActivationMaterial) {
    ActivationFixture(input).use { fixture ->
        expectReason(reason) {
            OwnerLockWriter.qualify(fixture.inspect(), ownerSchemas())
        }
    }
}

private fun expectOwnerRefusalDetail(reason: RunContextRejectionReason, detail: String, input: ActivationMaterial) {
    ActivationFixture(input).use { fixture ->
        expectReasonDetail(reason, detail) {
            OwnerLockWriter.qualify(fixture.inspect(), ownerSchemas())
        }
    }
}

private fun testOpaqueRandomBootstrapCompactJwsRefused() {
    val c = ceremony()
    val material = ownerMaterial(c, trigger(c.horizon).receipt)
    expectOwnerRefusalDetail(
        RunContextRejectionReason.BOOTSTRAP_SIGNATURE_INVALID,
        "compact JWS segment count",
        material.inputs.copy(bootstrapCompactJws = "opaque-random-bootstrap-bytes".toByteArray()),
    )
}

private fun testBootstrapWrongSignerSpkiRefused() {
    val c = ceremony()
    val material = ownerMaterial(c, trigger(c.horizon).receipt)
    expectOwnerRefusalDetail(
        RunContextRejectionReason.BOOTSTRAP_SIGNATURE_INVALID,
        "bootstrap compact JWS cryptographic verification",
        material.inputs.copy(bootstrapSignerSpkiDer = p256().public.encoded),
    )
}

private fun testCallerHorizonDifferentFromVerifiedBootstrapRefused() {
    val c = ceremony()
    val material = ownerMaterial(c, trigger(c.horizon).receipt)
    val segments = material.inputs.bootstrapCompactJws.toString(Charsets.US_ASCII).split('.')
    val header = StrictJson.parse(requireNotNull(Base64Url.decodeOrNull(segments[0]))) as JsonObject
    val payload = StrictJson.parse(requireNotNull(Base64Url.decodeOrNull(segments[1]))) as JsonObject
    val alternate = compactJws(
        material.bootstrapSigner,
        (header.members.getValue("kid") as JsonString).value,
        (header.members.getValue("typ") as JsonString).value,
        withMembers(payload, "run_id" to JsonString("ByRmOleZZYqmYJ3fs9ES5w")),
    )
    expectOwnerRefusal(
        RunContextRejectionReason.BOOTSTRAP_HORIZON_MISMATCH,
        material.inputs.copy(bootstrapCompactJws = alternate),
    )
}

private fun testTriggerReceiptDifferentRunIdRefused() {
    val c = ceremony()
    val material = ownerMaterial(c, trigger(c.horizon).receipt)
    val receipt = StrictJson.parse(material.inputs.teardownTriggerInstallation) as JsonObject
    val changed = Jcs.bytes(withMembers(receipt, "run_id" to JsonString("ByRmOleZZYqmYJ3fs9ES5w")))
    expectOwnerRefusal(
        RunContextRejectionReason.TRIGGER_RUN_HORIZON_MISMATCH,
        material.inputs.copy(teardownTriggerInstallation = changed),
    )
}

private fun testTriggerReceiptDifferentControllerDigestRefused() {
    val c = ceremony()
    val material = ownerMaterial(c, trigger(c.horizon).receipt)
    val receipt = StrictJson.parse(material.inputs.teardownTriggerInstallation) as JsonObject
    val changed = Jcs.bytes(withMembers(receipt, "teardown_controller_artifact_sha256" to JsonString("1".repeat(64))))
    expectOwnerRefusal(
        RunContextRejectionReason.TRIGGER_CONTROLLER_MISMATCH,
        material.inputs.copy(teardownTriggerInstallation = changed),
    )
}

private fun testInvalidSequenceZeroProjectionRefused() {
    val c = ceremony()
    val material = ownerMaterial(c, trigger(c.horizon).receipt)
    expectOwnerRefusalDetail(
        RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID,
        "compact JWS segment count",
        material.inputs.copy(initialTrustProjectionJws = "opaque-random-sequence-zero".toByteArray()),
    )
}

private fun testAlteredSequenceZeroSignatureRefused() {
    val c = ceremony()
    val material = ownerMaterial(c, trigger(c.horizon).receipt)
    val segments = material.inputs.initialTrustProjectionJws.toString(Charsets.US_ASCII).split('.').toMutableList()
    val signature = requireNotNull(Base64Url.decodeOrNull(segments[2]))
    signature[0] = (signature[0].toInt() xor 1).toByte()
    segments[2] = Base64Url.encode(signature)
    expectOwnerRefusalDetail(
        RunContextRejectionReason.INITIAL_TRUST_PROJECTION_INVALID,
        "ES256 signature mismatch",
        material.inputs.copy(initialTrustProjectionJws = segments.joinToString(".").toByteArray(Charsets.US_ASCII)),
    )
}

private fun testUnverifiedTransportRootRefused() {
    val c = ceremony()
    val material = ownerMaterial(c, trigger(c.horizon).receipt)
    val alteredCertificate = material.inputs.transportTlsRootDer.copyOf().also { bytes ->
        bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte()
    }
    ActivationFixture(material.inputs.copy(transportTlsRootDer = alteredCertificate)).use { fixture ->
        expectReasonDetail(
        RunContextRejectionReason.TRANSPORT_ROOT_INVALID,
            "transport root self-signature does not verify",
        ) {
            OwnerLockWriter.qualify(fixture.inspect(), ownerSchemas())
        }
    }
}

private fun testTransportLockDifferentRootRefused() {
    val c = ceremony()
    val material = ownerMaterial(c, trigger(c.horizon).receipt)
    val lock = StrictJson.parse(material.inputs.transportLock) as JsonObject
    val changed = Jcs.bytes(withMembers(lock, "transport_root_der_sha256" to JsonString("2".repeat(64))))
    expectOwnerRefusal(
        RunContextRejectionReason.TRANSPORT_LOCK_BINDING_MISMATCH,
        material.inputs.copy(transportLock = changed),
    )
}

private fun testKeyProviderLockDifferentTransportRefused() {
    val c = ceremony()
    val material = ownerMaterial(c, trigger(c.horizon).receipt)
    val lock = StrictJson.parse(material.inputs.keyProviderLock) as JsonObject
    val changed = Jcs.bytes(withMembers(lock, "transport_lock_sha256" to JsonString("3".repeat(64))))
    expectOwnerRefusal(
        RunContextRejectionReason.KEY_PROVIDER_LOCK_BINDING_MISMATCH,
        material.inputs.copy(keyProviderLock = changed),
    )
}

private fun testReviewerTrustSetDifferentRunRefused() {
    val c = ceremony()
    val material = ownerMaterial(c, trigger(c.horizon).receipt)
    val trust = StrictJson.parse(material.inputs.finalReviewerTrustSet) as JsonObject
    val changed = Jcs.bytes(withMembers(trust, "run_id" to JsonString("ByRmOleZZYqmYJ3fs9ES5w")))
    expectOwnerRefusal(
        RunContextRejectionReason.REVIEWER_TRUST_SET_BINDING_MISMATCH,
        material.inputs.copy(finalReviewerTrustSet = changed),
    )
}

private fun testHandoffReadinessDifferentRunRefused() {
    val c = ceremony()
    val material = ownerMaterial(c, trigger(c.horizon).receipt)
    val handoff = StrictJson.parse(material.inputs.externalHandoffReadiness) as JsonObject
    val changed = Jcs.bytes(withMembers(handoff, "run_id" to JsonString("ByRmOleZZYqmYJ3fs9ES5w")))
    expectOwnerRefusal(
        RunContextRejectionReason.HANDOFF_READINESS_BINDING_MISMATCH,
        material.inputs.copy(externalHandoffReadiness = changed),
    )
}

private fun testAtomicActivationWritesContext() {
    val c = ceremony()
    val installed = trigger(c.horizon)
    val directory = scratchDirectory("bgow-activation-")
    try {
        val material = ownerMaterial(c, installed.receipt).inputs
        ActivationFixture(material).use { fixture ->
            val result = ActivationCoordinator.activate(
                material.transaction,
                DurableNonceLedger(directory.resolve("ledger")),
                timeline(),
                fixture.environment,
                directory.resolve("owner"),
                ownerSchemas(),
            )
            checkThat(result.context.runId == RUN_ID, "activated exact reserved run")
            checkThat(Files.isRegularFile(result.ownerLock.path), "context lock written")
        }
    } finally {
        directory.toFile().deleteRecursively()
    }
}

private fun testOracleReadsCanonAndObligations() {
    checkThat(Digests.sha256(Files.readAllBytes(root.resolve("baseline/versions.lock"))) == "bed14270f5423c62769d8dcb5d3e3bec210c4f6a45573a99dd4a594d74d88e2b", "baseline oracle")
    val canonClosureDigest = MessageDigest.getInstance("SHA-256").digest(closureBytes()).joinToString("") { "%02x".format(it) }
    checkThat(ControllerClosure.ACCEPTED_SHA256 == canonClosureDigest, "implementation closure pin equals independently recomputed canon digest")
    val obligationPath = root.resolve("integration/release/run-context/release-run-context-obligations.tsv")
    val lines = Files.readAllLines(obligationPath).drop(1).filter(String::isNotBlank)
    val names = tests.keys
    lines.forEach { line ->
        val columns = line.split('\t')
        checkThat(columns.size == 3, "obligation row has three columns")
        checkThat(columns[1] in names, "obligation names an executable test: ${columns[1]}")
        checkThat(columns[2].isNotBlank(), "obligation pins expected reason")
    }
}

private val tests: LinkedHashMap<String, () -> Unit> = linkedMapOf(
    "reservation-and-horizon-boundaries" to ::testReservationAndHorizonBoundaries,
    "horizon-exact-24h-rejected" to ::testHorizonExact24HoursRejected,
    "horizon-plus-one-second-accepted" to ::testHorizonPlusOneSecondAccepted,
    "horizon-exact-30d-accepted" to ::testHorizonExact30DaysAccepted,
    "horizon-30d-plus-one-rejected" to ::testHorizon30DaysPlusOneRejected,
    "alternate-horizon-rejected" to ::testAlternateHorizonRejected,
    "backdating-rejected" to ::testBackdatingRejected,
    "trust-set-and-real-ceremony" to ::testTrustSetAndRealCeremony,
    "durable-nonce-restart-replay" to ::testDurableNonceRestartReplay,
    "superseded-proof-rejected" to ::testSupersededProofRejected,
    "trust-set-change-rejected" to ::testTrustSetChangeRejected,
    "horizon-change-rejected" to ::testHorizonChangeRejected,
    "handoff-readiness-produced" to ::testHandoffReadinessProduced,
    "handoff-unreachable-rejected" to ::testHandoffUnreachableRejected,
    "handoff-mutable-rejected" to ::testHandoffMutableRejected,
    "handoff-wrong-root-rejected" to ::testHandoffWrongRootRejected,
    "handoff-wrong-digest-rejected" to ::testHandoffWrongDigestRejected,
    "handoff-wrong-retention-rejected" to ::testHandoffWrongRetentionRejected,
    "handoff-overbroad-rejected" to ::testHandoffOverbroadRejected,
    "handoff-missing-capability-rejected" to ::testHandoffMissingCapabilityRejected,
    "handoff-secret-persisting-rejected" to ::testHandoffSecretPersistingRejected,
    "activation-absent-inputs-named" to ::testActivationAbsentInputsNamed,
    "missing-key-provider-lock-rejected" to { testOneMissingActivationInput(RunContextRejectionReason.KEY_PROVIDER_LOCK_MISSING) },
    "missing-transport-lock-rejected" to { testOneMissingActivationInput(RunContextRejectionReason.TRANSPORT_LOCK_MISSING) },
    "missing-bootstrap-material-rejected" to { testOneMissingActivationInput(RunContextRejectionReason.BOOTSTRAP_MATERIAL_MISSING) },
    "missing-external-handoff-store-rejected" to { testOneMissingActivationInput(RunContextRejectionReason.EXTERNAL_HANDOFF_STORE_MISSING) },
    "missing-durable-scheduler-rejected" to { testOneMissingActivationInput(RunContextRejectionReason.DURABLE_SCHEDULER_MISSING) },
    "missing-external-keyholders-rejected" to { testOneMissingActivationInput(RunContextRejectionReason.EXTERNAL_KEYHOLDERS_MISSING) },
    "control-plane-composition-and-docker-refusal" to ::testControlPlaneCompositionAndDockerRefusal,
    "isolated-run-rejections" to ::testIsolatedRunRejections,
    "closure-reverified-and-trigger-produced" to ::testClosureReverifiedAndTriggerProduced,
    "closure-accepted-digest-pin-refused" to ::testClosureAcceptedDigestPinRefused,
    "trigger-immutable" to ::testTriggerImmutable,
    "trigger-postpone-rejected" to { testOneTriggerMutation("postpone") },
    "trigger-backdate-rejected" to { testOneTriggerMutation("backdate") },
    "trigger-disable-rejected" to { testOneTriggerMutation("disable") },
    "trigger-replace-rejected" to { testOneTriggerMutation("replace") },
    "unsealed-fails-safe" to ::testUnsealedFailsSafe,
    "every-lost-input-still-tears-down" to ::testEveryLostInputStillTearsDown,
    "lost-horizon-still-tears-down" to { testOneLostInputStillTearsDown(LostActivationInput.HORIZON) },
    "lost-signer-still-tears-down" to { testOneLostInputStillTearsDown(LostActivationInput.SIGNER) },
    "lost-transport-still-tears-down" to { testOneLostInputStillTearsDown(LostActivationInput.TRANSPORT) },
    "lost-bootstrap-still-tears-down" to { testOneLostInputStillTearsDown(LostActivationInput.BOOTSTRAP) },
    "lost-trust-set-still-tears-down" to { testOneLostInputStillTearsDown(LostActivationInput.TRUST_SET) },
    "lost-readiness-still-tears-down" to { testOneLostInputStillTearsDown(LostActivationInput.READINESS) },
    "lost-capability-still-tears-down" to { testOneLostInputStillTearsDown(LostActivationInput.CAPABILITY) },
    "lost-closure-still-tears-down" to { testOneLostInputStillTearsDown(LostActivationInput.CLOSURE) },
    "lost-installation-still-tears-down" to { testOneLostInputStillTearsDown(LostActivationInput.INSTALLATION) },
    "lost-seal-or-export-still-tears-down" to { testOneLostInputStillTearsDown(LostActivationInput.SEAL_OR_EXPORT) },
    "lost-context-still-tears-down" to { testOneLostInputStillTearsDown(LostActivationInput.CONTEXT) },
    "owner-lock-writer-real-round-trip" to ::testOwnerLockWriterRealRoundTrip,
    "baseline-lock-binding-mismatch-rejected" to ::testBaselineLockBindingMismatchRejected,
    "direct-writer-reverifies-hand-assembled-inputs" to ::testDirectWriterReverifiesHandAssembledInputs,
    "owner-writer-absent-inputs-named" to ::testOwnerWriterAbsentInputsNamed,
    "opaque-random-bootstrap-compact-jws-refused" to ::testOpaqueRandomBootstrapCompactJwsRefused,
    "bootstrap-wrong-signer-spki-refused" to ::testBootstrapWrongSignerSpkiRefused,
    "caller-horizon-different-from-verified-bootstrap-refused" to ::testCallerHorizonDifferentFromVerifiedBootstrapRefused,
    "trigger-receipt-different-run-id-refused" to ::testTriggerReceiptDifferentRunIdRefused,
    "trigger-receipt-different-controller-digest-refused" to ::testTriggerReceiptDifferentControllerDigestRefused,
    "invalid-sequence-zero-projection-refused" to ::testInvalidSequenceZeroProjectionRefused,
    "altered-sequence-zero-signature-refused" to ::testAlteredSequenceZeroSignatureRefused,
    "unverified-transport-root-refused" to ::testUnverifiedTransportRootRefused,
    "transport-lock-different-root-refused" to ::testTransportLockDifferentRootRefused,
    "key-provider-lock-different-transport-refused" to ::testKeyProviderLockDifferentTransportRefused,
    "reviewer-trust-set-different-run-refused" to ::testReviewerTrustSetDifferentRunRefused,
    "handoff-readiness-different-run-refused" to ::testHandoffReadinessDifferentRunRefused,
    "atomic-activation-writes-context" to ::testAtomicActivationWritesContext,
    "oracle-reads-canon-and-obligations" to ::testOracleReadsCanonAndObligations,
)

fun main(args: Array<String>) {
    if (args.firstOrNull() == "--nonce-replay-child") {
        check(args.size == 2) { "nonce replay child expects a directory" }
        runNonceReplayChild(Path.of(args[1]))
        return
    }
    val filter = System.getenv("BGOW_RUN_CONTEXT_TEST_FILTER").orEmpty()
    val selected = tests.filterKeys { filter.isEmpty() || it.contains(filter) }
    check(selected.isNotEmpty()) { "no run-context tests match '$filter'" }
    selected.forEach { (name, test) ->
        currentTest = name
        test()
        println("PASS $name")
    }
    println("PASS release-run-context tests=${selected.size} assertions=$assertions")
}
