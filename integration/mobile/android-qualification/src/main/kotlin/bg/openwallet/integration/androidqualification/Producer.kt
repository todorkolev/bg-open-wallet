package bg.openwallet.integration.androidqualification

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

internal enum class ProducerStage {
    ASSESSMENT_REQUEST,
    RAW_APKSIGNER_REPORT,
    NORMALIZED_MOBSF_RESULT_AND_REDACTION,
    ANDROID_DSSE_QUALIFICATION_RESULT,
    NATIVE_EVIDENCE,
}

internal data class ArtifactFixture(
    val artifactId: String,
    val bytes: ByteArray,
    val filename: String = "$artifactId.apk",
) {
    val digest: String = sha256(bytes)
}

internal class FixtureProducerAdversary(
    val request: (Map<String, Any?>) -> Map<String, Any?> = { it },
    val normalizedResult: (Map<String, Any?>) -> Map<String, Any?> = { it },
    val qualificationPayload: (Map<String, Any?>) -> Map<String, Any?> = { it },
    val dsseEnvelope: (Map<String, Any?>) -> Map<String, Any?> = { it },
    val nativeEvidence: (Map<String, Any?>) -> Map<String, Any?> = { it },
)

internal data class FixtureContext(
    val runId: String,
    val assessedAt: String,
    val qualificationInputBytes: ByteArray,
    val toolchainsBytes: ByteArray,
    val trustedTimeProofBytes: ByteArray,
    val qualificationStaticToolBytes: ByteArray,
    val toolchainsStaticToolBytes: ByteArray,
    val qualificationResultSchemaBytes: ByteArray,
    val sourceCommit: String,
    val fixtureScope: String = "NONDEPLOYABLE_G1_SEMANTIC_SELF_TEST_ONLY",
)

internal data class ArtifactChain(
    val request: Map<String, Any?>,
    val apksignerReport: Map<String, Any?>,
    val normalizedResult: Map<String, Any?>,
    val redactionEvidence: Map<String, Any?>,
)

internal data class FixtureProducerOutput(
    val artifacts: List<ArtifactChain>,
    val qualificationPayload: Map<String, Any?>,
    val qualificationDsse: Map<String, Any?>,
    val nativeEvidence: Map<String, Any?>,
)

internal object FixtureProducer {
    private val artifactIds = listOf("android-verifier-apk", "android-wallet-apk")
    private val timestamp = Regex(
        "^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$",
    )

    fun produce(
        context: FixtureContext,
        artifacts: List<ArtifactFixture>,
        rawDirectory: Path,
        normalizedOutcome: String = "PASS",
        normalizedStaticToolBytes: ByteArray = context.toolchainsStaticToolBytes,
        trace: MutableList<ProducerStage> = mutableListOf(),
        adversary: FixtureProducerAdversary = FixtureProducerAdversary(),
    ): FixtureProducerOutput {
        require(context.fixtureScope == "NONDEPLOYABLE_G1_SEMANTIC_SELF_TEST_ONLY") { "PRODUCER_FIXTURE_SCOPE_REQUIRED" }
        require(Regex("^[A-Za-z0-9_-]{22}$").matches(context.runId)) { "PRODUCER_RUN_ID_INVALID" }
        require(timestamp.matches(context.assessedAt)) { "PRODUCER_ASSESSED_AT_INVALID" }
        require(artifacts.map { it.artifactId } == artifactIds) { "PRODUCER_ARTIFACT_ORDER_OR_SET" }
        require(artifacts.map { it.filename } == artifactIds.map { "$it.apk" }) { "PRODUCER_ARTIFACT_FILENAME" }
        Files.createDirectories(rawDirectory)
        val chains = artifacts.map { artifact ->
            produceArtifact(
                context, artifact, rawDirectory, normalizedOutcome, normalizedStaticToolBytes, trace, adversary,
            )
        }
        trace += ProducerStage.ANDROID_DSSE_QUALIFICATION_RESULT
        val qualificationPayload = adversary.qualificationPayload(qualificationPayload(context, artifacts, chains))
        val payloadBytes = StrictJson.canonicalBytes(qualificationPayload)
        AndroidQualificationResultSchema.validate(payloadBytes, context.qualificationResultSchemaBytes)
        val qualificationDsse = FixtureDsse.create(
            "application/vnd.bg-open-wallet.android-qualification-result.v1+jcs",
            payloadBytes,
            adversary.dsseEnvelope,
        )
        trace += ProducerStage.NATIVE_EVIDENCE
        val nativeEvidence = adversary.nativeEvidence(
            mapOf(
                "qualification_result_dsse_sha256" to sha256(StrictJson.canonicalBytes(qualificationDsse)),
                "scope" to context.fixtureScope,
            ),
        )
        validateNativeEvidence(nativeEvidence, qualificationDsse, context.fixtureScope)
        return FixtureProducerOutput(chains, qualificationPayload, qualificationDsse, nativeEvidence)
    }

    private fun validateNativeEvidence(
        nativeEvidence: Map<String, Any?>,
        qualificationDsse: Map<String, Any?>,
        fixtureScope: String,
    ) {
        require(nativeEvidence.keys == setOf("qualification_result_dsse_sha256", "scope")) {
            "NATIVE_EVIDENCE_HAS_NONRESULT_BINDING"
        }
        require(
            nativeEvidence["qualification_result_dsse_sha256"] == sha256(StrictJson.canonicalBytes(qualificationDsse)),
        ) { "NATIVE_EVIDENCE_RESULT_BINDING" }
        require(nativeEvidence["scope"] == fixtureScope) { "NATIVE_EVIDENCE_SCOPE_BINDING" }
    }

    private fun qualificationPayload(
        context: FixtureContext,
        artifacts: List<ArtifactFixture>,
        chains: List<ArtifactChain>,
    ): Map<String, Any?> {
        val owner = StrictJson.parseObject(context.qualificationInputBytes)
        val signer = objectValue(owner["signer"], "QUALIFICATION_RESULT_SIGNER_INPUT")
        val resultRows = artifacts.zip(chains).map { (artifact, chain) ->
            val appSuffix = if (artifact.artifactId == "android-verifier-apk") "verifier" else "wallet"
            mapOf(
                "apksigner_report_sha256" to sha256(StrictJson.canonicalBytes(chain.apksignerReport)),
                "application_id" to "bg.openwallet.synthetic.fixture.$appSuffix",
                "artifact_id" to artifact.artifactId,
                "artifact_sha256" to artifact.digest,
                "artifact_size" to artifact.bytes.size.toLong(),
                "hardware_boundary_evidence_sha256" to fixtureEvidenceDigest(artifact, "hardware-boundary"),
                "install_evidence_sha256" to fixtureEvidenceDigest(artifact, "install"),
                "journey_evidence_sha256" to fixtureEvidenceDigest(artifact, "journey"),
                "mobsf_result_sha256" to sha256(StrictJson.canonicalBytes(chain.normalizedResult)),
                "signer_certificate_der_sha256" to signer.getValue("certificate_der_sha256"),
                "signer_key_version_id" to signer.getValue("key_version_id"),
                "unsigned_artifact_sha256" to fixtureEvidenceDigest(artifact, "unsigned-apk"),
                "version_code" to 1L,
                "version_name" to "0.0.0-nondeployable-fixture",
            )
        }
        return mapOf(
            "artifacts" to resultRows,
            "device_evidence_sha256" to fixtureDigest("managed-device-evidence"),
            "execution_overlay" to "SYNTHETIC_E2E_V1",
            "outcome" to "PASS",
            "profile_id" to "onboarding-synthetic-v1",
            "qualification_lock_sha256" to sha256(context.qualificationInputBytes),
            "qualified_at" to context.assessedAt,
            "release_run_context_lock_sha256" to owner.getValue("release_run_context_lock_sha256"),
            "run_id" to context.runId,
            "runner_evidence_sha256" to fixtureDigest("qualified-runner-evidence"),
            "schema_version" to 1L,
            "source_commit" to context.sourceCommit,
            "teardown_evidence_sha256" to fixtureDigest("teardown-evidence"),
            "trusted_time_proof_jws_sha256" to sha256(context.trustedTimeProofBytes),
        )
    }

    private fun fixtureEvidenceDigest(artifact: ArtifactFixture, kind: String): String =
        fixtureDigest("${artifact.artifactId}:$kind")

    private fun fixtureDigest(kind: String): String =
        sha256("NONDEPLOYABLE_G1_SEMANTIC_SELF_TEST_ONLY:$kind".encodeToByteArray())

    private fun produceArtifact(
        context: FixtureContext,
        artifact: ArtifactFixture,
        rawDirectory: Path,
        normalizedOutcome: String,
        normalizedStaticToolBytes: ByteArray,
        trace: MutableList<ProducerStage>,
        adversary: FixtureProducerAdversary,
    ): ArtifactChain {
        trace += ProducerStage.ASSESSMENT_REQUEST
        val request = adversary.request(mapOf(
            "artifact_filename" to artifact.filename,
            "artifact_id" to artifact.artifactId,
            "artifact_sha256" to artifact.digest,
            "assessed_at" to context.assessedAt,
            "execution_overlay" to "SYNTHETIC_E2E_V1",
            "platform" to "ANDROID",
            "profile_id" to "onboarding-synthetic-v1",
            "qualification_lock_sha256" to sha256(context.qualificationInputBytes),
            "run_id" to context.runId,
            "schema_version" to 1,
            "toolchains_lock_sha256" to sha256(context.toolchainsBytes),
            "trusted_time_proof_jws_sha256" to sha256(context.trustedTimeProofBytes),
        ))
        validateRequest(request, artifact, context)
        val requestDigest = sha256(StrictJson.canonicalBytes(request))

        trace += ProducerStage.RAW_APKSIGNER_REPORT
        val rawReport = mapOf(
            "artifact_id" to artifact.artifactId,
            "artifact_sha256" to artifact.digest,
            "outcome" to "PASS",
            "profile_id" to "onboarding-synthetic-v1",
            "run_id" to context.runId,
            "schema_version" to 1,
            "signer_certificate_der_sha256" to sha256("fixture-certificate".encodeToByteArray()),
            "signer_key_version_id" to "NONDEPLOYABLE-FIXTURE",
            "signer_spki_sha256" to sha256("fixture-spki".encodeToByteArray()),
            "verified_at" to context.assessedAt,
            "verified_checks" to listOf(
                "APK_V2_OR_V3_SIGNATURE_VALID",
                "EXACT_APPLICATION_ID_VERSION_CODE_AND_VERSION_NAME",
                "EXACT_SIGNER_CERTIFICATE_DER_SHA256",
            ),
            "verifier_tool_id" to "APKSIGNER",
            "verifier_tool_sha256" to sha256("fixture-apksigner".encodeToByteArray()),
        )
        val rawPath = rawDirectory.resolve("${artifact.artifactId}.raw-apksigner.json")
        Files.write(rawPath, StrictJson.canonicalBytes(rawReport))
        val rawDigest = sha256(Files.readAllBytes(rawPath))
        try {
            trace += ProducerStage.NORMALIZED_MOBSF_RESULT_AND_REDACTION
            require(context.qualificationStaticToolBytes.contentEquals(context.toolchainsStaticToolBytes)) {
                "STATIC_ASSESSMENT_TOOL_QUALIFICATION_TOOLCHAINS_MISMATCH"
            }
            require(normalizedStaticToolBytes.contentEquals(context.toolchainsStaticToolBytes)) {
                "STATIC_ASSESSMENT_TOOL_RESULT_BYTES_MISMATCH"
            }
            require(normalizedOutcome == "PASS") { "STATIC_ASSESSMENT_OUTCOME_NOT_PASS" }
            val staticTool = StrictJson.parseObject(normalizedStaticToolBytes)
            val redaction = mapOf(
                "applied_rule_ids" to emptyList<String>(),
                "artifact_sha256" to artifact.digest,
                "outcome" to "PASS",
                "policy_sha256" to stringValue(staticTool["policy_sha256"], "PRODUCER_POLICY_DIGEST_MISSING"),
                "profile_id" to "onboarding-synthetic-v1",
                "raw_report_sha256" to rawDigest,
                "removed_value_sha256" to emptyList<String>(),
                "run_id" to context.runId,
                "schema_version" to 1,
            )
            val result = adversary.normalizedResult(mapOf(
                "allowlist_matches" to emptyList<String>(),
                "artifact_id" to artifact.artifactId,
                "artifact_sha256" to artifact.digest,
                "assessed_at" to context.assessedAt,
                "assessment_request_sha256" to requestDigest,
                "counts" to mapOf(
                    "ALLOWLISTED" to 0, "CRITICAL" to 0, "HIGH" to 0, "INFO" to 0,
                    "LOW" to 0, "MEDIUM" to 0, "UNKNOWN" to 0,
                ),
                "execution_overlay" to "SYNTHETIC_E2E_V1",
                "findings" to emptyList<Map<String, Any?>>(),
                "outcome" to normalizedOutcome,
                "platform" to "ANDROID",
                "profile_id" to "onboarding-synthetic-v1",
                "qualification_lock_sha256" to sha256(context.qualificationInputBytes),
                "redaction_evidence_sha256" to sha256(StrictJson.canonicalBytes(redaction)),
                "run_id" to context.runId,
                "schema_version" to 1,
                "static_assessment_tool" to staticTool,
                "toolchains_lock_sha256" to sha256(context.toolchainsBytes),
                "trusted_time_proof_jws_sha256" to sha256(context.trustedTimeProofBytes),
            ))
            validateResult(request, result, artifact, context)
            return ArtifactChain(request, rawReport, result, redaction)
        } finally {
            Files.deleteIfExists(rawPath)
        }
    }

    private fun validateRequest(request: Map<String, Any?>, artifact: ArtifactFixture, context: FixtureContext) {
        require(request.keys == REQUEST_FIELDS) { "ASSESSMENT_REQUEST_FIELDS" }
        require(request["artifact_filename"] == artifact.filename) { "ASSESSMENT_REQUEST_FILENAME_BINDING" }
        require(request["artifact_sha256"] == sha256(artifact.bytes)) { "ASSESSMENT_REQUEST_ARTIFACT_DIGEST_BINDING" }
        require(request["qualification_lock_sha256"] == sha256(context.qualificationInputBytes)) {
            "ASSESSMENT_REQUEST_QUALIFICATION_DIGEST_BINDING"
        }
        require(request["toolchains_lock_sha256"] == sha256(context.toolchainsBytes)) {
            "ASSESSMENT_REQUEST_TOOLCHAINS_DIGEST_BINDING"
        }
        require(request["trusted_time_proof_jws_sha256"] == sha256(context.trustedTimeProofBytes)) {
            "ASSESSMENT_REQUEST_TIME_PROOF_BINDING"
        }
    }

    private fun validateResult(
        request: Map<String, Any?>,
        result: Map<String, Any?>,
        artifact: ArtifactFixture,
        context: FixtureContext,
    ) {
        require(result.keys == RESULT_FIELDS) { "NORMALIZED_RESULT_FIELDS" }
        listOf(
            "run_id", "platform", "artifact_id", "artifact_sha256", "qualification_lock_sha256",
            "toolchains_lock_sha256", "assessed_at", "trusted_time_proof_jws_sha256",
        ).forEach { field -> require(result[field] == request[field]) { "REQUEST_RESULT_DUPLICATED_FIELD:$field" } }
        require(result["assessment_request_sha256"] == sha256(StrictJson.canonicalBytes(request))) {
            "REQUEST_RESULT_DIGEST_BINDING"
        }
        require(result["artifact_sha256"] == artifact.digest) { "RESULT_ARTIFACT_BYTES_BINDING" }
        require(result["qualification_lock_sha256"] == sha256(context.qualificationInputBytes)) {
            "RESULT_QUALIFICATION_INPUT_BINDING"
        }
        val counts = objectValue(result["counts"], "RESULT_COUNTS_TYPE")
        require(listOf("CRITICAL", "HIGH", "MEDIUM", "UNKNOWN").all { counts[it] == 0 }) {
            "RESULT_FAIL_THRESHOLD_NONZERO"
        }
        require(counts["ALLOWLISTED"] == 0 && result["allowlist_matches"] == emptyList<String>()) {
            "RESULT_ALLOWLIST_NOT_EMPTY"
        }
    }
}

internal object AndroidQualificationResultSchema {
    fun validate(payloadBytes: ByteArray, schemaBytes: ByteArray): Map<String, Any?> {
        val schema = StrictJson.parseObject(schemaBytes)
        val maximumBytes = longValue(schema["x-bgow-maximum-bytes"], "QUALIFICATION_RESULT_SCHEMA_MAXIMUM")
        require(payloadBytes.isNotEmpty() && payloadBytes.size.toLong() <= maximumBytes) {
            "QUALIFICATION_RESULT_SCHEMA_MAXIMUM"
        }
        val payload = StrictJson.parseObject(payloadBytes)
        require(payloadBytes.contentEquals(StrictJson.canonicalBytes(payload))) {
            "QUALIFICATION_RESULT_NOT_RFC8785_JCS"
        }
        validateValue(payload, schema, "${'$'}")
        return payload
    }

    private fun validateValue(value: Any?, untypedSchema: Any?, location: String) {
        val schema = objectValue(untypedSchema, "QUALIFICATION_RESULT_SCHEMA_NODE:$location")
        when (schema["type"]) {
            "object" -> require(value is Map<*, *>) { "QUALIFICATION_RESULT_SCHEMA_TYPE:$location:object" }
            "array" -> require(value is List<*>) { "QUALIFICATION_RESULT_SCHEMA_TYPE:$location:array" }
            "string" -> require(value is String) { "QUALIFICATION_RESULT_SCHEMA_TYPE:$location:string" }
            "integer" -> require(value is Long) { "QUALIFICATION_RESULT_SCHEMA_TYPE:$location:integer" }
        }
        if ("const" in schema) require(value == schema["const"]) { "QUALIFICATION_RESULT_SCHEMA_CONST:$location" }
        if ("enum" in schema) {
            require(value in arrayValue(schema["enum"], "QUALIFICATION_RESULT_SCHEMA_ENUM:$location")) {
                "QUALIFICATION_RESULT_SCHEMA_ENUM:$location"
            }
        }
        when (value) {
            is String -> {
                schema["pattern"]?.let { pattern ->
                    require(Regex(stringValue(pattern, "QUALIFICATION_RESULT_SCHEMA_PATTERN:$location")).matches(value)) {
                        "QUALIFICATION_RESULT_SCHEMA_PATTERN:$location"
                    }
                }
                schema["maxLength"]?.let { maximum ->
                    require(value.length.toLong() <= longValue(maximum, "QUALIFICATION_RESULT_SCHEMA_MAX_LENGTH:$location")) {
                        "QUALIFICATION_RESULT_SCHEMA_MAX_LENGTH:$location"
                    }
                }
            }
            is Long -> {
                schema["minimum"]?.let { minimum ->
                    require(value >= longValue(minimum, "QUALIFICATION_RESULT_SCHEMA_MINIMUM:$location")) {
                        "QUALIFICATION_RESULT_SCHEMA_MINIMUM:$location"
                    }
                }
                schema["maximum"]?.let { maximum ->
                    require(value <= longValue(maximum, "QUALIFICATION_RESULT_SCHEMA_MAXIMUM:$location")) {
                        "QUALIFICATION_RESULT_SCHEMA_MAXIMUM:$location"
                    }
                }
            }
            is Map<*, *> -> {
                val objectMap = objectValue(value, "QUALIFICATION_RESULT_SCHEMA_OBJECT:$location")
                val required = schema["required"]?.let {
                    arrayValue(it, "QUALIFICATION_RESULT_SCHEMA_REQUIRED:$location").map { field ->
                        stringValue(field, "QUALIFICATION_RESULT_SCHEMA_REQUIRED_FIELD:$location")
                    }.toSet()
                }.orEmpty()
                require(objectMap.keys.containsAll(required)) { "QUALIFICATION_RESULT_SCHEMA_REQUIRED:$location" }
                val properties = schema["properties"]?.let {
                    objectValue(it, "QUALIFICATION_RESULT_SCHEMA_PROPERTIES:$location")
                }.orEmpty()
                if (schema["additionalProperties"] == false) {
                    require(objectMap.keys.all { it in properties }) {
                        "QUALIFICATION_RESULT_SCHEMA_ADDITIONAL_PROPERTY:$location"
                    }
                }
                objectMap.forEach { (field, child) ->
                    properties[field]?.let { childSchema -> validateValue(child, childSchema, "$location.$field") }
                }
            }
            is List<*> -> {
                schema["minItems"]?.let { minimum ->
                    require(value.size.toLong() >= longValue(minimum, "QUALIFICATION_RESULT_SCHEMA_MIN_ITEMS:$location")) {
                        "QUALIFICATION_RESULT_SCHEMA_MIN_ITEMS:$location"
                    }
                }
                schema["maxItems"]?.let { maximum ->
                    require(value.size.toLong() <= longValue(maximum, "QUALIFICATION_RESULT_SCHEMA_MAX_ITEMS:$location")) {
                        "QUALIFICATION_RESULT_SCHEMA_MAX_ITEMS:$location"
                    }
                }
                schema["items"]?.let { itemSchema ->
                    value.forEachIndexed { index, child -> validateValue(child, itemSchema, "$location[$index]") }
                }
                if (schema["uniqueItems"] == true) {
                    require(value.map(StrictJson::canonical).distinct().size == value.size) {
                        "QUALIFICATION_RESULT_SCHEMA_UNIQUE_ITEMS:$location"
                    }
                }
            }
        }
    }
}

private object FixtureDsse {
    fun create(
        payloadType: String,
        payload: ByteArray,
        adversary: (Map<String, Any?>) -> Map<String, Any?>,
    ): Map<String, Any?> {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"))
        val keyPair = generator.generateKeyPair()
        val pae = pae(payloadType, payload)
        val signer = Signature.getInstance("SHA256withECDSAinP1363Format")
        signer.initSign(keyPair.private)
        signer.update(pae)
        val signatureBytes = signer.sign()
        val encodedSignature = Base64.getEncoder().encodeToString(signatureBytes)
        val envelope = adversary(mapOf(
            "payload" to Base64.getEncoder().encodeToString(payload),
            "payloadType" to payloadType,
            "signatures" to listOf(
                mapOf(
                    "keyid" to "NONDEPLOYABLE-FIXTURE.${base64UrlSha256(keyPair.public.encoded)}",
                    "sig" to encodedSignature,
                ),
            ),
        ))
        validateShape(envelope, payloadType, payload)
        val envelopeSignature = objectValue(
            arrayValue(envelope["signatures"], "DSSE_SIGNATURES").single(),
            "DSSE_SIGNATURE_ROW",
        )
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(keyPair.public)
        verifier.update(pae)
        require(
            verifier.verify(Base64.getDecoder().decode(stringValue(envelopeSignature["sig"], "DSSE_SIGNATURE_BYTES"))),
        ) { "DSSE_FIXTURE_SIGNATURE_INVALID" }
        return envelope
    }

    private fun validateShape(envelope: Map<String, Any?>, expectedType: String, expectedPayload: ByteArray) {
        require(envelope.keys == setOf("payloadType", "payload", "signatures")) { "DSSE_ENVELOPE_FIELDS" }
        require(envelope["payloadType"] == expectedType) { "DSSE_ENVELOPE_PAYLOAD_TYPE" }
        val encodedPayload = stringValue(envelope["payload"], "DSSE_ENVELOPE_PAYLOAD")
        val decodedPayload = Base64.getDecoder().decode(encodedPayload)
        require(Base64.getEncoder().encodeToString(decodedPayload) == encodedPayload) { "DSSE_PAYLOAD_BASE64" }
        require(decodedPayload.contentEquals(expectedPayload)) { "DSSE_PAYLOAD_BYTES" }
        val signatures = arrayValue(envelope["signatures"], "DSSE_SIGNATURES")
        require(signatures.size == 1) { "DSSE_SIGNATURE_CARDINALITY" }
        val signature = objectValue(signatures.single(), "DSSE_SIGNATURE_ROW")
        require(signature.keys == setOf("keyid", "sig")) { "DSSE_SIGNATURE_FIELDS" }
        require(stringValue(signature["keyid"], "DSSE_SIGNATURE_KEYID").isNotBlank()) { "DSSE_SIGNATURE_KEYID" }
        val encodedSignature = stringValue(signature["sig"], "DSSE_SIGNATURE_BYTES")
        val decodedSignature = Base64.getDecoder().decode(encodedSignature)
        require(
            decodedSignature.size == 64 && Base64.getEncoder().encodeToString(decodedSignature) == encodedSignature,
        ) { "DSSE_SIGNATURE_BASE64" }
    }

    private fun pae(payloadType: String, payload: ByteArray): ByteArray {
        val typeBytes = payloadType.encodeToByteArray()
        return "DSSEv1 ${typeBytes.size} $payloadType ${payload.size} ".encodeToByteArray() + payload
    }

    private fun base64UrlSha256(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(
        java.security.MessageDigest.getInstance("SHA-256").digest(bytes),
    )
}

private val REQUEST_FIELDS = setOf(
    "schema_version", "profile_id", "execution_overlay", "run_id", "platform", "artifact_id",
    "artifact_filename", "artifact_sha256", "qualification_lock_sha256", "toolchains_lock_sha256",
    "assessed_at", "trusted_time_proof_jws_sha256",
)

private val RESULT_FIELDS = setOf(
    "schema_version", "profile_id", "execution_overlay", "run_id", "platform", "artifact_id",
    "artifact_sha256", "assessment_request_sha256", "qualification_lock_sha256", "toolchains_lock_sha256",
    "static_assessment_tool", "assessed_at", "trusted_time_proof_jws_sha256", "redaction_evidence_sha256",
    "findings", "counts", "allowlist_matches", "outcome",
)
