package bg.openwallet.integration.androidqualification

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

private data class Regression(val name: String, val body: () -> Unit)

private val regressions = listOf(
    Regression("computable-inputs-bind-canon-and-index") {
        val computed = InputComputer.compute(Canon.root)
        checkThat(computed.fieldNames == Canon.expectedComputableFields, "COMPUTABLE_FIELD_SET_MISMATCH")
        checkThat(Canon.requiredOwnerFields - computed.fieldNames == Canon.expectedUnresolvedFields, "UNRESOLVED_FIELD_SET_MISMATCH")
        checkThat(computed.schemaVersion.toString() == Canon.profileScalar("schema_version"), "COMPUTABLE_SCHEMA_VERSION")
        checkThat(computed.profileId == Canon.profileScalar("profile_id"), "COMPUTABLE_PROFILE_ID")
        checkThat(computed.executionOverlay == Canon.profileScalar("execution_overlay"), "COMPUTABLE_EXECUTION_OVERLAY")
        checkThat(computed.ownerTask == Canon.profileScalar("owner_task"), "COMPUTABLE_OWNER_TASK")
        checkThat(computed.status == Canon.profileScalar("status"), "COMPUTABLE_STATUS")
        checkThat(
            computed.baselineVersionsSha256 == Canon.independentSha256(Files.readAllBytes(Canon.root.resolve("baseline/versions.lock"))),
            "COMPUTABLE_BASELINE_DIGEST",
        )
        checkThat(
            computed.toolchainsSha256 == Canon.independentSha256(
                Files.readAllBytes(Canon.root.resolve("scripts/build/toolchains.lock.json")),
            ),
            "COMPUTABLE_TOOLCHAINS_DIGEST",
        )
        val expectedSources = listOf(
            SourceInput(
                "ANDROID_VERIFIER", "apps/verifier",
                Canon.sourceTreeDigest("ANDROID_VERIFIER", "apps/verifier"),
            ),
            SourceInput(
                "ANDROID_WALLET", "apps/android-wallet",
                Canon.sourceTreeDigest("ANDROID_WALLET", "apps/android-wallet"),
            ),
        )
        checkThat(computed.sourceInputs == expectedSources, "COMPUTABLE_SOURCE_TREE_MISMATCH")
        val expectedNative = listOf("gradle/verification-metadata.xml", "package-lock.json").sorted().map {
            NativeInput(it, Canon.independentSha256(Files.readAllBytes(Canon.root.resolve(it))))
        }
        checkThat(computed.nativeInputs == expectedNative, "COMPUTABLE_NATIVE_LOCK_UNION_MISMATCH")
        val accepted = StrictJson.parseObject(Files.readAllBytes(Canon.root.resolve("scripts/build/toolchains.lock.json")))
        val acceptedStatic = objectValue(accepted["mobile_static_assessment"], "ORACLE_STATIC_TOOL_MISSING")
        checkThat(
            StrictJson.canonicalBytes(computed.staticAssessmentTool).contentEquals(StrictJson.canonicalBytes(acceptedStatic)),
            "COMPUTABLE_STATIC_TOOL_NOT_BYTE_IDENTICAL",
        )
        STATIC_TOOL_PATH_DIGEST_PAIRS.forEach { (pathField, digestField) ->
            val path = stringValue(acceptedStatic[pathField], "ORACLE_STATIC_PATH")
            checkThat(
                acceptedStatic[digestField] == Canon.independentSha256(Files.readAllBytes(Canon.root.resolve(path))),
                "COMPUTABLE_STATIC_REFERENCED_DIGEST:$digestField",
            )
        }
        val toolchainRows = arrayValue(accepted["toolchains"], "ORACLE_TOOLCHAIN_ROWS")
            .map { objectValue(it, "ORACLE_TOOLCHAIN_ROW") }
        checkThat(toolchainRows.none { it["tool_id"] == "ANDROID" }, "CANON_DEFECT_ANDROID_ROW_UNEXPECTEDLY_PRESENT")
        checkThat(Files.notExists(Canon.root.resolve("apps/verifier/build.gradle.kts")), "CANON_DEFECT_VERIFIER_ANDROID_BUILD_PRESENT")
        checkThat(
            Files.walk(Canon.root.resolve("apps/verifier")).use { paths ->
                paths.filter(Files::isRegularFile).noneMatch { it.toString().endsWith(".kt") || it.toString().endsWith(".java") }
            },
            "CANON_DEFECT_VERIFIER_ANDROID_SOURCE_PRESENT",
        )
    },
    Regression("owner-input-validator-covers-schema-and-prohibitions") {
        val valid = validOwnerInput()
        OwnerInputValidator.validate(StrictJson.canonicalBytes(valid))
        val mutations = schemaMutations(valid)
        checkThat(mutations.map { it.name }.distinct().size == mutations.size, "LOCK_MUTATION_NAME_DUPLICATE")
        mutations.forEach { (name, expected, mutated) ->
            expectFailure(expected, "LOCK_MUTATION:$name") {
                OwnerInputValidator.validate(StrictJson.canonicalBytes(mutated))
            }
        }
        expectFailure("LOCK_NOT_RFC8785_JCS", "LOCK_NONCANONICAL_WHITESPACE") {
            val canonical = StrictJson.canonical(valid)
            OwnerInputValidator.validate((" " + canonical).encodeToByteArray())
        }
        expectFailure("JSON_DUPLICATE_MEMBER", "LOCK_DUPLICATE_MEMBER") {
            OwnerInputValidator.validate("{\"schema_version\":1,\"schema_version\":1}".encodeToByteArray())
        }
        expectFailure("JSON_FLOAT_PROHIBITED", "LOCK_FLOAT") {
            OwnerInputValidator.validate("{\"schema_version\":1.0}".encodeToByteArray())
        }
        expectFailure("LOCK_FORBIDDEN_POST_BUILD_FIELD:artifacts", "LOCK_FORBIDDEN_ARTIFACT") {
            OwnerInputValidator.validate(StrictJson.canonicalBytes(valid + ("artifacts" to emptyList<String>())))
        }
        checkThat(Canon.requiredOwnerFields == valid.keys, "LOCK_FIXTURE_REQUIRED_FIELD_DRIFT")
    },
    Regression("owner-input-freezes-before-build") {
        val bytes = StrictJson.canonicalBytes(validOwnerInput())
        val frozen = FrozenQualificationInput(bytes)
        checkThat(frozen.beginBuild() == Canon.independentSha256(bytes), "QUALIFICATION_INPUT_FREEZE_DIGEST")
        expectFailure("QUALIFICATION_INPUT_REWRITE_AFTER_BUILD_START", "QUALIFICATION_INPUT_REWRITE") {
            frozen.replace(bytes)
        }
    },
    Regression("unresolved-ledger-is-total-self-invalidating-and-owner-bound") {
        val path = Canon.module.resolve("unresolved-qualification.tsv")
        val rows = UnresolvedQualification.load(path, Canon.root, artifactLookup = { _, _ -> false })
        checkThat(rows.size == 16, "UNRESOLVED_ROW_COUNT:${rows.size}")
        checkThat(rows.all { it.state == "UNRESOLVED_QUALIFICATION" }, "UNRESOLVED_ROW_STATE")
        checkThat(rows.all { it.missingInput.isNotBlank() && it.reason.isNotBlank() }, "UNRESOLVED_ROW_REQUIRED_CELL")
        val partialTools = UnresolvedQualification.load(
            path,
            Canon.root,
            executableLookup = { executable -> executable == "adb" },
            artifactLookup = { _, _ -> false },
        )
        checkThat(partialTools.any { it.oracle == "VERIFIER_TOOLS" }, "EXECUTABLE_SET_PARTIAL_RESOLVED")
        val allTools = UnresolvedQualification.load(
            path, Canon.root, executableLookup = { true }, artifactLookup = { _, _ -> false },
        )
        checkThat(allTools.none { it.oracle == "VERIFIER_TOOLS" }, "EXECUTABLE_SET_DID_NOT_RESOLVE")
        withTempDirectory("ledger") { temp ->
            val lines = Files.readAllLines(path).toMutableList()
            val target = lines.indexOfFirst { it.startsWith("RUN_ID\t") }
            checkThat(target > 0, "UNRESOLVED_LEDGER_MUTATION_TARGET")
            lines[target] = lines[target].replace("ACCEPTED_BGOW_001_50_RELEASE_RUN_CONTEXT", "")
            val mutated = temp.resolve("unresolved.tsv")
            Files.write(mutated, lines)
            expectFailure("UNRESOLVED_LEDGER_EMPTY_CELL", "UNRESOLVED_EMPTY_CELL") {
                UnresolvedQualification.load(mutated, Canon.root, executableLookup = { false })
            }
        }
        withTempDirectory("artifact-triggers") { scratch ->
            val fixtures = prepareTriggerScratch(scratch)
            val scratchLedger = scratch.resolve("integration/mobile/android-qualification/unresolved-qualification.tsv")
            val declaredArtifactRows = UnresolvedQualification.load(
                scratchLedger,
                scratch,
                executableLookup = { true },
                artifactLookup = { _, _ -> false },
            ).filter { it.triggerKind == TriggerKind.ARTIFACT }
            val executionRows = UnresolvedQualification.load(
                scratchLedger,
                scratch,
                executableLookup = { true },
                artifactLookup = { _, _ -> false },
            ).filter { it.triggerKind == TriggerKind.EXECUTION_EVIDENCE }
            val initial = UnresolvedQualification.load(scratchLedger, scratch, executableLookup = { true })
            checkThat(declaredArtifactRows.size == 3, "ARTIFACT_TRIGGER_ROW_COUNT:${declaredArtifactRows.size}")
            checkThat(executionRows.size == 12, "EXECUTION_TRIGGER_ROW_COUNT:${executionRows.size}")

            val fakeBin = scratch.resolve("unrelated-bin")
            writeExecutable(fakeBin.resolve("sdkmanager"))
            runHarnessAt(
                scratch, "verify-unresolved", 0, "ANDROID_QUALIFICATION_UNRESOLVED_ENFORCED:16", fakeBin,
            )

            val releasePath = scratch.resolve(RELEASE_TRIGGER_PATH)
            writeArtifact(releasePath, "{}".encodeToByteArray())
            val invalidRelease = UnresolvedQualification.load(scratchLedger, scratch, executableLookup = { false })
            writeArtifact(releasePath, fixtures.releaseContext)
            val afterRelease = UnresolvedQualification.load(scratchLedger, scratch, executableLookup = { false })

            val toolchainsPath = scratch.resolve(TOOLCHAINS_TRIGGER_PATH)
            writeArtifact(toolchainsPath, "{}".encodeToByteArray())
            val invalidToolchains = UnresolvedQualification.load(
                scratchLedger, scratch, executableLookup = { false },
            )
            writeArtifact(toolchainsPath, fixtures.toolchains)
            val afterToolchains = UnresolvedQualification.load(scratchLedger, scratch, executableLookup = { false })

            val ownerPath = scratch.resolve(OWNER_TRIGGER_PATH)
            writeArtifact(ownerPath, "{}".encodeToByteArray())
            writeArtifact(ownerPath, fixtures.ownerInput)
            OwnerInputValidator.validate(fixtures.ownerInput)
            val afterOwner = UnresolvedQualification.load(scratchLedger, scratch, executableLookup = { false })
            checkThat(
                executionRows.all { execution -> afterOwner.any { it.oracle == execution.oracle } },
                "SCHEMA_VALID_OWNER_LOCK_CLEARED_EXECUTION_ROW",
            )
            println(
                "ANDROID_QUALIFICATION_TRIGGER_TEST PASS " +
                    "schema-valid-owner-lock-does-not-clear-execution-rows:rows=${executionRows.size}",
            )
            val proofFailures = mutableListOf<String>()
            declaredArtifactRows.forEach { before ->
                val invalidRows = when (before.oracle) {
                    in RELEASE_TRIGGER_ORACLES -> invalidRelease
                    "ANDROID_TOOLCHAIN" -> invalidToolchains
                    else -> error("ARTIFACT_TRIGGER_PROOF_UNROUTED:${before.oracle}")
                }
                val resolvedRows = when (before.oracle) {
                    in RELEASE_TRIGGER_ORACLES -> afterRelease
                    "ANDROID_TOOLCHAIN" -> afterToolchains
                    else -> error("ARTIFACT_TRIGGER_PROOF_UNROUTED:${before.oracle}")
                }
                val proof = runCatching {
                    checkThat(
                        initial.any { it.oracle == before.oracle },
                        "ARTIFACT_TRIGGER_RESOLVED_BY_UNRELATED_EXECUTABLE:${before.oracle}",
                    )
                    checkThat(
                        invalidRows.any { it.oracle == before.oracle },
                        "INVALID_ARTIFACT_RESOLVED:${before.oracle}",
                    )
                    checkThat(
                        resolvedRows.none { it.oracle == before.oracle },
                        "ARTIFACT_TRIGGER_DID_NOT_RESOLVE:${before.oracle}",
                    )
                    AdmissionOperation.entries.forEach { operation ->
                        expectFailure(operation.rejection, "ARTIFACT_ADMISSION_BEFORE:${before.oracle}:${operation.name}") {
                            UnresolvedQualification.admit(listOf(before), operation)
                        }
                        UnresolvedQualification.admit(resolvedRows.filter { it.oracle == before.oracle }, operation)
                    }
                }
                if (proof.isSuccess) {
                    println("ANDROID_QUALIFICATION_TRIGGER_TEST PASS artifact-${before.oracle}")
                } else {
                    proofFailures += "artifact-${before.oracle}:${proof.exceptionOrNull()?.message}"
                }
            }
            checkThat(proofFailures.isEmpty(), "ARTIFACT_TRIGGER_PROOFS_FAILED:${proofFailures.joinToString("|")}")
            checkThat(
                afterOwner.map { it.oracle }.toSet() == EXECUTION_TRIGGER_ORACLES + "VERIFIER_TOOLS",
                "OWNER_TRIGGER_RESIDUAL_ROWS:${afterOwner.map { it.oracle }}",
            )

            listOf("adb", "apksigner", "bundletool").forEach { writeExecutable(fakeBin.resolve(it)) }
            runHarnessAt(scratch, "verify-unresolved", 0, "ANDROID_QUALIFICATION_UNRESOLVED_ENFORCED:12", fakeBin)
            listOf("physical-install", "release-aggregation", "pass-claim").forEach { operation ->
                runHarnessAt(
                    scratch, operation, 1, "UNRESOLVED_QUALIFICATION", fakeBin,
                )
            }
        }
    },
    Regression("forged-signature-receipt-clears-sdk-row") {
        withTempDirectory("forged-receipt") { scratch ->
            val fixtures = prepareTriggerScratch(scratch)
            writeArtifact(scratch.resolve(RELEASE_TRIGGER_PATH), fixtures.releaseContext)
            writeArtifact(scratch.resolve(TOOLCHAINS_TRIGGER_PATH), fixtures.toolchains)
            writeArtifact(scratch.resolve(OWNER_TRIGGER_PATH), fixtures.ownerInput)

            val identity = "android-sdk-installation-receipt-v1"
            val schema = mapOf(
                "additionalProperties" to false,
                "properties" to mapOf(
                    "qualification_lock_sha256" to mapOf("pattern" to "^[0-9a-f]{64}${'$'}", "type" to "string"),
                    "run_id" to mapOf("pattern" to "^[A-Za-z0-9_-]{22}${'$'}", "type" to "string"),
                ),
                "required" to listOf("qualification_lock_sha256", "run_id"),
                "type" to "object",
                "x-bgow-maximum-bytes" to 4096,
            )
            writeArtifact(
                scratch.resolve("packages/contracts/generated/evidence/$identity.schema.json"),
                StrictJson.canonicalBytes(schema),
            )
            val payload = StrictJson.canonicalBytes(
                mapOf(
                    "qualification_lock_sha256" to Canon.independentSha256(fixtures.ownerInput),
                    "run_id" to "AQEBAQEBAQEBAQEBAQEBAQ",
                ),
            )
            val forgedEnvelope = mapOf(
                "payload" to Base64.getEncoder().encodeToString(payload),
                "payloadType" to "application/vnd.bg-open-wallet.$identity+jcs",
                "signatures" to listOf(
                    mapOf(
                        "keyid" to "SELF_SUPPLIED_FORGED_RUNNER_KEY",
                        "sig" to Base64.getEncoder().encodeToString(ByteArray(64) { 0x5a }),
                    ),
                ),
            )
            writeArtifact(
                scratch.resolve("integration/mobile/android-qualification/results/$identity.dsse.json"),
                StrictJson.canonicalBytes(forgedEnvelope),
            )

            val unresolved = UnresolvedQualification.load(
                scratch.resolve("integration/mobile/android-qualification/unresolved-qualification.tsv"),
                scratch,
                executableLookup = { true },
            )
            checkThat(
                unresolved.any { it.oracle == "ANDROID_SDK" },
                "FORGED_SIGNATURE_RECEIPT_CLEARED_SDK_ROW",
            )
        }
    },
    Regression("configured-authority-valid-signature-resolves-row") {
        withTempDirectory("receipt-authority-valid") { scratch ->
            val authority = receiptKeyPair()
            val keyId = "TEST-ONLY-RUNNER-AUTHORITY-VALID"
            val receipt = prepareSignedReceipt(scratch, keyId, authority)
            installTestReceiptAuthority(scratch, keyId, authority.public as ECPublicKey)

            val unresolved = loadReceiptScratch(scratch)
            checkThat(unresolved.none { it.oracle == "ANDROID_SDK" }, "VALID_AUTHORITY_RECEIPT_DID_NOT_RESOLVE_ROW")
            val probe = runReceiptProbe(scratch, receipt)
            checkThat(probe.first == 0, "VALID_AUTHORITY_RECEIPT_PROBE_FAILED:${probe.second}")
            checkThat(
                keyId !in Files.readString(Canon.module.resolve("qualification-trigger-probe-v1")),
                "TEST_ONLY_AUTHORITY_REACHED_SHIPPED_MAP",
            )
        }
    },
    Regression("configured-authority-wrong-key-fails-signature-verification") {
        withTempDirectory("receipt-authority-wrong-key") { scratch ->
            val authority = receiptKeyPair()
            val differentSigner = receiptKeyPair()
            val keyId = "TEST-ONLY-RUNNER-AUTHORITY-WRONG-KEY"
            val receipt = prepareSignedReceipt(scratch, keyId, differentSigner)
            installTestReceiptAuthority(scratch, keyId, authority.public as ECPublicKey)

            val unresolved = loadReceiptScratch(scratch)
            checkThat(unresolved.any { it.oracle == "ANDROID_SDK" }, "WRONG_KEY_RECEIPT_RESOLVED_ROW")
            val probe = runReceiptProbe(scratch, receipt)
            checkThat(probe.first != 0, "WRONG_KEY_RECEIPT_PROBE_SUCCEEDED")
            checkThat(
                "execution-evidence signature verification failed" in probe.second,
                "WRONG_KEY_RECEIPT_REASON:${probe.second}",
            )
            checkThat("algorithm" !in probe.second, "WRONG_KEY_RECEIPT_ALGORITHM_REASON:${probe.second}")
        }
    },
    Regression("shipped-empty-authority-keeps-row-unresolved") {
        withTempDirectory("receipt-authority-empty") { scratch ->
            val keyId = "TEST-ONLY-RUNNER-AUTHORITY-ABSENT"
            val receipt = prepareSignedReceipt(scratch, keyId, receiptKeyPair())

            val unresolved = loadReceiptScratch(scratch)
            val sdkRow = unresolved.single { it.oracle == "ANDROID_SDK" }
            checkThat(sdkRow.reason == "RUNNER_RECEIPT_AUTHORITY_NOT_CONFIGURED", "EMPTY_AUTHORITY_LEDGER_REASON")
            val probe = runReceiptProbe(scratch, receipt)
            checkThat(probe.first != 0, "EMPTY_AUTHORITY_RECEIPT_PROBE_SUCCEEDED")
            checkThat(
                "execution-evidence no authority configured" in probe.second,
                "EMPTY_AUTHORITY_RECEIPT_REASON:${probe.second}",
            )
            val shippedProbe = Files.readString(Canon.module.resolve("qualification-trigger-probe-v1"))
            checkThat("RUNNER_RECEIPT_AUTHORITIES = {}" in shippedProbe, "SHIPPED_AUTHORITY_SET_NOT_EMPTY")
            checkThat(keyId !in shippedProbe, "TEST_ONLY_KEY_REACHED_SHIPPED_AUTHORITY_SET")
        }
    },
    Regression("unresolved-state-denies-install-release-and-pass") {
        val rows = UnresolvedQualification.load(Canon.module.resolve("unresolved-qualification.tsv"), Canon.root)
        AdmissionOperation.entries.forEach { operation ->
            expectFailure(operation.rejection, "UNRESOLVED_ADMISSION:${operation.name}") {
                UnresolvedQualification.admit(rows, operation)
            }
        }
    },
    Regression("producer-input-preconditions-are-load-bearing") {
        withTempDirectory("producer-input-gates") { temp ->
            val context = fixtureContext()
            val artifacts = artifactFixtures()
            expectFailure("PRODUCER_FIXTURE_SCOPE_REQUIRED", "PRODUCER_SCOPE_GATE") {
                FixtureProducer.produce(context.copy(fixtureScope = "DEPLOYABLE"), artifacts, temp)
            }
            expectFailure("PRODUCER_RUN_ID_INVALID", "PRODUCER_RUN_ID_GATE") {
                FixtureProducer.produce(
                    context.copy(runId = "invalid"), artifacts, temp,
                    adversary = FixtureProducerAdversary(
                        qualificationPayload = { it + ("run_id" to context.runId) },
                    ),
                )
            }
            expectFailure("PRODUCER_ASSESSED_AT_INVALID", "PRODUCER_TIME_GATE") {
                FixtureProducer.produce(
                    context.copy(assessedAt = "invalid"), artifacts, temp,
                    adversary = FixtureProducerAdversary(
                        qualificationPayload = { it + ("qualified_at" to context.assessedAt) },
                    ),
                )
            }
            expectFailure("PRODUCER_ARTIFACT_ORDER_OR_SET", "PRODUCER_ARTIFACT_SET_GATE") {
                FixtureProducer.produce(
                    context,
                    listOf(
                        ArtifactFixture(
                            "android-wallet-apk", artifacts[1].bytes, "android-verifier-apk.apk",
                        ),
                        ArtifactFixture(
                            "android-verifier-apk", artifacts[0].bytes, "android-wallet-apk.apk",
                        ),
                    ),
                    temp,
                )
            }
            expectFailure("PRODUCER_ARTIFACT_FILENAME", "PRODUCER_ARTIFACT_FILENAME_GATE") {
                FixtureProducer.produce(
                    context,
                    listOf(
                        artifacts[0].copy(filename = "wrong.apk"),
                        artifacts[1],
                    ),
                    temp,
                )
            }
        }
    },
    Regression("producer-request-validation-is-load-bearing") {
        withTempDirectory("producer-request-gate") { temp ->
            expectFailure("ASSESSMENT_REQUEST_FILENAME_BINDING", "PRODUCER_REQUEST_VALIDATOR") {
                FixtureProducer.produce(
                    fixtureContext(), artifactFixtures(), temp,
                    adversary = FixtureProducerAdversary(
                        request = { it + ("artifact_filename" to "forged.apk") },
                    ),
                )
            }
        }
    },
    Regression("producer-result-validation-is-load-bearing") {
        withTempDirectory("producer-result-gate") { temp ->
            expectFailure("REQUEST_RESULT_DUPLICATED_FIELD:artifact_sha256", "PRODUCER_RESULT_VALIDATOR") {
                FixtureProducer.produce(
                    fixtureContext(), artifactFixtures(), temp,
                    adversary = FixtureProducerAdversary(
                        normalizedResult = { it + ("artifact_sha256" to "a".repeat(64)) },
                    ),
                )
            }
        }
    },
    Regression("producer-schema-validation-is-load-bearing") {
        withTempDirectory("producer-schema-gate") { temp ->
            expectFailure("QUALIFICATION_RESULT_SCHEMA_REQUIRED", "PRODUCER_SCHEMA_VALIDATOR") {
                FixtureProducer.produce(
                    fixtureContext(), artifactFixtures(), temp,
                    adversary = FixtureProducerAdversary(
                        qualificationPayload = { it - "runner_evidence_sha256" },
                    ),
                )
            }
        }
    },
    Regression("producer-dsse-validation-is-load-bearing") {
        withTempDirectory("producer-dsse-gates") { temp ->
            expectFailure("DSSE_ENVELOPE_FIELDS", "PRODUCER_DSSE_SHAPE_VALIDATOR") {
                FixtureProducer.produce(
                    fixtureContext(), artifactFixtures(), temp,
                    adversary = FixtureProducerAdversary(
                        dsseEnvelope = { it + ("unexpected" to true) },
                    ),
                )
            }
            expectFailure("DSSE_FIXTURE_SIGNATURE_INVALID", "PRODUCER_DSSE_SIGNATURE_VALIDATOR") {
                FixtureProducer.produce(
                    fixtureContext(), artifactFixtures(), temp,
                    adversary = FixtureProducerAdversary(
                        dsseEnvelope = { envelope ->
                            val signature = objectValue(
                                arrayValue(envelope["signatures"], "ADVERSARY_SIGNATURES").single(),
                                "ADVERSARY_SIGNATURE",
                            )
                            envelope + (
                                "signatures" to listOf(
                                    signature + ("sig" to Base64.getEncoder().encodeToString(ByteArray(64) { 0x5a.toByte() })),
                                )
                            )
                        },
                    ),
                )
            }
        }
    },
    Regression("producer-native-evidence-validation-is-load-bearing") {
        withTempDirectory("producer-native-gate") { temp ->
            expectFailure("NATIVE_EVIDENCE_RESULT_BINDING", "PRODUCER_NATIVE_EVIDENCE_VALIDATOR") {
                FixtureProducer.produce(
                    fixtureContext(), artifactFixtures(), temp,
                    adversary = FixtureProducerAdversary(
                        nativeEvidence = { it + ("qualification_result_dsse_sha256" to "a".repeat(64)) },
                    ),
                )
            }
        }
    },
    Regression("fixture-producer-chain-is-acyclic-and-bound") {
        withTempDirectory("producer") { temp ->
            val trace = mutableListOf<ProducerStage>()
            val context = fixtureContext()
            val artifacts = artifactFixtures()
            val output = FixtureProducer.produce(context, artifacts, temp, trace = trace)
            checkThat(
                trace == listOf(
                    ProducerStage.ASSESSMENT_REQUEST,
                    ProducerStage.RAW_APKSIGNER_REPORT,
                    ProducerStage.NORMALIZED_MOBSF_RESULT_AND_REDACTION,
                    ProducerStage.ASSESSMENT_REQUEST,
                    ProducerStage.RAW_APKSIGNER_REPORT,
                    ProducerStage.NORMALIZED_MOBSF_RESULT_AND_REDACTION,
                    ProducerStage.ANDROID_DSSE_QUALIFICATION_RESULT,
                    ProducerStage.NATIVE_EVIDENCE,
                ),
                "PRODUCER_STAGE_ORDER",
            )
            output.artifacts.zip(artifacts).forEach { (chain, artifact) ->
                checkThat(chain.request["artifact_filename"] == artifact.filename, "PRODUCER_REQUEST_FILENAME")
                checkThat(chain.request["artifact_sha256"] == Canon.independentSha256(artifact.bytes), "PRODUCER_REQUEST_DIGEST")
                checkThat("qualification_result_sha256" !in chain.apksignerReport, "PRODUCER_APKSIGNER_CYCLE")
                listOf(
                    "run_id", "platform", "artifact_id", "artifact_sha256", "qualification_lock_sha256",
                    "toolchains_lock_sha256", "assessed_at", "trusted_time_proof_jws_sha256",
                ).forEach { field ->
                    checkThat(chain.request[field] == chain.normalizedResult[field], "PRODUCER_DUPLICATED_FIELD:$field")
                }
                checkThat(chain.normalizedResult["outcome"] == "PASS", "PRODUCER_MOBSF_OUTCOME")
            }
            checkThat(
                output.nativeEvidence.keys == setOf("qualification_result_dsse_sha256", "scope"),
                "PRODUCER_NATIVE_EVIDENCE_BINDING",
            )
            checkThat(
                output.qualificationDsse.keys == setOf("payloadType", "payload", "signatures"),
                "PRODUCER_DSSE_ENVELOPE_FIELDS",
            )
            checkThat(
                output.qualificationDsse["payloadType"] ==
                    "application/vnd.bg-open-wallet.android-qualification-result.v1+jcs",
                "PRODUCER_DSSE_PAYLOAD_TYPE",
            )
            val payloadBytes = Base64.getDecoder().decode(
                stringValue(output.qualificationDsse["payload"], "PRODUCER_DSSE_PAYLOAD"),
            )
            checkThat(
                payloadBytes.contentEquals(StrictJson.canonicalBytes(output.qualificationPayload)),
                "PRODUCER_DSSE_PAYLOAD_BYTES",
            )
            checkThat(
                AndroidQualificationResultSchema.validate(
                    payloadBytes,
                    context.qualificationResultSchemaBytes,
                ) == output.qualificationPayload,
                "PRODUCER_QUALIFICATION_RESULT_SCHEMA",
            )
            val signatures = arrayValue(output.qualificationDsse["signatures"], "PRODUCER_DSSE_SIGNATURES")
            checkThat(signatures.size == 1, "PRODUCER_DSSE_SIGNATURE_CARDINALITY")
            checkThat(
                objectValue(signatures.single(), "PRODUCER_DSSE_SIGNATURE").keys == setOf("keyid", "sig"),
                "PRODUCER_DSSE_SIGNATURE_FIELDS",
            )
            expectFailure("QUALIFICATION_RESULT_SCHEMA_REQUIRED", "QUALIFICATION_RESULT_REQUIRED_FIELD") {
                AndroidQualificationResultSchema.validate(
                    StrictJson.canonicalBytes(output.qualificationPayload - "runner_evidence_sha256"),
                    context.qualificationResultSchemaBytes,
                )
            }
            checkThat(
                output.nativeEvidence["qualification_result_dsse_sha256"] ==
                    Canon.independentSha256(StrictJson.canonicalBytes(output.qualificationDsse)),
                "PRODUCER_NATIVE_DSSE_DIGEST",
            )
        }
    },
    Regression("fixture-producer-deletes-raw-reports") {
        withTempDirectory("raw-delete") { temp ->
            FixtureProducer.produce(fixtureContext(), artifactFixtures(), temp)
            checkThat(Files.list(temp).use { it.noneMatch(Files::isRegularFile) }, "RAW_APKSIGNER_REPORT_RETAINED")
        }
    },
    Regression("wrong-tool-or-nonpass-stops-before-downstream-stages") {
        withTempDirectory("producer-reject") { temp ->
            val context = fixtureContext()
            expectFailure("STATIC_ASSESSMENT_TOOL_QUALIFICATION_TOOLCHAINS_MISMATCH", "QUALIFICATION_STATIC_TOOL") {
                FixtureProducer.produce(
                    context.copy(qualificationStaticToolBytes = "{}".encodeToByteArray()),
                    artifactFixtures(), temp,
                )
            }

            val wrongToolTrace = mutableListOf<ProducerStage>()
            val acceptedStaticTool = StrictJson.parseObject(context.toolchainsStaticToolBytes)
            val wrongStaticTool = acceptedStaticTool + ("policy_sha256" to "a".repeat(64))
            expectFailure("STATIC_ASSESSMENT_TOOL_RESULT_BYTES_MISMATCH", "WRONG_STATIC_TOOL") {
                FixtureProducer.produce(
                    context, artifactFixtures(), temp,
                    normalizedStaticToolBytes = StrictJson.canonicalBytes(wrongStaticTool), trace = wrongToolTrace,
                )
            }
            checkThat(ProducerStage.ANDROID_DSSE_QUALIFICATION_RESULT !in wrongToolTrace, "WRONG_TOOL_REACHED_DSSE")
            checkThat(ProducerStage.NATIVE_EVIDENCE !in wrongToolTrace, "WRONG_TOOL_REACHED_NATIVE_EVIDENCE")
            checkThat(Files.list(temp).use { it.noneMatch(Files::isRegularFile) }, "WRONG_TOOL_RAW_REPORT_RETAINED")

            val nonPassTrace = mutableListOf<ProducerStage>()
            expectFailure("STATIC_ASSESSMENT_OUTCOME_NOT_PASS", "NONPASS_STATIC_RESULT") {
                FixtureProducer.produce(
                    fixtureContext(), artifactFixtures(), temp, normalizedOutcome = "FAIL", trace = nonPassTrace,
                )
            }
            checkThat(ProducerStage.ANDROID_DSSE_QUALIFICATION_RESULT !in nonPassTrace, "NONPASS_REACHED_DSSE")
            checkThat(ProducerStage.NATIVE_EVIDENCE !in nonPassTrace, "NONPASS_REACHED_NATIVE_EVIDENCE")
            checkThat(Files.list(temp).use { it.noneMatch(Files::isRegularFile) }, "NONPASS_RAW_REPORT_RETAINED")
        }
    },
    Regression("device-policy-and-harness-are-canonical-and-executable") {
        listOf(
            "device-policy-v1.jcs.json",
            "android-qualification-composition-v1.jcs.json",
            "android-qualification-expected-results-v1.jcs.json",
        ).forEach { filename ->
            val bytes = Files.readAllBytes(Canon.module.resolve(filename))
            checkThat(bytes.isNotEmpty() && bytes[0] != 0xef.toByte(), "JCS_BOM:$filename")
            checkThat(bytes.none { it == '\n'.code.toByte() || it == '\r'.code.toByte() }, "JCS_NEWLINE:$filename")
            val value = StrictJson.parse(bytes)
            checkThat(bytes.contentEquals(StrictJson.canonicalBytes(value)), "JCS_CANONICAL_BYTES:$filename")
        }
        val policy = StrictJson.parseObject(Files.readAllBytes(Canon.module.resolve("device-policy-v1.jcs.json")))
        checkThat(policy.keys == setOf("app_links", "device", "hardware", "installation", "network", "profile_id", "schema_version", "teardown"), "DEVICE_POLICY_FIELDS")
        val network = objectValue(policy["network"], "DEVICE_POLICY_NETWORK")
        checkThat(network["resolver"] == "EXACT_RUN_COREDNS_ONLY", "DEVICE_POLICY_RESOLVER")
        checkThat(network["private_dns_fallback"] == "DISABLED_FOR_EXACT_ZONE", "DEVICE_POLICY_PRIVATE_DNS")
        val hardware = objectValue(policy["hardware"], "DEVICE_POLICY_HARDWARE")
        checkThat(hardware["software_or_synthetic_fallback"] == "REJECT", "DEVICE_POLICY_HARDWARE_FALLBACK")
        val harness = Canon.module.resolve("qualification-harness-v1")
        checkThat(Files.isExecutable(harness), "QUALIFICATION_HARNESS_NOT_EXECUTABLE")
        if (Files.getFileStore(harness).supportsFileAttributeView("posix")) {
            val permissions = Files.getPosixFilePermissions(harness)
            checkThat(PosixFilePermission.OWNER_EXECUTE in permissions, "QUALIFICATION_HARNESS_MODE")
        }
        runHarness("verify-unresolved", 0, "ANDROID_QUALIFICATION_UNRESOLVED_ENFORCED")
        runHarness("physical-install", 1, "UNRESOLVED_QUALIFICATION_PHYSICAL_INSTALL_VERIFICATION")
        runHarness("release-aggregation", 1, "UNRESOLVED_QUALIFICATION_RELEASE_AGGREGATION")
        runHarness("pass-claim", 1, "UNRESOLVED_QUALIFICATION_PASS_CLAIM")
        val workflow = Files.readString(Canon.root.resolve(".github/workflows/mobile-android-qualification.yml"))
        checkThat("permissions:\n  contents: read" in workflow, "WORKFLOW_PERMISSIONS")
        checkThat("submodules: false" in workflow, "WORKFLOW_SUBMODULES")
        checkThat("${'$'}{{" !in workflow.substringAfter("run:"), "WORKFLOW_RUN_INTERPOLATION")
    },
    Regression("obligations-are-total-and-executable") {
        val path = Canon.module.resolve("android-qualification-obligations.tsv")
        val lines = Files.readAllLines(path)
        checkThat(lines.isNotEmpty() && lines.first() == "obligation\ttest\texpected_reason", "OBLIGATION_HEADERS")
        val rows = lines.drop(1).filter(String::isNotBlank).mapIndexed { index, line ->
            val cells = line.split('\t')
            checkThat(cells.size == 3, "OBLIGATION_COLUMNS:${index + 2}")
            checkThat(cells.all(String::isNotBlank), "OBLIGATION_EMPTY_CELL:${index + 2}")
            cells
        }
        checkThat(rows.map { it[0] }.containsAll(REQUIRED_OBLIGATIONS), "OBLIGATION_REQUIRED_MAPPING_MISSING")
        rows.forEach { row ->
            checkThat(row[1] in Canon.testNames, "OBLIGATION_TEST_NOT_EXECUTABLE:${row[0]}:${row[1]}")
        }
    },
)

private val REQUIRED_OBLIGATIONS = setOf(
    "AC1-COMPUTABLE-FIELDS", "AC1-STRICT-VALIDATOR", "AC1-IMMUTABLE", "AC1-UNRESOLVED",
    "AC2-MANAGED-DEVICE", "AC2-TEARDOWN", "AC3-HARDWARE-KEYS", "AC4-PRODUCER-ORDER",
    "AC4-RAW-REPORT", "AC5-MOBSF", "DOD-TEST-MAPPING",
)

private fun validOwnerInput(): Map<String, Any?> {
    val computed = InputComputer.compute(Canon.root)
    val harness = Files.readAllBytes(Canon.module.resolve("qualification-harness-v1"))
    val policy = Files.readAllBytes(Canon.module.resolve("device-policy-v1.jcs.json"))
    fun fixtureDigest(label: String) = Canon.independentSha256(label.encodeToByteArray())
    return mapOf(
        "android_sdk" to mapOf(
            "build_tools_package_sha256" to fixtureDigest("fixture-build-tools-package"),
            "build_tools_version" to "37.0.0",
            "compile_sdk" to 37,
            "min_sdk" to 29,
            "platform_package_sha256" to fixtureDigest("fixture-platform-package"),
            "platform_tools_package_sha256" to fixtureDigest("fixture-platform-tools-package"),
            "platform_tools_version" to "37.0.0",
            "target_sdk" to 37,
        ),
        "android_toolchain" to mapOf(
            "android_gradle_plugin_version" to "9.2.1",
            "gradle_version" to "9.5.0",
            "jdk_distribution_sha256" to fixtureDigest("fixture-temurin-21-distribution"),
            "jdk_vendor" to "ECLIPSE_TEMURIN",
            "jdk_version" to "21",
            "jvm_target" to "17",
            "kotlin_version" to "2.4.0",
        ),
        "baseline_versions_lock_sha256" to computed.baselineVersionsSha256,
        "execution_overlay" to computed.executionOverlay,
        "native_locks" to computed.nativeInputs.map { mapOf("path" to it.path, "sha256" to it.sha256) },
        "owner_task" to computed.ownerTask,
        "profile_id" to computed.profileId,
        "release_run_context_lock_sha256" to fixtureDigest("fixture-release-run-context"),
        "run_id" to "AQEBAQEBAQEBAQEBAQEBAQ",
        "runner" to mapOf(
            "architecture" to "AMD64",
            "device_policy_path" to "integration/mobile/android-qualification/device-policy-v1.jcs.json",
            "device_policy_sha256" to Canon.independentSha256(policy),
            "os_id" to "LINUX",
            "qualification_harness_path" to "integration/mobile/android-qualification/qualification-harness-v1",
            "qualification_harness_sha256" to Canon.independentSha256(harness),
            "runner_class" to "MANAGED_ANDROID_PHYSICAL_DEVICE",
            "runner_image_manifest_sha256" to fixtureDigest("fixture-runner-image-manifest"),
        ),
        "schema_version" to 1,
        "signer" to mapOf(
            "certificate_der_sha256" to fixtureDigest("fixture-signer-certificate"),
            "key_history_entry_sha256" to fixtureDigest("fixture-key-history-entry"),
            "key_version_id" to "NONDEPLOYABLE-FIXTURE-V1",
            "logical_key_id" to "android-synthetic-apk-signer",
            "spki_der_sha256" to fixtureDigest("fixture-signer-spki"),
        ),
        "source_inputs" to computed.sourceInputs.map {
            mapOf("root_path" to it.rootPath, "source_id" to it.sourceId, "tree_sha256" to it.treeSha256)
        },
        "static_assessment_tool" to computed.staticAssessmentTool,
        "status" to computed.status,
        "toolchains_lock_sha256" to computed.toolchainsSha256,
        "verifier_tools" to listOf("ADB", "APKSIGNER", "BUNDLETOOL").map { tool ->
            mapOf("binary_sha256" to fixtureDigest("fixture-${tool.lowercase()}-binary"), "tool_id" to tool, "version" to "37.0.0")
        },
    )
}

private data class Mutation(val name: String, val expectedReason: String, val value: Map<String, Any?>)

private fun schemaMutations(valid: Map<String, Any?>): List<Mutation> {
    val output = mutableListOf<Mutation>()
    Canon.requiredOwnerFields.sorted().forEach { field ->
        output += Mutation("missing-$field", "LOCK_TOP_LEVEL_FIELDS", valid - field)
    }
    output += Mutation("unknown-top", "LOCK_TOP_LEVEL_FIELDS", valid + ("unknown" to 1))
    output += Mutation("schema-version", "LOCK_SCHEMA_VERSION", valid + ("schema_version" to 2))
    output += Mutation("profile", "LOCK_PROFILE_ID", valid + ("profile_id" to "wrong"))
    output += Mutation("overlay", "LOCK_EXECUTION_OVERLAY", valid + ("execution_overlay" to "wrong"))
    output += Mutation("owner", "LOCK_OWNER_TASK", valid + ("owner_task" to "BGOW-001.49"))
    output += Mutation("status", "LOCK_STATUS", valid + ("status" to "ACCEPTED_FOUNDATION_INPUT"))
    output += Mutation("baseline-digest", "LOCK_BASELINE_DIGEST:ENCODING", valid + ("baseline_versions_lock_sha256" to "bad"))
    output += Mutation("zero-digest", "LOCK_BASELINE_DIGEST:ALL_ZERO", valid + ("baseline_versions_lock_sha256" to "0".repeat(64)))
    output += Mutation("run-id", "LOCK_RUN_ID", valid + ("run_id" to "short"))
    output += Mutation("context-digest", "LOCK_CONTEXT_DIGEST:ENCODING", valid + ("release_run_context_lock_sha256" to "bad"))
    output += Mutation("toolchains-digest", "LOCK_TOOLCHAINS_DIGEST:ENCODING", valid + ("toolchains_lock_sha256" to "bad"))

    val sources = arrayValue(valid.getValue("source_inputs"), "MUTATION_SOURCES").map { objectValue(it, "MUTATION_SOURCE") }
    output += Mutation("source-cardinality", "LOCK_SOURCE_INPUTS_CARDINALITY", valid + ("source_inputs" to sources.take(1)))
    output += Mutation("source-order", "LOCK_SOURCE_ID_ORDER:0", valid + ("source_inputs" to sources.reversed()))
    output += Mutation("source-root", "LOCK_SOURCE_ROOT_BINDING:0", valid + ("source_inputs" to listOf(sources[0] + ("root_path" to "apps/android-wallet"), sources[1])))
    output += Mutation("source-digest", "LOCK_SOURCE_TREE_DIGEST:0:ENCODING", valid + ("source_inputs" to listOf(sources[0] + ("tree_sha256" to "bad"), sources[1])))
    output += Mutation("source-extra", "LOCK_SOURCE_ROW_FIELDS:0", valid + ("source_inputs" to listOf(sources[0] + ("extra" to 1), sources[1])))

    val native = arrayValue(valid.getValue("native_locks"), "MUTATION_NATIVE").map { objectValue(it, "MUTATION_NATIVE_ROW") }
    output += Mutation("native-empty", "LOCK_NATIVE_INPUTS_CARDINALITY", valid + ("native_locks" to emptyList<Any>()))
    output += Mutation("native-path", "LOCK_NATIVE_PATH:0", valid + ("native_locks" to listOf(native[0] + ("path" to "../escape")) + native.drop(1)))
    output += Mutation("native-digest", "LOCK_NATIVE_DIGEST:0:ENCODING", valid + ("native_locks" to listOf(native[0] + ("sha256" to "bad")) + native.drop(1)))
    output += Mutation("native-order", "LOCK_NATIVE_ORDER_OR_UNIQUENESS", valid + ("native_locks" to native.reversed()))
    output += Mutation("native-extra", "LOCK_NATIVE_ROW_FIELDS:0", valid + ("native_locks" to listOf(native[0] + ("extra" to 1)) + native.drop(1)))

    val toolchain = objectValue(valid.getValue("android_toolchain"), "MUTATION_TOOLCHAIN")
    mapOf(
        "kotlin_version" to "2.3.20", "android_gradle_plugin_version" to "9.1.0", "gradle_version" to "9.4.0",
        "jdk_vendor" to "OTHER", "jdk_version" to "25", "jvm_target" to "25",
    ).forEach { (field, replacement) ->
        output += Mutation("toolchain-$field", "LOCK_ANDROID_TOOLCHAIN_CONST:$field", valid + ("android_toolchain" to (toolchain + (field to replacement))))
    }
    output += Mutation("toolchain-digest", "LOCK_JDK_DISTRIBUTION_DIGEST:ENCODING", valid + ("android_toolchain" to (toolchain + ("jdk_distribution_sha256" to "bad"))))
    output += Mutation("toolchain-missing", "LOCK_ANDROID_TOOLCHAIN_FIELDS", valid + ("android_toolchain" to (toolchain - "jvm_target")))
    output += Mutation("toolchain-extra", "LOCK_ANDROID_TOOLCHAIN_FIELDS", valid + ("android_toolchain" to (toolchain + ("extra" to 1))))

    val sdk = objectValue(valid.getValue("android_sdk"), "MUTATION_SDK")
    output += Mutation("compile-sdk", "LOCK_COMPILE_SDK", valid + ("android_sdk" to (sdk + ("compile_sdk" to 36))))
    output += Mutation("target-sdk", "LOCK_TARGET_SDK", valid + ("android_sdk" to (sdk + ("target_sdk" to 36))))
    output += Mutation("min-sdk", "LOCK_MIN_SDK", valid + ("android_sdk" to (sdk + ("min_sdk" to 28))))
    output += Mutation("sdk-version", "LOCK_SDK_VERSION:build_tools_version", valid + ("android_sdk" to (sdk + ("build_tools_version" to "v37"))))
    output += Mutation("sdk-digest", "LOCK_SDK_DIGEST:platform_package_sha256:ENCODING", valid + ("android_sdk" to (sdk + ("platform_package_sha256" to "bad"))))
    output += Mutation("sdk-missing", "LOCK_ANDROID_SDK_FIELDS", valid + ("android_sdk" to (sdk - "target_sdk")))
    output += Mutation("sdk-extra", "LOCK_ANDROID_SDK_FIELDS", valid + ("android_sdk" to (sdk + ("extra" to 1))))

    val tools = arrayValue(valid.getValue("verifier_tools"), "MUTATION_TOOLS").map { objectValue(it, "MUTATION_TOOL") }
    output += Mutation("tools-cardinality", "LOCK_VERIFIER_TOOLS_CARDINALITY", valid + ("verifier_tools" to tools.take(2)))
    output += Mutation("tools-order", "LOCK_VERIFIER_TOOL_ORDER:0", valid + ("verifier_tools" to tools.reversed()))
    output += Mutation("tool-version", "LOCK_VERIFIER_TOOL_VERSION:0", valid + ("verifier_tools" to listOf(tools[0] + ("version" to "\u0001")) + tools.drop(1)))
    output += Mutation("tool-digest", "LOCK_VERIFIER_TOOL_DIGEST:0:ENCODING", valid + ("verifier_tools" to listOf(tools[0] + ("binary_sha256" to "bad")) + tools.drop(1)))
    output += Mutation("tool-extra", "LOCK_VERIFIER_TOOL_FIELDS:0", valid + ("verifier_tools" to listOf(tools[0] + ("extra" to 1)) + tools.drop(1)))

    val static = objectValue(valid.getValue("static_assessment_tool"), "MUTATION_STATIC")
    output += Mutation("static-id", "LOCK_STATIC_TOOL_ID", valid + ("static_assessment_tool" to (static + ("tool_id" to "OTHER"))))
    output += Mutation("static-version", "LOCK_STATIC_TOOL_VERSION", valid + ("static_assessment_tool" to (static + ("version" to "v1"))))
    output += Mutation("static-path", "LOCK_STATIC_TOOL_PATH:policy_path", valid + ("static_assessment_tool" to (static + ("policy_path" to "wrong"))))
    output += Mutation("static-digest", "LOCK_STATIC_TOOL_DIGEST:policy_sha256:ENCODING", valid + ("static_assessment_tool" to (static + ("policy_sha256" to "bad"))))
    output += Mutation("static-missing", "LOCK_STATIC_TOOL_FIELDS", valid + ("static_assessment_tool" to (static - "version")))
    output += Mutation("static-extra", "LOCK_STATIC_TOOL_FIELDS", valid + ("static_assessment_tool" to (static + ("extra" to 1))))

    val runner = objectValue(valid.getValue("runner"), "MUTATION_RUNNER")
    output += Mutation("runner-class", "LOCK_RUNNER_CLASS", valid + ("runner" to (runner + ("runner_class" to "OTHER"))))
    output += Mutation("runner-os", "LOCK_RUNNER_OS", valid + ("runner" to (runner + ("os_id" to "WINDOWS"))))
    output += Mutation("runner-arch", "LOCK_RUNNER_ARCHITECTURE", valid + ("runner" to (runner + ("architecture" to "X86"))))
    output += Mutation("runner-harness", "LOCK_RUNNER_HARNESS_PATH", valid + ("runner" to (runner + ("qualification_harness_path" to "wrong"))))
    output += Mutation("runner-policy", "LOCK_RUNNER_POLICY_PATH", valid + ("runner" to (runner + ("device_policy_path" to "wrong"))))
    output += Mutation("runner-digest", "LOCK_RUNNER_DIGEST:runner_image_manifest_sha256:ENCODING", valid + ("runner" to (runner + ("runner_image_manifest_sha256" to "bad"))))
    output += Mutation("runner-missing", "LOCK_RUNNER_FIELDS", valid + ("runner" to (runner - "os_id")))
    output += Mutation("runner-extra", "LOCK_RUNNER_FIELDS", valid + ("runner" to (runner + ("extra" to 1))))

    val signer = objectValue(valid.getValue("signer"), "MUTATION_SIGNER")
    output += Mutation("signer-logical", "LOCK_SIGNER_LOGICAL_ID", valid + ("signer" to (signer + ("logical_key_id" to "INVALID"))))
    output += Mutation("signer-version", "LOCK_SIGNER_VERSION_ID", valid + ("signer" to (signer + ("key_version_id" to "bad key"))))
    output += Mutation("signer-digest", "LOCK_SIGNER_DIGEST:certificate_der_sha256:ENCODING", valid + ("signer" to (signer + ("certificate_der_sha256" to "bad"))))
    output += Mutation("signer-missing", "LOCK_SIGNER_FIELDS", valid + ("signer" to (signer - "spki_der_sha256")))
    output += Mutation("signer-extra", "LOCK_SIGNER_FIELDS", valid + ("signer" to (signer + ("extra" to 1))))
    return output
}

private fun fixtureContext(): FixtureContext {
    val static = InputComputer.compute(Canon.root).staticAssessmentTool
    val staticBytes = StrictJson.canonicalBytes(static)
    val resultSchemaBytes = Files.readAllBytes(
        Canon.root.resolve("packages/contracts/generated/evidence/android-qualification-result-v1.schema.json"),
    )
    val resultSchema = StrictJson.parseObject(resultSchemaBytes)
    return FixtureContext(
        runId = "AQEBAQEBAQEBAQEBAQEBAQ",
        assessedAt = "2026-08-01T00:00:00Z",
        qualificationInputBytes = StrictJson.canonicalBytes(validOwnerInput()),
        toolchainsBytes = Files.readAllBytes(Canon.root.resolve("scripts/build/toolchains.lock.json")),
        trustedTimeProofBytes = "fixture.trusted.time.proof".encodeToByteArray(),
        qualificationStaticToolBytes = staticBytes,
        toolchainsStaticToolBytes = staticBytes,
        qualificationResultSchemaBytes = resultSchemaBytes,
        sourceCommit = stringValue(resultSchema["x-bgow-source-base-commit"], "FIXTURE_SCHEMA_SOURCE_COMMIT"),
    )
}

private fun artifactFixtures() = listOf(
    ArtifactFixture("android-verifier-apk", "NONDEPLOYABLE-ANDROID-VERIFIER-APK-FIXTURE".encodeToByteArray()),
    ArtifactFixture("android-wallet-apk", "NONDEPLOYABLE-ANDROID-WALLET-APK-FIXTURE".encodeToByteArray()),
)

private const val RELEASE_TRIGGER_PATH =
    "infra/platform/local/locks/synthetic-release-run-context-v1.lock.json"
private const val TOOLCHAINS_TRIGGER_PATH = "scripts/build/toolchains.lock.json"
private const val OWNER_TRIGGER_PATH =
    "integration/mobile/android-qualification/locks/android-qualification-v1.lock.json"
private val RELEASE_TRIGGER_ORACLES = setOf("RUN_ID", "RELEASE_RUN_CONTEXT_SHA256")
private val EXECUTION_TRIGGER_ORACLES = setOf(
    "ANDROID_SDK", "RUNNER", "SIGNER", "MANAGED_DEVICE_PROVISIONING", "SPLIT_DNS_PRIVATE_DNS_DISABLED",
    "APP_LINK_VERIFICATION", "ADB_CLEAN_INSTALL", "ADB_IN_PLACE_UPGRADE", "ADB_ALLOWED_ROLLBACK",
    "TEARDOWN_STATE_REMOVAL", "WALLET_HARDWARE_KEY_BOUNDARIES", "VERIFIER_READERAUTH_KEY_BOUNDARY",
)

private data class TriggerFixtures(
    val releaseContext: ByteArray,
    val toolchains: ByteArray,
    val ownerInput: ByteArray,
)

private data class ReceiptProbeTarget(val selector: String, val target: String)

private fun receiptKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

private fun prepareSignedReceipt(root: Path, keyId: String, signer: KeyPair): ReceiptProbeTarget {
    val fixtures = prepareTriggerScratch(root)
    writeArtifact(root.resolve(RELEASE_TRIGGER_PATH), fixtures.releaseContext)
    writeArtifact(root.resolve(TOOLCHAINS_TRIGGER_PATH), fixtures.toolchains)
    writeArtifact(root.resolve(OWNER_TRIGGER_PATH), fixtures.ownerInput)

    val identity = "android-sdk-installation-receipt-v1"
    val selector = "ANDROID_SDK_INSTALLATION_RECEIPT"
    val target = "integration/mobile/android-qualification/results/$identity.dsse.json"
    val schema = mapOf(
        "additionalProperties" to false,
        "properties" to mapOf(
            "qualification_lock_sha256" to mapOf("pattern" to "^[0-9a-f]{64}${'$'}", "type" to "string"),
            "run_id" to mapOf("pattern" to "^[A-Za-z0-9_-]{22}${'$'}", "type" to "string"),
        ),
        "required" to listOf("qualification_lock_sha256", "run_id"),
        "type" to "object",
        "x-bgow-maximum-bytes" to 4096,
    )
    writeArtifact(
        root.resolve("packages/contracts/generated/evidence/$identity.schema.json"),
        StrictJson.canonicalBytes(schema),
    )
    val payload = StrictJson.canonicalBytes(
        mapOf(
            "qualification_lock_sha256" to Canon.independentSha256(fixtures.ownerInput),
            "run_id" to "AQEBAQEBAQEBAQEBAQEBAQ",
        ),
    )
    val payloadType = "application/vnd.bg-open-wallet.$identity+jcs"
    val typeBytes = payloadType.encodeToByteArray()
    val pae = "DSSEv1 ${typeBytes.size} $payloadType ${payload.size} ".encodeToByteArray() + payload
    val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(signer.private)
        update(pae)
        sign()
    }
    val envelope = mapOf(
        "payload" to Base64.getEncoder().encodeToString(payload),
        "payloadType" to payloadType,
        "signatures" to listOf(
            mapOf("keyid" to keyId, "sig" to Base64.getEncoder().encodeToString(signature)),
        ),
    )
    writeArtifact(root.resolve(target), StrictJson.canonicalBytes(envelope))
    return ReceiptProbeTarget(selector, target)
}

private fun installTestReceiptAuthority(root: Path, keyId: String, publicKey: ECPublicKey) {
    val probe = root.resolve("integration/mobile/android-qualification/qualification-trigger-probe-v1")
    val source = Files.readString(probe)
    val emptyMap = "RUNNER_RECEIPT_AUTHORITIES = {}"
    checkThat(source.countSubstring(emptyMap) == 1, "TEST_AUTHORITY_EMPTY_MAP_ANCHOR")
    val x = publicKey.w.affineX.toString(16).padStart(64, '0')
    val y = publicKey.w.affineY.toString(16).padStart(64, '0')
    val configuredMap = """RUNNER_RECEIPT_AUTHORITIES = {
    "$keyId": {
        "algorithm": "ECDSA_P256_SHA256_P1363",
        "public_x": "$x",
        "public_y": "$y",
    },
}"""
    Files.writeString(probe, source.replace(emptyMap, configuredMap))
    checkThat(probe.toFile().setExecutable(true), "TEST_AUTHORITY_PROBE_EXECUTABLE")
}

private fun loadReceiptScratch(root: Path): List<UnresolvedOracle> = UnresolvedQualification.load(
    root.resolve("integration/mobile/android-qualification/unresolved-qualification.tsv"),
    root,
    executableLookup = { true },
)

private fun runReceiptProbe(root: Path, receipt: ReceiptProbeTarget): Pair<Int, String> {
    val process = ProcessBuilder(
        root.resolve("integration/mobile/android-qualification/qualification-trigger-probe-v1").toString(),
        root.toString(),
        receipt.selector,
        receipt.target,
    ).directory(root.toFile()).redirectErrorStream(true).start()
    val output = process.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
    return process.waitFor() to output
}

private fun String.countSubstring(needle: String): Int = windowed(needle.length).count { it == needle }

private fun prepareTriggerScratch(root: Path): TriggerFixtures {
    listOf(
        "backlog/tasks/bgow-001.48 - Qualify-Android-APK-managed-device-and-hardware-key-boundaries.md",
        "baseline/versions.lock",
        "packages/contracts/generated/implementation-locks/android-qualification-v1.schema.json",
        "packages/contracts/generated/implementation-locks/synthetic-release-run-context-v1.schema.json",
        "packages/contracts/generated/implementation-locks/toolchains.schema.json",
        "integration/mobile/android-qualification/unresolved-qualification.tsv",
        "integration/mobile/android-qualification/qualification-harness-v1",
        "integration/mobile/android-qualification/qualification-trigger-probe-v1",
        "integration/mobile/android-qualification/device-policy-v1.jcs.json",
    ).forEach { copyTriggerFile(root, it) }

    fun fixtureDigest(label: String) = Canon.independentSha256(label.encodeToByteArray())
    val baselineDigest = Canon.independentSha256(Files.readAllBytes(root.resolve("baseline/versions.lock")))
    val runId = "AQEBAQEBAQEBAQEBAQEBAQ"
    val release = mapOf(
        "baseline_versions_lock_sha256" to baselineDigest,
        "bootstrap_compact_jws_sha256" to fixtureDigest("trigger-bootstrap-jws"),
        "bootstrap_signer_spki_sha256" to fixtureDigest("trigger-bootstrap-spki"),
        "execution_overlay" to "SYNTHETIC_E2E_V1",
        "expires_at" to "2026-09-01T00:00:00Z",
        "external_handoff_readiness_sha256" to fixtureDigest("trigger-external-handoff"),
        "final_reviewer_trust_set_sha256" to fixtureDigest("trigger-reviewer-trust"),
        "initial_trust_projection_jws_sha256" to fixtureDigest("trigger-trust-projection"),
        "key_provider_lock_sha256" to fixtureDigest("trigger-key-provider"),
        "owner_task" to "BGOW-001.50",
        "profile_id" to "onboarding-synthetic-v1",
        "run_id" to runId,
        "run_start" to "2026-08-31T00:00:00Z",
        "schema_version" to 1,
        "status" to "ACCEPTED_RELEASE_RUN_CONTEXT",
        "teardown_controller_artifact_sha256" to fixtureDigest("trigger-teardown-controller"),
        "teardown_trigger_installation_sha256" to fixtureDigest("trigger-teardown-installation"),
        "transport_lock_sha256" to fixtureDigest("trigger-transport-lock"),
        "transport_tls_root_der_sha256" to fixtureDigest("trigger-transport-root"),
    )
    val releaseBytes = StrictJson.canonicalBytes(release)

    val acceptedToolchains = StrictJson.parseObject(Files.readAllBytes(Canon.root.resolve(TOOLCHAINS_TRIGGER_PATH)))
    val rows = arrayValue(acceptedToolchains["toolchains"], "TRIGGER_TOOLCHAIN_ROWS").map {
        objectValue(it, "TRIGGER_TOOLCHAIN_ROW")
    } + mapOf(
        "artifact_sha256" to fixtureDigest("trigger-android-toolchain"),
        "tool_id" to "ANDROID",
        "version" to "2.4.0",
    )
    val acceptedWithAndroid = acceptedToolchains + (
        "toolchains" to rows.sortedBy { stringValue(it["tool_id"], "TRIGGER_TOOLCHAIN_ID") }
    )
    val toolchainsBytes = StrictJson.canonicalBytes(acceptedWithAndroid)

    val owner = validOwnerInput() + mapOf(
        "release_run_context_lock_sha256" to Canon.independentSha256(releaseBytes),
        "run_id" to runId,
        "toolchains_lock_sha256" to Canon.independentSha256(toolchainsBytes),
    )
    val ownerBytes = StrictJson.canonicalBytes(owner)
    return TriggerFixtures(releaseBytes, toolchainsBytes, ownerBytes)
}

private fun copyTriggerFile(root: Path, relative: String) {
    val source = Canon.root.resolve(relative)
    val target = root.resolve(relative)
    Files.createDirectories(target.parent)
    Files.write(target, Files.readAllBytes(source))
    if (Files.isExecutable(source)) checkThat(target.toFile().setExecutable(true), "TRIGGER_COPY_EXECUTABLE:$relative")
}

private fun writeArtifact(path: Path, bytes: ByteArray) {
    Files.createDirectories(path.parent)
    Files.write(path, bytes)
}

private fun writeExecutable(path: Path) {
    Files.createDirectories(path.parent)
    Files.writeString(path, "#!/usr/bin/env sh\nexit 0\n")
    checkThat(path.toFile().setExecutable(true), "TRIGGER_FAKE_EXECUTABLE:${path.fileName}")
}

private fun runHarness(command: String, expectedExit: Int, expectedText: String) {
    runHarnessAt(Canon.root, command, expectedExit, expectedText)
}

private fun runHarnessAt(
    root: Path,
    command: String,
    expectedExit: Int,
    expectedText: String,
    firstPath: Path? = null,
) {
    val process = ProcessBuilder(
        root.resolve("integration/mobile/android-qualification/qualification-harness-v1").toString(),
        command,
        root.toString(),
    ).directory(root.toFile()).redirectErrorStream(true).also { builder ->
        if (firstPath != null) {
            builder.environment()["PATH"] = firstPath.toString() + ":" + System.getenv("PATH").orEmpty()
        }
    }.start()
    val output = process.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
    val exit = process.waitFor()
    checkThat(if (expectedExit == 0) exit == 0 else exit != 0, "HARNESS_EXIT:$command:$exit:$output")
    checkThat(expectedText in output, "HARNESS_REASON:$command:$output")
}

private fun expectFailure(expected: String, context: String, action: () -> Unit) {
    val failure = runCatching(action).exceptionOrNull() ?: error("EXPECTED_FAILURE_NOT_REACHED:$context:$expected")
    checkThat(failure.message?.contains(expected) == true, "EXPECTED_FAILURE_REASON:$context:$expected:${failure.message}")
}

private fun checkThat(condition: Boolean, reason: String) {
    if (!condition) error(reason)
}

private fun withTempDirectory(label: String, body: (Path) -> Unit) {
    val buildScratch = Path.of("/work")
    val root = if (Files.isDirectory(buildScratch) && Files.isWritable(buildScratch)) {
        Files.createTempDirectory(buildScratch, "bgow-android-$label-")
    } else {
        Files.createTempDirectory("bgow-android-$label-")
    }
    try {
        body(root)
    } finally {
        Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
    }
}

fun main() {
    checkThat(regressions.map { it.name }.toSet() == Canon.testNames, "TEST_REGISTRY_MISMATCH")
    val filter = System.getenv("BGOW_ANDROID_QUALIFICATION_TEST_FILTER").orEmpty()
    val selected = if (filter.isBlank()) regressions else regressions.filter { it.name == filter }
    checkThat(selected.isNotEmpty(), "UNKNOWN_ANDROID_QUALIFICATION_TEST:$filter")
    selected.forEach { regression ->
        regression.body()
        println("ANDROID_QUALIFICATION_TEST PASS ${regression.name}")
    }
    println("ANDROID_QUALIFICATION_SUITE PASS tests=${selected.size}")
}
