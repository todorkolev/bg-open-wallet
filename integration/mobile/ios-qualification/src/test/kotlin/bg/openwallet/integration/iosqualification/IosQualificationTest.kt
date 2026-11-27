package bg.openwallet.integration.iosqualification

import bg.openwallet.infra.evidence.OpaqueReference
import bg.openwallet.infra.evidence.ProtectedAccessRequest
import bg.openwallet.infra.evidence.ProtectedObjectClass
import bg.openwallet.infra.evidence.ProtectedObjectRejection
import bg.openwallet.infra.evidence.ProtectedObjectRejectionReason
import bg.openwallet.infra.evidence.Sha256Digest
import bg.openwallet.infra.evidence.SyntheticEvidenceComposition
import bg.openwallet.infra.evidence.WorkforceMappingProtectedRetention
import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Base64

private data class Regression(val name: String, val body: () -> Unit)

private object Canon {
    private val sealedRoot = Path.of("/workspace")
    val root: Path = if (Files.isRegularFile(sealedRoot.resolve("settings.gradle.kts"))) sealedRoot else Path.of("../../..").toAbsolutePath().normalize()
    val module: Path = root.resolve("integration/mobile/ios-qualification")
    val schemaBytes: ByteArray = Files.readAllBytes(root.resolve("packages/contracts/generated/implementation-locks/apple-development-signing-v1.schema.json"))
    val schema: Map<String, Any?> = StrictJson.parseObject(schemaBytes)
    val requiredFields: List<String> = arrayValue(schema["required"], "CANON_REQUIRED").map { stringValue(it, "CANON_REQUIRED_FIELD") }
    val testNames = setOf(
        "swift-package-contract-and-lane",
        "owner-validator-covers-all-47-fields-and-prohibitions",
        "unresolved-ledger-has-row-specific-authenticated-triggers",
        "simulator-tar-is-deterministic-and-independent-oracle-valid",
        "der-algorithms-and-unique-path-validation-are-binding",
        "cms-content-signer-and-unique-path-validation-are-binding",
        "protected-store-contract-is-bound-and-expiring",
        "unresolved-state-denies-signing-release-and-pass",
        "mobsf-artifact-schema-validation-is-load-bearing",
        "wrong-tool-or-nonpass-stops-before-downstream-stages",
        "obligations-are-total-and-executable",
    )
    fun resource(name: String): ByteArray = Base64.getDecoder().decode(Files.readString(module.resolve("src/test/resources/$name.b64")).trim())
}

private val regressions = listOf(
    Regression("swift-package-contract-and-lane") {
        val manifest = Files.readString(Canon.root.resolve("apps/ios-wallet/Package.swift"))
        checkThat(manifest.startsWith("// swift-tools-version: 6.2\n"), "SWIFT_TOOLS_VERSION")
        checkThat("platforms: [.iOS(.v17)]" in manifest, "SWIFT_IOS_MINIMUM")
        checkThat("dependencies: []" in manifest, "SWIFT_DEPENDENCIES_NOT_EMPTY")
        checkThat("swiftLanguageModes: [.v6]" in manifest, "SWIFT_LANGUAGE_MODE")
        checkThat(Files.notExists(Canon.root.resolve("apps/ios-wallet/Package.resolved")), "PACKAGE_RESOLVED_MUST_NOT_EXIST")
        val build = Files.readString(Canon.module.resolve("build.gradle.kts"))
        checkThat("swift\", \"test\", \"--package-path\", \"apps/ios-wallet" in build, "SWIFT_GRADLE_LANE")
        checkThat("val iosQualificationCheck = tasks.named(\"check\")" in build, "MODULE_CHECK_HOOK")
    },
    Regression("owner-validator-covers-all-47-fields-and-prohibitions") {
        checkThat(Canon.requiredFields.size == 47 && Canon.requiredFields.distinct().size == 47, "OWNER_REQUIRED_FIELD_COUNT")
        val valid = validOwnerInput(); val bytes = StrictJson.canonicalBytes(valid)
        val parsed = OwnerLockValidator.validate(bytes, Canon.schemaBytes)
        OwnerLockValidator.validateRepositoryBindings(parsed, Canon.root, PACKAGE_FIXTURE)
        val oneFieldOptionalSchema = Canon.schema + ("required" to Canon.requiredFields.dropLast(1))
        expectFailure("LOCK_REQUIRED_47_FIELDS", "OWNER_SCHEMA_MUST_STILL_NAME_EXACTLY_47_FIELDS") {
            OwnerLockValidator.validate(
                StrictJson.canonicalBytes(valid - Canon.requiredFields.last()),
                StrictJson.canonicalBytes(oneFieldOptionalSchema),
            )
        }
        val schemaMutations = schemaConstraintMutations(valid)
        checkThat(schemaMutations.map { it.name }.distinct().size == schemaMutations.size, "SCHEMA_MUTATION_NAMES_NOT_UNIQUE")
        schemaMutations.forEach { mutation ->
            expectFailure(mutation.reason, "SCHEMA_CONSTRAINT:${mutation.name}") {
                OwnerLockValidator.validate(StrictJson.canonicalBytes(mutation.value), Canon.schemaBytes)
            }
        }
        schemaMaxLengthIsolationCases().forEach { (name, maximum) ->
            expectFailure("LOCK_SCHEMA_MAX_LENGTH", "SCHEMA_MAX_LENGTH:$name") {
                SchemaValidator.validate("X".repeat(maximum + 1), mapOf("type" to "string", "maxLength" to maximum.toLong()), name)
            }
        }
        expectFailure("LOCK_MAXIMUM_BYTES", "EMPTY_OWNER") { OwnerLockValidator.validate(byteArrayOf(), Canon.schemaBytes) }
        expectFailure("LOCK_MAXIMUM_BYTES", "OVERSIZED_OWNER") { OwnerLockValidator.validate(ByteArray(1_048_577) { ' '.code.toByte() }, Canon.schemaBytes) }
        expectFailure("LOCK_NOT_RFC8785_JCS", "NONCANONICAL") {
            OwnerLockValidator.validate(" ${StrictJson.canonical(valid)}".encodeToByteArray(), Canon.schemaBytes)
        }
        expectFailure("JSON_DUPLICATE_MEMBER", "DUPLICATE") {
            OwnerLockValidator.validate("{\"schema_version\":1,\"schema_version\":1}".encodeToByteArray(), Canon.schemaBytes)
        }
        expectFailure("JSON_FLOAT_PROHIBITED", "FLOAT") {
            OwnerLockValidator.validate("{\"schema_version\":1.0}".encodeToByteArray(), Canon.schemaBytes)
        }
        expectFailure("LOCK_ZERO_DIGEST", "ZERO_DIGEST") {
            OwnerLockValidator.validate(StrictJson.canonicalBytes(valid + ("baseline_versions_lock_sha256" to "0".repeat(64))), Canon.schemaBytes)
        }
        setOf("PENDING", "TBD", "TODO", "PLACEHOLDER", "UNRESOLVED").forEach { placeholder ->
            expectFailure("LOCK_PLACEHOLDER_VALUE:$placeholder", "PLACEHOLDER:$placeholder") {
                OwnerLockValidator.validate(StrictJson.canonicalBytes(valid + ("xcode_build_id" to placeholder)), Canon.schemaBytes)
            }
        }
        OwnerLockValidator.forbiddenNames.forEach { field ->
            val nested = valid + ("static_assessment_tool" to (objectValue(valid.getValue("static_assessment_tool"), "STATIC_TOOL") + (field to "forbidden")))
            expectFailure("LOCK_FORBIDDEN_POST_SIGN_FIELD:$field", "FORBIDDEN_NESTED:$field") {
                OwnerLockValidator.validate(StrictJson.canonicalBytes(nested), Canon.schemaBytes)
            }
        }
        semanticOwnerMutations(valid).forEach { mutation ->
            expectFailure(mutation.reason, "SEMANTIC_BINDING:${mutation.name}") {
                OwnerLockValidator.validate(StrictJson.canonicalBytes(mutation.value), Canon.schemaBytes)
            }
        }
        val parsedStatic = OwnerLockValidator.validate(bytes, Canon.schemaBytes)
        repositoryBindingMutations(parsedStatic).forEach { mutation ->
            expectFailure(mutation.reason, "REPOSITORY_BINDING:${mutation.name}") {
                OwnerLockValidator.validateRepositoryBindings(mutation.value, Canon.root, PACKAGE_FIXTURE)
            }
        }
        checkThat(Files.notExists(Canon.module.resolve("locks/apple-development-signing-v1.lock.json")), "ACCEPTED_OWNER_INSTANCE_EMITTED")
    },
    Regression("unresolved-ledger-has-row-specific-authenticated-triggers") {
        val ledger = Canon.module.resolve("unresolved-qualification.tsv")
        val initial = UnresolvedQualification.load(ledger)
        checkThat(initial.size == 14 && initial.all { it.missingInput.isNotBlank() && it.reason.isNotBlank() }, "UNRESOLVED_LEDGER_TOTAL")
        withTempDirectory("ledger-bindings") { scratch ->
            val canonical = Files.readString(ledger)
            listOf(
                Triple("infra/platform/local/locks/synthetic-release-run-context-v1.lock.json", "wrong/context.json", "UNRESOLVED_ARTIFACT_TRIGGER_BINDING:RUN_ID"),
                Triple("codesign,otool,plutil,security,xcodebuild,xcrun", "codesign", "UNRESOLVED_EXECUTABLE_TRIGGER_BINDING:APPLE_VERIFIER_TOOLS"),
                Triple("integration/mobile/ios-qualification/results/apple-toolchain-run-receipt-v1.dsse.json", "integration/mobile/ios-qualification/results/unrelated.dsse.json", "UNRESOLVED_EXECUTION_TRIGGER_BINDING:APPLE_TOOLCHAIN_RUN"),
            ).forEachIndexed { index, (accepted, replacement, reason) ->
                val mutated = scratch.resolve("ledger-$index.tsv")
                Files.writeString(mutated, canonical.replaceFirst(accepted, replacement))
                expectFailure(reason, "ROW_SPECIFIC_TRIGGER:$index") { UnresolvedQualification.load(mutated) }
            }
            val duplicate = scratch.resolve("ledger-duplicate.tsv")
            val lines = canonical.lines().filter(String::isNotEmpty)
            Files.writeString(duplicate, (lines + lines.last()).joinToString("\n", postfix = "\n"))
            expectFailure("UNRESOLVED_REQUIRED_ORACLE_MISSING", "DUPLICATE_ORACLE_ID") {
                UnresolvedQualification.load(duplicate)
            }
        }
        val releaseRows = initial.filter { it.triggerSelector == "RELEASE_RUN_CONTEXT" }
        val packageRow = initial.single { it.triggerSelector == "PACKAGE_RESOLVED" }
        val executionRows = initial.filter { it.triggerKind == TriggerKind.EXECUTION_EVIDENCE }
        val afterRelease = UnresolvedQualification.load(ledger) { it.triggerSelector == "RELEASE_RUN_CONTEXT" }
        checkThat(releaseRows.all { row -> afterRelease.none { it.oracle == row.oracle } }, "RELEASE_TRIGGER_DID_NOT_CLEAR_OWN_ROWS")
        checkThat(afterRelease.any { it.oracle == packageRow.oracle } && executionRows.all { row -> afterRelease.any { it.oracle == row.oracle } }, "RELEASE_TRIGGER_CLEARED_UNRELATED_ROW")
        val afterOwnerFixture = UnresolvedQualification.load(ledger) { it.triggerKind == TriggerKind.ARTIFACT }
        checkThat(executionRows.all { row -> afterOwnerFixture.any { it.oracle == row.oracle } }, "SCHEMA_VALID_OWNER_CLEARED_EXECUTION_ROW")
        val suppliedTools = setOf("codesign")
        val partialTools = UnresolvedQualification.load(ledger) { row -> row.triggerKind == TriggerKind.EXECUTABLE_SET && row.triggerTarget.split(',').all { it in suppliedTools } }
        checkThat(partialTools.any { it.oracle == "APPLE_VERIFIER_TOOLS" }, "PARTIAL_EXECUTABLE_SET_RESOLVED")
        withTempDirectory("receipt-auth") { scratch ->
            prepareReceiptScratch(scratch)
            val keyId = "TEST-ONLY-IOS-RUNNER-AUTHORITY"
            val signer = p256KeyPair()
            val receipt = writeSignedReceipt(scratch, "APPLE_TOOLCHAIN_RUN_RECEIPT", "apple-toolchain-run-receipt-v1", keyId, signer)
            val noAuthority = runProbe(scratch, receipt.first, receipt.second)
            checkThat(noAuthority.first != 0 && "execution-evidence no authority configured" in noAuthority.second, "EMPTY_AUTHORITY_REASON:${noAuthority.second}")
            configureReceiptAuthority(scratch, keyId, signer.public as ECPublicKey)
            val valid = runProbe(scratch, receipt.first, receipt.second)
            checkThat(valid.first == 0, "CONFIGURED_AUTHORITY_VALID_SIGNATURE:${valid.second}")
        }
        withTempDirectory("receipt-wrong-key") { scratch ->
            prepareReceiptScratch(scratch)
            val keyId = "TEST-ONLY-IOS-WRONG-KEY"
            val authority = p256KeyPair(); val different = p256KeyPair()
            val receipt = writeSignedReceipt(scratch, "APPLE_TOOLCHAIN_RUN_RECEIPT", "apple-toolchain-run-receipt-v1", keyId, different)
            configureReceiptAuthority(scratch, keyId, authority.public as ECPublicKey)
            val result = runProbe(scratch, receipt.first, receipt.second)
            checkThat(result.first != 0 && "execution-evidence signature verification failed" in result.second, "WRONG_KEY_SIGNATURE_REASON:${result.second}")
            checkThat("algorithm" !in result.second, "WRONG_KEY_REPORTED_ALGORITHM")
        }
        withTempDirectory("receipt-cardinality") { scratch ->
            prepareReceiptScratch(scratch)
            val keyId = "TEST-ONLY-IOS-RECEIPT-CARDINALITY"
            val signer = p256KeyPair()
            val receipt = writeSignedReceipt(scratch, "APPLE_TOOLCHAIN_RUN_RECEIPT", "apple-toolchain-run-receipt-v1", keyId, signer)
            configureReceiptAuthority(scratch, keyId, signer.public as ECPublicKey)
            val receiptPath = scratch.resolve(receipt.second)
            val envelope = StrictJson.parseObject(Files.readAllBytes(receiptPath))
            val signatures = arrayValue(envelope["signatures"], "RECEIPT_SIGNATURES")
            Files.write(receiptPath, StrictJson.canonicalBytes(envelope + ("signatures" to listOf(signatures.single(), signatures.single()))))
            val result = runProbe(scratch, receipt.first, receipt.second)
            checkThat(result.first != 0 && "execution-evidence signature shape" in result.second, "RECEIPT_SIGNATURE_CARDINALITY:${result.second}")
        }
    },
    Regression("simulator-tar-is-deterministic-and-independent-oracle-valid") {
        withTempDirectory("simulator-tar") { scratch ->
            val app = scratch.resolve("input.app"); Files.createDirectories(app.resolve("Frameworks"))
            Files.copy(Canon.root.resolve("apps/ios-wallet/BGOpenWalletApp/Info.plist"), app.resolve("Info.plist"))
            Files.write(app.resolve("BGOpenWallet"), byteArrayOf(0xcf.toByte(), 0xfa.toByte(), 0xed.toByte(), 0xfe.toByte(), 1, 2, 3))
            Files.writeString(app.resolve("Frameworks/data.txt"), "deterministic simulator fixture")
            Files.createSymbolicLink(app.resolve("data-link"), Path.of("Frameworks/data.txt"))
            val first = scratch.resolve("first.app.tar"); val second = scratch.resolve("second.app.tar")
            runProcess(Canon.root, listOf(Canon.module.resolve("simulator-tar-producer-v1").toString(), app.toString(), first.toString()), 0, "")
            runProcess(Canon.root, listOf(Canon.module.resolve("simulator-tar-producer-v1").toString(), app.toString(), second.toString()), 0, "")
            val bytes = Files.readAllBytes(first)
            checkThat(bytes.contentEquals(Files.readAllBytes(second)), "SIMULATOR_TAR_NOT_DETERMINISTIC")
            checkThat(bytes.takeLast(1024).all { it == 0.toByte() } && (bytes.size == 1024 || bytes.dropLast(1024).takeLast(512).any { it != 0.toByte() }), "SIMULATOR_TAR_TERMINATION")
            val validator = "from pathlib import Path; from scripts.release.archives import validate_simulator_tar_archive; r=validate_simulator_tar_archive(Path(r'${first}').read_bytes()); assert r['entries']==6"
            runProcess(Canon.root, listOf("python3", "-c", validator), 0, "")
            val broken = scratch.resolve("broken.app.tar"); Files.write(broken, bytes + ByteArray(512))
            val negative = runProcess(Canon.root, listOf("python3", "-c", "from pathlib import Path; from scripts.release.archives import validate_simulator_tar_archive; validate_simulator_tar_archive(Path(r'${broken}').read_bytes())"), 1, "exactly 2")
            checkThat("exactly 2" in negative, "SIMULATOR_ORACLE_NEGATIVE_REASON")
            val collision = scratch.resolve("collision.app"); Files.createDirectories(collision)
            Files.writeString(collision.resolve("Case.txt"), "first"); Files.writeString(collision.resolve("case.txt"), "second")
            runProcess(Canon.root, listOf(Canon.module.resolve("simulator-tar-producer-v1").toString(), collision.toString(), scratch.resolve("collision.tar").toString()), 1, "path collision")
        }
    },
    Regression("der-algorithms-and-unique-path-validation-are-binding") {
        val root = Canon.resource("root"); val intermediate = Canon.resource("intermediate"); val leaf = Canon.resource("code")
        val algorithms = AppleDerValidator.algorithms(leaf)
        checkThat(algorithms.spkiOid == "1.2.840.10045.2.1" && algorithms.spkiParameters != "ABSENT", "LEAF_SPKI_ALGORITHM")
        checkThat(algorithms.signature.startsWith("1.2.840.113549.1.1.11:"), "LEAF_SIGNATURE_ALGORITHM")
        val cert = AppleDerValidator.certificate(leaf); val start = cert.notBefore.toInstant().plusSeconds(1); val end = cert.notAfter.toInstant().minusSeconds(1)
        val path = AppleDerValidator.uniquePath(listOf(leaf, intermediate, root), sha256(leaf), setOf(sha256(root)), start, end, true)
        checkThat(path == listOf(sha256(leaf), sha256(intermediate), sha256(root)), "CODE_SIGN_PATH_ORDER")
        expectFailure("CERTIFICATE_PATH_NOT_UNIQUE:0", "UNREVIEWED_ANCHOR") {
            AppleDerValidator.uniquePath(listOf(leaf, intermediate, root), sha256(leaf), setOf("a".repeat(64)), start, end, true)
        }
        expectFailure("CERTIFICATE_PATH_DUPLICATE_DER", "DUPLICATE_CERTIFICATE") {
            AppleDerValidator.uniquePath(listOf(leaf, intermediate, root, root), sha256(leaf), setOf(sha256(root)), start, end, true)
        }
        val twoPathLeaf = Canon.resource("two-path-leaf")
        val intermediateA = Canon.resource("intermediate-a"); val intermediateB = Canon.resource("intermediate-b")
        val rootA = Canon.resource("root-a"); val rootB = Canon.resource("root-b")
        val twoPathCertificate = AppleDerValidator.certificate(twoPathLeaf)
        expectFailure("CERTIFICATE_PATH_NOT_UNIQUE:2", "TWO_DISTINCT_VALID_PATHS") {
            AppleDerValidator.uniquePath(
                listOf(twoPathLeaf, intermediateA, intermediateB, rootA, rootB), sha256(twoPathLeaf),
                setOf(sha256(rootA), sha256(rootB)), twoPathCertificate.notBefore.toInstant().plusSeconds(1),
                twoPathCertificate.notAfter.toInstant().minusSeconds(1), true,
            )
        }
        val pathLengthLeaf = Canon.resource("pathlen-leaf"); val pathLengthIntermediate = Canon.resource("pathlen-intermediate")
        val pathLengthRoot = Canon.resource("root-pathlen0"); val pathLengthCertificate = AppleDerValidator.certificate(pathLengthLeaf)
        expectFailure("CERTIFICATE_PATH_LENGTH_CONSTRAINT", "ROOT_PATHLEN_ZERO_FORBIDS_INTERMEDIATE") {
            AppleDerValidator.uniquePath(
                listOf(pathLengthLeaf, pathLengthIntermediate, pathLengthRoot), sha256(pathLengthLeaf), setOf(sha256(pathLengthRoot)),
                pathLengthCertificate.notBefore.toInstant().plusSeconds(1), pathLengthCertificate.notAfter.toInstant().minusSeconds(1), true,
            )
        }
        val certificate = Der.parse(leaf); val outer = certificate.children[1].encoded
        expectFailure("CERTIFICATE_DER_SHAPE", "CERTIFICATE_FOUR_TOP_LEVEL_CHILDREN") {
            AppleDerValidator.algorithms(Der.wrap(0x30, certificate.content + certificate.children.last().encoded))
        }
        val outerAlgorithm = certificate.children[1]
        expectFailure("DER_ALGORITHM_IDENTIFIER", "ALGORITHM_IDENTIFIER_THREE_CHILDREN") {
            Der.algorithm(Der.parse(Der.wrap(0x30, outerAlgorithm.content + outerAlgorithm.children.last().encoded)))
        }
        val index = leaf.indexOfSlice(outer); checkThat(index > 0, "OUTER_ALGORITHM_MUTATION_TARGET")
        val mismatch = leaf.clone(); mismatch[index + 4] = (mismatch[index + 4].toInt() xor 1).toByte()
        expectFailure("CERTIFICATE_TBS_OUTER_ALGORITHM_MISMATCH", "TBS_OUTER_ALGORITHM") { AppleDerValidator.algorithms(mismatch) }
    },
    Regression("cms-content-signer-and-unique-path-validation-are-binding") {
        val cms = Canon.resource("profile")
        // The signed test profile embeds the original plist as an immutable fixture.
        val content = Files.readAllBytes(Canon.module.resolve("src/test/resources/signed-profile-content.plist"))
        val root = Canon.resource("root"); val intermediate = Canon.resource("intermediate")
        val rootCertificate = AppleDerValidator.certificate(root); val start = rootCertificate.notBefore.toInstant().plusSeconds(1)
        val end = AppleDerValidator.certificate(Canon.resource("code")).notAfter.toInstant().minusSeconds(1)
        val result = AppleCmsValidator.validate(cms, content, setOf(sha256(root)), start, end, listOf(root))
        checkThat(result.content.contentEquals(content) && result.orderedChain.last() == sha256(root), "CMS_CONTENT_OR_PATH")
        checkThat(result.signerInfoSha256.matches(Regex("^[0-9a-f]{64}$")) && result.signerCertificateSha256 == result.orderedChain.first(), "CMS_DIGEST_BINDINGS")
        expectFailure("CMS_EXACT_EMBEDDED_CONTENT", "CMS_WRONG_CONTENT") {
            AppleCmsValidator.validate(cms, content + 0, setOf(sha256(root)), start, end, listOf(root))
        }
        val parsed = Der.parse(cms); val signature = findCmsSignatureOctets(parsed); val offset = cms.lastIndexOfSlice(signature.encoded)
        checkThat(offset > 0, "CMS_SIGNATURE_MUTATION_TARGET")
        val tampered = cms.clone(); tampered[offset + signature.encoded.size - 1] = (tampered[offset + signature.encoded.size - 1].toInt() xor 1).toByte()
        expectFailure("CMS_SIGNATURE_INVALID", "CMS_SIGNATURE_TAMPER") {
            AppleCmsValidator.validate(tampered, content, setOf(sha256(root)), start, end, listOf(root))
        }
        expectFailure("CMS_SIGNER_INFO_CARDINALITY", "CMS_TWO_SIGNER_INFOS") {
            AppleCmsValidator.validate(cmsWithDuplicateSignerInfo(cms), content, setOf(sha256(root)), start, end, listOf(root))
        }
        listOf(
            Triple(CmsStructureMutation.CONTENT_INFO_EXTRA, "CMS_CONTENT_INFO", "CMS_CONTENT_INFO_THREE_CHILDREN"),
            Triple(CmsStructureMutation.SIGNED_DATA_EXTRA, "CMS_SIGNED_DATA_CARDINALITY", "CMS_TWO_SIGNED_DATA_VALUES"),
            Triple(CmsStructureMutation.ECONTENT_INFO_EXTRA, "CMS_ECONTENT_TYPE_OR_DETACHED", "CMS_ECONTENT_INFO_THREE_CHILDREN"),
            Triple(CmsStructureMutation.ECONTENT_EXTRA, "CMS_ECONTENT_CARDINALITY", "CMS_TWO_ENCAPSULATED_CONTENT_VALUES"),
            Triple(CmsStructureMutation.CERTIFICATE_CONTAINER_EXTRA, "CMS_CERTIFICATE_CONTAINER_CARDINALITY", "CMS_TWO_CERTIFICATE_CONTAINERS"),
            Triple(CmsStructureMutation.SIGNED_ATTRIBUTES_EXTRA, "CMS_SIGNED_ATTRIBUTES_CARDINALITY", "CMS_TWO_SIGNED_ATTRIBUTE_SETS"),
        ).forEach { (mutation, reason, context) ->
            expectFailure(reason, context) {
                AppleCmsValidator.validate(cmsWithStructureMutation(cms, mutation), content, setOf(sha256(root)), start, end, listOf(root))
            }
        }
        val parts = cmsCardinalityParts(cms)
        val firstAttribute = parts.signedAttributes.children.first()
        expectFailure("CMS_SIGNED_ATTRIBUTE_SHAPE", "CMS_SIGNED_ATTRIBUTE_THREE_CHILDREN") {
            AppleCmsValidator.signedAttributeMap(
                listOf(Der.parse(Der.wrap(0x30, firstAttribute.content + firstAttribute.children.last().encoded))),
            )
        }
        expectFailure("CMS_SIGNED_ATTRIBUTE_DUPLICATE_OID", "CMS_DUPLICATE_SIGNED_ATTRIBUTE_OID") {
            AppleCmsValidator.signedAttributeMap(parts.signedAttributes.children + parts.signedAttributes.children.first())
        }
        val attributes = AppleCmsValidator.signedAttributeMap(parts.signedAttributes.children)
        listOf(
            Triple("1.2.840.113549.1.9.3", "CMS_CONTENT_TYPE_ATTRIBUTE", "CMS_CONTENT_TYPE_TWO_VALUES"),
            Triple("1.2.840.113549.1.9.4", "CMS_MESSAGE_DIGEST_ATTRIBUTE", "CMS_MESSAGE_DIGEST_TWO_VALUES"),
        ).forEach { (oid, reason, context) ->
            val original = attributes.getValue(oid)
            val doubled = Der.parse(Der.wrap(original.tag, original.content + original.children.first().encoded))
            expectFailure(reason, context) {
                AppleCmsValidator.exactlyOneAttributeValue(attributes + (oid to doubled), oid, "UNREACHABLE", reason)
            }
        }
        expectFailure("CMS_SIGNER_CERTIFICATE_NOT_UNIQUE", "CMS_TWO_MATCHING_SIGNER_CERTIFICATES") {
            val signer = AppleCmsValidator.uniqueSignerCertificate(parts.embeddedCertificates, parts.signerId)
            val signerBytes = parts.embeddedCertificates.single { sha256(it) == sha256(signer.encoded) }
            AppleCmsValidator.uniqueSignerCertificate(parts.embeddedCertificates + signerBytes, parts.signerId)
        }
    },
    Regression("protected-store-contract-is-bound-and-expiring") {
        val composition = SyntheticEvidenceComposition.provision(
            runId = RUN_ID,
            keyCataloguePath = Canon.root.resolve("infra/key-management/catalogue.json"),
            counterpartDeclarationPath = Canon.root.resolve("integration/control-plane/observability-evidence/required-counterpart-artefact.json"),
        )
        val store = composition.protectedObjects(); val issuer = composition.broker.provisionStaticCatalogue()
        val reviewer = issuer.issue("spiffe://bg-open-wallet.test/reviewer/mobile-release")
        val unrelated = issuer.issue("spiffe://bg-open-wallet.test/runner/android-qualification")
        val mapping = "{\"mapping\":\"protected-test-only\"}".encodeToByteArray(); val digest = sha256(mapping)
        val created = Instant.parse("2026-09-01T00:00:00Z")
        val record = store.submit(
            ProtectedObjectClass.APPLE_TRUST_REVIEW_WORKFORCE_MAPPING.wireName,
            OpaqueReference.of(RUN_ID), Sha256Digest.of(digest), created, WorkforceMappingProtectedRetention,
            ByteArrayInputStream(mapping),
        )
        checkThat(record.retentionUntil == created.plus(Duration.ofDays(180)), "MAPPING_RETENTION_NOT_180_DAYS")
        val public = store.publicObject(digest); checkThat(public.status == 404 && public.cacheControl == "private,no-store", "MAPPING_PUBLIC_ORACLE")
        val request = ProtectedAccessRequest(reviewer, RUN_ID, digest, "MOBILE_RELEASE_AUDITOR", created.plusSeconds(300))
        store.read(request, created.plusSeconds(1)).use { response ->
            checkThat(response.cacheControl == "private,no-store" && response.openStream().readAllBytes().contentEquals(mapping), "MAPPING_AUDITOR_READ")
        }
        expectProtected(ProtectedObjectRejectionReason.UNAUTHORISED_WORKLOAD, "MAPPING_UNAUTHORISED") {
            store.read(ProtectedAccessRequest(unrelated, RUN_ID, digest, "MOBILE_RELEASE_AUDITOR", created.plusSeconds(300)), created.plusSeconds(1))
        }
        expectProtected(ProtectedObjectRejectionReason.WRONG_PURPOSE, "MAPPING_WRONG_PURPOSE") {
            store.read(ProtectedAccessRequest(reviewer, RUN_ID, digest, "IOS_PHYSICAL_QUALIFICATION_REVERIFY", created.plusSeconds(300)), created.plusSeconds(1))
        }
        val attestationKey = p256KeyPair(); val publicPayload = "public-unlinkable-attestation".encodeToByteArray()
        val publicSignature = Signature.getInstance("SHA256withECDSA").run { initSign(attestationKey.private); update(publicPayload); sign() }
        checkThat(store.reconcileRetention(record.retentionUntil.minusNanos(1)).deleted.isEmpty(), "MAPPING_EARLY_ERASURE")
        val deletion = store.reconcileRetention(record.retentionUntil); checkThat(deletion.deleted.single().wrappedDekDeleted && store.record(digest) == null, "MAPPING_CRYPTO_ERASURE")
        val stillVerifies = Signature.getInstance("SHA256withECDSA").run { initVerify(attestationKey.public); update(publicPayload); verify(publicSignature) }
        checkThat(stillVerifies, "PUBLIC_ATTESTATION_DEPENDED_ON_ERASED_MAPPING")
    },
    Regression("unresolved-state-denies-signing-release-and-pass") {
        val rows = UnresolvedQualification.load(Canon.module.resolve("unresolved-qualification.tsv"))
        AdmissionOperation.entries.forEach { operation ->
            expectFailure(operation.rejection, "ADMISSION:${operation.name}") { UnresolvedQualification.admit(rows, operation) }
        }
        runHarness("verify-unresolved", 0, "IOS_QUALIFICATION_UNRESOLVED_ENFORCED:14")
        runHarness("physical-signing", 1, "UNRESOLVED_QUALIFICATION_PHYSICAL_IPA_SIGNING_VERIFICATION")
        runHarness("release-aggregation", 1, "UNRESOLVED_QUALIFICATION_RELEASE_AGGREGATION")
        runHarness("pass-claim", 1, "UNRESOLVED_QUALIFICATION_PASS_CLAIM")
    },
    Regression("mobsf-artifact-schema-validation-is-load-bearing") {
        val context = mobSfFixtureContext(); val authoritative = authoritativeMobSfBytes(context)
        fun produce(adversary: MobSfFixtureAdversary) = MobSfFixtureProducer.produce(
            context, authoritative, authoritative, authoritative, "PASS", mutableListOf(), adversary,
        )
        expectFailure("MOBILE_STATIC_ASSESSMENT_REQUEST_SCHEMA_INVALID:LOCK_SCHEMA_REQUIRED", "MOBSF_REQUEST_SCHEMA") {
            produce(MobSfFixtureAdversary(request = { it - "artifact_filename" }))
        }
        expectFailure("MOBILE_STATIC_ASSESSMENT_RESULT_SCHEMA_INVALID:LOCK_SCHEMA_REQUIRED", "MOBSF_RESULT_SCHEMA") {
            produce(MobSfFixtureAdversary(normalizedResult = { it - "counts" }))
        }
        expectFailure("IOS_QUALIFICATION_RESULT_SCHEMA_INVALID:LOCK_SCHEMA_REQUIRED", "IOS_QUALIFICATION_RESULT_SCHEMA") {
            produce(MobSfFixtureAdversary(qualificationPayload = { it - "code_objects" }))
        }
    },
    Regression("wrong-tool-or-nonpass-stops-before-downstream-stages") {
        val context = mobSfFixtureContext(); val authoritative = authoritativeMobSfBytes(context)
        val trace = mutableListOf<ProducerStage>(); val output = MobSfFixtureProducer.produce(context, authoritative, authoritative, authoritative, "PASS", trace)
        checkThat(trace == ProducerStage.entries && output.normalizedResult["outcome"] == "PASS", "MOBSF_POSITIVE_ORDER")
        checkThat(StrictJson.canonicalBytes(output.normalizedResult["static_assessment_tool"]).contentEquals(authoritative), "MOBSF_TOOL_NOT_BYTE_IDENTICAL")
        checkThat(output.request["artifact_filename"] == "ios-wallet-physical-ipa.ipa", "MOBSF_REQUEST_ARTIFACT_IDENTITY")
        checkThat(output.qualificationPayload["static_assessment_result_sha256"] == sha256(StrictJson.canonicalBytes(output.normalizedResult)), "IOS_RESULT_MOBSF_BINDING")
        checkThat(output.dsse["payloadType"] == "application/vnd.bg-open-wallet.ios-qualification-result.v1+jcs", "IOS_RESULT_PAYLOAD_TYPE")
        val wrongTrace = mutableListOf<ProducerStage>()
        expectFailure("STATIC_ASSESSMENT_TOOL_RESULT_BYTES_MISMATCH", "MOBSF_WRONG_TOOL") {
            MobSfFixtureProducer.produce(context, authoritative, authoritative, StrictJson.canonicalBytes(mapOf("tool_id" to "MOBSF")), "PASS", wrongTrace)
        }
        checkThat(ProducerStage.IOS_DSSE_QUALIFICATION_RESULT !in wrongTrace && ProducerStage.NATIVE_EVIDENCE !in wrongTrace, "WRONG_TOOL_REACHED_DOWNSTREAM")
        val failTrace = mutableListOf<ProducerStage>()
        expectFailure("STATIC_ASSESSMENT_OUTCOME_NOT_PASS", "MOBSF_NONPASS") {
            MobSfFixtureProducer.produce(context, authoritative, authoritative, authoritative, "FAIL", failTrace)
        }
        checkThat(ProducerStage.IOS_DSSE_QUALIFICATION_RESULT !in failTrace && ProducerStage.NATIVE_EVIDENCE !in failTrace, "NONPASS_REACHED_DOWNSTREAM")
    },
    Regression("obligations-are-total-and-executable") {
        val lines = Files.readAllLines(Canon.module.resolve("ios-qualification-obligations.tsv")); checkThat(lines.first() == "obligation\ttest\texpected_reason", "OBLIGATION_HEADERS")
        val rows = lines.drop(1).filter(String::isNotBlank).map { it.split('\t') }
        checkThat(rows.all { it.size == 3 && it.all(String::isNotBlank) }, "OBLIGATION_ROW")
        checkThat(rows.map { it[0] }.containsAll(REQUIRED_OBLIGATIONS), "OBLIGATION_REQUIRED_MAPPING_MISSING")
        rows.forEach { checkThat(it[1] in Canon.testNames, "OBLIGATION_TEST_NOT_EXECUTABLE:${it[0]}:${it[1]}") }
        listOf("ios-qualification-composition-v1.jcs.json", "ios-qualification-expected-results-v1.jcs.json").forEach { filename ->
            val bytes = Files.readAllBytes(Canon.module.resolve(filename)); checkThat(bytes.none { it == '\n'.code.toByte() || it == '\r'.code.toByte() }, "JCS_TRAILING_NEWLINE:$filename")
            checkThat(bytes.contentEquals(StrictJson.canonicalBytes(StrictJson.parse(bytes))), "JCS_CANONICAL:$filename")
        }
    },
)

private val REQUIRED_OBLIGATIONS = setOf(
    "AC1-SWIFT-LANE", "AC1-OWNER-SCHEMA", "AC1-UNRESOLVED", "AC2-SIMULATOR-TAR", "AC3-DER-PATHS", "AC3-CMS",
    "AC4-PROTECTED", "AC5-UNRESOLVED", "AC6-MOBSF", "AC7-SECURE-ENCLAVE", "DOD-TEST-MAPPING",
)
private val PACKAGE_FIXTURE = "dependency-free-package-resolved-regression-only".encodeToByteArray()
private const val RUN_ID = "AQEBAQEBAQEBAQEBAQEBAQ"

private fun validOwnerInput(): Map<String, Any?> {
    fun digest(label: String) = sha256("NONDEPLOYABLE_FIXTURE:$label".encodeToByteArray())
    val toolchainsBytes = Files.readAllBytes(Canon.root.resolve("scripts/build/toolchains.lock.json"))
    val toolchains = StrictJson.parseObject(toolchainsBytes)
    return mapOf(
        "apple_trust_anchors" to listOf("anchor-a", "anchor-b").map { label -> mapOf("certificate_der_sha256" to digest(label), "not_after" to "2030-01-01T00:00:00Z", "not_before" to "2026-01-01T00:00:00Z", "spki_sha256" to digest("$label-spki")) }.sortedBy { it.getValue("certificate_der_sha256") },
        "apple_trust_source_bundle_sha256" to digest("trust-bundle"),
        "apple_trust_source_review_dsse_sha256" to digest("trust-review"),
        "application_identifier_prefix" to "ABCDEFGHIJ",
        "baseline_versions_lock_sha256" to sha256(Files.readAllBytes(Canon.root.resolve("baseline/versions.lock"))),
        "bundle_id" to "bg.openwallet.synthetic.r01010101010101010101010101010101.wallet",
        "certificate_signature_algorithm" to "1.2.840.113549.1.1.11:0500",
        "code_signing_eku" to listOf("1.2.840.113635.100.6.1.2", "1.3.6.1.5.5.7.3.3"),
        "device_scope_sha256" to digest("device-scope"),
        "execution_overlay" to "SYNTHETIC_E2E_V1",
        "expected_code_objects" to listOf(
            mapOf("bundle_id" to "bg.openwallet.synthetic.r01010101010101010101010101010101.wallet", "expected_entitlements_sha256" to digest("entitlements"), "relative_path" to "Payload/BGOpenWallet.app"),
            mapOf("bundle_id" to "bg.openwallet.synthetic.r01010101010101010101010101010101.wallet.extension", "expected_entitlements_sha256" to digest("extension-entitlements"), "relative_path" to "Payload/BGOpenWallet.app/PlugIns/Fixture.appex"),
        ),
        "export_options_sha256" to digest("export-options"),
        "input_qualified_at" to "2026-09-01T06:00:00Z",
        "input_qualified_at_time_proof_jws_sha256" to digest("time-proof"),
        "leaf_certificate_der_sha256" to digest("leaf"),
        "leaf_not_after" to "2028-01-01T00:00:00Z",
        "leaf_not_before" to "2026-09-01T05:00:00Z",
        "leaf_public_key_algorithm" to "1.2.840.10045.2.1",
        "leaf_public_key_parameters" to "06082a8648ce3d030107",
        "leaf_spki_sha256" to digest("leaf-spki"),
        "macos_version" to "26.4",
        "ordered_chain_der_sha256" to listOf(digest("leaf"), digest("intermediate"), digest("root")),
        "owner_task" to "BGOW-001.49",
        "package_resolved_sha256" to sha256(PACKAGE_FIXTURE),
        "profile_id" to "onboarding-synthetic-v1",
        "provisioning_profile_cms_ordered_chain_der_sha256" to digest("cms-chain"),
        "provisioning_profile_cms_signer_der_sha256" to digest("cms-signer"),
        "provisioning_profile_cms_signer_info_der_sha256" to digest("cms-signer-info"),
        "provisioning_profile_created_at" to "2026-09-01T05:30:00Z",
        "provisioning_profile_encapsulated_plist_sha256" to digest("plist"),
        "provisioning_profile_entitlements_sha256" to digest("profile-entitlements"),
        "provisioning_profile_expires_at" to "2028-01-01T00:00:00Z",
        "provisioning_profile_sha256" to digest("profile"),
        "provisioning_profile_type" to "DEVELOPMENT",
        "provisioning_profile_uuid" to "12345678-1234-4123-8123-123456789ABC",
        "qualified_device_id_sha256" to digest("device"),
        "release_run_context_lock_sha256" to digest("context"),
        "run_id" to RUN_ID,
        "schema_version" to 1,
        "static_assessment_tool" to toolchains.getValue("mobile_static_assessment"),
        "status" to "ACCEPTED_QUALIFICATION_INPUT",
        "swift_package_tools_version" to "6.2",
        "swift_version" to "6.2.4",
        "team_id" to "ABCDEFGHIJ",
        "toolchains_lock_sha256" to sha256(toolchainsBytes),
        "verifier_tools" to listOf("codesign", "otool", "plutil", "security", "xcodebuild", "xcrun").map { mapOf("executable_or_container_sha256" to digest("tool-$it"), "tool_id" to it, "version" to "26.4") },
        "xcode_build_id" to "17E200",
    )
}

private data class Mutation(val name: String, val reason: String, val value: Map<String, Any?>)

private fun replaceAt(value: Any?, path: List<Any>, replacement: Any?): Any? {
    if (path.isEmpty()) return replacement
    return when (val head = path.first()) {
        is String -> objectValue(value, "MUTATION_OBJECT").mapValues { (key, child) -> if (key == head) replaceAt(child, path.drop(1), replacement) else child }
        is Int -> arrayValue(value, "MUTATION_ARRAY").mapIndexed { index, child -> if (index == head) replaceAt(child, path.drop(1), replacement) else child }
        else -> error("MUTATION_PATH")
    }
}

private fun removeAt(value: Any?, objectPath: List<Any>, field: String): Any? {
    val target = objectAt(value, objectPath) - field
    return replaceAt(value, objectPath, target)
}

private fun addAt(value: Any?, objectPath: List<Any>, field: String, child: Any?): Any? {
    val target = objectAt(value, objectPath) + (field to child)
    return replaceAt(value, objectPath, target)
}

private fun objectAt(value: Any?, path: List<Any>): Map<String, Any?> {
    var cursor = value
    path.forEach { segment -> cursor = if (segment is String) objectValue(cursor, "MUTATION_OBJECT_AT").getValue(segment) else arrayValue(cursor, "MUTATION_ARRAY_AT")[segment as Int] }
    return objectValue(cursor, "MUTATION_TARGET_OBJECT")
}

private fun schemaConstraintMutations(valid: Map<String, Any?>): List<Mutation> {
    val output = mutableListOf<Mutation>()
    fun add(name: String, reason: String, value: Any?) { output += Mutation(name, reason, objectValue(value, "MUTATED_OWNER")) }
    fun walk(value: Any?, schema: Map<String, Any?>, path: List<Any>, location: String) {
        if (path.isNotEmpty()) add("$location:type", "LOCK_SCHEMA_TYPE:$location", replaceAt(valid, path, false))
        schema["const"]?.let { expected ->
            val wrong = if (expected is String) "$expected-WRONG" else longValue(expected, "CONST") + 1
            add("$location:const", "LOCK_SCHEMA_CONST:$location", replaceAt(valid, path, wrong))
        }
        schema["enum"]?.let { add("$location:enum", "LOCK_SCHEMA_ENUM:$location", replaceAt(valid, path, "INVALID_SCHEMA_ENUM")) }
        schema["pattern"]?.let { add("$location:pattern", "LOCK_SCHEMA_PATTERN:$location", replaceAt(valid, path, "")) }
        when (value) {
            is Map<*, *> -> {
                val row = objectValue(value, "SCHEMA_WALK_OBJECT")
                val required = schema["required"]?.let { arrayValue(it, "SCHEMA_REQUIRED") } ?: emptyList()
                required.map { stringValue(it, "SCHEMA_REQUIRED_FIELD") }.forEach { field ->
                    add("$location:required:$field", "LOCK_SCHEMA_REQUIRED:$location", removeAt(valid, path, field))
                }
                if (schema["additionalProperties"] == false) add("$location:additional", "LOCK_SCHEMA_ADDITIONAL:$location", addAt(valid, path, "unknown_schema_member", true))
                val properties = schema["properties"]?.let { objectValue(it, "SCHEMA_PROPERTIES") } ?: emptyMap()
                row.forEach { (field, child) -> properties[field]?.let { walk(child, objectValue(it, "SCHEMA_PROPERTY"), path + field, "$location.$field") } }
            }
            is List<*> -> {
                schema["minItems"]?.let { minimum ->
                    val count = longValue(minimum, "SCHEMA_MIN").toInt()
                    add("$location:minItems", "LOCK_SCHEMA_MIN_ITEMS:$location", replaceAt(valid, path, value.take((count - 1).coerceAtLeast(0))))
                }
                schema["maxItems"]?.let { maximum ->
                    val count = longValue(maximum, "SCHEMA_MAX").toInt()
                    val oversized = MutableList(count + 1) { value[it % value.size] }
                    add("$location:maxItems", "LOCK_SCHEMA_MAX_ITEMS:$location", replaceAt(valid, path, oversized))
                }
                if (schema["uniqueItems"] == true) {
                    val duplicate = if (value.size == 1) value + value.first() else value.mapIndexed { index, child -> if (index == 1) value.first() else child }
                    add("$location:uniqueItems", "LOCK_SCHEMA_UNIQUE:$location", replaceAt(valid, path, duplicate))
                }
                if (value.isNotEmpty()) schema["items"]?.let { walk(value.first(), objectValue(it, "SCHEMA_ITEMS"), path + 0, "$location[0]") }
            }
        }
    }
    walk(valid, Canon.schema, emptyList(), "$")
    return output
}

private fun schemaMaxLengthIsolationCases(): List<Pair<String, Int>> {
    val output = mutableListOf<Pair<String, Int>>()
    fun walk(schema: Map<String, Any?>, location: String) {
        schema["maxLength"]?.let { output += location to longValue(it, "MAX_LENGTH").toInt() }
        schema["properties"]?.let { objectValue(it, "MAX_PROPERTIES").forEach { (field, child) -> walk(objectValue(child, "MAX_PROPERTY"), "$location.$field") } }
        schema["items"]?.let { walk(objectValue(it, "MAX_ITEMS"), "$location[]") }
    }
    walk(Canon.schema, "$")
    return output
}

private fun semanticOwnerMutations(valid: Map<String, Any?>): List<Mutation> {
    fun change(name: String, field: String, value: Any?, reason: String) = Mutation(name, reason, objectValue(replaceAt(valid, listOf(field), value), "SEMANTIC_OWNER"))
    val tools = arrayValue(valid.getValue("verifier_tools"), "TOOLS")
    val anchors = arrayValue(valid.getValue("apple_trust_anchors"), "ANCHORS")
    val chain = arrayValue(valid.getValue("ordered_chain_der_sha256"), "CHAIN")
    val objects = arrayValue(valid.getValue("expected_code_objects"), "OBJECTS")
    return listOf(
        change("verifier-order", "verifier_tools", tools.reversed(), "LOCK_VERIFIER_TOOL_ORDER"),
        change("anchor-order", "apple_trust_anchors", anchors.reversed(), "LOCK_ANCHOR_ORDER"),
        change("chain-leaf", "ordered_chain_der_sha256", listOf(chain[1], chain[0], chain[2]), "LOCK_CHAIN_LEAF_BINDING"),
        change("eku-order", "code_signing_eku", arrayValue(valid.getValue("code_signing_eku"), "EKU").reversed(), "LOCK_CODE_SIGNING_EKU_ORDER"),
        change("eku-required", "code_signing_eku", listOf("1.2.840.113635.100.6.1.2"), "LOCK_CODE_SIGNING_EKU_REQUIRED"),
        change("code-object-order", "expected_code_objects", objects.reversed(), "LOCK_CODE_OBJECT_ORDER"),
        change("code-object-root", "expected_code_objects", listOf(objects[1]), "LOCK_CODE_OBJECT_ROOT"),
        change("team-prefix", "application_identifier_prefix", "ZZZZZZZZZZ", "LOCK_TEAM_PREFIX_BINDING"),
        change("run-canonical", "run_id", "AQEBAQEBAQEBAQEBAQEBAh", "LOCK_RUN_ID_CANONICAL"),
        change("bundle-run", "bundle_id", "bg.openwallet.synthetic.r02020202020202020202020202020202.wallet", "LOCK_BUNDLE_RUN_BINDING"),
        change("leaf-time", "leaf_not_before", "2026-09-01T06:00:01Z", "LOCK_LEAF_TIME_START"),
        change("profile-time", "provisioning_profile_created_at", "2026-09-01T06:00:01Z", "LOCK_PROFILE_TIME_START"),
    )
}

private fun repositoryBindingMutations(valid: Map<String, Any?>): List<Mutation> {
    fun digest(label: String) = sha256("REPOSITORY_BINDING_MUTATION:$label".encodeToByteArray())
    return listOf(
        Mutation("baseline", "LOCK_BASELINE_BINDING", valid + ("baseline_versions_lock_sha256" to digest("baseline"))),
        Mutation("toolchains", "LOCK_TOOLCHAINS_BINDING", valid + ("toolchains_lock_sha256" to digest("toolchains"))),
        Mutation("package-resolved", "LOCK_PACKAGE_RESOLVED_BINDING", valid + ("package_resolved_sha256" to digest("package"))),
        Mutation("static-tool", "LOCK_STATIC_TOOL_BYTE_BINDING", valid + ("static_assessment_tool" to (objectValue(valid.getValue("static_assessment_tool"), "STATIC") + ("version" to "999")))),
    )
}

private fun prepareReceiptScratch(root: Path) {
    listOf(
        "packages/contracts/generated/implementation-locks/apple-development-signing-v1.schema.json",
        "integration/mobile/ios-qualification/qualification-trigger-probe-v1",
    ).forEach { relative ->
        val target = root.resolve(relative); Files.createDirectories(target.parent); Files.copy(Canon.root.resolve(relative), target)
        if (Files.isExecutable(Canon.root.resolve(relative))) checkThat(target.toFile().setExecutable(true), "COPY_EXECUTABLE")
    }
    val owner = root.resolve("integration/mobile/ios-qualification/locks/apple-development-signing-v1.lock.json")
    Files.createDirectories(owner.parent); Files.write(owner, StrictJson.canonicalBytes(validOwnerInput()))
}

private fun p256KeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").run { initialize(ECGenParameterSpec("secp256r1")); generateKeyPair() }
private fun writeSignedReceipt(root: Path, selector: String, identity: String, keyId: String, key: KeyPair): Pair<String, String> {
    val ownerBytes = Files.readAllBytes(root.resolve("integration/mobile/ios-qualification/locks/apple-development-signing-v1.lock.json"))
    val payload = StrictJson.canonicalBytes(mapOf("outcome" to "PASS", "profile_id" to "onboarding-synthetic-v1", "qualification_lock_sha256" to sha256(ownerBytes), "run_id" to RUN_ID, "schema_version" to 1))
    val payloadType = "application/vnd.bg-open-wallet.$identity+jcs"; val pae = "DSSEv1 ${payloadType.encodeToByteArray().size} $payloadType ${payload.size} ".encodeToByteArray() + payload
    val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run { initSign(key.private); update(pae); sign() }
    val envelope = mapOf("payload" to Base64.getEncoder().encodeToString(payload), "payloadType" to payloadType, "signatures" to listOf(mapOf("keyid" to keyId, "sig" to Base64.getEncoder().encodeToString(signature))))
    val target = "integration/mobile/ios-qualification/results/$identity.dsse.json"; val path = root.resolve(target); Files.createDirectories(path.parent); Files.write(path, StrictJson.canonicalBytes(envelope))
    return selector to target
}

private fun configureReceiptAuthority(root: Path, keyId: String, key: ECPublicKey) {
    val probe = root.resolve("integration/mobile/ios-qualification/qualification-trigger-probe-v1"); val source = Files.readString(probe)
    val anchor = "RUNNER_RECEIPT_AUTHORITIES = {}"; checkThat(source.windowed(anchor.length).count { it == anchor } == 1, "AUTHORITY_MAP_ANCHOR")
    val replacement = """RUNNER_RECEIPT_AUTHORITIES = {
    "$keyId": {"algorithm": "ECDSA_P256_SHA256_P1363", "public_x": "${key.w.affineX.toString(16).padStart(64, '0')}", "public_y": "${key.w.affineY.toString(16).padStart(64, '0')}"},
}"""
    Files.writeString(probe, source.replace(anchor, replacement)); checkThat(probe.toFile().setExecutable(true), "PROBE_EXECUTABLE")
}

private fun runProbe(root: Path, selector: String, target: String): Pair<Int, String> {
    val process = ProcessBuilder(root.resolve("integration/mobile/ios-qualification/qualification-trigger-probe-v1").toString(), root.toString(), selector, target).redirectErrorStream(true).start()
    val output = process.inputStream.readAllBytes().toString(StandardCharsets.UTF_8); return process.waitFor() to output
}

private fun runHarness(command: String, exit: Int, text: String) {
    val process = ProcessBuilder(Canon.module.resolve("qualification-harness-v1").toString(), command, Canon.root.toString()).redirectErrorStream(true).start()
    val output = process.inputStream.readAllBytes().toString(StandardCharsets.UTF_8); val actual = process.waitFor()
    checkThat(if (exit == 0) actual == 0 else actual != 0, "HARNESS_EXIT:$command:$actual:$output"); checkThat(text in output, "HARNESS_REASON:$command:$output")
}

private fun runProcess(directory: Path, command: List<String>, expectedExit: Int, expectedText: String): String {
    val process = ProcessBuilder(command).directory(directory.toFile()).redirectErrorStream(true).start(); val output = process.inputStream.readAllBytes().toString(StandardCharsets.UTF_8); val exit = process.waitFor()
    checkThat(if (expectedExit == 0) exit == 0 else exit != 0, "PROCESS_EXIT:${command.first()}:$exit:$output")
    checkThat(expectedText.isEmpty() || expectedText in output, "PROCESS_REASON:${command.first()}:$output"); return output
}

private fun mobSfFixtureContext(): MobSfFixtureContext {
    val schema = StrictJson.parseObject(Files.readAllBytes(Canon.root.resolve("packages/contracts/generated/evidence/ios-qualification-result-v1.schema.json")))
    return MobSfFixtureContext(
        repositoryRoot = Canon.root,
        runId = RUN_ID,
        assessedAt = "2026-09-01T06:00:00Z",
        sourceCommit = stringValue(schema["x-bgow-source-base-commit"], "IOS_RESULT_SCHEMA_SOURCE_COMMIT"),
        artifactBytes = "NONDEPLOYABLE_G1_SEMANTIC_SELF_TEST_ONLY:IOS_IPA".encodeToByteArray(),
        qualificationInputBytes = StrictJson.canonicalBytes(validOwnerInput()),
        toolchainsBytes = Files.readAllBytes(Canon.root.resolve("scripts/build/toolchains.lock.json")),
        trustedTimeProofBytes = "NONDEPLOYABLE_G1_SEMANTIC_SELF_TEST_ONLY:TRUSTED_TIME_PROOF".encodeToByteArray(),
    )
}

private fun authoritativeMobSfBytes(context: MobSfFixtureContext): ByteArray =
    StrictJson.canonicalBytes(StrictJson.parseObject(context.toolchainsBytes)["mobile_static_assessment"])

private fun cmsWithDuplicateSignerInfo(cms: ByteArray): ByteArray {
    val contentInfo = Der.parse(cms)
    val signedDataWrapper = contentInfo.children[1]
    val signedData = signedDataWrapper.children.single()
    val signerSet = signedData.children.last()
    val duplicatedSet = Der.wrap(0x31, signerSet.children.single().encoded + signerSet.children.single().encoded)
    val rebuiltSignedData = Der.wrap(0x30, signedData.children.dropLast(1).fold(byteArrayOf()) { bytes, child -> bytes + child.encoded } + duplicatedSet)
    val rebuiltWrapper = Der.wrap(signedDataWrapper.tag, rebuiltSignedData)
    return Der.wrap(0x30, contentInfo.children[0].encoded + rebuiltWrapper)
}

private enum class CmsStructureMutation {
    CONTENT_INFO_EXTRA,
    SIGNED_DATA_EXTRA,
    ECONTENT_INFO_EXTRA,
    ECONTENT_EXTRA,
    CERTIFICATE_CONTAINER_EXTRA,
    SIGNED_ATTRIBUTES_EXTRA,
}

private fun cmsWithStructureMutation(cms: ByteArray, mutation: CmsStructureMutation): ByteArray {
    val contentInfo = Der.parse(cms)
    if (mutation == CmsStructureMutation.CONTENT_INFO_EXTRA) {
        return Der.wrap(contentInfo.tag, contentInfo.content + contentInfo.children.first().encoded)
    }
    val signedDataWrapper = contentInfo.children[1]
    if (mutation == CmsStructureMutation.SIGNED_DATA_EXTRA) {
        val wrapper = Der.wrap(signedDataWrapper.tag, signedDataWrapper.content + signedDataWrapper.children.single().encoded)
        return Der.wrap(contentInfo.tag, contentInfo.children.first().encoded + wrapper)
    }
    val signedData = signedDataWrapper.children.single()
    val children = signedData.children.toMutableList()
    when (mutation) {
        CmsStructureMutation.ECONTENT_INFO_EXTRA -> {
            val eci = children[2]
            children[2] = Der.parse(Der.wrap(eci.tag, eci.content + eci.children.first().encoded))
        }
        CmsStructureMutation.ECONTENT_EXTRA -> {
            val eci = children[2]
            val contentWrapper = eci.children[1]
            val doubledWrapper = Der.parse(Der.wrap(contentWrapper.tag, contentWrapper.content + contentWrapper.children.single().encoded))
            children[2] = Der.parse(Der.wrap(eci.tag, eci.children.first().encoded + doubledWrapper.encoded))
        }
        CmsStructureMutation.CERTIFICATE_CONTAINER_EXTRA -> {
            val index = children.indexOfFirst { it.tag == 0xa0 }
            children.add(index + 1, children[index])
        }
        CmsStructureMutation.SIGNED_ATTRIBUTES_EXTRA -> {
            val signerSetIndex = children.lastIndex
            val signerSet = children[signerSetIndex]
            val signerInfo = signerSet.children.single()
            val fields = signerInfo.children.toMutableList()
            fields += fields.single { it.tag == 0xa0 }
            val rebuiltSignerInfo = Der.parse(Der.wrap(signerInfo.tag, fields.fold(byteArrayOf()) { bytes, field -> bytes + field.encoded }))
            children[signerSetIndex] = Der.parse(Der.wrap(signerSet.tag, rebuiltSignerInfo.encoded))
        }
    }
    val rebuiltSignedData = Der.wrap(signedData.tag, children.fold(byteArrayOf()) { bytes, child -> bytes + child.encoded })
    val rebuiltWrapper = Der.wrap(signedDataWrapper.tag, rebuiltSignedData)
    return Der.wrap(contentInfo.tag, contentInfo.children.first().encoded + rebuiltWrapper)
}

private data class CmsCardinalityParts(
    val signedAttributes: DerNode,
    val embeddedCertificates: List<ByteArray>,
    val signerId: DerNode,
)

private fun cmsCardinalityParts(cms: ByteArray): CmsCardinalityParts {
    val signedData = Der.parse(cms).children[1].children.single()
    val certificateContainer = signedData.children.single { it.tag == 0xa0 }
    val signerInfo = signedData.children.last().children.single()
    return CmsCardinalityParts(
        signedAttributes = signerInfo.children.single { it.tag == 0xa0 },
        embeddedCertificates = certificateContainer.children.filter { it.tag == 0x30 }.map { it.encoded },
        signerId = signerInfo.children[1],
    )
}

private fun findCmsSignatureOctets(root: DerNode): DerNode {
    val candidates = mutableListOf<DerNode>()
    fun walk(node: DerNode) { if (node.tag == 0x04 && node.content.size > 128) candidates += node; node.children.forEach(::walk) }
    walk(root); return candidates.last()
}
private fun ByteArray.indexOfSlice(needle: ByteArray): Int = indices.firstOrNull { start -> start + needle.size <= size && needle.indices.all { this[start + it] == needle[it] } } ?: -1
private fun ByteArray.lastIndexOfSlice(needle: ByteArray): Int = indices.reversed().firstOrNull { start -> start + needle.size <= size && needle.indices.all { this[start + it] == needle[it] } } ?: -1

private fun expectFailure(reason: String, context: String, action: () -> Unit) {
    val failure = runCatching(action).exceptionOrNull() ?: error("EXPECTED_FAILURE_NOT_REACHED:$context:$reason")
    checkThat(failure.message?.contains(reason) == true, "EXPECTED_FAILURE_REASON:$context:$reason:${failure.message}")
}
private fun expectProtected(reason: ProtectedObjectRejectionReason, context: String, action: () -> Unit) {
    val failure = runCatching(action).exceptionOrNull(); checkThat(failure is ProtectedObjectRejection && failure.reason == reason, "PROTECTED_FAILURE:$context:$reason:$failure")
}
private fun checkThat(value: Boolean, reason: String) { if (!value) error(reason) }
private fun withTempDirectory(label: String, action: (Path) -> Unit) {
    val base = Path.of("/work").takeIf { Files.isDirectory(it) && Files.isWritable(it) } ?: Path.of(System.getProperty("java.io.tmpdir"))
    val root = Files.createTempDirectory(base, "bgow-ios-$label-")
    try { action(root) } finally { Files.walk(root).use { stream -> stream.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists) } }
}

fun main() {
    checkThat(regressions.map { it.name }.toSet() == Canon.testNames, "TEST_REGISTRY_MISMATCH")
    val filter = System.getenv("BGOW_IOS_QUALIFICATION_TEST_FILTER").orEmpty(); val selected = if (filter.isBlank()) regressions else regressions.filter { it.name == filter }
    checkThat(selected.isNotEmpty(), "UNKNOWN_IOS_QUALIFICATION_TEST:$filter")
    selected.forEach { regression -> regression.body(); println("IOS_QUALIFICATION_TEST PASS ${regression.name}") }
    println("IOS_QUALIFICATION_SUITE PASS tests=${selected.size}")
}
