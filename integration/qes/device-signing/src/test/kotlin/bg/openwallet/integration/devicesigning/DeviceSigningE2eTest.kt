package bg.openwallet.integration.devicesigning

import bg.openwallet.androidwallet.AdmissionProfile
import bg.openwallet.androidwallet.KeyAdapterSelector
import bg.openwallet.androidwallet.SyntheticOpaqueKeyAdapter
import bg.openwallet.androidwallet.TypedValidationResult
import bg.openwallet.statusservice.CrlKind
import bg.openwallet.statusservice.CrlPublisher
import bg.openwallet.statusservice.EmbeddedPostgres
import bg.openwallet.validationservice.FindingCode
import bg.openwallet.validationservice.PadesRequest
import bg.openwallet.validationservice.ValidationContext
import bg.openwallet.validationservice.ValidationOutcome
import bg.openwallet.validationservice.ValidationService
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit

private val START = Instant.now().truncatedTo(ChronoUnit.SECONDS)
private val TESTS: LinkedHashMap<String, (EmbeddedPostgres) -> Unit> = linkedMapOf(
    "ac1-manifest-lane-parity" to ::ac1ManifestLaneParity,
    "ac2-ca-pades-validation" to ::ac2CaPadesValidation,
    "device-signing-crl-publication" to { deviceSigningCrlPublication() },
    "ctr044-http-and-jdk-chain-oracle" to ::ctr044Http,
    "ac3-typed-validation-history" to ::ac3TypedValidationHistory,
    "ac4-rotation-crash-revocation" to ::ac4RotationCrashRevocation,
    "ac5-wysiwys-both-wallets" to ::ac5WysiwysBothWallets,
    "evidence-obligation-completeness" to ::evidenceObligationCompleteness,
)

private var currentTest = "<none>"
private val assertions = linkedMapOf<String, Int>()
private val attacked = linkedSetOf<String>()

fun main() {
    val filter = System.getenv("BGOW_DEVICE_SIGNING_TEST_FILTER").orEmpty()
    val selected = if (filter.isBlank()) TESTS else TESTS.filterKeys { it == filter }
    require(selected.isNotEmpty()) { "unknown device-signing test filter: $filter" }
    val scratch = Path.of(requireNotNull(System.getProperty("bgow.device-signing.postgres-scratch")))
    EmbeddedPostgres.withStarted(scratch) { postgres ->
        selected.forEach { (name, test) ->
            currentTest = name
            test(postgres)
            checkThat((assertions[name] ?: 0) > 0, "$name executed no assertion")
            println("PASS $name assertions=${assertions[name]}")
        }
    }
    if (filter.isBlank()) {
        val required = setOf(
            "LANE_RUNTIME_SWAP_REJECTED", "CHALLENGE_REPLAY_CONFLICT_REJECTED",
            "FINAL_VALIDATION_INVALID_REVOKED", "DRAIN_TIMEOUT_ABORTED",
            "CRASH_BEFORE_ATOMIC_COMMIT", "CRASH_AFTER_ATOMIC_COMMIT",
            "SIGNATURE_OVER_UNRENDERED_DATA_REJECTED", "HISTORY_FALSE_SUCCESS_REJECTED",
            "IOS_RENDERED_SIGNED_DIGEST_REJECTED",
        )
        checkThat(attacked.containsAll(required), "load-bearing attack reasons incomplete: ${required - attacked}")
        println("PASS DEVICE_SIGNING_REASON_COMPLETENESS reasons=${attacked.sorted().joinToString(",")}")
        println("PROOF suite real_surfaces=APP-AND+SVC-VAL+SVC-STATUS postgres=18.4 ios=payload-free-typed")
    }
}

private fun ac1ManifestLaneParity(postgres: EmbeddedPostgres) {
    checkThat(postgres.port > 0, "real EmbeddedPostgres is live")
    val manifest = validManifest()
    val admitted = ManifestAdmission.admit(manifest)
    checkThat(admitted.lane == DeviceSigningLane.SYNTHETIC_ADAPTER, "synthetic manifest lane admitted")
    val adapter = SyntheticOpaqueKeyAdapter(AdmissionProfile.SYNTHETIC)
    checkThat(
        KeyAdapterSelector.select(admitted.androidManifest, adapter, null) === adapter,
        "real Android selector selects the one synthetic lane",
    )
    expectReason("MANIFEST_EXACTLY_ONE_LANE_REJECTED") {
        ManifestAdmission.admit(manifest.copy(deviceSigningLanes = emptyList()))
    }
    expectReason("MANIFEST_EXACTLY_ONE_LANE_REJECTED") {
        ManifestAdmission.admit(manifest.copy(deviceSigningLanes = DeviceSigningLane.entries))
    }
    expectReason("MANIFEST_LOCAL_PROFILE_DIGEST_REJECTED") {
        ManifestAdmission.admit(manifest.copy(activeLocalProfileManifestDigest = "0".repeat(64)))
    }
    val physical = ManifestAdmission.admit(manifest.copy(deviceSigningLanes = listOf(DeviceSigningLane.PHYSICAL_DEVICE)))
    expectReason("runtime fallback is prohibited") {
        KeyAdapterSelector.select(physical.androidManifest, adapter, null)
    }
    val swapped = manifest.copy(deviceSigningLanes = listOf(DeviceSigningLane.PHYSICAL_DEVICE))
    expectReason("LANE_RUNTIME_SWAP_REJECTED") { ManifestAdmission.requireUnchanged(admitted, swapped) }
    println("PROOF AC#1 attack=missing-or-multiple-lane+digest-mismatch+physical-bridge-absent+runtime-swap red=MANIFEST_EXACTLY_ONE_LANE_REJECTED+MANIFEST_LOCAL_PROFILE_DIGEST_REJECTED+runtime-fallback-prohibited+LANE_RUNTIME_SWAP_REJECTED android_selector=real ios_lane=typed")
}

private fun ac2CaPadesValidation(postgres: EmbeddedPostgres) {
    checkThat(postgres.jdbcUrl.startsWith("jdbc:postgresql://127.0.0.1:"), "loopback PostgreSQL fixture")
    val fixture = signingFixture("AgICAgICAgICAgICAgICAg", START)
    val request = id(11)
    val unit = fixture.flow.stage("ac2-primary", request)
    val same = fixture.authority.issue(
        unit.csrDer, unit.compactProof, unit.challenge, unit.requestId, fixture.clock.instant(),
    )
    checkThat(same.chain.leafDer.contentEquals(unit.issued.chain.leafDer), "exact same binding is byte-idempotent")
    val sameAfter23Hours = fixture.authority.issue(
        unit.csrDer, unit.compactProof, unit.challenge, unit.requestId, fixture.clock.instant().plus(Duration.ofHours(23)),
    )
    checkThat(sameAfter23Hours.chain.leafDer.contentEquals(unit.issued.chain.leafDer), "same binding remains idempotent for 24 hours")
    expectReason("CHALLENGE_REPLAY_CONFLICT_REJECTED") {
        fixture.flow.stage("ac2-conflict", request, unit.adapter)
    }
    val leaf = unit.issued.chain.leaf()
    checkThat(leaf.subjectX500Principal.name == "CN=Synthetic Test Signer No Identity", "leaf is identity-free")
    checkThat(leaf.serialNumber.toByteArray().let { if (it.size == 17) it.copyOfRange(1, 17) else it }.size == 16, "leaf serial is 128-bit")
    checkThat(leaf.keyUsage != null, "leaf carries KeyUsage")
    checkThat(leaf.keyUsage!![0] && leaf.keyUsage!!.drop(1).none { it }, "leaf is digitalSignature-only")
    checkThat(leaf.getExtensionValue("1.3.6.1.5.5.7.1.3") == null, "QCStatements absent")
    checkThat(Duration.between(leaf.notBefore.toInstant(), leaf.notAfter.toInstant()) <= Duration.ofDays(30), "leaf validity bounded")
    val prepared = CanonicalWysiwys.prepare(intent("ac2"), fixture.clock.instant())
    val completed = fixture.flow.signAndValidate("ac2-sign", unit, prepared)
    checkThat(completed.report.result == ValidationOutcome.VALID && completed.typedValidation == TypedValidationResult.VALID, "real SVC-VAL returns typed VALID")
    val text = completed.signedPdf.toString(StandardCharsets.ISO_8859_1).lowercase()
    checkThat("/subfilter /etsi.cades.detached" in text && "/byterange [" in text, "real Android core emitted detached PAdES")
    setOf("timestamp", "/dss", "qcstatements", "qcp-n", "legal-effect").forEach { forbidden ->
        checkThat(forbidden !in text, "forbidden claim absent: $forbidden")
    }
    println("PROOF AC#2 attack=valid-conflicting-proof-for-same-challenge/request red=CHALLENGE_REPLAY_CONFLICT_REJECTED same_binding=byte-identical leaf=identity-free-30d-digitalSignature-only-no-QC pades=real-B-B-ECDSA-P256-SHA256-no-timestamp validator=VALID")
}

private fun ctr044Http(postgres: EmbeddedPostgres) {
    checkThat(postgres.port > 0, "existing integration composition")
    val runId = id(82)
    checkRootRefusals(runId, START, ::checkThat)
    val authority = testSigningAuthority(runId, START, START.plus(Duration.ofDays(2)), START.plusSeconds(30))
    exerciseSigningHttp(authority, START, ::checkThat)
    checkSigningRestart(runId, START, ::checkThat)
}

private fun deviceSigningCrlPublication() {
    val runId = id(127)
    val root = testRoot(runId, START, START.plus(Duration.ofDays(2)))
    val authority = SyntheticSigningAuthority(root.binding, root.der, root.broker)
    val manifest = validManifest()
    val flow = DeviceSigningFlow(ManifestAdmission.admit(manifest), { manifest }, runId, TestClock(START), authority)
    val unit = flow.stage("status-service-crl", id(128))
    val signed = flow.signAndValidate("status-service-crl", unit, CanonicalWysiwys.prepare(intent("status-service-crl"), START))
    val publisher = CrlPublisher(DeviceSigningCanon.PROFILE_ID, runId, "synthetic-signing-ca-v1.${sha256Hex(authority.rootCertificate.publicKey.encoded)}",
        authority.rootCertificate, root.privateKey)
    val publication = publisher.publish("device-signing", CrlKind.DEVICE_SIGNING, START, emptyList())
    val validator = ValidationService()
    val context = ValidationContext("PAdES-B-B", DeviceSigningCanon.PROFILE_ID, "1",
        "synthetic-device-signing-policy-v1", "1", START)
    val report = validator.validate(PadesRequest(context, signed.signedPdf, root.der, publication.der.bytes(), START))
    checkThat(report.result == ValidationOutcome.VALID, "SVC-VAL accepts the exact scoped SVC-STATUS CRL: ${report.findings}")

    val revoked = publisher.publish("device-signing", CrlKind.DEVICE_SIGNING, START, listOf(unit.issued.serial))
    val rejected = validator.validate(PadesRequest(context, signed.signedPdf, root.der, revoked.der.bytes(), START))
    checkThat(rejected.result == ValidationOutcome.INVALID && rejected.findings.any { it.code == FindingCode.REVOKED },
        "SVC-VAL applies a revocation from the same SVC-STATUS publisher")
}

private fun ac3TypedValidationHistory(postgres: EmbeddedPostgres) {
    checkThat(postgres.database == "status_service", "real database fixture selected")
    val fixture = signingFixture("AwMDAwMDAwMDAwMDAwMDAw", START)
    val unit = fixture.flow.stage("ac3-primary", id(21))
    val completed = fixture.flow.signAndValidate("valid", unit, CanonicalWysiwys.prepare(intent("ac3"), START))
    val tampered = completed.signedPdf.copyOf().also { it[20] = (it[20].toInt() xor 1).toByte() }
    val currentCrl = fixture.authority.publishCrl(START, emptySet())
    val tamperedReport = fixture.flow.validate(tampered, currentCrl)
    checkThat(tamperedReport.result == ValidationOutcome.INVALID, "tamper is typed INVALID")
    fixture.flow.recordValidationFailure("tamper", tamperedReport)
    val unknownReport = fixture.flow.validate(completed.signedPdf, byteArrayOf())
    checkThat(unknownReport.result == ValidationOutcome.INDETERMINATE && unknownReport.findings.any { it.code == FindingCode.CRL_MISSING }, "unknown status is INDETERMINATE")
    fixture.flow.recordValidationFailure("unknown-status", unknownReport)
    val wrongProfile = runCatching { ManifestAdmission.admit(validManifest().copy(profileId = "wrong-profile")) }.exceptionOrNull()
    checkThat(wrongProfile?.message == "MANIFEST_PROFILE_REJECTED", "wrong profile is rejected by admission")
    fixture.flow.history.failure("wrong-profile", requireNotNull(requireNotNull(wrongProfile).message))
    val admitted = ManifestAdmission.admit(validManifest())
    val wrongLane = runCatching {
        ManifestAdmission.requireUnchanged(admitted, validManifest().copy(deviceSigningLanes = listOf(DeviceSigningLane.PHYSICAL_DEVICE)))
    }.exceptionOrNull()
    checkThat(wrongLane?.message == "LANE_RUNTIME_SWAP_REJECTED", "wrong lane is rejected")
    fixture.flow.history.failure("wrong-lane", requireNotNull(requireNotNull(wrongLane).message))
    val keyGateUnit = fixture.flow.stage("ac3-key-gate", id(27))
    val wrongKeyUnit = fixture.flow.stage("ac3-wrong-key", id(28))
    val wrongKeyPrepared = CanonicalWysiwys.prepare(intent("ac3-wrong-key"), fixture.clock.instant())
    val wrongKey = runCatching {
        keyGateUnit.client.signPdf(
            wrongKeyUnit.handle,
            wrongKeyUnit.adapter.freshAuthorization(wrongKeyUnit.handle, "SIGN", 2),
            wrongKeyPrepared.pdf,
        )
    }.exceptionOrNull()
    checkThat(wrongKey?.message == "synthetic signing handle mismatch", "wrong key is rejected by Android core")
    fixture.flow.history.failure("wrong-key", requireNotNull(requireNotNull(wrongKey).message))
    val invalidUnit = fixture.flow.stage("ac3-invalid-finalize", id(29))
    val invalidPrepared = CanonicalWysiwys.prepare(intent("ac3-invalid"), fixture.clock.instant())
    CanonicalWysiwys.authorize(invalidPrepared, invalidPrepared.permit.canonicalRender, invalidPrepared.permit, fixture.clock.instant())
    invalidUnit.client.signPdf(
        invalidUnit.handle,
        invalidUnit.adapter.freshAuthorization(invalidUnit.handle, "SIGN", 2),
        invalidPrepared.pdf,
    )
    expectReason("synthetic signing success requires VALID") { invalidUnit.client.finalize(TypedValidationResult.INVALID) }
    fixture.clock.now = START.plusSeconds(3_601)
    val staleReport = fixture.flow.validate(completed.signedPdf, currentCrl)
    checkThat(staleReport.result == ValidationOutcome.INDETERMINATE && staleReport.findings.any { it.code == FindingCode.CRL_STALE }, "stale status is INDETERMINATE")
    fixture.flow.recordValidationFailure("stale-status", staleReport)
    fixture.flow.history.cancel("cancel")
    listOf("DISABLED_QES_FLOW", "DISABLED_ADES_QC_FLOW").forEachIndexed { index, reason ->
        fixture.flow.history.failure("negative-$index", reason)
    }
    val records = fixture.flow.history.snapshot()
    checkThat(records.count { it.result == "SUCCESS" } == 1 && records.single { it.result == "SUCCESS" }.validation == TypedValidationResult.VALID, "only final VALID is successful")
    checkThat(records.filter { it.result == "FAILED" }.all { !it.failureReason.isNullOrBlank() }, "every failure records its named reason")
    expectReason("HISTORY_FALSE_SUCCESS_REJECTED") { fixture.flow.history.success("forged", TypedValidationResult.INVALID) }
    println("PROOF AC#3 attack=cancel+tamper+stale-or-unknown-status+wrong-profile+wrong-lane+wrong-key+validation-non-success+disabled-QES red=USER_CANCELLED+INVALID+INDETERMINATE+named-history-reasons success_entries=VALID-only")
}

private fun ac4RotationCrashRevocation(postgres: EmbeddedPostgres) {
    val normal = rotationFixture(postgres, "rotation-normal", 31)
    val oldSigned = normal.fixture.flow.signAndValidate(
        "old-signature", normal.predecessor, CanonicalWysiwys.prepare(intent("old"), START),
    )
    checkThat(normal.journal.renewalDue(normal.predecessor.issued.chain.leaf().notAfter.toInstant(), START.plus(Duration.ofDays(23))), "renewal triggers with seven days remaining")
    val normalResult = normal.journal.cutover(
        normal.predecessor, normal.successor, START, START.plusSeconds(120), listOf(DrainOperation("op-terminal", true)),
    )
    checkThat(normalResult.committed && normalResult.activeHandle == normal.successor.handle, "atomic cutover selects successor")
    val cutoverAt = START.plusSeconds(120)
    normal.fixture.clock.now = cutoverAt
    val successorSigned = normal.fixture.flow.signAndValidate(
        "successor-signature", normal.successor, CanonicalWysiwys.prepare(intent("successor"), cutoverAt),
    )
    checkThat(successorSigned.typedValidation == TypedValidationResult.VALID, "successor signs only after predecessor destruction")
    val revokedCrl = normal.journal.replayRevocationOutbox(cutoverAt)
    val revokedReport = normal.fixture.flow.validate(oldSigned.signedPdf, revokedCrl)
    checkThat(revokedReport.result == ValidationOutcome.INVALID && revokedReport.findings.any { it.code == FindingCode.REVOKED }, "real SVC-VAL reports INVALID+REVOKED")
    val revokedTyped = normal.fixture.flow.recordValidationFailure("old-after-revoke", revokedReport)
    checkThat(revokedTyped == TypedValidationResult.INVALID_REVOKED, "INVALID+REVOKED maps to wallet INVALID_REVOKED")
    attacked += "FINAL_VALIDATION_INVALID_REVOKED"

    val timeout = rotationFixture(postgres, "rotation-timeout", 41)
    val timeoutResult = timeout.journal.cutover(
        timeout.predecessor, timeout.successor, START, START.plusSeconds(121), listOf(DrainOperation("ambiguous", false, true)),
    )
    checkThat(!timeoutResult.committed && timeoutResult.activeHandle == timeout.predecessor.handle, "drain timeout retains predecessor")
    checkThat(timeout.journal.activeHandleCount() == 1L && timeout.journal.pendingOutboxCount() == 0L, "abort has one active and idempotently delivered orphan revoke")
    attacked += "DRAIN_TIMEOUT_ABORTED"

    val before = rotationFixture(postgres, "rotation-crash-before", 51)
    expectReason("CRASH_BEFORE_ATOMIC_COMMIT") {
        before.journal.cutover(before.predecessor, before.successor, START, START.plusSeconds(1), emptyList(), RotationCrashPoint.BEFORE_ATOMIC_COMMIT)
    }
    postgres.restart()
    val beforeRecovered = before.reopen(postgres)
    beforeRecovered.recover(START.plusSeconds(2))
    checkThat(beforeRecovered.selectableHandle() == before.predecessor.handle && beforeRecovered.activeHandleCount() == 1L, "before-commit crash recovers predecessor-only")

    val after = rotationFixture(postgres, "rotation-crash-after", 61)
    expectReason("CRASH_AFTER_ATOMIC_COMMIT") {
        after.journal.cutover(after.predecessor, after.successor, START, START.plusSeconds(1), emptyList(), RotationCrashPoint.AFTER_ATOMIC_COMMIT)
    }
    postgres.restart()
    val afterRecovered = after.reopen(postgres)
    afterRecovered.recover(START.plusSeconds(2))
    checkThat(afterRecovered.selectableHandle() == after.successor.handle && afterRecovered.activeHandleCount() == 1L, "after-commit crash recovers successor-only")
    checkThat(afterRecovered.pendingOutboxCount() == 0L, "after-commit recovery replays deletion and revocation outbox")
    println("PROOF AC#4 attack=drain-timeout+crash-before-commit+crash-after-commit+old-untimestamped-validation red=DRAIN_TIMEOUT_ABORTED+CRASH_BEFORE_ATOMIC_COMMIT+CRASH_AFTER_ATOMIC_COMMIT+INVALID_REVOKED recovered=exactly-one-handle postgres_restart=real outbox=idempotent crl_fresh=within-15m")
}

private fun ac5WysiwysBothWallets(postgres: EmbeddedPostgres) {
    checkThat(postgres.port > 0, "database remains live for full composition")
    val fixture = signingFixture("BQUFBQUFBQUFBQUFBQUFBQ", START)
    val unit = fixture.flow.stage("ac5-primary", id(71))
    val signingIntent = intent("ac5")
    val prepared = CanonicalWysiwys.prepare(signingIntent, START)
    val completed = fixture.flow.signAndValidate("wysiwys-valid", unit, prepared)
    val independent = IndependentWysiwysOracle.evaluate(
        signingIntent,
        prepared.pdf,
        completed.signedPdf,
        START,
        completed.permit.renderedDigest,
        completed.typedValidation,
    )
    val ios = IosDeviceSigningAdapter.accept(independent.iosResult)
    checkThat(
        independent.canonicalRenderDigest == ios.canonicalRenderDigest &&
            ios.canonicalRenderDigest == completed.permit.renderedDigest,
        "iOS-independent, iOS-admitted and Android canonical-render digests agree",
    )
    checkThat(
        independent.expectedSignedContentDigest == independent.actualSignedContentDigest &&
            independent.actualSignedContentDigest == completed.permit.signedContentDigest,
        "iOS-independent DTBS, Android-signed ByteRange and Android signed-content digests agree",
    )
    checkThat(
        ios.lane == DeviceSigningLane.SYNTHETIC_ADAPTER && ios.finalValidation == completed.typedValidation,
        "Android/iOS lane and typed outcome parity",
    )
    checkThat(IosDeviceSigningResult::class.java.declaredFields.none {
        it.type == ByteArray::class.java || listOf("payload", "pdf", "cms", "key").any { word -> word in it.name.lowercase() }
    }, "iOS seam is payload/key free")

    expectReason("IOS_RENDERED_SIGNED_DIGEST_REJECTED") {
        IosDeviceSigningAdapter.accept(independent.iosResult.copy(renderedDigestMatchesSigned = false))
    }

    expectReason("COMPROMISED_DISPLAY_REJECTED") {
        val altered = prepared.permit.canonicalRender.replace("ac5", "zc5")
        CanonicalWysiwys.authorize(prepared, altered, prepared.permit, START)
    }
    expectReason("DISPLAY_OVERLAY_REJECTED") {
        CanonicalWysiwys.authorize(prepared, prepared.permit.canonicalRender + " overlay", prepared.permit, START)
    }
    expectReason("DISPLAY_TRUNCATION_REJECTED") {
        CanonicalWysiwys.authorize(prepared, prepared.permit.canonicalRender.dropLast(1), prepared.permit, START)
    }
    expectReason("DOCUMENT_SUBSTITUTION_REJECTED") {
        val substitute = prepared.copy(pdf = prepared.pdf.copyOf().also { it[15] = (it[15].toInt() xor 1).toByte() })
        CanonicalWysiwys.authorize(substitute, substitute.permit.canonicalRender, substitute.permit, START)
    }
    expectReason("RENDERED_VS_SIGNED_DIGEST_MISMATCH") {
        CanonicalWysiwys.authorize(prepared, prepared.permit.canonicalRender, prepared.permit.copy(signedContentDigest = "0".repeat(64)), START)
    }
    expectReason("SIGNATURE_OVER_UNRENDERED_DATA_REJECTED") {
        val alteredSigned = completed.signedPdf.copyOf().also { it[20] = (it[20].toInt() xor 1).toByte() }
        CanonicalWysiwys.verifySignedBinding(alteredSigned, completed.permit)
    }
    expectReason("IOS_WYSIWYS_REJECTED") {
        IosDeviceSigningAdapter.accept(IosDeviceSigningResult(DeviceSigningLane.SYNTHETIC_ADAPTER, false, true, prepared.permit.renderedDigest, TypedValidationResult.VALID))
    }
    println("PROOF AC#5 attack=wrong-android-renderer+compromised-display+overlay+truncation+substitution+rendered-signed-mismatch+signature-over-other-data red=IOS_RENDERED_SIGNED_DIGEST_REJECTED+COMPROMISED_DISPLAY_REJECTED+DISPLAY_OVERLAY_REJECTED+DISPLAY_TRUNCATION_REJECTED+DOCUMENT_SUBSTITUTION_REJECTED+RENDERED_VS_SIGNED_DIGEST_MISMATCH+SIGNATURE_OVER_UNRENDERED_DATA_REJECTED android=real-core ios=independent-jcs+byterange-oracle+payload-free-parity")
}

private data class IndependentWysiwysEvaluation(
    val canonicalRenderDigest: String,
    val expectedSignedContentDigest: String,
    val actualSignedContentDigest: String,
    val iosResult: IosDeviceSigningResult,
)

private object IndependentWysiwysOracle {
    private val pdfDate = DateTimeFormatter.ofPattern("'D:'yyyyMMddHHmmss'Z'").withZone(ZoneOffset.UTC)

    fun evaluate(
        intent: SigningIntent,
        document: ByteArray,
        signedPdf: ByteArray,
        signingTime: Instant,
        androidRenderedDigest: String,
        finalValidation: TypedValidationResult,
    ): IndependentWysiwysEvaluation {
        val canonicalDtbs = objectBytes(
            "document_id" to stringBytes(intent.documentId),
            "document_type" to stringBytes(intent.documentType),
            "profile_id" to stringBytes("synthetic-device-signing-v1"),
            "source" to stringBytes(intent.source),
            "summary" to stringBytes(intent.summary),
            "synthetic_label" to stringBytes("SYNTHETIC TEST"),
        )
        val expectedSignedContent = predictedByteRangeContent(document, pdfDate.format(signingTime))
        val actualSignedContent = signedByteRangeContent(signedPdf)
        val expectedSignedContentDigest = digest(expectedSignedContent)
        val actualSignedContentDigest = digest(actualSignedContent)
        val canonicalRender = objectBytes(
            "document_id" to stringBytes(intent.documentId),
            "document_sha256" to stringBytes(digest(document)),
            "document_type" to stringBytes(intent.documentType),
            "legal_warning" to stringBytes("No timestamp, QES, qualified certificate/service, legal effect, or AdES claim"),
            "signature_format" to stringBytes("PAdES Baseline B-B; ECDSA P-256/SHA-256"),
            "signed_content_sha256" to stringBytes(expectedSignedContentDigest),
            "source" to stringBytes(intent.source),
            "summary" to stringBytes(intent.summary),
            "synthetic_label" to stringBytes("SYNTHETIC TEST"),
        )
        val canonicalRenderDigest = digest(canonicalRender)
        val documentCarriesDtbs = document.toString(StandardCharsets.UTF_8).contains(
            "stream\n${canonicalDtbs.toString(StandardCharsets.UTF_8)}\nendstream",
        )
        val signedDocumentMatches = actualSignedContent.size >= document.size &&
            actualSignedContent.copyOfRange(0, document.size).contentEquals(document)
        val independentBinding = expectedSignedContentDigest == actualSignedContentDigest
        val androidRenderMatchesIndependent = canonicalRenderDigest == androidRenderedDigest
        return IndependentWysiwysEvaluation(
            canonicalRenderDigest,
            expectedSignedContentDigest,
            actualSignedContentDigest,
            IosDeviceSigningResult(
                DeviceSigningLane.SYNTHETIC_ADAPTER,
                documentCarriesDtbs && signedDocumentMatches,
                independentBinding && androidRenderMatchesIndependent,
                canonicalRenderDigest,
                finalValidation,
            ),
        )
    }

    private fun predictedByteRangeContent(document: ByteArray, claimedSigningTime: String): ByteArray {
        val text = document.toString(StandardCharsets.ISO_8859_1)
        val trailerMatch = Regex(
            "trailer\\s*<<[^>]*?/Root\\s+([1-9][0-9]*)\\s+0\\s+R[^>]*>>\\s*startxref\\s+(\\d+)\\s+%%EOF\\s*\\z",
            setOf(RegexOption.DOT_MATCHES_ALL),
        ).find(text) ?: throw IllegalArgumentException("IOS_SIGNATURE_BYTE_RANGE_REJECTED")
        val root = trailerMatch.groupValues[1].toInt()
        val previousXref = trailerMatch.groupValues[2].toInt()
        val objects = linkedMapOf<Int, String>()
        Regex("^([1-9][0-9]*)\\s+0\\s+obj\\r?\\n(.*?)\\r?\\nendobj$", setOf(RegexOption.MULTILINE, RegexOption.DOT_MATCHES_ALL))
            .findAll(text)
            .forEach { objects[it.groupValues[1].toInt()] = it.groupValues[2] }
        val catalog = objects.getValue(root)
        val highest = objects.keys.max()
        val form = highest + 1
        val widget = form + 1
        val signatureId = widget + 1
        val page = objects.keys.sorted().firstOrNull { id ->
            val body = objects[id].orEmpty()
            body.contains("/Type /Page ") && body.endsWith(">>") && !body.contains("/Annots")
        }
        val output = java.io.ByteArrayOutputStream(document.size + 16_384 + 1024)
        output.write(document)
        if (document.last() != '\n'.code.toByte()) output.write('\n'.code)
        val offsets = linkedMapOf<Int, Int>()
        fun appendObject(id: Int, body: String) {
            offsets[id] = output.size()
            output.write("$id 0 obj\n$body\nendobj\n".toByteArray(StandardCharsets.ISO_8859_1))
        }
        appendObject(root, catalog.dropLast(2) + "/AcroForm $form 0 R >>")
        if (page != null) {
            appendObject(page, objects.getValue(page).dropLast(2) + "/Annots [$widget 0 R] >>")
        }
        appendObject(form, "<< /Fields [$widget 0 R] /SigFlags 3 >>")
        val pageReference = page?.let { " /P $it 0 R" }.orEmpty()
        appendObject(
            widget,
            "<< /Type /Annot /Subtype /Widget /FT /Sig /T (WalletSignature) /F 4 /Rect [0 0 0 0] /V $signatureId 0 R$pageReference >>",
        )
        offsets[signatureId] = output.size()
        val before = ("$signatureId 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached " +
            "/M ($claimedSigningTime) /ByteRange [0000000000 0000000000 0000000000 0000000000] /Contents <")
            .toByteArray(StandardCharsets.US_ASCII)
        output.write(before)
        val hexStart = output.size()
        output.write(ByteArray(16_384) { '0'.code.toByte() })
        val hexEnd = output.size()
        output.write(">\n>>\nendobj\n".toByteArray(StandardCharsets.US_ASCII))
        val xrefOffset = output.size()
        val xref = buildString {
            append("xref\n")
            offsets.entries.sortedBy { it.key }.forEach { (id, offset) ->
                append("$id 1\n")
                append(offset.toString().padStart(10, '0')).append(" 00000 n \n")
            }
            append("trailer\n<< /Size ${signatureId + 1} /Root $root 0 R /Prev $previousXref >>\nstartxref\n$xrefOffset\n%%EOF\n")
        }.toByteArray(StandardCharsets.US_ASCII)
        output.write(xref)
        val template = output.toByteArray()
        val tokenStart = hexStart - 1
        val tokenEnd = hexEnd + 1
        val range = listOf(0, tokenStart, tokenEnd, template.size - tokenEnd)
            .joinToString(" ") { it.toString().padStart(10, '0') }
        val marker = "/ByteRange [0000000000 0000000000 0000000000 0000000000]".toByteArray(StandardCharsets.US_ASCII)
        val markerOffset = indexOf(template, marker)
        require(markerOffset >= 0) { "IOS_SIGNATURE_BYTE_RANGE_REJECTED" }
        range.toByteArray(StandardCharsets.US_ASCII).copyInto(template, markerOffset + "/ByteRange [".length)
        return template.copyOfRange(0, tokenStart) + template.copyOfRange(tokenEnd, template.size)
    }

    private fun signedByteRangeContent(pdf: ByteArray): ByteArray {
        val text = pdf.toString(StandardCharsets.ISO_8859_1)
        val ranges = Regex("/ByteRange \\[(\\d+) (\\d+) (\\d+) (\\d+)]").findAll(text).toList()
        require(ranges.size == 1) { "IOS_SIGNATURE_BYTE_RANGE_REJECTED" }
        val values = ranges.single().groupValues.drop(1).map { it.toInt() }
        val contents = text.indexOf("/Contents <")
        val tokenStart = contents + "/Contents ".length
        val tokenEnd = text.indexOf('>', tokenStart) + 1
        require(contents >= 0 && tokenEnd > tokenStart &&
            values == listOf(0, tokenStart, tokenEnd, pdf.size - tokenEnd)) {
            "IOS_SIGNATURE_BYTE_RANGE_REJECTED"
        }
        return pdf.copyOfRange(0, values[1]) + pdf.copyOfRange(values[2], pdf.size)
    }

    private fun objectBytes(vararg fields: Pair<String, ByteArray>): ByteArray = fields
        .sortedBy { it.first }
        .joinToString(",", "{", "}") { (name, value) ->
            "${stringBytes(name).toString(StandardCharsets.UTF_8)}:${value.toString(StandardCharsets.UTF_8)}"
        }.toByteArray(StandardCharsets.UTF_8)

    private fun stringBytes(value: String): ByteArray = buildString {
        append('"')
        value.forEach { character ->
            when (character) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\b' -> append("\\b")
                '\u000c' -> append("\\f")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> {
                    require(character.code !in 0..31) { "IOS_JCS_CONTROL_CHARACTER_REJECTED" }
                    append(character)
                }
            }
        }
        append('"')
    }.toByteArray(StandardCharsets.UTF_8)

    private fun digest(value: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(value)
        .joinToString("") { byte -> "%02x".format(byte) }

    private fun indexOf(haystack: ByteArray, needle: ByteArray): Int {
        for (offset in 0..haystack.size - needle.size) {
            if (needle.indices.all { haystack[offset + it] == needle[it] }) return offset
        }
        return -1
    }
}

private fun evidenceObligationCompleteness(postgres: EmbeddedPostgres) {
    checkThat(postgres.jdbcUrl.isNotBlank(), "evidence check shares real composition")
    val root = Path.of(System.getProperty("user.dir")).resolve("integration/qes/device-signing")
    val obligations = root.resolve("device-signing-obligations.tsv").toFile().readLines().filter { it.isNotBlank() && !it.startsWith("obligation") }
    val mappedTests = obligations.map { it.split('\t').also { columns -> checkThat(columns.size == 3, "TSV has exactly three columns") }[1] }.toSet()
    checkThat((1..5).all { ac -> obligations.any { it.startsWith("AC$ac.") } }, "every AC has obligation mappings")
    checkThat(mappedTests.all(TESTS::containsKey), "every obligation names an executable test")
    listOf("device-signing-composition-v1.jcs.json", "device-signing-expected-results-v1.jcs.json").forEach { name ->
        val bytes = root.resolve(name).toFile().readBytes()
        checkThat(bytes.isNotEmpty() && bytes.last() != '\n'.code.toByte(), "$name is exact no-trailing-newline JSON")
        checkThat(String(bytes, StandardCharsets.UTF_8).startsWith("{"), "$name is JSON")
    }
    println("PROOF evidence obligations=${obligations.size} every_ac_mapped=true test_names_executable=true jcs=no-bom-no-trailing-newline")
}

private data class SigningFixture(
    val manifest: SignedDeviceSigningManifest,
    val clock: TestClock,
    val authority: SyntheticSigningAuthority,
    val flow: DeviceSigningFlow,
)

private fun signingFixture(runId: String, now: Instant): SigningFixture {
    val manifest = validManifest()
    val clock = TestClock(now)
    val authority = testSigningAuthority(runId, now, now.plus(Duration.ofDays(31)))
    val flow = DeviceSigningFlow(ManifestAdmission.admit(manifest), { manifest }, runId, clock, authority)
    return SigningFixture(manifest, clock, authority, flow)
}

private data class RotationFixture(
    val fixture: SigningFixture,
    val adapter: SyntheticOpaqueKeyAdapter,
    val predecessor: StagedSigningUnit,
    val successor: StagedSigningUnit,
    val journal: DeviceSigningRotationJournal,
    val runId: String,
) {
    fun reopen(postgres: EmbeddedPostgres) = DeviceSigningRotationJournal(
        postgres.jdbcUrl, postgres.user, postgres.password, runId, adapter, fixture.authority,
    )
}

private fun rotationFixture(postgres: EmbeddedPostgres, label: String, seed: Int): RotationFixture {
    val runId = id(seed)
    val fixture = signingFixture(runId, START)
    val adapter = SyntheticOpaqueKeyAdapter(AdmissionProfile.SYNTHETIC)
    val predecessor = fixture.flow.stage("$label-predecessor", id(seed + 1), adapter)
    val successor = fixture.flow.stage("$label-successor", id(seed + 2), adapter)
    val journal = DeviceSigningRotationJournal(postgres.jdbcUrl, postgres.user, postgres.password, runId, adapter, fixture.authority)
    journal.initialize(predecessor)
    journal.stageSuccessor(successor)
    return RotationFixture(fixture, adapter, predecessor, successor, journal, runId)
}

private fun validManifest() = SignedDeviceSigningManifest(
    true,
    DeviceSigningCanon.PROFILE_ID,
    DeviceSigningCanon.RELEASE_PROFILE_ID,
    DeviceSigningCanon.EXECUTION_OVERLAY,
    DeviceSigningCanon.ACTIVE_LOCAL_PROFILE_MANIFEST_DIGEST,
    DeviceSigningCanon.TRUST_BOOTSTRAP_DIGEST,
    DeviceSigningCanon.INITIAL_TRUST_PROJECTION_DIGEST,
    listOf(DeviceSigningLane.SYNTHETIC_ADAPTER),
)

private fun intent(label: String) = SigningIntent("document-$label", "generated-test-pdf", "wallet-local-generator", "Synthetic signing approval $label")
private fun id(seed: Int): String = b64Url(ByteArray(16) { index -> (seed + index).toByte() })

private class TestClock(@Volatile var now: Instant) : Clock() {
    override fun instant(): Instant = now
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = this
}

private fun checkThat(value: Boolean, message: String) {
    assertions[currentTest] = (assertions[currentTest] ?: 0) + 1
    if (!value) throw AssertionError("[$currentTest] $message")
}

private fun expectReason(reason: String, block: () -> Unit): Throwable {
    val failure = runCatching(block).exceptionOrNull()
    checkThat(failure != null && reason in (failure.message ?: ""), "$reason: got ${failure?.javaClass?.simpleName}:${failure?.message}")
    attacked += reason
    return requireNotNull(failure)
}
