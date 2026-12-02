package bg.openwallet.androidwallet

import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.security.Signature
import java.util.concurrent.atomic.AtomicInteger

internal data class Regression(val name: String, val acceptance: Int, val body: () -> Unit)

private val expectedNetworkAuthorities = listOf(
    "assisted.age-check.rp.bg-open-wallet.test",
    "assisted.egov-login.rp.bg-open-wallet.test",
    "attest.bg-open-wallet.test",
    "build.bg-open-wallet.test",
    "certification.bg-open-wallet.test",
    "dpa.bg-open-wallet.test",
    "egov-login.rp.bg-open-wallet.test",
    "incident.bg-open-wallet.test",
    "mailbox.bg-open-wallet.test",
    "pid.bg-open-wallet.test",
    "report.age-check.rp.bg-open-wallet.test",
    "report.egov-login.rp.bg-open-wallet.test",
    "rights.age-check.rp.bg-open-wallet.test",
    "rights.bg-open-wallet.test",
    "rights.egov-login.rp.bg-open-wallet.test",
    "selfcare.bg-open-wallet.test",
    "status.bg-open-wallet.test",
    "support.age-check.rp.bg-open-wallet.test",
    "support.bg-open-wallet.test",
    "support.egov-login.rp.bg-open-wallet.test",
    "trust.bg-open-wallet.test",
    "updates.bg-open-wallet.test",
    "wallet-provider.bg-open-wallet.test",
    "wallet.bg-open-wallet.test",
)
private val expectedTransportRootDer = "exact synthetic transport root DER fixture".toByteArray(StandardCharsets.US_ASCII)
private const val expectedTransportRootSha256 = "4322e4f068a20ebd906ce0169d9c143e5b92438a114c9a1af9266ef8322342d8"
private val expectedWalletLocales = listOf(WalletLocale.BG, WalletLocale.EN)
private val expectedCriticalFlows = listOf(
    CriticalFlow.UNIT_ACTIVATION,
    CriticalFlow.PID_ISSUANCE_ACTIVATION,
    CriticalFlow.ONLINE_AUTHORIZATION,
    CriticalFlow.PROXIMITY_AUTHORIZATION,
    CriticalFlow.LOST_UNIT_REPLACEMENT,
    CriticalFlow.SELF_CARE_RECOVERY,
    CriticalFlow.SYNTHETIC_SIGNING_VALIDATION,
    CriticalFlow.RIGHTS_SUPPORT_HANDOFF,
)
private val expectedCertificationAssertions = listOf(
    CertificationAssertion.ABSENT,
    CertificationAssertion.SYNTHETIC_NOT_CERTIFIED,
    CertificationAssertion.SELF_ASSERTED,
)
private val expectedSensitiveClasses = listOf(
    SensitiveClass.CREDENTIAL,
    SensitiveClass.PRIVATE_KEY,
    SensitiveClass.HISTORY,
    SensitiveClass.PROTOCOL_STATE,
    SensitiveClass.TRUST_CACHE,
    SensitiveClass.EXPORT_WORKING_MATERIAL,
)
private val expectedExportOutcomes = listOf(
    ExportOutcome.SUCCESS,
    ExportOutcome.CANCELLATION,
    ExportOutcome.FAILURE,
)

private val regressions = listOf(
    Regression("AC1 bilingual accessible shell labels every critical flow", 1) {
        check(WalletLocale.entries.toList() == expectedWalletLocales)
        check(CriticalFlow.entries.toList() == expectedCriticalFlows)
        for (locale in expectedWalletLocales) {
            for (flow in expectedCriticalFlows) {
                val rendered = WalletShell.render(locale, flow, CertificationAssertion.ABSENT)
                check(rendered.map { it.surface }.toSet() == setOf(
                    ShellSurface.TITLE,
                    ShellSurface.FLOW_ACTION,
                    ShellSurface.STATUS,
                ))
                check(rendered.all { it.text.isNotBlank() && it.accessibleName == it.text && !it.colorOnlyMeaning })
            }
        }
    },
    Regression("AC1 shell platform contract rejects every missing privacy control", 1) {
        val secureStore = EncryptedStoreContract(true, true, true, true, true, false)
        val baseline = ShellPlatformContract(true, true, true, true, true, true, true, secureStore)
        var applications = 0
        WalletShell.enforcePlatformContract(baseline) { applications++ }
        check(applications == 1)
        listOf(
            baseline.copy(noBackupApplied = false),
            baseline.copy(screenshotMitigationApplied = false),
            baseline.copy(appSwitcherObscured = false),
            baseline.copy(clipboardDisabled = false),
            baseline.copy(genericShareDisabled = false),
            baseline.copy(sensitiveNotificationsDisabled = false),
            baseline.copy(platformIndexingDisabled = false),
            baseline.copy(encryptedStoreContract = secureStore.copy(encryptedAtRest = false)),
            baseline.copy(encryptedStoreContract = secureStore.copy(integrityProtected = false)),
            baseline.copy(encryptedStoreContract = secureStore.copy(noDefaultSync = false)),
            baseline.copy(encryptedStoreContract = secureStore.copy(hasPlaintextSidecar = true)),
        ).forEach { rejected -> assertFails { WalletShell.enforcePlatformContract(rejected) {} } }
    },
    Regression("AC1 diagnostics are local payload free and expire by 24 hours", 1) {
        val record = diagnosticRecord()
        PayloadFreeTelemetryPolicy.admit(record)
        assertFails { PayloadFreeTelemetryPolicy.admit(record.copy(rawMessage = "secret")) }
        assertFails { PayloadFreeTelemetryPolicy.admit(record.copy(payload = byteArrayOf(1))) }
        assertFails { PayloadFreeTelemetryPolicy.admit(record.copy(ageHours = 25)) }
        assertFails { PayloadFreeTelemetryPolicy.admit(record.copy(uploaded = true)) }
    },
    Regression("AC2 manifest selects exactly one key lane with no runtime fallback", 2) {
        val synthetic = SyntheticOpaqueKeyAdapter(AdmissionProfile.SYNTHETIC)
        check(KeyAdapterSelector.select(KeyLaneManifest(true, listOf(KeyLane.SYNTHETIC_TEST), AdmissionProfile.SYNTHETIC), synthetic, null) === synthetic)
        assertFails { KeyAdapterSelector.select(KeyLaneManifest(false, listOf(KeyLane.SYNTHETIC_TEST), AdmissionProfile.SYNTHETIC), synthetic, null) }
        assertFails { KeyAdapterSelector.select(KeyLaneManifest(true, emptyList(), AdmissionProfile.SYNTHETIC), synthetic, null) }
        assertFails {
            KeyAdapterSelector.select(
                KeyLaneManifest(true, listOf(KeyLane.SYNTHETIC_TEST, KeyLane.PHYSICAL_ANDROID), AdmissionProfile.SYNTHETIC),
                synthetic,
                null,
            )
        }
        assertFails { KeyAdapterSelector.select(KeyLaneManifest(true, listOf(KeyLane.PHYSICAL_ANDROID), AdmissionProfile.SYNTHETIC), synthetic, null) }
    },
    Regression("AC2 synthetic opaque handle has NONE assurance one-use auth and production reject", 2) {
        assertFails { SyntheticOpaqueKeyAdapter(AdmissionProfile.NON_SYNTHETIC) }
        val adapter: SecureKeyAdapter = SyntheticOpaqueKeyAdapter(AdmissionProfile.SYNTHETIC)
        check(adapter.assuranceClaim == AssuranceClaim.NONE)
        check(adapter.javaClass.interfaces.flatMap { it.methods.toList() }.none {
            "export" in it.name.lowercase() || "private" in it.name.lowercase()
        })
        val handle = adapter.createSigningKey("signing-1")
        val authorization = adapter.freshAuthorization(handle, "SIGN", 1)
        val payload = "payload".toByteArray()
        val signature = adapter.sign(handle, authorization, payload)
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(java.security.KeyFactory.getInstance("EC").generatePublic(java.security.spec.X509EncodedKeySpec(adapter.publicKey(handle))))
        verifier.update(payload)
        check(verifier.verify(signature))
        assertFails { adapter.sign(handle, authorization, payload) }
        assertFails { adapter.freshAuthorization(handle, "SIGN", 1) }
        adapter.destroy(handle)
        assertFails { adapter.publicKey(handle) }
    },
    Regression("AC3 KDF fixture constructs exact RFC7518 salt and derives exact key", 3) {
        val p2s = hex("000102030405060708090a0b0c0d0e0f")
        val constructedSalt = SyntheticHistoryExport.pbes2SaltInput(p2s)
        check(Encoding.lowercaseHex(constructedSalt) == "50424553322d48533235362b413132384b5700000102030405060708090a0b0c0d0e0f")
        val derived = SyntheticHistoryExport.deriveFixtureKey("correct horse battery staple".toByteArray(), p2s)
        check(Encoding.lowercaseHex(derived) == "bb450600eef5dab9fd561d6ee79d8dd2")
    },
    Regression("AC3 compact JWE round trip has exact five canonical segments and metadata", 3) {
        val exported = exportedFixture()
        val segments = exported.toString(StandardCharsets.US_ASCII).split('.')
        check(segments.size == 5 && segments.none(String::isEmpty))
        segments.forEachIndexed { index, segment -> check(Encoding.base64Url(Encoding.decodeBase64Url(segment, "segment $index")) == segment) }
        check(Encoding.decodeBase64Url(segments[2], "IV").size == 12)
        check(Encoding.decodeBase64Url(segments[4], "tag").size == 16)
        val imported = SyntheticHistoryExport.importBytes(exported) { validPassword() }
        check(imported == exportMetadata())
    },
    Regression("AC3 import rejects file shape header and crypto parameters before password", 3) {
        val exported = exportedFixture()
        listOf(
            "one.two.three.four".toByteArray(),
            ByteArray(SyntheticHistoryExport.MAXIMUM_FILE_BYTES + 1) { 'a'.code.toByte() },
            mutateProtectedHeader(exported) { it.replace(SyntheticHistoryExport.ALG, "PBES2-HS384+A128KW") },
            mutateProtectedHeader(exported) { it.replace("\"p2c\":600000", "\"p2c\":599999") },
            mutateSegment(exported, 2) { Encoding.base64Url(ByteArray(11)) },
            mutateSegment(exported, 4) { Encoding.base64Url(ByteArray(15)) },
        ).forEach { candidate ->
            val prompts = AtomicInteger()
            assertFails { SyntheticHistoryExport.importBytes(candidate) { prompts.incrementAndGet(); validPassword() } }
            check(prompts.get() == 0)
        }
    },
    Regression("AC3 password scope order tamper and resource negatives reject", 3) {
        assertFails { SyntheticHistoryExport.exportBytes(exportMetadata(), "short".toByteArray()) }
        assertFails { SyntheticHistoryExport.exportBytes(exportMetadata(), byteArrayOf(0xc3.toByte(), 0x28)) }
        assertFails { SyntheticHistoryExport.exportBytes(exportMetadata(), "long enough password\u0000".toByteArray()) }
        assertFails { SyntheticHistoryExport.exportBytes(exportMetadata().copy(selectedRecordIds = listOf("record-b", "record-a")), validPassword()) }
        assertFails { SyntheticHistoryExport.exportBytes(exportMetadata().copy(selectedRecordIds = listOf("record-a", "record-a")), validPassword()) }
        val exported = exportedFixture()
        val tampered = exported.copyOf().also { bytes -> bytes[bytes.lastIndex] = if (bytes.last() == 'A'.code.toByte()) 'B'.code.toByte() else 'A'.code.toByte() }
        assertFails { SyntheticHistoryExport.importBytes(tampered) { validPassword() } }
        assertFails { SyntheticHistoryExport.importBytes(exported) { "wrong password value".toByteArray() } }
    },
    Regression("AC3 codec API has no filesystem temp cache share or WAL residue surface", 3) {
        val forbidden = setOf("java.io.File", "java.nio.file.Path")
        SyntheticHistoryExport::class.java.methods.forEach { method ->
            check(method.parameterTypes.none { it.name in forbidden })
            check(method.returnType.name !in forbidden)
        }
    },
    Regression("AC4 run application identity uses all 32 lowercase hex nybbles", 4) {
        val run = ByteArray(16) { it.toByte() }
        val runId = deterministicRunId(run)
        check(runId.length == 22)
        check(RunScopedIdentity.applicationId(runId) == "bg.openwallet.synthetic.r000102030405060708090a0b0c0d0e0f.wallet")
        assertFails { RunScopedIdentity.applicationId(runId + "=") }
        assertFails { RunScopedIdentity.applicationId(deterministicRunId(ByteArray(15))) }
    },
    Regression("AC4 distribution admits only exact manifest artifact signer version and manager adb", 4) {
        val request = distributionRequest()
        check(DistributionPolicy.admit(request).channel == "MANAGER_ADB")
        listOf(
            request.copy(manifestSignatureVerified = false),
            request.copy(manifestFresh = false),
            request.copy(manifestChainVerified = false),
            request.copy(artifactSetDigestVerified = false),
            request.copy(artifactRowCount = 20),
            request.copy(artifactFamilyCount = 21),
            request.copy(artifact = request.artifact.copy(artifactId = "android-verifier-apk")),
            request.copy(artifact = request.artifact.copy(signerIdentity = "other-signer")),
            request.copy(artifact = request.artifact.copy(digest = "1".repeat(64))),
            request.copy(artifact = request.artifact.copy(nativeSignatureVerified = false)),
            request.copy(signerContinuousWithInstalled = false),
            request.copy(installChannel = "PLAY_STORE"),
            request.copy(installedApplicationId = request.applicationId.replace("r0001", "rffff")),
            request.copy(version = "1.0.0", minimumVersion = "1.1.0"),
            request.copy(blockedVersions = listOf("1.2.3")),
            request.copy(rollbackRequested = true, version = "1.1.0", compatibleRollbackVersions = emptyList()),
            request.copy(rollbackRequested = true, version = "1.1.0", compatibleRollbackVersions = listOf("1.1.0"), rollbackOriginBundleVerified = false),
        ).forEach { rejected -> assertFails { DistributionPolicy.admit(rejected) } }
    },
    Regression("AC5 render allowlist never exposes Trust Mark certification information or live links", 5) {
        check(CertificationAssertion.entries.toList() == expectedCertificationAssertions)
        check(CriticalFlow.entries.toList() == expectedCriticalFlows)
        check(WalletLocale.entries.toList() == expectedWalletLocales)
        expectedCertificationAssertions.forEach { assertion ->
            expectedCriticalFlows.forEach { flow ->
                expectedWalletLocales.forEach { locale ->
                    val rendered = WalletShell.render(locale, flow, assertion)
                    check(rendered == expectedShellRendering(locale, flow))
                }
            }
        }
    },
    Regression("AC6 network config contains exact root exact domains and no ambient trust", 6) {
        val applicationId = distributionRequest().applicationId
        check(Encoding.lowercaseHex(Encoding.sha256(expectedTransportRootDer)) == expectedTransportRootSha256)
        val root = VerifiedTransportRoot(expectedTransportRootDer, expectedTransportRootSha256, true, true)
        val generated = NetworkSecurityConfigPolicy.generate(applicationId, root)
        NetworkSecurityConfigPolicy.validateForApplication(generated, applicationId)
        check(NetworkSecurityConfigPolicy.exactAuthorities == expectedNetworkAuthorities)
        check(generated.authorities == expectedNetworkAuthorities)
        check(generated.transportRootDer.contentEquals(expectedTransportRootDer))
        check(generated.expectedTransportRootSha256 == expectedTransportRootSha256)
        val xml = generated.generatedXml.toString(StandardCharsets.UTF_8)
        val emittedDomains = Regex("""<domain\b[^>]*>([^<]+)</domain>""")
            .findAll(xml)
            .map { match -> match.groupValues[1] }
            .toList()
        check(emittedDomains.toSet() == expectedNetworkAuthorities.toSet())
        check(emittedDomains.size == expectedNetworkAuthorities.size)
        check(expectedNetworkAuthorities.all { authority ->
            val needle = "<domain includeSubdomains=\"false\">$authority</domain>"
            xml.split(needle).size - 1 == 1
        })
        check("cleartextTrafficPermitted=\"false\"" in xml)
        check("src=\"@raw/synthetic_transport_root\"" in xml)
        check("system" !in xml && "user" !in xml && "debug-overrides" !in xml)
    },
    Regression("AC6 extra wrong wider cross-app debug and user trust configurations reject", 6) {
        val applicationId = distributionRequest().applicationId
        val rootDer = "exact synthetic transport root DER fixture".toByteArray()
        val generated = NetworkSecurityConfigPolicy.generate(
            applicationId,
            VerifiedTransportRoot(rootDer, Encoding.lowercaseHex(Encoding.sha256(rootDer)), true, true),
        )
        listOf(
            generated.copy(authorities = expectedNetworkAuthorities + "extra.bg-open-wallet.test"),
            generated.copy(authorities = expectedNetworkAuthorities.dropLast(1)),
            generated.copy(anchorSources = generated.anchorSources + "system"),
            generated.copy(transportRootDer = "wrong".toByteArray()),
            generated.copy(cleartextPermitted = true),
            generated.copy(includeSubdomains = true),
            generated.copy(debugOverrides = true),
            generated.copy(userStoreTrusted = true),
        ).forEach { rejected -> assertFails { NetworkSecurityConfigPolicy.validate(rejected) } }
        val otherApplication = applicationId.replace("r0001", "rffff")
        assertFails { NetworkSecurityConfigPolicy.validateForApplication(generated, otherApplication) }
    },
    Regression("AC7 mobile boundary accepts clean success cancellation and failure export outcomes", 7) {
        check(ExportOutcome.entries.toList() == expectedExportOutcomes)
        expectedExportOutcomes.forEach { outcome ->
            val grade = MobileBoundaryPolicy.grade(boundaryObservation().copy(export = boundaryObservation().export.copy(outcome = outcome)))
            check(grade.accepted)
        }
    },
    Regression("AC7 every backup capture sync index clipboard share notification crash and residue leak rejects", 7) {
        val baseline = boundaryObservation()
        check(SensitiveClass.entries.toList() == expectedSensitiveClasses)
        expectedSensitiveClasses.forEach { sensitive ->
            listOf(
                baseline.copy(backupContents = setOf(sensitive)),
                baseline.copy(restoredContents = setOf(sensitive)),
                baseline.copy(defaultSyncContents = setOf(sensitive)),
                baseline.copy(platformIndexContents = setOf(sensitive)),
                baseline.copy(appSwitcherVisible = setOf(sensitive)),
                baseline.copy(captureVisible = setOf(sensitive)),
                baseline.copy(clipboardContents = setOf(sensitive)),
                baseline.copy(genericShareContents = setOf(sensitive)),
                baseline.copy(notificationContents = setOf(sensitive)),
                baseline.copy(crashContents = setOf(sensitive)),
            ).forEach { rejected -> check(!MobileBoundaryPolicy.grade(rejected).accepted) }
        }
        check(ExportOutcome.entries.toList() == expectedExportOutcomes)
        expectedExportOutcomes.forEach { outcome ->
            check(!MobileBoundaryPolicy.grade(baseline.copy(
                export = baseline.export.copy(outcome = outcome, plaintextResidueLocations = setOf("cache")),
            )).accepted)
        }
        check(!MobileBoundaryPolicy.grade(baseline.copy(export = baseline.export.copy(reauthenticated = false))).accepted)
    },
    Regression("AC7 biometric values attestation assurance and non-synthetic debug test rooted admission reject", 7) {
        val baseline = boundaryObservation()
        listOf(
            baseline.copy(biometricTemplateVisible = true),
            baseline.copy(biometricCategoryVisible = true),
            baseline.copy(biometricValueVisible = true),
            baseline.copy(playIntegrityAssuranceClaim = "DEVICE_INTEGRITY"),
            baseline.copy(profile = AdmissionProfile.NON_SYNTHETIC, debugBuild = true),
            baseline.copy(profile = AdmissionProfile.NON_SYNTHETIC, testBuild = true),
            baseline.copy(profile = AdmissionProfile.NON_SYNTHETIC, rootedDevice = true),
        ).forEach { rejected -> check(!MobileBoundaryPolicy.grade(rejected).accepted) }
    },
    Regression("BulgarianPersonalId validates EGN and LNCh and rejects synthetic IDs in production", 1) {
        check(BulgarianPersonalId.isValidProductionId("9005144563"))
        check(BulgarianPersonalId.parse("9005144563")?.kind == PersonalIdKind.EGN)
        check(BulgarianPersonalId.parse("1088991237")?.kind == PersonalIdKind.LNCH)
        check(!BulgarianPersonalId.isValidProductionId("9099990001"))
        check(!BulgarianPersonalId.isValidProductionId("SYN-BG-0001"))
        check(BulgarianPersonalId.parse("9099990001", allowSynthetic = true)?.kind == PersonalIdKind.SYNTHETIC_TEST)
        check(TextDisclosureValue("Петров").value == "Петров")
        check(BulgarianTransliteration.projectForEnglish("family_name", "Петров") == "Petrov")
    },
    Regression("CoseSign1Reader rejects non-minimal CBOR headers and 0x7fffffff overflow length", 1) {
        val pair = java.security.KeyPairGenerator.getInstance("EC").run {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val payload = "cose-r3".toByteArray()
        val valid = CoseSign1.signDetached(pair.private, payload)
        check(CoseSign1.verifyDetached(pair.public, payload, valid))
        val parsed = CoseSign1Reader(valid).read()
        val nonMinimalArray = byteArrayOf(0x98.toByte(), 0x04) + valid.copyOfRange(1, valid.size)
        val nonMinimalSig = byteArrayOf(0x84.toByte()) + CborEncoding.bytes(parsed.protectedHeader) +
            CborEncoding.map() + CborEncoding.nullValue() + byteArrayOf(0x59, 0x00, 0x40) + parsed.signature
        val overflowLen = byteArrayOf(0x84.toByte(), 0x5a, 0x7f, 0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0x00)
        listOf(nonMinimalArray, nonMinimalSig, overflowLen).forEach { candidate ->
            check(!CoseSign1.verifyDetached(pair.public, payload, candidate))
            assertFails { CoseSign1Reader(candidate).read() }
        }
    },
) + activationPidPoaRegressions + presentationSigningRightsRegressions + openId4VpRegressions +
    localHistoryRegressions + ecdsaP1363Regressions + ts10MigrationRegressions + mdocReaderAuthenticationRegressions

fun main() {
    val filter = System.getenv("BGOW_TEST_FILTER").orEmpty()
    val selected = regressions.filter { filter.isBlank() || filter in it.name }
    check(selected.isNotEmpty()) { "BGOW_TEST_FILTER selected no regression" }
    var failures = 0
    selected.forEach { regression ->
        try {
            regression.body()
            println("PASS ${regression.name}")
        } catch (throwable: Throwable) {
            failures++
            System.err.println("FAIL ${regression.name}: ${throwable.message}")
            throwable.printStackTrace()
        }
    }
    if (filter.isBlank()) {
        // 1..21 is the pre-existing coverage set and keeps its exact meaning.
        // 101..107 is BGOW-001.159's AC1..AC7, numbered apart so neither task's
        // criteria can be discharged by the other task's regression.
        val expectedAcceptanceCoverage = (1..21).toSet() + (101..107).toSet() + (201..209).toSet()
        check(regressions.map { it.acceptance }.toSet() == expectedAcceptanceCoverage) {
            "acceptance-to-regression mapping is incomplete"
        }
    }
    check(failures == 0) { "$failures regression(s) failed" }
    println("Android wallet regressions passed: ${selected.size}")
}

private fun assertFails(block: () -> Unit) {
    var failed = false
    try {
        block()
    } catch (_: IllegalArgumentException) {
        failed = true
    } catch (_: IllegalStateException) {
        failed = true
    }
    check(failed) { "expected rejection" }
}

private fun expectedShellRendering(locale: WalletLocale, flow: CriticalFlow): List<AccessibleElement> {
    val title = "BG Open Wallet"
    val action = when (flow) {
        CriticalFlow.UNIT_ACTIVATION -> if (locale == WalletLocale.BG) "Активиране на портфейл" else "Activate wallet"
        CriticalFlow.PID_ISSUANCE_ACTIVATION -> if (locale == WalletLocale.BG) "Добави данни за самоличност" else "Add identity details"
        CriticalFlow.ONLINE_AUTHORIZATION -> if (locale == WalletLocale.BG) "Сподели онлайн" else "Share online"
        CriticalFlow.PROXIMITY_AUTHORIZATION -> if (locale == WalletLocale.BG) "Сподели на място" else "Share in person"
        CriticalFlow.LOST_UNIT_REPLACEMENT -> if (locale == WalletLocale.BG) "Замяна на изгубено устройство" else "Replace lost device"
        CriticalFlow.SELF_CARE_RECOVERY -> if (locale == WalletLocale.BG) "Възстанови достъпа" else "Recover access"
        CriticalFlow.SYNTHETIC_SIGNING_VALIDATION -> if (locale == WalletLocale.BG) "Подписване и проверка" else "Signing and validation"
        CriticalFlow.RIGHTS_SUPPORT_HANDOFF -> if (locale == WalletLocale.BG) "Права и поддръжка" else "Rights and support"
    }
    val status = if (locale == WalletLocale.BG) "Готово" else "Ready"
    return listOf(
        expectedElement(ShellSurface.TITLE, AccessibilityRole.HEADER, title),
        expectedElement(ShellSurface.FLOW_ACTION, AccessibilityRole.BUTTON, action),
        expectedElement(ShellSurface.STATUS, AccessibilityRole.STATUS, status, state = "READY"),
    )
}

private fun expectedElement(
    surface: ShellSurface,
    role: AccessibilityRole,
    text: String,
    state: String? = null,
) = AccessibleElement(surface, role, text, text, state, error = null, colorOnlyMeaning = false)

private fun diagnosticRecord() = LocalDiagnosticRecord(
    appId = "bg.openwallet.synthetic.r000102030405060708090a0b0c0d0e0f.wallet",
    buildId = "1",
    profileId = "onboarding-synthetic-v1",
    platformMajor = "29",
    deviceClass = "EMULATOR",
    typedHealthOrExitCode = "HEALTHY",
    runScopedRotatingReference = "run-ref-0000000000000001",
    rawMessage = null,
    payload = null,
    ageHours = 24,
    uploaded = false,
)

private fun exportMetadata() = HistoryExportMetadata(
    profileId = SyntheticHistoryExport.ACTIVE_PROFILE_ID,
    schemaVersion = SyntheticHistoryExport.SCHEMA_VERSION,
    createdAt = "2026-08-22T15:30:00Z",
    selectedRecordIds = listOf("record-a", "record-b"),
)

private fun validPassword() = "correct horse battery staple".toByteArray(StandardCharsets.UTF_8)

private class ScriptedRandom(private val values: ArrayDeque<ByteArray>) : RandomOctets {
    override fun next(size: Int): ByteArray = values.removeFirst().also { check(it.size == size) }.copyOf()
}

private fun exportedFixture(): ByteArray = SyntheticHistoryExport.exportBytes(
    exportMetadata(),
    validPassword(),
    ScriptedRandom(ArrayDeque(listOf(
        hex("000102030405060708090a0b0c0d0e0f"),
        hex("101112131415161718191a1b"),
        hex("202122232425262728292a2b2c2d2e2f"),
    ))),
)

private fun mutateProtectedHeader(compact: ByteArray, mutation: (String) -> String): ByteArray =
    mutateSegment(compact, 0) { segment ->
        val decoded = Encoding.decodeBase64Url(segment, "protected header").toString(StandardCharsets.UTF_8)
        Encoding.base64Url(mutation(decoded).toByteArray(StandardCharsets.UTF_8))
    }

private fun mutateSegment(compact: ByteArray, index: Int, mutation: (String) -> String): ByteArray {
    val segments = compact.toString(StandardCharsets.US_ASCII).split('.').toMutableList()
    segments[index] = mutation(segments[index])
    return segments.joinToString(".").toByteArray(StandardCharsets.US_ASCII)
}

private fun distributionRequest(): DistributionRequest {
    val runId = deterministicRunId(ByteArray(16) { it.toByte() })
    val applicationId = RunScopedIdentity.applicationId(runId)
    val digest = asciiSha256("android-wallet-apk")
    return DistributionRequest(
        runId,
        applicationId,
        applicationId,
        manifestSignatureVerified = true,
        manifestFresh = true,
        manifestChainVerified = true,
        artifactSetDigestVerified = true,
        artifactRowCount = 21,
        artifactFamilyCount = 20,
        artifact = AndroidArtifactFacts(
            "android-wallet-apk",
            "android-wallet",
            "ADB",
            "application/vnd.android.package-archive",
            "ANDROID_APK_V2_OR_V3_SYNTHETIC",
            "android-synthetic-apk-signer",
            digest,
            storedBytesDigestVerified = true,
            sbomVerified = true,
            provenanceVerified = true,
            nativeSignatureVerified = true,
        ),
        expectedArtifactDigest = digest,
        version = "1.2.3",
        minimumVersion = "1.1.0",
        blockedVersions = listOf("1.0.0"),
        compatibleRollbackVersions = listOf("1.1.0"),
        rollbackRequested = false,
        rollbackOriginBundleVerified = false,
        signerContinuousWithInstalled = true,
        installChannel = "MANAGER_ADB",
    )
}

private fun boundaryObservation() = MobileBoundaryObservation(
    profile = AdmissionProfile.SYNTHETIC,
    debugBuild = true,
    testBuild = true,
    rootedDevice = false,
    backupContents = emptySet(),
    restoredContents = emptySet(),
    defaultSyncContents = emptySet(),
    platformIndexContents = emptySet(),
    appSwitcherVisible = emptySet(),
    captureVisible = emptySet(),
    clipboardContents = emptySet(),
    genericShareContents = emptySet(),
    notificationContents = emptySet(),
    crashContents = emptySet(),
    biometricTemplateVisible = false,
    biometricCategoryVisible = false,
    biometricValueVisible = false,
    playIntegrityAssuranceClaim = "NONE",
    export = ExportBoundaryObservation(
        ExportOutcome.SUCCESS,
        userInitiated = true,
        reauthenticated = true,
        encrypted = true,
        scoped = true,
        plaintextResidueLocations = emptySet(),
    ),
)

private fun hex(value: String): ByteArray {
    require(value.length % 2 == 0)
    return ByteArray(value.length / 2) { index -> value.substring(index * 2, index * 2 + 2).toInt(16).toByte() }
}
