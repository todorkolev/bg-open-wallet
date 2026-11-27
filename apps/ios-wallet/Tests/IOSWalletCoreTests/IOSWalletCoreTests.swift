import Foundation
import XCTest
@testable import IOSWalletCore

final class IOSWalletCoreTests: XCTestCase {
    private let expectedLocales: [WalletLocale] = [.bg, .en]
    private let expectedFlows: [CriticalFlow] = [
        .unitActivation, .pidIssuanceActivation, .onlineAuthorization, .proximityAuthorization,
        .lostUnitReplacement, .selfCareRecovery, .syntheticSigningValidation, .rightsSupportHandoff,
    ]
    private let expectedSurfaces: [ShellSurface] = [.title, .syntheticBanner, .flowAction, .status]
    private let expectedCertifications: [CertificationAssertion] = [.absent, .syntheticNotCertified, .selfAsserted]
    private let expectedSensitiveClasses: [SensitiveClass] = [
        .credential, .privateKey, .history, .protocolState, .trustCache, .exportWorkingMaterial,
    ]
    private let expectedExportOutcomes: [ExportOutcome] = [.success, .cancellation, .failure]
    private let expectedAuthorities = [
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
    ]

    func testAC1BilingualAccessibleShellEncryptedBoundariesAndPayloadFreeTelemetry() throws {
        XCTAssertEqual(WalletLocale.allCases, expectedLocales)
        XCTAssertEqual(CriticalFlow.allCases, expectedFlows)
        XCTAssertEqual(ShellSurface.allCases, expectedSurfaces)
        for locale in expectedLocales {
            for flow in expectedFlows {
                let elements = WalletShell.render(locale: locale, flow: flow, certification: .absent)
                XCTAssertEqual(elements.map(\.surface), expectedSurfaces)
                XCTAssertTrue(elements.allSatisfy {
                    !$0.text.isEmpty && $0.accessibilityLabel == $0.text && !$0.colorOnlyMeaning
                })
                let banner = try XCTUnwrap(elements.first { $0.surface == .syntheticBanner })
                XCTAssertTrue(banner.text.localizedCaseInsensitiveContains(locale == .bg ? "синтетичен" : "synthetic"))
            }
        }

        let controls = secureControls()
        XCTAssertNoThrow(try WalletShell.validate(controls))
        let insecure = [
            mutate(controls) { $0.snapshotProtectionApplied = false },
            mutate(controls) { $0.screenCaptureMitigationApplied = false },
            mutate(controls) { $0.appSwitcherObscured = false },
            mutate(controls) { $0.clipboardDisabled = false },
            mutate(controls) { $0.genericShareDisabled = false },
            mutate(controls) { $0.sensitiveNotificationsDisabled = false },
            mutate(controls) { $0.store.encryptedAtRest = false },
            mutate(controls) { $0.store.integrityProtected = false },
            mutate(controls) { $0.store.excludedFromBackup = false },
            mutate(controls) { $0.store.defaultSyncDisabled = false },
            mutate(controls) { $0.store.platformIndexingDisabled = false },
            mutate(controls) { $0.store.plaintextSidecarPresent = true },
        ]
        for candidate in insecure { XCTAssertThrowsError(try WalletShell.validate(candidate)) }

        let diagnostic = payloadFreeDiagnostic()
        XCTAssertEqual(
            Set(Mirror(reflecting: diagnostic).children.compactMap(\.label)),
            ["appID", "buildID", "profileID", "platformMajor", "deviceClass", "typedHealthOrExitCode", "runScopedRotatingReference", "ageHours"]
        )
        XCTAssertNoThrow(try diagnostic.validate())
        XCTAssertThrowsError(try PayloadFreeDiagnostic(
            appID: diagnostic.appID, buildID: diagnostic.buildID, profileID: diagnostic.profileID,
            platformMajor: diagnostic.platformMajor, deviceClass: diagnostic.deviceClass,
            typedHealthOrExitCode: diagnostic.typedHealthOrExitCode,
            runScopedRotatingReference: diagnostic.runScopedRotatingReference, ageHours: 25
        ).validate())
    }

    func testAC2ManifestSelectedOpaqueKeysFreshAuthorizationNONEAndNoFallback() throws {
        XCTAssertEqual(AssuranceClaim.allCases, [.none])
        XCTAssertEqual(AssuranceClaim.none.rawValue, "NONE")
        let synthetic = try SyntheticOpaqueKeyAdapter(profile: .synthetic)
        let selected = try KeyAdapterSelector.select(
            manifest: KeyLaneManifest(signatureVerified: true, selectedLanes: [.syntheticOpaque], profile: .synthetic),
            synthetic: synthetic,
            physical: nil
        )
        XCTAssertTrue(selected === synthetic)
        XCTAssertEqual(selected.assuranceClaim, .none)
        for manifest in [
            KeyLaneManifest(signatureVerified: false, selectedLanes: [.syntheticOpaque], profile: .synthetic),
            KeyLaneManifest(signatureVerified: true, selectedLanes: [], profile: .synthetic),
            KeyLaneManifest(signatureVerified: true, selectedLanes: [.syntheticOpaque, .physicalSecureEnclave], profile: .synthetic),
            KeyLaneManifest(signatureVerified: true, selectedLanes: [.syntheticOpaque], profile: .nonSynthetic),
            KeyLaneManifest(signatureVerified: true, selectedLanes: [.physicalSecureEnclave], profile: .synthetic),
        ] {
            XCTAssertThrowsError(try KeyAdapterSelector.select(manifest: manifest, synthetic: synthetic, physical: nil))
        }
        XCTAssertThrowsError(try SyntheticOpaqueKeyAdapter(profile: .nonSynthetic))

        let handle = try synthetic.createSigningKey(id: "signing-key-1")
        XCTAssertEqual(handle.description, "opaque-key-handle")
        let authorization = try synthetic.freshAuthorization(for: handle, operation: "SIGN", sequence: 1)
        XCTAssertFalse(try synthetic.sign(Data("payload".utf8), with: handle, authorization: authorization).isEmpty)
        XCTAssertThrowsError(try synthetic.sign(Data("payload".utf8), with: handle, authorization: authorization))
        XCTAssertThrowsError(try synthetic.freshAuthorization(for: handle, operation: "SIGN", sequence: 1))
        try synthetic.destroy(handle)
        XCTAssertThrowsError(try synthetic.freshAuthorization(for: handle, operation: "SIGN", sequence: 2))

        let protocolSource = try String(contentsOf: sourceRoot().appendingPathComponent("Sources/IOSWalletCore/Domain.swift"), encoding: .utf8)
        let protocolBlock = try XCTUnwrap(protocolSource.components(separatedBy: "public protocol SecureKeyAdapter").last?.components(separatedBy: "}\n\n").first)
        XCTAssertFalse(protocolBlock.localizedCaseInsensitiveContains("export"))
        XCTAssertFalse(protocolBlock.localizedCaseInsensitiveContains("privateKey"))
        XCTAssertTrue(protocolSource.contains("runtime fallback is prohibited"))
    }

    func testAC3ByteCompatibleJWEKDFEarlyValidationStreamingAndZeroResidueSurface() throws {
        let password = Data("correct horse battery staple".utf8)
        let p2s = try WalletEncoding.decodeHex("000102030405060708090a0b0c0d0e0f", field: "fixture p2s")
        let constructedSalt = try SyntheticHistoryExport.pbes2SaltInput(p2s: p2s)
        XCTAssertEqual(
            WalletEncoding.lowercaseHex(constructedSalt),
            "50424553322d48533235362b413132384b5700000102030405060708090a0b0c0d0e0f"
        )
        XCTAssertEqual(
            WalletEncoding.lowercaseHex(try SyntheticHistoryExport.deriveFixtureKey(passwordUTF8: password, p2s: p2s)),
            "bb450600eef5dab9fd561d6ee79d8dd2"
        )

        var random = ScriptedRandom(values: [
            p2s,
            try WalletEncoding.decodeHex("101112131415161718191a1b", field: "fixture IV"),
            try WalletEncoding.decodeHex("202122232425262728292a2b2c2d2e2f", field: "fixture CEK"),
        ])
        let metadata = historyMetadata()
        let compact = try SyntheticHistoryExport.exportBytes(metadata: metadata, passwordUTF8: password, random: &random)
        let segments = try XCTUnwrap(String(data: compact, encoding: .ascii)).split(separator: ".").map(String.init)
        XCTAssertEqual(segments.count, 5)
        for (index, segment) in segments.enumerated() {
            XCTAssertEqual(WalletEncoding.base64URL(try WalletEncoding.decodeBase64URL(segment, field: "segment \(index)")), segment)
        }
        XCTAssertEqual(try WalletEncoding.decodeBase64URL(segments[2], field: "IV").count, 12)
        XCTAssertEqual(try WalletEncoding.decodeBase64URL(segments[4], field: "tag").count, 16)
        XCTAssertEqual(try SyntheticHistoryExport.importBytes(compact) { password }, metadata)

        var promptCount = 0
        let invalidBeforePassword: [Data] = [
            Data("one.two.three.four".utf8),
            Data(repeating: 0x61, count: SyntheticHistoryExport.maximumFileBytes + 1),
            mutateSegment(compact, index: 2, replacement: WalletEncoding.base64URL(Data(repeating: 0, count: 11))),
            mutateSegment(compact, index: 4, replacement: WalletEncoding.base64URL(Data(repeating: 0, count: 15))),
        ]
        for invalid in invalidBeforePassword {
            XCTAssertThrowsError(try SyntheticHistoryExport.importBytes(invalid) { promptCount += 1; return password })
        }
        XCTAssertEqual(promptCount, 0)
        var tampered = compact
        tampered[tampered.count - 1] ^= 1
        XCTAssertThrowsError(try SyntheticHistoryExport.importBytes(tampered) { password })
        XCTAssertThrowsError(try SyntheticHistoryExport.importBytes(compact) { Data("wrong password value".utf8) })
        var invalidRandom = ScriptedRandom(values: [p2s, Data(repeating: 1, count: 12), Data(repeating: 2, count: 16)])
        XCTAssertThrowsError(try SyntheticHistoryExport.exportBytes(
            metadata: HistoryExportMetadata(
                profileID: metadata.profileID, schemaVersion: metadata.schemaVersion,
                createdAt: metadata.createdAt, selectedRecordIDs: ["record-b", "record-a"]
            ), passwordUTF8: password, random: &invalidRandom
        ))
        let codecSource = try String(contentsOf: sourceRoot().appendingPathComponent("Sources/IOSWalletCore/HistoryExport.swift"), encoding: .utf8)
        for forbidden in ["FileManager", "write(to:", "UserDefaults", "UIPasteboard", "SwiftData", "sqlite", "/tmp"] {
            XCTAssertFalse(codecSource.contains(forbidden), "codec gained residue-capable surface: \(forbidden)")
        }
    }

    func testAC4RunIdentityExactUSTARSafeExtractionAndPhysicalIPAContract() throws {
        let runBytes = Data(0..<16)
        let runID = WalletEncoding.base64URL(runBytes)
        XCTAssertEqual(runID.count, 22)
        XCTAssertEqual(
            try RunScopedIdentity.bundleID(runID: runID),
            "bg.openwallet.synthetic.r000102030405060708090a0b0c0d0e0f.wallet"
        )
        XCTAssertThrowsError(try RunScopedIdentity.bundleID(runID: runID + "="))

        let longDirectory = "BGOpenWallet.app/" + String(repeating: "a", count: 90)
        let members = [
            ArchiveMember(path: "BGOpenWallet.app", kind: .directory),
            ArchiveMember(path: "BGOpenWallet.app/Info.plist", kind: .regularFile, contents: Data("plist".utf8)),
            ArchiveMember(path: longDirectory, kind: .directory),
            ArchiveMember(path: longDirectory + "/payload.bin", kind: .regularFile, contents: Data([1, 2, 3])),
        ].sorted { Data($0.path.utf8).lexicographicallyPrecedes(Data($1.path.utf8)) }
        let first = try DeterministicAppTar.build(members)
        let second = try DeterministicAppTar.build(members)
        XCTAssertEqual(first, second)
        XCTAssertEqual(first.suffix(1_024), Data(repeating: 0, count: 1_024))
        XCTAssertNotEqual(first.dropLast(1_024).suffix(512), Data(repeating: 0, count: 512))
        XCTAssertEqual(try DeterministicAppTar.verify(first).map(\.path), members.map(\.path))

        let temporaryRoot = URL(
            fileURLWithPath: try XCTUnwrap(ProcessInfo.processInfo.environment["TMPDIR"]),
            isDirectory: true
        )
        let extraction = temporaryRoot.appendingPathComponent("ac4-extraction", isDirectory: true)
        try? FileManager.default.removeItem(at: extraction)
        defer { try? FileManager.default.removeItem(at: extraction) }
        try DeterministicAppTar.safeExtract(first, to: extraction)
        XCTAssertEqual(
            try Data(contentsOf: extraction.appendingPathComponent("BGOpenWallet.app/Info.plist")),
            Data("plist".utf8)
        )
        XCTAssertThrowsError(try DeterministicAppTar.safeExtract(first, to: extraction))
        XCTAssertThrowsError(try DeterministicAppTar.build([
            ArchiveMember(path: "BGOpenWallet.app", kind: .directory),
            ArchiveMember(path: "BGOpenWallet.app/../escape", kind: .regularFile),
        ]))
        XCTAssertThrowsError(try DeterministicAppTar.verify(first + Data([0])))
        XCTAssertThrowsError(try DeterministicAppTar.verify(first + Data(repeating: 0, count: 512)))
        let hostileLink = rewriteTarHeader(first, path: "BGOpenWallet.app/Info.plist") { $0[156] = 0x32 }
        let failedExtraction = temporaryRoot.appendingPathComponent("ac4-failed", isDirectory: true)
        try? FileManager.default.removeItem(at: failedExtraction)
        XCTAssertThrowsError(try DeterministicAppTar.safeExtract(hostileLink, to: failedExtraction))
        XCTAssertFalse(FileManager.default.fileExists(atPath: failedExtraction.path))

        let ipa = storedZIP([
            ("Payload/", Data()),
            ("Payload/BGOpenWallet.app/", Data()),
            ("Payload/BGOpenWallet.app/Info.plist", Data("plist".utf8)),
        ])
        XCTAssertNoThrow(try PhysicalIPAContract.verifyStoredZipShape(ipa))
        let admission = PhysicalIPAAdmission(
            bundleID: try RunScopedIdentity.bundleID(runID: runID),
            storedBytesDigest: try WalletEncoding.sha256Hex(ipa),
            nativeSignatureVerified: true, provisioningProfileVerified: true,
            entitlementsVerified: true, nestedCodeVerified: true,
            qualifiedMacOSRunner: true, manifestUse: .managerPolicyOnly
        )
        XCTAssertNoThrow(try PhysicalIPAContract.verify(exactBytes: ipa, admission: admission, runID: runID))
        XCTAssertThrowsError(try PhysicalIPAContract.verifyStoredZipShape(ipa + Data([0])))
        let twoApps = storedZIP([
            ("Payload/", Data()),
            ("Payload/A.app/", Data()),
            ("Payload/A.app/Info.plist", Data()),
            ("Payload/B.app/", Data()),
            ("Payload/B.app/Info.plist", Data()),
        ])
        XCTAssertThrowsError(try PhysicalIPAContract.verifyStoredZipShape(twoApps))
    }

    func testAC5BilingualShellAndAppHaveNoTrustMarkCertificationOrLiveLink() throws {
        XCTAssertEqual(CertificationAssertion.allCases, expectedCertifications)
        XCTAssertEqual(ShellSurface.allCases, expectedSurfaces)
        for certification in expectedCertifications {
            for locale in expectedLocales {
                for flow in expectedFlows {
                    let elements = WalletShell.render(locale: locale, flow: flow, certification: certification)
                    XCTAssertEqual(elements.map(\.surface), expectedSurfaces)
                    let combined = elements.map(\.text).joined(separator: " ").lowercased()
                    XCTAssertFalse(combined.contains("trust mark"))
                    XCTAssertFalse(combined.contains("certification"))
                    XCTAssertFalse(combined.contains("http://"))
                    XCTAssertFalse(combined.contains("https://"))
                }
            }
        }
        let facade = sourceRoot().appendingPathComponent("BGOpenWalletApp")
        let swiftFiles = try FileManager.default.contentsOfDirectory(at: facade, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "swift" }
        let source = try swiftFiles.map { try String(contentsOf: $0, encoding: .utf8) }.joined(separator: "\n")
        for forbidden in ["Link(", "ShareLink(", "openURL", "certification-status", "Trust Mark", "trustMark"] {
            XCTAssertFalse(source.contains(forbidden), "wallet exposed an external or certification surface: \(forbidden)")
        }
        let images = source.split(separator: "\n").filter { $0.range(of: #"\bImage\("#, options: .regularExpression) != nil }
        XCTAssertFalse(images.isEmpty)
        XCTAssertTrue(images.allSatisfy { $0.contains("Image(systemName:") || $0.contains("Image(uiImage: image)") })
        let shell = try String(contentsOf: facade.appendingPathComponent("ContentView.swift"), encoding: .utf8)
        XCTAssertTrue(shell.contains(".safeAreaInset(edge: .top, spacing: 0) { WalletBanner("))
    }

    func testAC6ExactDERAuthorityAllowlistAnchorsOnlyHostPolicyAndResultConsumption() throws {
        XCTAssertEqual(SyntheticTransportTrust.authorities, expectedAuthorities)
        let root = try SyntheticTransportTrust.bundledRootDER()
        XCTAssertEqual(root.base64EncodedString(), SyntheticTransportTrust.bundledRootBase64)
        XCTAssertEqual(try WalletEncoding.sha256Hex(root), "900f4e780da2a33c32430bf631062c5d3ecd5ea53472f9b6b9bb5903c047c92c")
        for authority in expectedAuthorities {
            let plan = try SyntheticTransportTrust.plan(for: authority)
            XCTAssertEqual(plan.anchorDERs, [root])
            XCTAssertTrue(plan.anchorsOnly)
            XCTAssertEqual(plan.sslPolicyHost, authority)
            XCTAssertTrue(plan.evaluationResultConsumed)
            XCTAssertFalse(plan.usedSystemAnchor)
            XCTAssertNoThrow(try SyntheticTransportTrust.admit(plan, evaluationSucceeded: true))
        }
        XCTAssertThrowsError(try SyntheticTransportTrust.plan(for: "extra.bg-open-wallet.test"))
        let baseline = try SyntheticTransportTrust.plan(for: expectedAuthorities[0])
        let rejected = [
            trustMutation(baseline) { $0.anchorDERs.append(root) },
            trustMutation(baseline) { $0.anchorDERs = [Data("wrong".utf8)] },
            trustMutation(baseline) { $0.anchorsOnly = false },
            trustMutation(baseline) { $0.sslPolicyHost = nil },
            trustMutation(baseline) { $0.sslPolicyHost = expectedAuthorities[1] },
            trustMutation(baseline) { $0.usedSystemAnchor = true },
            trustMutation(baseline) { $0.evaluationResultConsumed = false },
        ]
        for candidate in rejected {
            XCTAssertThrowsError(try SyntheticTransportTrust.admit(candidate, evaluationSucceeded: true))
        }
        XCTAssertThrowsError(try SyntheticTransportTrust.admit(baseline, evaluationSucceeded: false))

        let facade = try String(
            contentsOf: sourceRoot().appendingPathComponent("BGOpenWalletApp/AnchorsOnlyTrustEvaluator.swift"),
            encoding: .utf8
        )
        for required in [
            "SecTrustSetAnchorCertificates(trust,", "SecTrustSetAnchorCertificatesOnly(trust, true)",
            "SecPolicyCreateSSL(true, requestedAuthority", "SecTrustEvaluateWithError(trust,", "SyntheticTransportTrust.admit(plan, evaluationSucceeded:",
        ] {
            XCTAssertEqual(facade.components(separatedBy: required).count - 1, 1)
        }
    }

    func testAC7EveryIOSPrivacySurfaceExportOutcomeBiometricAttestationAndAdmissionBoundary() throws {
        XCTAssertEqual(SensitiveClass.allCases, expectedSensitiveClasses)
        XCTAssertEqual(ExportOutcome.allCases, expectedExportOutcomes)
        for outcome in expectedExportOutcomes {
            var baseline = cleanBoundary()
            baseline.export.outcome = outcome
            XCTAssertNoThrow(try IOSBoundaryPolicy.validate(baseline))
            baseline.export.plaintextResidueLocations = ["cache"]
            XCTAssertThrowsError(try IOSBoundaryPolicy.validate(baseline))
        }
        let clean = cleanBoundary()
        for sensitive in expectedSensitiveClasses {
            let escaped = [
                boundaryMutation(clean) { $0.backupContents = [sensitive] },
                boundaryMutation(clean) { $0.restoredContents = [sensitive] },
                boundaryMutation(clean) { $0.defaultSyncContents = [sensitive] },
                boundaryMutation(clean) { $0.platformIndexContents = [sensitive] },
                boundaryMutation(clean) { $0.appSwitcherVisible = [sensitive] },
                boundaryMutation(clean) { $0.captureVisible = [sensitive] },
                boundaryMutation(clean) { $0.clipboardContents = [sensitive] },
                boundaryMutation(clean) { $0.genericShareContents = [sensitive] },
                boundaryMutation(clean) { $0.notificationContents = [sensitive] },
                boundaryMutation(clean) { $0.crashContents = [sensitive] },
            ]
            for candidate in escaped { XCTAssertThrowsError(try IOSBoundaryPolicy.validate(candidate)) }
        }
        for candidate in [
            boundaryMutation(clean) { $0.biometricTemplateVisible = true },
            boundaryMutation(clean) { $0.biometricCategoryVisible = true },
            boundaryMutation(clean) { $0.biometricValueVisible = true },
            boundaryMutation(clean) { $0.appAttestAssuranceClaim = nil },
            boundaryMutation(clean) { $0.deviceCheckAssuranceClaim = nil },
            boundaryMutation(clean) { $0.export.reauthenticated = false },
            boundaryMutation(clean) { $0.export.encrypted = false },
            boundaryMutation(clean) { $0.export.scoped = false },
            boundaryMutation(clean) { $0.profile = .nonSynthetic; $0.debugBuild = true },
            boundaryMutation(clean) { $0.profile = .nonSynthetic; $0.testEntitlements = true },
            boundaryMutation(clean) { $0.profile = .nonSynthetic; $0.jailbrokenDevice = true },
        ] {
            XCTAssertThrowsError(try IOSBoundaryPolicy.validate(candidate))
        }
    }
}

private struct ScriptedRandom: RandomOctets {
    var values: [Data]
    mutating func next(count: Int) throws -> Data {
        try requireContract(!values.isEmpty, "scripted random exhausted")
        let value = values.removeFirst()
        try requireContract(value.count == count, "scripted random length mismatch")
        return value
    }
}

private func historyMetadata() -> HistoryExportMetadata {
    HistoryExportMetadata(
        profileID: SyntheticHistoryExport.activeProfileID,
        schemaVersion: SyntheticHistoryExport.schemaVersion,
        createdAt: "2026-08-25T08:30:00Z",
        selectedRecordIDs: ["record-a", "record-b"]
    )
}

private func mutateSegment(_ compact: Data, index: Int, replacement: String) -> Data {
    var segments = String(data: compact, encoding: .ascii)!.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    segments[index] = replacement
    return Data(segments.joined(separator: ".").utf8)
}

private func sourceRoot() -> URL {
    URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
}

private func secureControls() -> ShellPlatformControls {
    ShellPlatformControls(
        snapshotProtectionApplied: true, screenCaptureMitigationApplied: true,
        appSwitcherObscured: true, clipboardDisabled: true, genericShareDisabled: true,
        sensitiveNotificationsDisabled: true,
        store: EncryptedStoreBoundary(
            encryptedAtRest: true, integrityProtected: true, excludedFromBackup: true,
            defaultSyncDisabled: true, platformIndexingDisabled: true, plaintextSidecarPresent: false
        )
    )
}

private func payloadFreeDiagnostic() -> PayloadFreeDiagnostic {
    PayloadFreeDiagnostic(
        appID: "bg.openwallet.synthetic.r000102030405060708090a0b0c0d0e0f.wallet",
        buildID: "1", profileID: "onboarding-synthetic-v1", platformMajor: "17",
        deviceClass: "SIMULATOR", typedHealthOrExitCode: "HEALTHY",
        runScopedRotatingReference: "run-ref-0000000000000001", ageHours: 24
    )
}

private func mutate<T>(_ value: T, _ body: (inout T) -> Void) -> T {
    var copy = value
    body(&copy)
    return copy
}

private func trustMutation(_ value: TrustEvaluationPlan, _ body: (inout TrustEvaluationPlan) -> Void) -> TrustEvaluationPlan {
    mutate(value, body)
}

private func boundaryMutation(_ value: IOSBoundaryObservation, _ body: (inout IOSBoundaryObservation) -> Void) -> IOSBoundaryObservation {
    mutate(value, body)
}

private func cleanBoundary() -> IOSBoundaryObservation {
    IOSBoundaryObservation(
        profile: .synthetic, debugBuild: true, testEntitlements: true, jailbrokenDevice: false,
        backupContents: [], restoredContents: [], defaultSyncContents: [], platformIndexContents: [],
        appSwitcherVisible: [], captureVisible: [], clipboardContents: [], genericShareContents: [],
        notificationContents: [], crashContents: [], biometricTemplateVisible: false,
        biometricCategoryVisible: false, biometricValueVisible: false,
        appAttestAssuranceClaim: AssuranceClaim.none, deviceCheckAssuranceClaim: AssuranceClaim.none,
        export: ExportBoundaryObservation(
            outcome: .success, userInitiated: true, reauthenticated: true,
            encrypted: true, scoped: true, plaintextResidueLocations: []
        )
    )
}

private func rewriteTarHeader(_ archive: Data, path: String, mutation: (inout [UInt8]) -> Void) -> Data {
    var result = archive
    var offset = 0
    while offset + 512 <= result.count - 1_024 {
        var header = [UInt8](result[offset..<(offset + 512)])
        let name = String(bytes: header[0..<100].prefix { $0 != 0 }, encoding: .utf8)!
        let prefix = String(bytes: header[345..<500].prefix { $0 != 0 }, encoding: .utf8)!
        let actual = prefix.isEmpty ? name : prefix + "/" + name
        let size = Int(String(bytes: header[124..<135], encoding: .ascii)!, radix: 8)!
        if actual == path {
            mutation(&header)
            for index in 148..<156 { header[index] = 0x20 }
            let checksum = header.reduce(0) { $0 + Int($1) }
            let encoded = [UInt8](String(format: "%06o", checksum).utf8)
            header.replaceSubrange(148..<154, with: encoded)
            header[154] = 0
            header[155] = 0x20
            result.replaceSubrange(offset..<(offset + 512), with: header)
            return result
        }
        offset += 512 + ((size + 511) / 512) * 512
    }
    XCTFail("tar fixture path not found: \(path)")
    return result
}

private func storedZIP(_ rows: [(String, Data)]) -> Data {
    var result = Data()
    var central = Data()
    var offsets = [UInt32]()
    for (name, payload) in rows {
        offsets.append(UInt32(result.count))
        let nameData = Data(name.utf8)
        let crc = crc32(payload)
        append32(0x04034b50, to: &result)
        append16(20, to: &result)
        append16(0, to: &result); append16(0, to: &result)
        append16(0, to: &result); append16(0, to: &result)
        append32(crc, to: &result)
        append32(UInt32(payload.count), to: &result); append32(UInt32(payload.count), to: &result)
        append16(UInt16(nameData.count), to: &result); append16(0, to: &result)
        result.append(nameData); result.append(payload)
    }
    let centralOffset = UInt32(result.count)
    for (index, row) in rows.enumerated() {
        let nameData = Data(row.0.utf8)
        let directory = row.0.hasSuffix("/")
        append32(0x02014b50, to: &central)
        append16(0x0314, to: &central); append16(20, to: &central)
        append16(0, to: &central); append16(0, to: &central)
        append16(0, to: &central); append16(0, to: &central)
        append32(crc32(row.1), to: &central)
        append32(UInt32(row.1.count), to: &central); append32(UInt32(row.1.count), to: &central)
        append16(UInt16(nameData.count), to: &central)
        append16(0, to: &central); append16(0, to: &central)
        append16(0, to: &central); append16(0, to: &central)
        append32(UInt32(directory ? 0o040755 : 0o100644) << 16, to: &central)
        append32(offsets[index], to: &central)
        central.append(nameData)
    }
    result.append(central)
    append32(0x06054b50, to: &result)
    append16(0, to: &result); append16(0, to: &result)
    append16(UInt16(rows.count), to: &result); append16(UInt16(rows.count), to: &result)
    append32(UInt32(central.count), to: &result); append32(centralOffset, to: &result)
    append16(0, to: &result)
    return result
}

private func append16(_ value: UInt16, to data: inout Data) {
    data.append(UInt8(value & 0xff)); data.append(UInt8(value >> 8))
}

private func append32(_ value: UInt32, to data: inout Data) {
    data.append(UInt8(value & 0xff)); data.append(UInt8((value >> 8) & 0xff))
    data.append(UInt8((value >> 16) & 0xff)); data.append(UInt8((value >> 24) & 0xff))
}
