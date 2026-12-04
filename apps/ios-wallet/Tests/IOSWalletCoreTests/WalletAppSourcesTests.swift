import Foundation
import Testing
@testable import IOSWalletCore

private var packageRoot: URL {
    URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
}

private var appRoot: URL { packageRoot.appendingPathComponent("BGOpenWalletApp") }

private func appSources() throws -> [URL] {
    let files = try #require(FileManager.default.enumerator(at: appRoot, includingPropertiesForKeys: [.isRegularFileKey]))
    return try files.compactMap { entry -> URL? in
        guard let url = entry as? URL, url.pathExtension == "swift",
              try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else { return nil }
        return url
    }.sorted { $0.path < $1.path }
}

private func localized(_ language: String, table: String = "Localizable") throws -> [String: String] {
    let file = appRoot.appendingPathComponent("\(language).lproj/\(table).strings")
    let data = try Data(contentsOf: file)
    let values = try #require(PropertyListSerialization.propertyList(from: data, format: nil) as? [String: String])
    #expect(values.count == String(decoding: data, as: UTF8.self).split(separator: "\n").count)
    #expect(values.values.allSatisfy { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty })
    return values
}

@Test func bilingualStringsCoverStaticAndDynamicUserFacingKeys() throws {
    let en = try localized("en")
    let bg = try localized("bg")
    #expect(Set(en.keys) == Set(bg.keys))
    for removed in ["banner.synthetic", "signing.test", "history.quarantine", "fixture.given_name", "fixture.family_name"] {
        #expect(en[removed] == nil)
    }
    #expect(bg["mode.demo"] == "Примерни данни")
    #expect(bg["tab.documents"] == "Документи")
    let enPermissions = try localized("en", table: "InfoPlist")
    let bgPermissions = try localized("bg", table: "InfoPlist")
    #expect(Set(enPermissions.keys) == [
        "NSFaceIDUsageDescription",
        "NSBluetoothAlwaysUsageDescription",
        "NSCameraUsageDescription",
    ])
    #expect(Set(enPermissions.keys) == Set(bgPermissions.keys))
    var required: Set<String> = []
    func append(_ prefix: String, _ values: [String]) {
        required.formUnion(values.map { prefix + $0 })
    }
    append("tab.", WalletTab.allCases.map(\.rawValue))
    append("mode.", WalletMode.allCases.map(\.rawValue))
    append("credential.", CredentialKind.allCases.map(\.rawValue))
    append("full.", FullFeature.allCases.map(\.rawValue))
    append("full.", FullFeature.allCases.map { $0.rawValue + ".detail" })
    append("issuer.", FullIssuer.allCases.map(\.rawValue))
    append("issuer.mode.", MembershipMode.allCases.map(\.rawValue))
    append("peer.trust.", PeerTrust.allCases.map(\.rawValue))
    append("peer.refusal.", MdocRefusalReason.allCases.map(\.rawValue))
    append("payment.type.", PaymentType.allCases.map(\.rawValue))
    append("payment.status.", PaymentStatus.allCases.map(\.rawValue))
    append("payment.scenario.", PaymentScenario.allCases.map(\.rawValue))
    append("disclosure.", DisclosureScenario.allCases.map(\.rawValue))
    append("error.", WalletIssue.allCases.map(\.rawValue) + [WalletIssuePresentation.unexpectedCode, WalletIssuePresentation.networkCode])
    #expect(WalletIssuePresentation.localizationKey(for: "UNKNOWN") == "error." + WalletIssuePresentation.unexpectedCode)
    append("error.", MigrationReason.allCases.map(\.rawValue))
    append("error.", LiveWalletError.allCases.map(\.rawValue))
    append("error.CATALOGUE_", CatalogueAdmissionError.allCases.map(\.rawValue))
    required.formUnion(["signing.valid", "signing.invalid", "signing.indeterminate", "signing.revoked"])
    let literal = try NSRegularExpression(pattern: #"(?:WalletLabel\(|WalletSectionTitle\(|\bkey:\s*|walletText\()"([A-Za-z][A-Za-z0-9_:.\-]+)"(?!(?:\s*\+))"#)
    for url in try appSources() {
        let source = try String(contentsOf: url, encoding: .utf8)
        for match in literal.matches(in: source, range: NSRange(source.startIndex..<source.endIndex, in: source)) {
            if let range = Range(match.range(at: 1), in: source) { required.insert(String(source[range])) }
        }
    }
    #expect(required.subtracting(en.keys).isEmpty)
    #expect(required.subtracting(bg.keys).isEmpty)
    let combined = en.values.joined(separator: " ").lowercased() + bg.values.joined(separator: " ").lowercased()
    for forbidden in ["trust mark", "знак за доверие", "cap-024", "pseudonym", "псевдоним", "synthetic test / not certified",
                      "not_applicable_synthetic", "ageatleast18v1", "bulgarian pid", "webauthn", "ts10", "ts12", "over 18"] {
        #expect(!combined.contains(forbidden))
    }
    let primaryCombined = en.filter { $0.key != "details.age.method" }.values.joined(separator: " ").lowercased()
        + " " + bg.filter { $0.key != "details.age.method" }.values.joined(separator: " ").lowercased()
    for jargon in ["longfellow", "zkp", "zero-knowledge", "mdoc", "sd-jwt", "iso/iec 18013-5", "openid4vp"] {
        #expect(!primaryCombined.contains(jargon))
    }
}

@Test func bilingualStringsCoverDynamicClaimsAndPaymentValues() async throws {
    let en = try localized("en")
    let bg = try localized("bg")
    let date = Date(timeIntervalSince1970: 1_800_000_000)
    let gateway = try SyntheticDemoGateway(clock: { date })
    try await activate(gateway)
    try await issuePID(gateway)
    _ = try await gateway.issueMDL()
    _ = try await gateway.issueEHIC()
    _ = try await gateway.issueAge()
    _ = try await gateway.startMembership(issuer: .membershipA, mode: .immediate)
    let snapshot = await gateway.snapshot()
    let demoClaims = snapshot.documentClaims.values.flatMap(\.keys)
    #expect(!demoClaims.isEmpty)
    let claims = Set(demoClaims + OpenID4VPRequestValidator.claims)
    for name in claims {
        #expect(en["claim." + name] != nil)
        #expect(bg["claim." + name] != nil)
    }
    #expect(en["claim.personal_administrative_number"] == "Personal ID number")
    #expect(bg["claim.personal_administrative_number"] == "ЕГН / ЛНЧ")
    #expect(en["ehic.institution.BG-NHIF-1000"] == "1000 · NHIF")
    #expect(bg["ehic.institution.BG-NHIF-1000"] == "1000 · НЗОК")
    let englishCombined = en.values.joined(separator: " ").lowercased()
    #expect(!englishCombined.contains("egn"))
    #expect(!englishCombined.contains("lnch"))
    #expect(en["payment.authenticate"] == "Confirm with device")
    #expect(bg["payment.authenticate"] == "Потвърди с устройството")
    #expect(en["settings.deviceSecurity"] == "Device security")
    #expect(bg["settings.deviceSecurity"] == "Защита на устройството")

    let paymentView = try String(contentsOf: appRoot.appendingPathComponent("PaymentSCAView.swift"), encoding: .utf8)
    let settingsView = try String(contentsOf: appRoot.appendingPathComponent("SettingsView.swift"), encoding: .utf8)
    let enclaveFacade = try String(contentsOf: appRoot.appendingPathComponent("SecureEnclaveOperationFacade.swift"), encoding: .utf8)
    let contentView = try String(contentsOf: appRoot.appendingPathComponent("ContentView.swift"), encoding: .utf8)
    #expect(!paymentView.contains("WalletPINField"))
    #expect(!settingsView.contains("WalletPINField"))
    #expect(!settingsView.contains("configurePaymentPIN"))
    #expect(paymentView.contains("confirmPaymentWithDevice"))
    #expect(enclaveFacade.contains(".deviceOwnerAuthentication"))
    #expect(enclaveFacade.contains(".deviceOwnerAuthenticationWithBiometrics"))
    #expect(enclaveFacade.contains("PaymentDeviceAuthPolicy.authenticate"))
    #expect(enclaveFacade.contains("case .userFallback, .biometryLockout:"))
    #expect(enclaveFacade.contains("case .userCancel, .appCancel, .systemCancel:"))
    #expect(!enclaveFacade.contains("evaluatedPolicyDomainState"))
    #expect(contentView.contains("\"bg_BG\""))
    var payment = try PaymentFlow()
    for type in PaymentType.allCases {
        let review = try payment.begin(type, scenario: .signed, now: date)
        for name in review.fields.keys {
            #expect(en["payment.field." + name] != nil)
            #expect(bg["payment.field." + name] != nil)
            if let key = review.localizationKey(forField: name) {
                #expect(en[key] != nil)
                #expect(bg[key] != nil)
            }
        }
        if type == .loginRisk { #expect(review.localizationKey(forField: "action") == "payment.value.new_device_login") }
        if type == .eMandate { #expect(review.localizationKey(forField: "recurrence.frequency") == "payment.value.MNTH") }
        payment.clear()
    }
}

@Test func disclosureBooleansUseTheWalletLanguage() {
    #expect(DisclosureValue.boolean(true).displayValue(locale: .bg) == "Да")
    #expect(DisclosureValue.boolean(false).displayValue(locale: .bg) == "Не")
    #expect(DisclosureValue.boolean(true).displayValue(locale: .en) == "Yes")
    #expect(DisclosureValue.boolean(false).displayValue(locale: .en) == "No")
}

@Test func documentDetailLocalizesMembershipIssuersAndKeepsOtherIssuerText() throws {
    let en = try localized("en")
    let bg = try localized("bg")
    let date = Date(timeIntervalSince1970: 1_800_000_000)
    func document(_ kind: CredentialKind, _ issuer: String) -> WalletDocument {
        WalletDocument(id: "document", kind: kind, issuer: issuer, issuedAt: date, expires: date,
                       formats: [], receipt: nil, count: 1)
    }
    let a = try #require(document(.membership, FullIssuer.membershipA.rawValue).issuerLocalizationKey)
    let b = try #require(document(.membership, FullIssuer.membershipB.rawValue).issuerLocalizationKey)
    #expect(en[a] == "Test Membership Issuer A" && bg[a] == "Тестов издател на членство А")
    #expect(en[b] == "Test Membership Issuer B" && bg[b] == "Тестов издател на членство Б")
    #expect(document(.membership, "External Membership Issuer").issuerLocalizationKey == nil)
    #expect(document(.pid, FullIssuer.membershipA.rawValue).issuerLocalizationKey == nil)
    #expect(document(.age, "Supplied Age Issuer").issuerLocalizationKey == nil)

    let detail = try String(contentsOf: appRoot.appendingPathComponent("DocumentDetailView.swift"), encoding: .utf8)
    #expect(detail.contains("item.issuerLocalizationKey.map { walletText($0, language, fallback: item.issuer) }"))
    #expect(detail.contains("WalletField(key: \"field.issuer\", value: issuer ?? item.issuer)"))
}

@Test func issuerPickerShowsAndFinishesTheIssuerBoundToPendingProgress() throws {
    let picker = try String(contentsOf: appRoot.appendingPathComponent("IssuerPickerView.swift"), encoding: .utf8)
    #expect(picker.contains("let displayedSelection = pending?.issuer ?? selected"))
    #expect(picker.contains(".disabled(pending != nil || model.state.isRunning(.membership))"))
    #expect(picker.contains("WalletField(key: \"field.issuer\", value: walletText(progress.issuer.localizationKey, language))"))
    #expect(picker.contains("model.finishMembership(reference: progress.reference)"))
}

@Test func appTargetRegistersEverySwiftSourceOnceAndExcludesCertificationAndPseudonymControls() throws {
    let project = try String(contentsOf: packageRoot.appendingPathComponent("BGOpenWallet.xcodeproj/project.pbxproj"), encoding: .utf8)
    let files = try appSources()
    let sourcesStart = try #require(project.range(of: "/* Begin PBXSourcesBuildPhase section */")?.upperBound)
    let sourcesEnd = try #require(project.range(of: "/* End PBXSourcesBuildPhase section */")?.lowerBound)
    let phase = String(project[sourcesStart..<sourcesEnd])
    for file in files {
        let name = file.lastPathComponent
        let source = try String(contentsOf: file, encoding: .utf8)
        #expect(!source.contains("WalletBanner"), "Deleted banner referenced by \(name)")
        #expect(!source.localizedCaseInsensitiveContains("cap-024"))
        #expect(!source.localizedCaseInsensitiveContains("pseudonym"))
        let escaped = NSRegularExpression.escapedPattern(for: name)
        let buildPattern = try NSRegularExpression(pattern: "([A-F0-9]{24}) /\\* \(escaped) in Sources \\*/ = \\{isa = PBXBuildFile; fileRef = ([A-F0-9]{24})")
        let buildMatches = buildPattern.matches(in: project, range: NSRange(project.startIndex..<project.endIndex, in: project))
        #expect(buildMatches.count == 1)
        let match = try #require(buildMatches.first)
        let buildRange = try #require(Range(match.range(at: 1), in: project))
        let refRange = try #require(Range(match.range(at: 2), in: project))
        let build = String(project[buildRange])
        let ref = String(project[refRange])
        #expect(phase.components(separatedBy: build).count == 2)
        #expect(project.contains(ref + " /* " + name + " */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = " + name + ";"))
        #expect(project.components(separatedBy: "path = " + name + ";").count == 2)
    }
    let buildIDs = try NSRegularExpression(pattern: #"1[A-F0-9]{23}"#)
        .matches(in: phase, range: NSRange(phase.startIndex..<phase.endIndex, in: phase))
    #expect(buildIDs.count == files.count)
    #expect(project.contains("knownRegions = (en, bg, Base)"))
}

@Test func paymentSCAViewAndSecureEnclaveFacadeEnforceCancellationAndSnapshotConfirmation() throws {
    let paymentView = try String(contentsOf: appRoot.appendingPathComponent("PaymentSCAView.swift"), encoding: .utf8)
    let enclaveFacade = try String(contentsOf: appRoot.appendingPathComponent("SecureEnclaveOperationFacade.swift"), encoding: .utf8)

    // PaymentSCAView tracks authTask, snapshots confirmedUnsigned, disables toggle/actions in-flight, and cancels on disappear.
    #expect(paymentView.contains("@State private var authTask: Task<Void, Never>?"))
    #expect(paymentView.contains(".disabled(model.state.isRunning() || authTask != nil)"))
    #expect(paymentView.contains("let confirmed = confirmedUnsigned"))
    #expect(paymentView.contains("unsignedConfirmed: confirmed"))
    #expect(paymentView.contains(".onDisappear"))
    #expect(paymentView.contains("authTask?.cancel()"))
    #expect(paymentView.contains("model.cancelPayment(reviewID:"))

    // SecureEnclaveOperationFacade checks cancellation and invalidates LAContext on task cancellation for both policies.
    #expect(enclaveFacade.contains("try Task.checkCancellation()"))
    #expect(enclaveFacade.components(separatedBy: "withTaskCancellationHandler").count >= 3)
    #expect(enclaveFacade.components(separatedBy: "box.context.invalidate()").count >= 3)
    #expect(enclaveFacade.contains("#if canImport(LocalAuthentication)\nfinal class AuthenticatedContextBox"))
}

@Test func mobileAuditFindingsRegressionChecksOnIOSAppSources() throws {
    let en = try localized("en")
    let bg = try localized("bg")

    // F-01: Local-only expiring clipboard in WalletTheme.swift
    let theme = try String(contentsOf: appRoot.appendingPathComponent("WalletTheme.swift"), encoding: .utf8)
    #expect(!theme.contains("UIPasteboard.general.string ="))
    #expect(theme.contains("UIPasteboard.general.setItems("))
    #expect(theme.contains(".localOnly: true"))
    #expect(theme.contains(".expirationDate:"))

    // F-03 & F-11: MigrationView uses onCancellation without racy onChange(of: saving), and offloads FileHandle I/O
    let migration = try String(contentsOf: appRoot.appendingPathComponent("MigrationView.swift"), encoding: .utf8)
    #expect(!migration.contains(".onChange(of: saving)"))
    #expect(migration.contains("onCancellation:"))
    #expect(migration.contains("Task.detached(priority: .userInitiated)"))

    // F-04: BGOpenWalletApp uses grace timeout instead of immediate clearSession on background
    let app = try String(contentsOf: appRoot.appendingPathComponent("BGOpenWalletApp.swift"), encoding: .utf8)
    #expect(app.contains("noteEnteredBackground()"))
    #expect(app.contains("handleReturnedToActive()"))
    #expect(!app.contains("if phase == .background { Task { await model?.clearSession() } }"))

    // F-06: Feature Hub gates non-issuer features in live mode and disables rows when inactive
    let fullFeatures = try String(contentsOf: appRoot.appendingPathComponent("FullFeaturesViews.swift"), encoding: .utf8)
    #expect(fullFeatures.contains("feature != .issuers"))
    #expect(!fullFeatures.contains("feature != .issuers && feature != .browser"))
    #expect(fullFeatures.contains("disabled: !model.state.snapshot.isActive || demoOnly"))

    // F-07: PaymentSCAView clears stale review on all non-retryable failures
    let payment = try String(contentsOf: appRoot.appendingPathComponent("PaymentSCAView.swift"), encoding: .utf8)
    #expect(payment.contains("code != WalletIssue.missingFactor.rawValue"))
    #expect(payment.contains("code != WalletIssue.unsignedConfirmation.rawValue"))

    // F-10: HistoryExportView requires passphrase confirmation
    let history = try String(contentsOf: appRoot.appendingPathComponent("HistoryAndRightsView.swift"), encoding: .utf8)
    #expect(history.contains("@State private var confirmPassword = \"\""))
    #expect(history.contains("history-export-passphrase-confirm"))
    #expect(history.contains("password != confirmPassword"))

    // F-12: No leftover custom PIN strings
    #expect(en["error.PIN_LOCKED"] == nil)
    #expect(bg["error.PIN_LOCKED"] == nil)

    // F-13: Bulgarian PID badge, localized issuer/RP hostnames, and locale-bound date formatting
    #expect(bg["credential.badge.pid"] == "ЛК")
    let date = Date(timeIntervalSince1970: 1_800_000_000)
    for (host, expectedKey) in [
        ("pid.bg-open-wallet.test", "issuer.host.pid"),
        ("mdl.bg-open-wallet.test", "issuer.host.mdl"),
        ("ehic.bg-open-wallet.test", "issuer.host.ehic"),
    ] {
        let doc = WalletDocument(id: "d", kind: .pid, issuer: host, issuedAt: date, expires: date, formats: [], receipt: nil, count: 1)
        #expect(doc.issuerLocalizationKey == expectedKey)
        #expect(en[expectedKey] != nil && bg[expectedKey] != nil)
    }
    for (host, expectedKey) in [
        ("egov-login.rp.bg-open-wallet.test", "rp.host.egov"),
        ("car-rental.rp.bg-open-wallet.test", "rp.host.carRental"),
        ("eu-healthcare.rp.bg-open-wallet.test", "rp.host.euHealthcare"),
    ] {
        let consent = try WalletConsent(
            id: "c", relyingParty: host, purpose: "p", controller: "ctrl", recipients: ["r"],
            retentionSeconds: 0, claims: ["given_name": .text("Ivan")], intermediary: nil,
            expires: date, credentialExpiresAt: date
        )
        #expect(consent.relyingPartyLocalizationKey == expectedKey)
        #expect(en[expectedKey] != nil && bg[expectedKey] != nil)
    }
    let detail = try String(contentsOf: appRoot.appendingPathComponent("DocumentDetailView.swift"), encoding: .utf8)
    let consentView = try String(contentsOf: appRoot.appendingPathComponent("DisclosureConsentView.swift"), encoding: .utf8)
    let docsView = try String(contentsOf: appRoot.appendingPathComponent("DocumentsView.swift"), encoding: .utf8)
    let peerView = try String(contentsOf: appRoot.appendingPathComponent("PeerExchangeView.swift"), encoding: .utf8)
    #expect(detail.contains("field.issuerHost"))
    #expect(consentView.contains("relyingPartyLocalizationKey"))
    #expect(consentView.contains("field.rpHost"))
    #expect(detail.contains(".locale(walletLocale(language))"))
    #expect(docsView.contains(".locale(walletLocale(language))"))
    #expect(peerView.contains(".locale(walletLocale(language))"))

    // MOB-07: SecureEnclaveKeyBridge routes authenticated-context signing through PhysicalSecureKeyAdapter.signUnitFresh
    let keyBridge = try String(contentsOf: appRoot.appendingPathComponent("SecureEnclaveKeyBridge.swift"), encoding: .utf8)
    #expect(keyBridge.contains("try signUnitFresh(payload, unitID: unitID, expectedDigest: expectedDigest)"))
    #expect(!keyBridge.contains("appleOperations.readPublicKey(tag:"))

    // REAUDIT-01 & REAUDIT-04: SecureEnclaveOperationFacade relies on physicalKeys.removeKey and maps cancellation
    let enclaveFacade = try String(contentsOf: appRoot.appendingPathComponent("SecureEnclaveOperationFacade.swift"), encoding: .utf8)
    #expect(!enclaveFacade.contains("deleteLegacyEnrollmentKey"))
    #expect(enclaveFacade.contains("if Task.isCancelled { throw CancellationError() }"))

    // Round 3 HIGH-1 & MEDIUM-4: real DeviceAuthentication signing (never empty deviceAuth) & STATE_START binding
    #expect(enclaveFacade.contains("static func signPidDeviceAuth(alias: String, payload: Data) throws -> Data"))
    #expect(enclaveFacade.contains("ECDSASignatureCodec.derToRawLowS"))
    #expect(peerView.contains("model.approveIncomingBlePresentation("))
    #expect(peerView.contains("SecureEnclaveOperationFacade.signPidDeviceAuth"))
    #expect(!peerView.contains("(CborEncoding.text(\"deviceAuth\"), CborEncoding.map([]))"))
    let transport = try String(contentsOf: packageRoot.appendingPathComponent("Sources/IOSWalletCore/Iso18013ProximityTransport.swift"), encoding: .utf8)
    #expect(transport.contains("private var subscribedCentrals: Set<UUID>"))
    #expect(transport.contains("private var activeCentral: CBCentral?"))
    #expect(!transport.contains("private var subscribedCentral: CBCentral?"))
}

@Test @MainActor func backgroundGraceWindowKeepsNavigationShortTermAndClearsAfterTimeout() async throws {
    let clock = AuditClock()
    let gateway = try SyntheticDemoGateway(clock: clock.read)
    try await activate(gateway)
    let model = WalletViewModel(demo: gateway, live: gateway, locale: .bg, clock: clock.read)
    await model.refresh()
    model.open(.fullHub)
    model.open(.feature(.migration))
    #expect(model.state.routes[.home]?.count == 2)

    // Short background (30s < 120s grace): retains navigation stack on return to active.
    model.noteEnteredBackground()
    clock.set(clock.read().addingTimeInterval(30))
    await model.handleReturnedToActive()
    #expect(model.state.routes[.home]?.count == 2)

    // Long background (125s >= 120s grace): clears session and navigation stack on return to active.
    model.noteEnteredBackground()
    clock.set(clock.read().addingTimeInterval(125))
    await model.handleReturnedToActive()
    #expect(model.state.routes.isEmpty)
}

@Test func round1M4ReleaseUsesProductionXcconfigWhileDebugStaysSynthetic() throws {
    let production = try String(
        contentsOf: appRoot.appendingPathComponent("Config/Production.xcconfig"), encoding: .utf8)
    let conditions = production.split(separator: "\n").filter { $0.hasPrefix("SWIFT_ACTIVE_COMPILATION_CONDITIONS") }
    #expect(conditions == ["SWIFT_ACTIVE_COMPILATION_CONDITIONS = $(inherited) PRODUCTION_BUILD"])
    #expect(!production.localizedCaseInsensitiveContains("synthetic"))
    #expect(!production.contains("#include"))
    let synthetic = try String(contentsOf: packageRoot.appendingPathComponent("Config/Synthetic.xcconfig"), encoding: .utf8)
    #expect(!synthetic.contains("PRODUCTION_BUILD"))

    let project = try String(contentsOf: packageRoot.appendingPathComponent("BGOpenWallet.xcodeproj/project.pbxproj"), encoding: .utf8)
    let refPattern = try NSRegularExpression(
        pattern: #"([A-F0-9]{24}) /\* (Production|Synthetic)\.xcconfig \*/ = \{isa = PBXFileReference; lastKnownFileType = text\.xcconfig; path = ([^;]+);"#)
    var refs: [String: (id: String, path: String)] = [:]
    for match in refPattern.matches(in: project, range: NSRange(project.startIndex..<project.endIndex, in: project)) {
        let id = String(project[try #require(Range(match.range(at: 1), in: project))])
        let name = String(project[try #require(Range(match.range(at: 2), in: project))])
        let path = String(project[try #require(Range(match.range(at: 3), in: project))])
        #expect(refs[name] == nil)
        refs[name] = (id, path)
    }
    let productionRef = try #require(refs["Production"])
    let syntheticRef = try #require(refs["Synthetic"])
    #expect(productionRef.path == "Config/Production.xcconfig")
    #expect(productionRef.id != syntheticRef.id)
    #expect(project.components(separatedBy: productionRef.id).count == 4) // ref, group child, Release base
    #expect(project.contains("path = BGOpenWalletApp; sourceTree = \"<group>\"; children = ("))
    func baseReference(_ configuration: String) throws -> String {
        let pattern = try NSRegularExpression(
            pattern: #"B[0-9A-F]{23} /\* "# + configuration + #" \*/ = \{isa = XCBuildConfiguration; baseConfigurationReference = ([A-F0-9]{24});"#)
        let matches = pattern.matches(in: project, range: NSRange(project.startIndex..<project.endIndex, in: project))
        #expect(matches.count == 1)
        let match = try #require(matches.first)
        return String(project[try #require(Range(match.range(at: 1), in: project))])
    }
    #expect(try baseReference("Release") == productionRef.id)
    #expect(try baseReference("Debug") == syntheticRef.id)

    // Production-only code paths are guarded by the condition the Release xcconfig defines.
    let app = try String(contentsOf: appRoot.appendingPathComponent("BGOpenWalletApp.swift"), encoding: .utf8)
    #expect(app.contains("#if PRODUCTION_BUILD"))
}

@Test func round1H1M1L2PeerExchangeViewFailsClosedAndNeverClaimsVerificationAfterSharing() throws {
    let peerView = try String(contentsOf: appRoot.appendingPathComponent("PeerExchangeView.swift"), encoding: .utf8)
    #expect(peerView.contains("model.openIncomingBlePresentation("))
    #expect(!peerView.contains("try? activeMdocEngagement.openIncomingSessionEstablishment"))
    #expect(peerView.contains("deviceSecured: SecureEnclaveOperationFacade.deviceOwnerAuthenticationAvailable()"))
    #expect(peerView.contains("\"peer.refusal.\" + refusal.rawValue"))
    #expect(!peerView.contains("|| bleShared"))
    #expect(peerView.contains("WalletStatus(key: \"peer.shared\""))
    let verified = try #require(peerView.range(of: "WalletStatus(key: \"peer.verified\""))
    let guardLine = peerView[peerView.index(verified.lowerBound, offsetBy: -80)..<verified.lowerBound]
    #expect(guardLine.contains("result?.ageOver18 == true {"))
    #expect(!guardLine.contains("bleShared"))

    let facade = try String(contentsOf: appRoot.appendingPathComponent("SecureEnclaveOperationFacade.swift"), encoding: .utf8)
    #expect(facade.contains("canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)"))
    let app = try String(contentsOf: appRoot.appendingPathComponent("BGOpenWalletApp.swift"), encoding: .utf8)
    #expect(app.contains("readerTrustRoots: readerTrustRoots()"))
    #expect(app.contains("\"BGOWReaderRootsDERBase64\""))
    let plist = try String(contentsOf: appRoot.appendingPathComponent("Info.plist"), encoding: .utf8)
    #expect(plist.contains("<key>BGOWReaderRootsDERBase64</key><string>$(BGOW_READER_ROOTS_DER_BASE64)</string>"))
    // Round 24 Finding #2: All 3 ReaderAuth inputs + genesis pin + trusted-time pins + teardown declared in Info.plist
    #expect(plist.contains("<key>BGOWReaderAccessCRLBase64</key><string>$(BGOW_READER_ACCESS_CRL_BASE64)</string>"))
    #expect(plist.contains("<key>BGOWRPRegistryProjectionJWS</key><string>$(BGOW_RP_REGISTRY_PROJECTION_JWS)</string>"))
    #expect(plist.contains("<key>BGOWRPProjectionSignersSPKIBase64</key><string>$(BGOW_RP_PROJECTION_SIGNERS_SPKI_BASE64)</string>"))
    #expect(plist.contains("<key>BGOWRPProjectionGenesisSHA256</key><string>$(BGOW_RP_PROJECTION_GENESIS_SHA256)</string>"))
    #expect(plist.contains("<key>BGOWTrustedTimePinsBase64</key><string>$(BGOW_TRUSTED_TIME_PINS_BASE64)</string>"))
    #expect(plist.contains("<key>BGOWRunPlannedTeardown</key><string>$(BGOW_RUN_PLANNED_TEARDOWN)</string>"))
    // Round 24 Finding #1, #10, #13: Live app wires WalletTrustedTime (never `{ nil }`), schedules PoA, gates manual PoA button
    #expect(!app.contains("trustedTime: { nil }"))
    #expect(app.contains("WalletTrustedTime.fromRelease("))
    #expect(app.contains("trustedTimeClient: walletTrustedTime"))
    #expect(app.contains("startPoaReplenishmentScheduler()"))
    let docsView = try String(contentsOf: appRoot.appendingPathComponent("DocumentsView.swift"), encoding: .utf8)
    #expect(docsView.contains("if model.canTriggerManualPoaReplenishment"))

    let state = try String(contentsOf: packageRoot.appendingPathComponent("Sources/IOSWalletCore/WalletAppState.swift"), encoding: .utf8)
    let approve = try #require(state.range(of: "public func approveIncomingBlePresentation("))
    let approveBody = state[approve.lowerBound...].prefix(2_000)
    #expect(!approveBody.contains("?? CborEncoding.map("))
    #expect(approveBody.contains("throw MdocRequestRefused(.credentialUnavailable"))
}

@Test func round2ProductionBoundaryCameraEngagementAndOwnerAuthenticationAreWired() throws {
    func source(_ path: String) throws -> String {
        try String(contentsOf: packageRoot.appendingPathComponent(path), encoding: .utf8)
    }
    // Release never selects demo data: the app injects the flag the local package cannot see.
    let app = try source("BGOpenWalletApp/BGOpenWalletApp.swift")
    #expect(app.contains("#if PRODUCTION_BUILD\nlet walletAllowsDemoMode = false\n#else\nlet walletAllowsDemoMode = true\n#endif"))
    #expect(app.contains("allowsDemoMode: walletAllowsDemoMode"))
    #expect(app.contains("LiveTrustStore(allowsBundledSyntheticRoot: walletAllowsDemoMode, domains: domains)"))
    #expect(app.contains("credentialKeys: SecureEnclaveOperationFacade.credentialKeys"))
    #expect(app.contains("pidBatchPool: pidPool"))
    #expect(app.contains("issuerTrustRoots: issuerRoots"))

    // Release signs with production entitlements: no developer-mode associated domains, no NFC.
    let production = try source("BGOpenWalletApp/BGOpenWallet.production.entitlements")
    #expect(production.contains("applinks:"))
    #expect(!production.contains("mode=developer"))
    #expect(!production.localizedCaseInsensitiveContains("nfc"))
    let debug = try source("BGOpenWalletApp/BGOpenWallet.entitlements")
    #expect(!debug.localizedCaseInsensitiveContains("nfc"))
    let xcconfig = try source("BGOpenWalletApp/Config/Production.xcconfig")
    #expect(!production.contains(".test") && !xcconfig.contains(".test"))
    #expect(production.contains("applinks:$(BGOW_WALLET_DOMAIN)"))
    #expect(production.contains("webcredentials:$(BGOW_SELFCARE_DOMAIN)"))
    #expect(xcconfig.contains("BGOW_WALLET_DOMAIN = wallet.bg-open-wallet.bg"))
    #expect(app.contains("credentialAuthorizer: LiveWalletCredentialAuthorizer("))
    #expect(xcconfig.contains("CODE_SIGN_ENTITLEMENTS = BGOpenWalletApp/BGOpenWallet.production.entitlements"))
    let project = try source("BGOpenWallet.xcodeproj/project.pbxproj")
    let release = try #require(project.range(of: "/* Release */ = {isa = XCBuildConfiguration;"))
    #expect(project[release.upperBound...].prefix(400)
        .contains("CODE_SIGN_ENTITLEMENTS = BGOpenWalletApp/BGOpenWallet.production.entitlements;"))

    // The camera permission replaces NFC, and issued PIDs are checked against configured issuer roots.
    let plist = try source("BGOpenWalletApp/Info.plist")
    #expect(plist.contains("<key>NSCameraUsageDescription</key>"))
    #expect(!plist.contains("NFCReaderUsageDescription"))
    #expect(plist.contains("<key>BGOWIssuerRootsDERBase64</key><string>$(BGOW_ISSUER_ROOTS_DER_BASE64)</string>"))
    #expect(plist.contains("<key>BGOWEAAIssuerRootsDERBase64</key><string>$(BGOW_EAA_ISSUER_ROOTS_DER_BASE64)</string>"))
    #expect(app.contains(#"derRoots(infoKey: "BGOWEAAIssuerRootsDERBase64")"#))
    #expect(app.contains("eaaIssuerTrustRoots: eaaIssuerRoots"))
    #expect(!(try source("Sources/IOSWalletCore/Iso18013ProximityTransport.swift")).contains("Iso18013NfcHandoverController"))

    // Live camera QR engagement scanner, validated before anything is shown.
    let scanner = try source("BGOpenWalletApp/CameraQrEngagementScanner.swift")
    #expect(scanner.contains("AVCaptureSession()"))
    #expect(scanner.contains("output.metadataObjectTypes = [.qr]"))
    #expect(scanner.contains("try? EngagementURIParser.parse(value)"))
    #expect(project.contains("/* CameraQrEngagementScanner.swift in Sources */ = {isa = PBXBuildFile;"))

    // Allow requires fresh device-owner authentication; frames are dropped while a request is
    // pending; termination is flushed before the radio stops.
    let peer = try source("BGOpenWalletApp/PeerExchangeView.swift")
    #expect(peer.contains("CameraQrPreview(session: scanner.session)"))
    #expect(peer.contains("guard pendingIncomingRequest == nil, !ownerAuthenticationInFlight else { return }"))
    #expect(peer.contains("await SecureEnclaveOperationFacade.authenticateDeviceOwner(reason:"))
    #expect(peer.contains("bleController?.stopAfterFlush(timeout: 2)"))
    let terminate = try #require(peer.range(of: "private func terminateBleSession() {"))
    let terminateBody = peer[terminate.upperBound...].prefix(300)
    #expect(terminateBody.contains("encodeSessionTermination()"))
    #expect(terminateBody.contains("stopBlePeripheralAfterFlush()"))
    #expect(!terminateBody.contains("stopBlePeripheral()\n"))
    let facade = try source("BGOpenWalletApp/SecureEnclaveOperationFacade.swift")
    #expect(facade.contains("context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)"))
    let transport = try source("Sources/IOSWalletCore/Iso18013ProximityTransport.swift")
    #expect(transport.contains("public func stopAfterFlush(timeout: TimeInterval = 2)"))
    #expect(transport.contains("if stopWhenFlushed, pendingChunks.isEmpty { stopNow() }"))
}

@Test func productionAppSourcesExcludeSyntheticDomainsAndValidateReleaseTrustAnchors() throws {
    let enumerator = try #require(FileManager.default.enumerator(at: appRoot, includingPropertiesForKeys: nil))
    let sourceTypes: Set<String> = ["swift", "xcconfig", "entitlements", "plist", "strings", "sh"]
    let syntheticDomain = try NSRegularExpression(pattern: #"[A-Za-z0-9-]+(?:[.][A-Za-z0-9-]+)*[.]test(?![A-Za-z0-9_-])"#)
    for case let file as URL in enumerator where sourceTypes.contains(file.pathExtension) {
        // The Debug configuration points to its own entitlement file.
        if file.lastPathComponent == "BGOpenWallet.entitlements" { continue }
        let source = try String(contentsOf: file, encoding: .utf8)
        #expect(syntheticDomain.firstMatch(in: source, range: NSRange(source.startIndex..<source.endIndex, in: source)) == nil,
                "Synthetic domain in \(file.lastPathComponent)")
    }

    let project = try String(contentsOf: packageRoot.appendingPathComponent("BGOpenWallet.xcodeproj/project.pbxproj"), encoding: .utf8)
    #expect(project.contains("Verify production trust anchors"))
    #expect(project.contains("Config/verify-production-trust.sh"))
    let gate = try String(contentsOf: appRoot.appendingPathComponent("Config/verify-production-trust.sh"), encoding: .utf8)
    for key in ["BGOW_LIVE_ROOT_DER_BASE64", "BGOW_READER_ROOTS_DER_BASE64", "BGOW_ISSUER_ROOTS_DER_BASE64"] {
        #expect(gate.contains(key))
    }
    let app = try String(contentsOf: appRoot.appendingPathComponent("BGOpenWalletApp.swift"), encoding: .utf8)
    #expect(app.contains("catch StartupFailure.trustAnchorsMissing"))
    #expect(app.contains(".onOpenURL"))
    #expect(app.contains(".onContinueUserActivity(NSUserActivityTypeBrowsingWeb)"))
    #expect(app.contains("completeCredentialAuthorization(callback: url)"))
}

@Test func credentialTransportAndHolderKeysUseDifferentAccessPolicies() throws {
    #expect(LiveWalletCredentialAuthorizer.keyPurpose(for: LiveWalletCredentialAuthorizer.dpopAlias) == .transport)
    #expect(LiveWalletCredentialAuthorizer.keyPurpose(for: "pid.fresh") == .holder)
    let bridge = try String(contentsOf: appRoot.appendingPathComponent("SecureEnclaveKeyBridge.swift"), encoding: .utf8)
    #expect(bridge.contains("? [.privateKeyUsage] : [.privateKeyUsage, .userPresence]"))
    #expect(bridge.contains("query[kSecUseAuthenticationContext] = context"))
    #expect(bridge.contains("let operation = CredentialUserPresence.current"))
    let peer = try String(contentsOf: appRoot.appendingPathComponent("PeerExchangeView.swift"), encoding: .utf8)
    #expect(peer.contains("CredentialUserPresence.$current.withValue(authenticated)"))
}


@Test func configuredWalletAndRecoveryHostsAreAdmittedByProductionTrust() throws {
    let domains = try LiveServiceDomains(base: "bg-open-wallet.bg", allowsSyntheticDomains: false,
                                         walletDomain: "wallet.example.bg", selfCareDomain: "recovery.example.bg")
    let store = try LiveTrustStore(pinnedRootDER: SyntheticTransportTrust.bundledRootDER(), domains: domains)
    #expect(domains.authority("wallet") == "wallet.example.bg")
    #expect(try store.plan(for: "recovery.example.bg").authority == "recovery.example.bg")
    #expect(throws: LiveWalletError.trustRequired) {
        try LiveServiceDomains(base: "bg-open-wallet.bg", allowsSyntheticDomains: false,
                               selfCareDomain: "recovery.bg-open-wallet.test")
    }
    let registrar = try String(contentsOf: appRoot.appendingPathComponent("PlatformRecoveryRegistrar.swift"), encoding: .utf8)
    #expect(registrar.contains(#"response.mediaType == "application/json""#))
}
