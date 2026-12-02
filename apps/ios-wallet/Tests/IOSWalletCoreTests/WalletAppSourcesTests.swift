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
        "NFCReaderUsageDescription",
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
    #expect(enclaveFacade.contains("#if canImport(LocalAuthentication)\nprivate final class AuthenticatedContextBox"))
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

    // Short background (30s < 120s grace): preserves navigation stack on return to active.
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
