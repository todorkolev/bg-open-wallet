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
    #expect(Set(enPermissions.keys) == ["NSFaceIDUsageDescription"])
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
