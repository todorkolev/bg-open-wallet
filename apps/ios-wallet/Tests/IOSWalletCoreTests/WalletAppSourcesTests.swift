import Foundation
import Testing
@testable import IOSWalletCore

private var packageRoot: URL {
    URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
}

private var appRoot: URL { packageRoot.appendingPathComponent("BGOpenWalletApp") }

private func appSources() throws -> [URL] {
    try FileManager.default.contentsOfDirectory(at: appRoot, includingPropertiesForKeys: nil)
        .filter { $0.pathExtension == "swift" }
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
    #expect(bg["mode.demo"] == "Демо режим")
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
    append("error.", WalletIssue.allCases.map(\.rawValue) + [WalletIssuePresentation.unexpectedCode])
    #expect(WalletIssuePresentation.localizationKey(for: "UNKNOWN") == "error." + WalletIssuePresentation.unexpectedCode)
    append("error.", MigrationReason.allCases.map(\.rawValue))
    append("error.", LiveWalletError.allCases.map(\.rawValue))
    append("error.CATALOGUE_", CatalogueAdmissionError.allCases.map(\.rawValue))
    let literal = try NSRegularExpression(pattern: #"(?:WalletLabel\(|WalletSectionTitle\(|\bkey:\s*|walletText\()"([A-Za-z][A-Za-z0-9_:.\-]+)"(?!(?:\s*\+))"#)
    for url in try appSources() {
        let source = try String(contentsOf: url, encoding: .utf8)
        for match in literal.matches(in: source, range: NSRange(source.startIndex..<source.endIndex, in: source)) {
            if let range = Range(match.range(at: 1), in: source) { required.insert(String(source[range])) }
        }
    }
    #expect(required.subtracting(en.keys).isEmpty)
    let combined = en.values.joined(separator: " ").lowercased() + bg.values.joined(separator: " ").lowercased()
    for forbidden in ["trust mark", "знак за доверие", "cap-024", "pseudonym", "псевдоним", "synthetic test / not certified", "not_applicable_synthetic"] {
        #expect(!combined.contains(forbidden))
    }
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
