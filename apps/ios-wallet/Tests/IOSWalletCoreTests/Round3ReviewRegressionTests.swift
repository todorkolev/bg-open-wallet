import Foundation
import Testing
@testable import IOSWalletCore

private var round3PackageRoot: URL {
    URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
}

private func round3Source(_ path: String) throws -> String {
    try String(contentsOf: round3PackageRoot.appendingPathComponent(path), encoding: .utf8)
}

// MARK: - M4: production domains are configuration-driven

@Test func m4ProductionEntitlementsAndXcconfigCarryNoTestDomains() throws {
    let entitlements = try round3Source("BGOpenWalletApp/BGOpenWallet.production.entitlements")
    #expect(entitlements.contains("<string>applinks:$(BGOW_WALLET_DOMAIN)</string>"))
    #expect(entitlements.contains("<string>webcredentials:$(BGOW_SELFCARE_DOMAIN)</string>"))
    #expect(!entitlements.contains(".test"))

    let xcconfig = try round3Source("BGOpenWalletApp/Config/Production.xcconfig")
    let settings = Dictionary(uniqueKeysWithValues: xcconfig.split(separator: "\n").compactMap { line -> (String, String)? in
        guard !line.hasPrefix("//"), let equals = line.firstIndex(of: "=") else { return nil }
        return (line[..<equals].trimmingCharacters(in: .whitespaces), line[line.index(after: equals)...].trimmingCharacters(in: .whitespaces))
    })
    #expect(settings["BGOW_WALLET_DOMAIN"] == "wallet.bg-open-wallet.bg")
    #expect(settings["BGOW_SELFCARE_DOMAIN"] == "selfcare.bg-open-wallet.bg")
    #expect(settings["BGOW_SERVICE_DOMAIN"] == LiveServiceDomains.productionBase)
    #expect(!xcconfig.contains(".test"))
    #expect(!xcconfig.localizedCaseInsensitiveContains("synthetic"))
    #expect(!xcconfig.contains("#include"))
    #expect(xcconfig.contains("SWIFT_ACTIVE_COMPILATION_CONDITIONS = $(inherited) PRODUCTION_BUILD"))

    // The service domain reaches the app through Info.plist and the pinned live trust store.
    let plist = try round3Source("BGOpenWalletApp/Info.plist")
    #expect(plist.contains("<key>BGOWServiceDomain</key><string>$(BGOW_SERVICE_DOMAIN)</string>"))
    let app = try round3Source("BGOpenWalletApp/BGOpenWalletApp.swift")
    #expect(app.contains("allowsSyntheticDomains: walletAllowsDemoMode,"))
    #expect(app.contains("LiveTrustStore(pinnedRootDER: der, domains: domains)"))

    // No live service host is a hard-coded literal any more.
    #expect(!(try round3Source("Sources/IOSWalletCore/LiveHTTPGateway.swift")).contains("bg-open-wallet.test"))
}

@Test func m4LiveServiceAuthoritiesFollowTheConfiguredDomain() throws {
    let production = try LiveServiceDomains(base: "bg-open-wallet.bg", allowsSyntheticDomains: false)
    #expect(!production.isSynthetic)
    #expect(LiveWalletService.pid.authority(in: production) == "pid.bg-open-wallet.bg")
    #expect(LiveWalletService.walletProvider.authority(in: production) == "wallet-provider.bg-open-wallet.bg")
    #expect(LiveWalletService.membership.authority(in: production) == "membership.issuer.bg-open-wallet.bg")
    #expect(LiveWalletService.attestation.authority(in: production) == "attest.bg-open-wallet.bg")
    #expect(LiveWalletService.allCases.allSatisfy { !$0.authority(in: production).hasSuffix(".test") })

    for unconfigured in [nil, "", "$(BGOW_SERVICE_DOMAIN)"] {
        #expect(throws: LiveWalletError.trustRequired) { try LiveServiceDomains(base: unconfigured) }
    }

    // Production refuses reserved test domains; malformed domains are always refused.
    for reserved in ["bg-open-wallet.test", "wallet.localhost", "example.invalid", "x.example"] {
        #expect(throws: LiveWalletError.trustRequired) { try LiveServiceDomains(base: reserved, allowsSyntheticDomains: false) }
    }
    for malformed in ["bg", "BG-OPEN-WALLET.BG", "bad..domain", "-lead.bg", "trail-.bg", "a b.bg", "host.bg/path", "user@host.bg"] {
        #expect(throws: LiveWalletError.trustRequired) { try LiveServiceDomains(base: malformed, allowsSyntheticDomains: true) }
    }
}

@Test func m4PinnedTrustStoreAllowlistUsesTheConfiguredDomain() throws {
    let root = try SyntheticTransportTrust.bundledRootDER()
    let production = try LiveServiceDomains(base: "bg-open-wallet.bg", allowsSyntheticDomains: false)
    let store = try LiveTrustStore(pinnedRootDER: root, domains: production)
    #expect(store.authorities().contains("wallet-provider.bg-open-wallet.bg"))
    #expect(store.authorities(fullProfile: true).contains("catalogue.bg-open-wallet.bg"))
    #expect(store.authorities(fullProfile: true).allSatisfy { $0.hasSuffix(".bg-open-wallet.bg") })
    #expect(store.authorities().count == SyntheticTransportTrust.authorities.count)

    let plan = try store.plan(for: LiveWalletService.pid.authority(in: production))
    #expect(plan.sslPolicyHost == "pid.bg-open-wallet.bg")
    try store.admit(plan, evaluationSucceeded: true)
    // A production store never admits a synthetic host, and a synthetic store never admits production.
    #expect(throws: WalletContractError.self) { try store.plan(for: "pid.bg-open-wallet.test") }
    let synthetic = try LiveTrustStore(pinnedRootDER: root,
                                       domains: LiveServiceDomains(base: "bg-open-wallet.test", allowsSyntheticDomains: true))
    #expect(throws: WalletContractError.self) { try synthetic.plan(for: "pid.bg-open-wallet.bg") }
    #expect(try synthetic.plan(for: "pid.bg-open-wallet.test").authority == "pid.bg-open-wallet.test")
}

// MARK: - M2: `age_over_18` from the PID namespace, minimal disclosure

private func round3Refusal(_ body: () throws -> Void) -> MdocRefusalReason? {
    do {
        try body()
        return nil
    } catch let refused as MdocRequestRefused {
        return refused.reason
    } catch {
        return nil
    }
}

private func round3Instance(_ id: String, _ issuerSigned: Data) -> SingleUsePidInstance {
    SingleUsePidInstance(instanceID: id, keyAlias: "alias-" + id, statusIndex: 1, encodedCredential: issuerSigned,
                         validUntil: Date().addingTimeInterval(3_600))
}

@MainActor
private func round3Model(_ pool: PidBatchPool, roots: [Data], policy: ProximityReaderAccessPolicy? = nil) throws -> WalletViewModel {
    let gateway = try SyntheticDemoGateway()
    return WalletViewModel(demo: gateway, live: gateway, locale: .en, trustedTime: Date.init, pidBatchPool: pool,
                           readerTrustRoots: roots, readerAccessPolicy: policy)
}

@Test @MainActor func m2PidAgeProfileReleasesOnlyAgeOver18FromThePidNamespaceEndToEnd() throws {
    let pki = try TestReaderPKI()
    let pidDoc = DisclosureMinimizer.pidDocumentType
    let pidCredential = testIssuerSigned(
        docType: pidDoc,
        elements: [(DisclosureMinimizer.ageAttribute, Data([0xF5])), ("family_name", CborEncoding.text("pid-family-name"))],
        marker: "pid-issuer-auth")
    let pool = PidBatchPool(lowWaterMark: 0)
    // The av.1 instance is queued first: a PID request must skip it, not burn it.
    try pool.addBatch([round3Instance("av-1", testIssuerSigned()), round3Instance("pid-1", pidCredential)])
    let model = try round3Model(pool, roots: [pki.rootDER], policy: try pki.accessPolicy())

    let engagement = try WalletOwnedMdocEngagement.start()
    let reader = try TestReaderSession(engagement: engagement)
    let sent = SentMessages()
    let pending = try model.openIncomingBlePresentation(
        engagement,
        sessionEstablishment: reader.establishment(reader.signedRequest(pki, items: TestReaderSession.ageItems(docType: pidDoc))),
        sendMessage: sent.append)
    defer { pending.close() }
    #expect(sent.values.isEmpty)
    #expect(pending.parsedRequest.docType == pidDoc)
    #expect(pending.parsedRequest.requestedElements == [pidDoc: [DisclosureMinimizer.ageAttribute]])
    #expect(pending.parsedRequest.readerAuthVerified)
    #expect(!pending.parsedRequest.anyIntentToRetain)

    let holderKey = try WalletECDSA.generate()
    var signedAliases: [String] = []
    var responses: [Data] = []
    try model.approveIncomingBlePresentation(
        pending, deviceSecured: true,
        signDeviceAuth: { alias, sigStructure in
            signedAliases.append(alias)
            return try ECDSASignatureCodec.derToRawLowS(WalletECDSA.signDER(sigStructure, with: holderKey))
        },
        sendMessage: { responses.append($0) })
    #expect(signedAliases == ["alias-pid-1"])
    #expect(pool.isConsumed("pid-1"))
    #expect(!pool.isConsumed("av-1"))
    #expect(pool.remainingCount == 1)

    let response = try reader.decryptDeviceResponse(try #require(responses.first))
    let text = String(decoding: response, as: Unicode.ASCII.self)
    #expect(text.contains(DisclosureMinimizer.ageAttribute) && text.contains(pidDoc))
    #expect(!text.contains("family_name") && !text.contains("pid-family-name"))
}

@Test @MainActor func m2PidProfileRejectsExtraAttributesMismatchedNamespacesDocTypesAndRetention() throws {
    let pki = try TestReaderPKI()
    let pidDoc = DisclosureMinimizer.pidDocumentType
    let pidOnly = PidBatchPool(lowWaterMark: 0)
    try pidOnly.addBatch([round3Instance("pid-only", testIssuerSigned(docType: pidDoc))])
    let model = try round3Model(pidOnly, roots: [pki.rootDER],
                                policy: try pki.accessPolicy(allowedAttributes: [DisclosureMinimizer.ageAttribute, "family_name"]))

    func refused(_ items: Data) throws -> MdocRefusalReason? {
        let engagement = try WalletOwnedMdocEngagement.start()
        let reader = try TestReaderSession(engagement: engagement)
        let sent = SentMessages()
        let reason = round3Refusal {
            _ = try model.openIncomingBlePresentation(
                engagement, sessionEstablishment: try reader.establishment(reader.signedRequest(pki, items: items)),
                sendMessage: sent.append)
        }
        #expect(sent.values == [EstablishedMdocSession.encodeSessionTermination()])
        return reason
    }

    let age = DisclosureMinimizer.ageAttribute
    #expect(try refused(TestReaderSession.ageItems(docType: pidDoc, elements: [age, "family_name"])) == .elementNotAvailable)
    #expect(try refused(TestReaderSession.ageItems(docType: pidDoc, elements: ["family_name"])) == .elementNotAvailable)
    #expect(try refused(TestReaderSession.ageItems(docType: pidDoc, namespace: DisclosureMinimizer.ageDocumentType)) == .elementNotAvailable)
    #expect(try refused(TestReaderSession.ageItems(docType: "org.iso.18013.5.1.mDL", namespace: "org.iso.18013.5.1")) == .docTypeMismatch)
    #expect(try refused(TestReaderSession.ageItems(docType: pidDoc, intentToRetain: true)) == .intentToRetain)
    // An av.1 request is never answered from a PID-only pool, and refusals never consume.
    #expect(try refused(TestReaderSession.ageItems()) == .credentialUnavailable)
    #expect(pidOnly.remainingCount == 1 && !pidOnly.isConsumed("pid-only"))

    // The profile check itself: retention and namespace drift are refused even before the pool.
    let parsed = ParsedMdocDeviceRequest(
        version: "1.0", docType: pidDoc, requestedElements: [pidDoc: [age]],
        readerAuthPresent: true, readerAuthVerified: true, readerIdentity: "Reader")
    try MdocDeviceRequestVerifier.requireAgeProfile(parsed)
    #expect(round3Refusal { try MdocDeviceRequestVerifier.requireAgeProfile(ParsedMdocDeviceRequest(
        version: "1.0", docType: pidDoc, requestedElements: [pidDoc: [age]], readerAuthPresent: true,
        readerAuthVerified: true, readerIdentity: "Reader", intentToRetain: [pidDoc: [age: true]])) } == .intentToRetain)
    #expect(DisclosureMinimizer.agePresentableDocumentTypes == [DisclosureMinimizer.ageDocumentType, pidDoc])
}

@Test func productionAuthorizerUsesTheAppleHolderAttester() throws {
    let source = try round3Source("BGOpenWalletApp/BGOpenWalletApp.swift")
    #expect(source.contains("holderHardwareAttester: AppleAppAttestHolderHardwareAttester()"))
    let adapter = try round3Source("BGOpenWalletApp/AppleAppAttestFacade.swift")
    #expect(adapter.contains("DCAppAttestService.shared"))
    #expect(adapter.contains("service.attestKey(keyID, clientDataHash: clientDataHash)"))
}
