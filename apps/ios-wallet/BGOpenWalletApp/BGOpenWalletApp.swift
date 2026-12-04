import IOSWalletCore
import Security
import SwiftUI
import UIKit

/// The app target is the only place where the Release `PRODUCTION_BUILD` condition is defined;
/// the IOSWalletCore package receives the boundary as an explicit runtime value.
#if PRODUCTION_BUILD
let walletAllowsDemoMode = false
#else
let walletAllowsDemoMode = true
#endif

@main
struct BGOpenWalletApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage("wallet-language") private var languageCode = Locale.current.language.languageCode?.identifier ?? "en"
    @State private var model: WalletViewModel?
    @State private var enrollmentKeys: EnrollmentKeyStaging?
    @State private var liveEnrollmentKeys: EnrollmentKeyStaging?
    @State private var liveMembership: LiveFullMembershipAuthorizer?
    private enum StartupFailure: Error {
        case trustAnchorsMissing
        case storage

        var message: String {
            switch self {
            case .trustAnchorsMissing: "storage.trustAnchorsMissing"
            case .storage: "storage.failed"
            }
        }
    }
    @State private var loadFailure: StartupFailure?
    @State private var credentialRedirect: URL?
    @State private var captured = false

    var body: some Scene {
        WindowGroup {
            let language: WalletLocale = languageCode == "bg" ? .bg : .en
            Group {
                if let model {
                    ContentView(model: model, beginCredentialAuthorization: beginCredentialAuthorization)
                        .environment(\.walletEnrollmentKeys, model.state.mode == .live ? liveEnrollmentKeys : enrollmentKeys)
                        .onChange(of: model.state.locale) { _, newValue in
                            languageCode = newValue == .bg ? "bg" : "en"
                        }
                } else {
                    VStack(spacing: 18) {
                        if let loadFailure {
                            WalletStatus(key: loadFailure.message, icon: "exclamationmark.shield")
                            WalletAction(key: "action.retry") { start(language: language) }
                        } else {
                            ProgressView().accessibilityLabel(walletText("action.loading", language))
                        }
                    }
                    .padding()
                    .environment(\.walletLanguage, language)
                    .environment(\.locale, Locale(identifier: language == .bg ? "bg_BG" : "en"))
                }
            }
            .privacySensitive()
            .blur(radius: scenePhase != .active || captured ? 32 : 0)
            .accessibilityHidden(scenePhase != .active || captured)
            .allowsHitTesting(scenePhase == .active && !captured)
            .overlay {
                if scenePhase != .active || captured {
                    ZStack {
                        WalletTheme.navy.ignoresSafeArea()
                        VStack(spacing: 15) {
                            Image(systemName: "lock.shield").font(.largeTitle).accessibilityHidden(true)
                            WalletLabel("privacy.cover").font(.headline)
                        }
                        .foregroundStyle(.white)
                        .environment(\.walletLanguage, model?.state.locale ?? language)
                        .environment(\.locale, Locale(identifier: (model?.state.locale ?? language) == .bg ? "bg_BG" : "en"))
                    }
                }
            }
            .task {
                captured = UIScreen.main.isCaptured
                if model == nil { start(language: language) }
            }
            .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
                captured = UIScreen.main.isCaptured
            }
            .onOpenURL { url in completeCredentialAuthorization(url) }
            .onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { activity in
                if let url = activity.webpageURL { completeCredentialAuthorization(url) }
            }
            .onChange(of: scenePhase) { _, phase in
                if phase == .background { model?.noteEnteredBackground() }
                if phase == .active {
                    if let model { Task { await model.handleReturnedToActive() } }
                    else { start(language: language) }
                }
            }
        }
    }

    private func beginCredentialAuthorization(_ kind: CredentialKind) {
        guard let model, model.state.mode == .live else { return }
        Task { @MainActor in
            let result: URL?? = await model.perform(.issuance) { gateway -> URL? in
                guard let live = gateway as? LiveWalletHTTPGateway else { throw WalletIssue.liveUnavailable }
                if kind == .pid, try await live.hasPendingPIDActivation() {
                    _ = try await live.beginPID(.standard)
                    return nil
                }
                return try await live.beginCredentialAuthorization(kind)
            }
            guard let url = result ?? nil else { return }
            guard url.scheme == "https", url.host() != nil, url.user() == nil, url.fragment() == nil,
                  await UIApplication.shared.open(url) else {
                model.reportIssue(LiveWalletError.authorizationRequired)
                return
            }
        }
    }

    private func completeCredentialAuthorization(_ url: URL) {
        if model == nil {
            start(language: languageCode == "bg" ? .bg : .en)
        }
        guard let model, model.state.mode == .live, let credentialRedirect,
              url.fragment() == nil, url.query() != nil,
              url.absoluteString.split(separator: "?", maxSplits: 1).first == credentialRedirect.absoluteString[...]
        else { return }
        Task { @MainActor in
            if await liveMembership?.completeBrowser(url) == true { return }
            await model.perform(.issuance) { gateway in
                guard let live = gateway as? LiveWalletHTTPGateway else { throw WalletIssue.liveUnavailable }
                let configuration = try await live.completeCredentialAuthorization(callback: url)
                try await SecureEnclaveOperationFacade.withCredentialUserPresence(
                    reason: walletText("issuance.auth.reason", model.state.locale)
                ) {
                    try await live.issueAuthorizedCredential(configurationID: configuration)
                }
            }
        }
    }

    private func start(language: WalletLocale) {
        do {
            let storage = try WalletPlatformStorage()
            let liveKeys = EnrollmentKeyStaging(storage: storage, partition: .liveEnrollmentKeys,
                                                deleteKey: SecureEnclaveOperationFacade.deleteEnrollmentKey)
            let sessionKeys: (any PhysicalSecureEnclaveBridge)?
            #if targetEnvironment(simulator)
            sessionKeys = nil
            #else
            sessionKeys = SecureEnclaveOperationFacade.physicalKeys
            #endif
            let domains = try LiveServiceDomains(
                base: info("BGOWServiceDomain") ?? (walletAllowsDemoMode ? LiveServiceDomains.syntheticBase : LiveServiceDomains.productionBase),
                allowsSyntheticDomains: walletAllowsDemoMode,
                walletDomain: info("BGOWWalletDomain"),
                selfCareDomain: info("BGOWSelfCareDomain"))
            let tlsTrust = try liveTrustStore(domains: domains)
            let transport = PinnedWalletTransport(trustStore: tlsTrust)
            let signingHistory = info("BGOWPIDSigningHistoryBase64")
                .flatMap { Data(base64Encoded: $0) }
                .flatMap { try? PIDSigningHistory.fromRelease($0) }
            let walletTrustedTime = info("BGOWTrustedTimePinsBase64")
                .flatMap { WalletTrustedTime.fromRelease($0) }
            let runPlannedTeardown = parsePlannedTeardown(info("BGOWRunPlannedTeardown"))
                ?? signingHistory?.plannedTeardown
                ?? walletTrustedTime?.plannedTeardown
            let poaStatusKey = info("BGOWPoAStatusSignerSPKI").flatMap { Data(base64Encoded: $0) }
                .flatMap { try? WalletECDSA.publicKey(fromSPKI: $0) }
            let issuerRoots = derRoots(infoKey: "BGOWIssuerRootsDERBase64")
            let poaTrust: LivePoaIssuerTrust? = if let history = signingHistory,
                                                   let crlEncoded = info("BGOWPoADocumentCRLBase64"),
                                                   let crlData = Data(base64Encoded: crlEncoded),
                                                   let requiredTeardown = runPlannedTeardown {
                LivePoaIssuerTrust(
                    roots: derRoots(infoKey: "BGOWPoAIssuerRootsDERBase64"),
                    history: history,
                    crl: crlData,
                    trustOrigin: domains.issuerIdentifier("trust"),
                    statusSigner: poaStatusKey,
                    pidRoots: issuerRoots,
                    plannedTeardown: requiredTeardown,
                    crlStore: PartitionedLivePoaCRLStore(storage: storage)
                )
            } else {
                nil
            }
            let pidPool = try PidBatchPool(
                persistence: WalletPlatformPidBatchPoolStore(storage: storage),
                onDestroyKeyAlias: { alias in
                    try SecureEnclaveOperationFacade.deletePidKey(alias: alias)
                }
            )
            let eaaIssuerRoots = derRoots(infoKey: "BGOWEAAIssuerRootsDERBase64")
            if !walletAllowsDemoMode, (issuerRoots.isEmpty || readerTrustRoots().isEmpty) {
                throw StartupFailure.trustAnchorsMissing
            }
            let catalogue = liveCatalogue(storage: storage)
            let membership = catalogue == nil ? nil : try fullMembershipAuthorizer(
                storage: storage, domains: domains, plannedTeardown: runPlannedTeardown)
            let readerAccessPolicy = WalletViewModel.makeLiveReaderAccessPolicy(
                storage: storage,
                runID: info("BGOWLiveRunID"),
                crlBase64: info("BGOWReaderAccessCRLBase64"),
                rpRegistryProjectionJWS: info("BGOWRPRegistryProjectionJWS"),
                projectionSignersSPKIBase64: info("BGOWRPProjectionSignersSPKIBase64"),
                expectedGenesisDigest: info("BGOWRPProjectionGenesisSHA256")
            )
            let trustedTimeReader: @Sendable () -> Date? = { walletTrustedTime?.now() }
            let live = LiveWalletHTTPGateway(
                transport: transport, domains: domains, catalogue: catalogue, membership: membership, storage: storage, enrollmentKeys: liveKeys,
                activationStore: PartitionedLiveActivationStateStore(storage: storage),
                recoveryRegistrar: PlatformRecoveryRegistrar(transport: transport, relyingParty: domains.authority("selfcare")),
                fullSelfCareEnabled: Bundle.main.object(forInfoDictionaryKey: "BGOWLiveFullSelfCare") as? String == "YES",
                sessionKeys: sessionKeys,
                credentialAuthorizer: LiveWalletCredentialAuthorizer(
                    keys: SecureEnclaveOperationFacade.credentialKeys,
                    runID: info("BGOWLiveRunID") ?? "", domains: domains, oauthStorage: storage,
                    holderHardwareAttester: AppleAppAttestHolderHardwareAttester(),
                    requiresHolderHardware: !walletAllowsDemoMode),
                credentialKeys: SecureEnclaveOperationFacade.credentialKeys,
                pidBatchPool: pidPool,
                issuerTrustRoots: issuerRoots,
                eaaIssuerTrustRoots: eaaIssuerRoots,
                pidActivationReceiptKey: info("BGOWPIDActivationReceiptSPKI")
                    .flatMap { Data(base64Encoded: $0) }
                    .flatMap { try? WalletECDSA.publicKey(fromSPKI: $0) },
                pidSdJwtTrustRoots: derRoots(infoKey: "BGOWPIDSDJWTIssuerRootsDERBase64"),
                pidSigningHistory: signingHistory,
                lostUnitReplacement: try lostUnitReplacement(),
                poaTransport: PinnedPoaTransport(trustStore: tlsTrust),
                poaIssuerTrust: poaTrust,
                poaHardwareAttester: AppleAppAttestHolderHardwareAttester(),
                plannedTeardown: runPlannedTeardown,
                trustedTime: trustedTimeReader,
                trustedTimeClient: walletTrustedTime
            )
            Task { await live.startPoaReplenishmentScheduler() }
            #if PRODUCTION_BUILD
            let demo: any WalletFlowGateway = live
            enrollmentKeys = liveKeys
            #else
            let keys = EnrollmentKeyStaging(storage: storage, deleteKey: SecureEnclaveOperationFacade.deleteEnrollmentKey)
            #if targetEnvironment(simulator)
            let demo = try SyntheticDemoGateway(storage: storage, enrollmentKeys: keys)
            #else
            let demo = try SyntheticDemoGateway(storage: storage, enrollmentKeys: keys,
                                                hardware: SecureEnclaveOperationFacade.physicalKeys)
            #endif
            enrollmentKeys = keys
            #endif
            liveEnrollmentKeys = liveKeys
            liveMembership = membership
            let createdModel = WalletViewModel(
                demo: demo, live: live, locale: language,
                trustedTime: trustedTimeReader,
                pidBatchPool: pidPool,
                readerTrustRoots: readerTrustRoots(),
                readerAccessPolicy: readerAccessPolicy,
                issuerTrustRoots: issuerRoots,
                pidDeviceKey: { SecureEnclaveOperationFacade.pidPublicKey(alias: $0) },
                allowsDemoMode: walletAllowsDemoMode
            )
            model = createdModel
            Task { await createdModel.refreshReaderAccessPolicy() }
            credentialRedirect = URL(string: "https://" + domains.authority("wallet") + "/oauth2/ios/callback")
            loadFailure = nil
        } catch StartupFailure.trustAnchorsMissing {
            loadFailure = .trustAnchorsMissing
        } catch LiveWalletError.trustRequired {
            loadFailure = .trustAnchorsMissing
        } catch {
            loadFailure = .storage
        }
    }

    /// Proximity ReaderAuth trust anchors: comma-separated base64 DER roots. Missing or malformed
    /// entries yield an empty list, so every nearby request is refused as "not configured".
    private func readerTrustRoots() -> [Data] { derRoots(infoKey: "BGOWReaderRootsDERBase64") }

    /// Comma-separated base64 DER roots from Info.plist; any malformed entry yields no roots at all.
    private func derRoots(infoKey: String) -> [Data] {
        guard let encoded = Bundle.main.object(forInfoDictionaryKey: infoKey) as? String else { return [] }
        let roots = encoded.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let decoded = roots.compactMap { entry -> Data? in
            guard let der = Data(base64Encoded: entry), der.base64EncodedString() == entry,
                  SecCertificateCreateWithData(nil, der as CFData) != nil else { return nil }
            return der
        }
        return decoded.count == roots.count ? decoded : []
    }

    private func info(_ key: String) -> String? {
        guard let value = Bundle.main.object(forInfoDictionaryKey: key) as? String,
              !value.isEmpty, !value.hasPrefix("$(") else { return nil }
        return value
    }

    private func liveTrustStore(domains: LiveServiceDomains) throws -> LiveTrustStore {
        guard let encoded = Bundle.main.object(forInfoDictionaryKey: "BGOWLiveRootDERBase64") as? String,
              !encoded.isEmpty else {
            #if PRODUCTION_BUILD
            throw LiveWalletError.trustRequired
            #else
            return try LiveTrustStore(allowsBundledSyntheticRoot: walletAllowsDemoMode, domains: domains)
            #endif
        }
        guard let der = Data(base64Encoded: encoded), der.base64EncodedString() == encoded
        else { throw LiveWalletError.trustRequired }
        return try LiveTrustStore(pinnedRootDER: der, domains: domains)
    }

    private func parsePlannedTeardown(_ raw: String?) -> Date? {
        guard let raw, !raw.isEmpty else { return nil }
        if let seconds = Int64(raw), seconds > 0 {
            return Date(timeIntervalSince1970: TimeInterval(seconds))
        }
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        if let date = plain.date(from: raw) { return date }
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return fractional.date(from: raw)
    }

    private func fullMembershipAuthorizer(storage: WalletPlatformStorage, domains: LiveServiceDomains, plannedTeardown: Date?) throws -> LiveFullMembershipAuthorizer? {
        guard let signer = info("BGOWFullMembershipSignerSPKI") else { return nil }
        guard let data = Data(base64Encoded: signer), let runID = info("BGOWLiveRunID") else { throw LiveWalletError.trustRequired }
        return LiveFullMembershipAuthorizer(keys: SecureEnclaveOperationFacade.credentialKeys, runID: runID, domains: domains,
            storage: storage, signingKey: try WalletECDSA.publicKey(fromSPKI: data),
            holderHardwareAttester: AppleAppAttestHolderHardwareAttester(), openBrowser: { url in
                await UIApplication.shared.open(url)
            }, plannedTeardown: plannedTeardown)
    }

    private func lostUnitReplacement() throws -> PIDLostUnitReplacement? {
        let predecessor = info("BGOWPIDReplacementPredecessor")
        let commit = info("BGOWPIDReplacementStatusCommit")
        if predecessor == nil && commit == nil { return nil }
        guard let predecessor, let commit else { throw LiveWalletError.unexpectedResponse }
        return try PIDLostUnitReplacement(predecessor: predecessor, statusCommit: commit)
    }

    private func liveCatalogue(storage: WalletPlatformStorage) -> CatalogueAdmission? {
        let info = Bundle.main.infoDictionary
        guard let runID = info?["BGOWLiveRunID"] as? String, !runID.isEmpty,
              let encoded = info?["BGOWLiveReleaseKeySPKI"] as? String,
              let spki = Data(base64Encoded: encoded), let key = try? WalletECDSA.publicKey(fromSPKI: spki)
        else { return nil }
        guard let keyFingerprint = try? WalletEncoding.sha256Hex(key.spkiDER) else { return nil }
        return CatalogueAdmission(runID: runID, releaseKey: key,
                                  checkpoints: WalletPlatformCatalogueCheckpoints(storage: storage, runID: runID, releaseKeyFingerprint: keyFingerprint))
    }
}
