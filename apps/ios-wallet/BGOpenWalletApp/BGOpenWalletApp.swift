import IOSWalletCore
import SwiftUI
import UIKit

@main
struct BGOpenWalletApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage("wallet-language") private var languageCode = Locale.current.language.languageCode?.identifier ?? "en"
    @State private var model: WalletViewModel?
    @State private var enrollmentKeys: EnrollmentKeyStaging?
    @State private var liveEnrollmentKeys: EnrollmentKeyStaging?
    @State private var loadFailed = false
    @State private var captured = false

    var body: some Scene {
        WindowGroup {
            let language: WalletLocale = languageCode == "bg" ? .bg : .en
            Group {
                if let model {
                    ContentView(model: model)
                        .environment(\.walletEnrollmentKeys, model.state.mode == .live ? liveEnrollmentKeys : enrollmentKeys)
                        .onChange(of: model.state.locale) { _, newValue in
                            languageCode = newValue == .bg ? "bg" : "en"
                        }
                } else {
                    VStack(spacing: 18) {
                        if loadFailed {
                            WalletStatus(key: "storage.failed", icon: "exclamationmark.shield")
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
            .onChange(of: scenePhase) { _, phase in
                if phase == .background { model?.noteEnteredBackground() }
                if phase == .active {
                    if let model { Task { await model.handleReturnedToActive() } }
                    else { start(language: language) }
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
            let transport = PinnedWalletTransport(trustStore: try liveTrustStore())
            let live = LiveWalletHTTPGateway(
                transport: transport, catalogue: liveCatalogue(storage: storage), storage: storage, enrollmentKeys: liveKeys,
                activationStore: PartitionedLiveActivationStateStore(storage: storage),
                recoveryRegistrar: PlatformRecoveryRegistrar(transport: transport),
                fullSelfCareEnabled: Bundle.main.object(forInfoDictionaryKey: "BGOWLiveFullSelfCare") as? String == "YES",
                sessionKeys: sessionKeys
            )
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
            let pidPool = try PidBatchPool(
                persistence: WalletPlatformPidBatchPoolStore(storage: storage),
                onDestroyKeyAlias: { alias in
                    try? SecureEnclaveOperationFacade.deletePidKey(alias: alias)
                }
            )
            liveEnrollmentKeys = liveKeys
            model = WalletViewModel(demo: demo, live: live, locale: language, pidBatchPool: pidPool)
            loadFailed = false
        } catch { loadFailed = true }
    }

    private func liveTrustStore() throws -> LiveTrustStore {
        guard let encoded = Bundle.main.object(forInfoDictionaryKey: "BGOWLiveRootDERBase64") as? String,
              !encoded.isEmpty else {
            #if PRODUCTION_BUILD
            throw LiveWalletError.trustRequired
            #else
            return try LiveTrustStore()
            #endif
        }
        guard let der = Data(base64Encoded: encoded), der.base64EncodedString() == encoded
        else { throw LiveWalletError.trustRequired }
        return try LiveTrustStore(pinnedRootDER: der)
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
