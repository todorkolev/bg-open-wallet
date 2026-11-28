import IOSWalletCore
import SwiftUI
import UIKit

@main
struct BGOpenWalletApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage("wallet-language") private var languageCode = Locale.current.language.languageCode?.identifier ?? "en"
    @State private var model: WalletViewModel?
    @State private var enrollmentKeys: EnrollmentKeyStaging?
    @State private var loadFailed = false
    @State private var captured = false

    var body: some Scene {
        WindowGroup {
            let language: WalletLocale = languageCode == "bg" ? .bg : .en
            Group {
                if let model {
                    ContentView(model: model)
                        .environment(\.walletEnrollmentKeys, enrollmentKeys)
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
                if phase == .background { Task { await model?.clearSession() } }
                if phase == .active, model == nil { start(language: language) }
            }
        }
    }

    private func start(language: WalletLocale) {
        do {
            let storage = try WalletPlatformStorage()
            let keys = EnrollmentKeyStaging(storage: storage, deleteKey: SecureEnclaveOperationFacade.deleteEnrollmentKey)
            #if targetEnvironment(simulator)
            let demo = try SyntheticDemoGateway(storage: storage, enrollmentKeys: keys)
            #else
            let demo = try SyntheticDemoGateway(storage: storage, enrollmentKeys: keys,
                                                hardware: SecureEnclaveOperationFacade.physicalKeys)
            #endif
            let live = LiveSyntheticHTTPGateway(transport: PinnedWalletTransport(), catalogue: liveCatalogue(storage: storage),
                                                storage: storage, enrollmentKeys: keys)
            enrollmentKeys = keys
            model = WalletViewModel(demo: demo, live: live, locale: language)
            loadFailed = false
        } catch { loadFailed = true }
    }

    private func liveCatalogue(storage: WalletPlatformStorage) -> CatalogueAdmission? {
        let info = Bundle.main.infoDictionary
        guard let runID = info?["BGOWLiveRunID"] as? String, !runID.isEmpty,
              let encoded = info?["BGOWLiveReleaseKeySPKI"] as? String,
              let spki = Data(base64Encoded: encoded), let key = try? WalletECDSA.publicKey(fromSPKI: spki)
        else { return nil }
        return CatalogueAdmission(runID: runID, releaseKey: key,
                                  checkpoints: WalletPlatformCatalogueCheckpoints(storage: storage))
    }
}
