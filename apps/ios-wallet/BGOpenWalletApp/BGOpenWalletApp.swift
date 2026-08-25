#if canImport(SwiftUI)
import SwiftUI
import IOSWalletCore

@main
struct BGOpenWalletApp: App {
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView()
                .privacySensitive()
                .redacted(reason: scenePhase == .background ? .placeholder : [])
        }
    }
}
#endif
