import IOSWalletCore
import SwiftUI

struct ContentView: View {
    @Bindable var model: WalletViewModel
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        TabView(selection: Binding(get: { model.state.tab }, set: { model.selectTab($0) })) {
            ForEach(WalletTab.allCases, id: \.self) { tab in
                NavigationStack(path: Binding(
                    get: { model.state.routes[tab] ?? [] },
                    set: { model.state.routes[tab] = $0 }
                )) {
                    root(tab)
                        .navigationTitle(local("tab." + tab.rawValue))
                        .navigationDestination(for: WalletRoute.self, destination: destination)
                }
                .tabItem {
                    Label(local("tab." + tab.rawValue), systemImage: icon(tab))
                }
                .tag(tab)
            }
        }
        .safeAreaInset(edge: .top, spacing: 0) { WalletBanner(mode: model.state.mode) }
        .tint(WalletTheme.accent(scheme))
        .environment(\.walletLanguage, model.state.locale)
        .environment(\.locale, Locale(identifier: model.state.locale == .bg ? "bg" : "en"))
        .task { await model.refresh() }
    }

    @ViewBuilder private func root(_ tab: WalletTab) -> some View {
        switch tab {
        case .home: HomeView(model: model)
        case .documents: DocumentsView(model: model)
        case .history: HistoryView(model: model)
        case .settings: SettingsView(model: model)
        }
    }

    @ViewBuilder private func destination(_ route: WalletRoute) -> some View {
        switch route {
        case .activation: ActivationView(model: model)
        case .issuance: IssuanceView(model: model)
        case let .document(id): DocumentDetailView(model: model, id: id)
        case .disclosure: DisclosureConsentView(model: model)
        case .signing: SigningView(model: model)
        case let .activity(id): HistoryDetailView(model: model, id: id)
        case .historyExport: HistoryExportView(model: model)
        case .rights: RightsView(model: model)
        case .fullHub: FullFeaturesView(model: model)
        case let .feature(feature): FullFeatureView(model: model, feature: feature)
        }
    }

    private func local(_ key: String) -> String { walletText(key, model.state.locale) }

    private func icon(_ tab: WalletTab) -> String {
        switch tab {
        case .home: "house"
        case .documents: "wallet.bifold"
        case .history: "clock.arrow.circlepath"
        case .settings: "gearshape"
        }
    }
}

struct WalletBanner: View {
    let mode: WalletMode
    @Environment(\.dynamicTypeSize) private var size

    var body: some View {
        let layout = size.isAccessibilitySize ? AnyLayout(VStackLayout(spacing: 6)) : AnyLayout(HStackLayout(spacing: 8))
        layout {
            WalletLabel("banner.synthetic")
                .font(.caption.weight(.heavy))
                .accessibilityAddTraits(.isHeader)
                .accessibilityIdentifier("synthetic-banner")
            WalletLabel("mode." + mode.rawValue)
                .font(.caption2.weight(.bold))
                .foregroundStyle(WalletTheme.navy)
                .padding(.horizontal, 9)
                .padding(.vertical, 5)
                .background(WalletTheme.mint, in: Capsule())
                .accessibilityIdentifier("connection-mode")
        }
        .multilineTextAlignment(.center)
        .frame(maxWidth: .infinity)
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background(WalletTheme.navy)
        .foregroundStyle(.white)
    }
}

struct WalletProblem: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language

    var body: some View {
        if let code = model.state.issueCode {
            WalletCard {
                WalletStatus(key: "status.refused", icon: "exclamationmark.shield.fill")
                Text(walletText("error." + code, language)).font(.subheadline)
                Text(code).font(.caption.monospaced()).textSelection(.enabled)
            }
            .accessibilityIdentifier("wallet-refusal")
        }
    }
}
