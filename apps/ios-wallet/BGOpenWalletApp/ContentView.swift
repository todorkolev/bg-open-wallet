import IOSWalletCore
import SwiftUI

struct ContentView: View {
    @Bindable var model: WalletViewModel
    @Environment(\.colorScheme) private var scheme
    @AppStorage("wallet.appearance") private var appearance = WalletAppearance.system.rawValue
    @State private var rightsFocus: RightsFocus = .overview

    var body: some View {
        let preferredScheme = WalletAppearance(rawValue: appearance)?.colorScheme
        let effectiveScheme = preferredScheme ?? scheme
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
        .tint(WalletTheme.accent(effectiveScheme))
        .preferredColorScheme(preferredScheme)
        .environment(\.walletLanguage, model.state.locale)
        .environment(\.locale, Locale(identifier: model.state.locale == .bg ? "bg" : "en"))
        .task { await model.refresh() }
    }

    @ViewBuilder private func root(_ tab: WalletTab) -> some View {
        switch tab {
        case .home: HomeView(model: model, openRights: openRights)
        case .documents: DocumentsView(model: model)
        case .history: HistoryView(model: model)
        case .settings: SettingsView(model: model, openRights: openRights)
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
        case .rights: RightsView(model: model, focus: rightsFocus)
        case .fullHub: FullFeaturesView(model: model)
        case let .feature(feature): FullFeatureView(model: model, feature: feature)
        }
    }

    private func openRights(_ focus: RightsFocus) {
        rightsFocus = focus
        model.open(.rights)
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

struct WalletProblem: View {
    let model: WalletViewModel

    var body: some View {
        if let code = model.state.issueCode {
            WalletCard {
                WalletStatus(key: "status.refused", icon: "exclamationmark.shield.fill")
                WalletLabel(WalletIssuePresentation.localizationKey(for: code)).font(.subheadline)
            }
            .accessibilityIdentifier("wallet-refusal")
        }
    }
}
