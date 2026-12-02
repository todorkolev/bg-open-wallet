import IOSWalletCore
import SwiftUI

struct ContentView: View {
    @Bindable var model: WalletViewModel
    let beginCredentialAuthorization: @MainActor (CredentialKind) -> Void
    @Environment(\.colorScheme) private var scheme
    @AppStorage("wallet.appearance") private var appearance = WalletAppearance.system.rawValue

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
        .environment(\.locale, Locale(identifier: model.state.locale == .bg ? "bg_BG" : "en"))
        .onChange(of: model.state.routes) { oldValue, newValue in
            let tab = model.state.tab
            let oldCount = oldValue[tab]?.count ?? 0
            let newCount = newValue[tab]?.count ?? 0
            if newCount < oldCount {
                model.clearIssue()
            }
        }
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
        case .issuance: IssuanceView(model: model, beginCredentialAuthorization: beginCredentialAuthorization)
        case let .document(id): DocumentDetailView(model: model, id: id)
        case .disclosure: DisclosureConsentView(model: model)
        case .signing: SigningView(model: model)
        case let .activity(id): HistoryDetailView(model: model, id: id)
        case .historyExport: HistoryExportView(model: model)
        case let .rights(focus): RightsView(model: model, focus: focus)
        case .fullHub: FullFeaturesView(model: model)
        case let .feature(feature): FullFeatureView(model: model, feature: feature)
        }
    }

    private func local(_ key: String) -> String { walletText(key, model.state.locale) }

    private func icon(_ tab: WalletTab) -> String {
        switch tab {
        case .home: "house"
        case .documents: "wallet.pass"
        case .history: "clock.arrow.circlepath"
        case .settings: "gearshape"
        }
    }
}

struct WalletProblem: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language

    var body: some View {
        if let code = model.state.issueCode {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .top, spacing: 8) {
                    WalletStatus(key: "status.refused", icon: "exclamationmark.shield.fill", tint: .red)
                    Button { model.clearIssue() } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                            .font(.title3)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(walletText("action.dismiss", language))
                }
                WalletLabel(WalletIssuePresentation.localizationKey(for: code)).font(.subheadline)
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.red.opacity(0.12), in: RoundedRectangle(cornerRadius: 20))
            .overlay(RoundedRectangle(cornerRadius: 20).strokeBorder(Color.red.opacity(0.35)))
            .accessibilityIdentifier("wallet-refusal")
        }
    }
}
