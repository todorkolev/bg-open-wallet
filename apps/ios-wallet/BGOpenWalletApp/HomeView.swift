import IOSWalletCore
import SwiftUI

struct HomeView: View {
    let model: WalletViewModel
    @Environment(\.dynamicTypeSize) private var type
    @Environment(\.walletLanguage) private var language
    @State private var showServices = false

    var body: some View {
        let isActive = model.state.snapshot.isActive
        WalletPage {
            if isActive {
                active
            } else {
                setup
                if model.state.mode == .live {
                    WalletCard {
                        WalletRow(key: "full.issuers", icon: "building.columns") { model.open(.feature(.issuers)) }
                        WalletLabel("settings.live.detail").font(.subheadline).foregroundStyle(.secondary)
                    }
                }
            }
            if isActive {
                WalletCard {
                    DisclosureGroup(isExpanded: $showServices) {
                        VStack(alignment: .leading, spacing: 0) {
                            servicesList(isActive: isActive)
                        }
                        .padding(.top, 8)
                    } label: {
                        WalletSectionTitle("home.critical")
                    }
                }
            } else {
                WalletSectionTitle("home.critical")
                WalletCard {
                    servicesList(isActive: isActive)
                }
            }
        }
    }

    @ViewBuilder
    private func servicesList(isActive: Bool) -> some View {
        ForEach(Array(CriticalFlow.allCases.enumerated()), id: \.offset) { index, flow in
            if index > 0 { Divider() }
            let entry = destination(flow)
            let locked = entry.requiresActivation && !isActive
            WalletRow(
                key: entry.key,
                icon: entry.icon,
                badgeKey: locked ? "home.afterActivation" : nil,
                disabled: locked
            ) {
                model.open(entry.route)
            }
        }
    }

    private var setup: some View {
        VStack(alignment: .leading, spacing: 16) {
            Image(systemName: "person.crop.rectangle.stack.fill")
                .font(.system(size: type.isAccessibilitySize ? 36 : 54, weight: .light))
                .foregroundStyle(WalletTheme.mint)
                .accessibilityHidden(true)
            WalletLabel("home.setup").font(.largeTitle.bold()).accessibilityAddTraits(.isHeader)
            WalletLabel("home.setup.detail").font(.body)
            WalletAction(key: "activation.start", icon: "lock.shield", foreground: WalletTheme.navy) {
                model.open(.activation)
            }
            .tint(WalletTheme.mint)
        }
        .padding(22)
        .frame(maxWidth: .infinity, alignment: .leading)
        .foregroundStyle(.white)
        .background(WalletTheme.navy.gradient, in: RoundedRectangle(cornerRadius: 24))
    }

    @ViewBuilder private var active: some View {
        WalletStatus(key: "activation.active", icon: "checkmark.shield.fill", tint: .green)
        WalletSectionTitle("home.documents")
        let visibleDocuments = model.state.snapshot.documents.filter { $0.kind != .age }
        if visibleDocuments.isEmpty {
            WalletCard {
                WalletLabel("documents.empty")
                WalletAction(key: "quick.issue", icon: "plus") { model.open(.issuance) }
            }
        } else {
            ForEach(visibleDocuments) { item in
                DocumentCard(item: item, claims: model.state.snapshot.documentClaims[item.id]) {
                    model.open(.document(item.id))
                }
            }
        }
        AgePrivacyRow(model: model, compact: true)
        let layout = type.isAccessibilitySize ? AnyLayout(VStackLayout(spacing: 10)) : AnyLayout(HStackLayout(spacing: 8))
        layout {
            if !visibleDocuments.isEmpty {
                quickAction(key: "quick.issue", icon: "plus") { model.open(.issuance) }
            }
            quickAction(key: "quick.share", icon: "person.badge.key") { model.open(.disclosure) }
            quickAction(key: "quick.sign", icon: "signature") { model.open(.signing) }
        }
        WalletCard {
            WalletRow(key: "full.title", icon: "square.grid.2x2") { model.open(.fullHub) }
            WalletLabel("full.detail").font(.subheadline).foregroundStyle(.secondary)
        }
        if !model.state.snapshot.history.isEmpty {
            HStack {
                WalletSectionTitle("home.recentActivity")
                Spacer()
                Button { model.selectTab(.history) } label: {
                    WalletLabel("home.viewAll").font(.subheadline.weight(.semibold))
                }
            }
            WalletCard {
                let recent = Array(model.state.snapshot.history.prefix(2))
                ForEach(Array(recent.enumerated()), id: \.element.id) { index, entry in
                    if index > 0 { Divider() }
                    Button { model.open(.activity(entry.id)) } label: {
                        ActivitySummary(entry: entry, showChevron: true)
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    @ViewBuilder
    private func quickAction(key: String, icon: String, action: @escaping () -> Void) -> some View {
        if type.isAccessibilitySize {
            WalletAction(key: key, icon: icon, prominent: false, action: action)
        } else {
            Button(action: action) {
                VStack(spacing: 6) {
                    Image(systemName: icon)
                        .font(.body.weight(.semibold))
                        .accessibilityHidden(true)
                    WalletLabel(key)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                }
                .frame(maxWidth: .infinity, minHeight: 54)
            }
            .buttonStyle(.bordered)
            .buttonBorderShape(.roundedRectangle(radius: 12))
            .accessibilityIdentifier(key)
        }
    }

    private func destination(_ flow: CriticalFlow) -> (key: String, icon: String, route: WalletRoute, requiresActivation: Bool) {
        switch flow {
        case .unitActivation: ("flow.activation", "lock.shield", .activation, false)
        case .pidIssuanceActivation: ("flow.issuance", "person.text.rectangle", .issuance, true)
        case .onlineAuthorization: ("flow.online", "checkmark.bubble", .disclosure, true)
        case .proximityAuthorization: ("flow.proximity", "qrcode", .feature(.peer), true)
        case .lostUnitReplacement: ("flow.replacement", "iphone.gen3", .rights(.replacement), false)
        case .selfCareRecovery: ("flow.recovery", "key.horizontal", .rights(.recovery), false)
        case .syntheticSigningValidation: ("flow.signing", "signature", .signing, true)
        case .rightsSupportHandoff: ("flow.rights", "hand.raised", .rights(.rightsAndSupport), false)
        }
    }
}
