import IOSWalletCore
import SwiftUI

struct HomeView: View {
    let model: WalletViewModel
    var openRights: ((RightsFocus) -> Void)? = nil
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
                open(entry.target)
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
            WalletAction(key: "activation.start", icon: "lock.shield") { model.open(.activation) }
                .tint(WalletTheme.mint)
                .foregroundStyle(WalletTheme.navy)
        }
        .padding(22)
        .frame(maxWidth: .infinity, alignment: .leading)
        .foregroundStyle(.white)
        .background(WalletTheme.navy.gradient, in: RoundedRectangle(cornerRadius: 24))
    }

    @ViewBuilder private var active: some View {
        WalletStatus(key: "activation.active", icon: "checkmark.shield.fill")
        WalletSectionTitle("home.documents")
        let visibleDocuments = model.state.snapshot.documents.filter { $0.kind != .membership }
        if visibleDocuments.isEmpty {
            WalletCard {
                WalletLabel("documents.empty")
                WalletAction(key: "quick.issue", icon: "plus") { model.open(.issuance) }
            }
        } else {
            ForEach(visibleDocuments) { item in
                DocumentCard(item: item) { model.open(.document(item.id)) }
            }
        }
        let layout = type.isAccessibilitySize ? AnyLayout(VStackLayout(spacing: 10)) : AnyLayout(HStackLayout(spacing: 8))
        layout {
            WalletAction(key: "quick.issue", icon: "plus", prominent: false) { model.open(.issuance) }
            WalletAction(key: "quick.share", icon: "person.badge.key", prominent: false) { model.open(.disclosure) }
            WalletAction(key: "quick.sign", icon: "signature", prominent: false) { model.open(.signing) }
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
                        ActivitySummary(entry: entry)
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private enum FlowTarget {
        case route(WalletRoute)
        case rights(RightsFocus)
    }

    private func open(_ target: FlowTarget) {
        switch target {
        case let .route(route): model.open(route)
        case let .rights(focus):
            if let openRights { openRights(focus) } else { model.open(.rights) }
        }
    }

    private func destination(_ flow: CriticalFlow) -> (key: String, icon: String, target: FlowTarget, requiresActivation: Bool) {
        switch flow {
        case .unitActivation: ("flow.activation", "lock.shield", .route(.activation), false)
        case .pidIssuanceActivation: ("flow.issuance", "person.text.rectangle", .route(.issuance), true)
        case .onlineAuthorization: ("flow.online", "checkmark.bubble", .route(.disclosure), true)
        case .proximityAuthorization: ("flow.proximity", "qrcode", .route(.feature(.peer)), true)
        case .lostUnitReplacement: ("flow.replacement", "iphone.gen3", .rights(.replacement), false)
        case .selfCareRecovery: ("flow.recovery", "key.horizontal", .rights(.recovery), false)
        case .syntheticSigningValidation: ("flow.signing", "signature", .route(.signing), true)
        case .rightsSupportHandoff: ("flow.rights", "hand.raised", .rights(.rightsAndSupport), false)
        }
    }
}
