import IOSWalletCore
import SwiftUI

struct HomeView: View {
    let model: WalletViewModel
    @Environment(\.dynamicTypeSize) private var type

    var body: some View {
        WalletPage {
            if model.state.snapshot.isActive {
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
            WalletSectionTitle("home.critical")
            WalletCard {
                ForEach(Array(CriticalFlow.allCases.enumerated()), id: \.offset) { index, flow in
                    if index > 0 { Divider() }
                    let entry = destination(flow)
                    WalletRow(key: entry.key, icon: entry.icon) { model.open(entry.route) }
                }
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
        if model.state.snapshot.documents.isEmpty {
            WalletCard {
                WalletLabel("documents.empty")
                WalletAction(key: "quick.issue", icon: "plus") { model.open(.issuance) }
            }
        } else {
            ForEach(model.state.snapshot.documents.filter { $0.kind != .membership }) { item in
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
    }

    private func destination(_ flow: CriticalFlow) -> (key: String, icon: String, route: WalletRoute) {
        switch flow {
        case .unitActivation: ("flow.activation", "lock.shield", .activation)
        case .pidIssuanceActivation: ("flow.issuance", "person.text.rectangle", .issuance)
        case .onlineAuthorization: ("flow.online", "checkmark.bubble", .disclosure)
        case .proximityAuthorization: ("flow.proximity", "qrcode", .feature(.peer))
        case .lostUnitReplacement: ("flow.replacement", "iphone.gen3", .rights)
        case .selfCareRecovery: ("flow.recovery", "key.horizontal", .rights)
        case .syntheticSigningValidation: ("flow.signing", "signature", .signing)
        case .rightsSupportHandoff: ("flow.rights", "hand.raised", .rights)
        }
    }
}
