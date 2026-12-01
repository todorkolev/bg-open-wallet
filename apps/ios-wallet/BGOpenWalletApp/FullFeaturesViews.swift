import IOSWalletCore
import SwiftUI

struct FullFeaturesView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language

    var body: some View {
        WalletPage {
            if !model.state.snapshot.isActive {
                WalletCard {
                    WalletStatus(key: "error.ACTIVATION_PENDING", icon: "lock", tint: .orange)
                    WalletAction(key: "activation.start") { model.open(.activation) }
                }
            }
            ForEach(FullFeature.allCases, id: \.self) { feature in
                let demoOnly = model.state.mode == .live && isDemoOnly(feature)
                WalletCard {
                    WalletRow(
                        key: "full." + feature.rawValue,
                        icon: icon(feature),
                        badgeKey: demoOnly ? "full.demoOnly" : nil,
                        disabled: !model.state.snapshot.isActive || demoOnly
                    ) {
                        model.open(.feature(feature))
                    }
                    WalletLabel("full." + feature.rawValue + ".detail").font(.subheadline).foregroundStyle(.secondary)
                }
            }
        }
        .navigationTitle(walletText("full.title", language))
        .navigationBarTitleDisplayMode(.inline)
    }

    private func isDemoOnly(_ feature: FullFeature) -> Bool {
        feature != .issuers
    }

    private func icon(_ feature: FullFeature) -> String {
        switch feature {
        case .issuers: "building.columns"
        case .peer: "qrcode.viewfinder"
        case .agePredicate: "checkmark.seal"
        case .payment: "creditcard"
        case .browser: "safari"
        case .secondDevice: "iphone.gen3"
        case .migration: "arrow.left.arrow.right.square"
        }
    }
}

struct FullFeatureView: View {
    let model: WalletViewModel
    let feature: FullFeature
    @Environment(\.walletLanguage) private var language

    var body: some View {
        if feature == .browser {
            DisclosureConsentView(model: model, browserOnly: true)
        } else {
            WalletPage {
                WalletLabel("full." + feature.rawValue + ".detail").foregroundStyle(.secondary)
                WalletProblem(model: model)
                switch feature {
                case .issuers: IssuerPickerView(model: model)
                case .peer: PeerExchangeView(model: model)
                case .agePredicate: AgePredicateView(model: model)
                case .payment: PaymentSCAView(model: model)
                case .secondDevice: SecondDeviceView(model: model)
                case .migration: MigrationView(model: model)
                case .browser: EmptyView()
                }
            }
            .navigationTitle(walletText("full." + feature.rawValue, language))
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}
