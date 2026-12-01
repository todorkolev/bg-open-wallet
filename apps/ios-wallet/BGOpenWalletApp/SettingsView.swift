import IOSWalletCore
import SwiftUI

struct SettingsView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @AppStorage("wallet.appearance") private var appearance = WalletAppearance.system.rawValue

    var body: some View {
        WalletPage {
            WalletProblem(model: model)
            WalletCard {
                WalletSectionTitle("settings.language")
                Picker(walletText("settings.language", language), selection: Binding(
                    get: { model.state.locale }, set: { model.state.locale = $0 }
                )) {
                    Text("Български").tag(WalletLocale.bg)
                    Text("English").tag(WalletLocale.en)
                }
                .pickerStyle(.segmented)
                .accessibilityIdentifier("language-selector")
            }
            WalletCard {
                WalletSectionTitle("settings.appearance")
                Picker(walletText("settings.appearance", language), selection: $appearance) {
                    ForEach(WalletAppearance.allCases, id: \.rawValue) { choice in
                        WalletLabel("appearance." + choice.rawValue).tag(choice.rawValue)
                    }
                }
                .pickerStyle(.segmented)
                .accessibilityIdentifier("appearance-selector")
            }
            WalletCard {
                WalletSectionTitle("settings.deviceSecurity")
                WalletStatus(key: "settings.deviceSecurity.status", icon: "lock.shield", tint: WalletTheme.teal)
                WalletLabel("settings.deviceSecurity.detail")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            WalletCard {
                WalletSectionTitle("settings.security")
                #if targetEnvironment(simulator)
                WalletStatus(key: "settings.simulator", icon: "iphone")
                #else
                WalletStatus(key: "settings.enclave", icon: "faceid")
                #endif
                WalletStatus(key: "settings.keychain", icon: "key.horizontal")
                WalletStatus(key: "settings.backup", icon: "externaldrive.badge.minus")
                WalletStatus(key: "settings.capture", icon: "rectangle.on.rectangle.slash")
                WalletLabel("settings.screenshot").font(.subheadline).foregroundStyle(.secondary)
            }
            #if !PRODUCTION_BUILD
            WalletCard {
                WalletSectionTitle("settings.connection")
                Picker(walletText("settings.connection", language), selection: Binding(
                    get: { model.state.mode }, set: { mode in Task { await model.changeMode(mode) } }
                )) {
                    ForEach(WalletMode.allCases, id: \.self) { mode in
                        WalletLabel("mode." + mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .accessibilityIdentifier("connection-mode-selector")
                WalletLabel(model.state.mode == .demo ? "settings.demo.detail" : "settings.live.detail")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
            #else
            WalletCard {
                WalletSectionTitle("settings.connection")
                WalletLabel("settings.live.detail")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
            #endif
            WalletCard {
                WalletRow(key: "rights.title", icon: "hand.raised") {
                    model.open(.rights(.overview))
                }
            }
        }
    }
}
