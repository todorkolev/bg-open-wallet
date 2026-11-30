import IOSWalletCore
import SwiftUI

struct SettingsView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @AppStorage("wallet.appearance") private var appearance = WalletAppearance.system.rawValue
    @State private var editingPIN = false
    @State private var currentPIN = ""
    @State private var newPIN = ""
    @State private var confirmPIN = ""
    @State private var pinMismatch = false
    @State private var pinSaved = false

    var body: some View {
        WalletPage {
            if !editingPIN {
                WalletProblem(model: model)
            }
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
            if model.state.mode == .demo && model.state.snapshot.isActive {
                WalletCard {
                    let hasPIN = model.state.snapshot.hasPaymentPIN
                    WalletSectionTitle("payment.pin")
                    WalletLabel(hasPIN ? "pin.status.configured" : "pin.status.unset")
                        .font(.subheadline).foregroundStyle(.secondary)
                    if pinSaved {
                        WalletStatus(key: "pin.saved", icon: "checkmark.circle", tint: .green)
                    }
                    if !editingPIN {
                        WalletAction(key: hasPIN ? "pin.change" : "pin.setup.action", icon: "lock.shield",
                                     prominent: false, disabled: model.state.isRunning()) {
                            pinSaved = false
                            pinMismatch = false
                            model.clearIssue()
                            editingPIN = true
                        }
                    } else {
                        WalletProblem(model: model)
                        if hasPIN {
                            WalletPINField(labelKey: "pin.current", pin: $currentPIN, identifier: "settings-pin-current",
                                           isError: model.state.issueCode == WalletIssue.missingFactor.rawValue)
                        }
                        WalletPINField(labelKey: "pin.new", pin: $newPIN, identifier: "settings-pin-new", isError: pinMismatch)
                        WalletPINField(labelKey: "pin.confirm", pin: $confirmPIN, identifier: "settings-pin-confirm", isError: pinMismatch)
                        if pinMismatch {
                            WalletLabel("pin.mismatch").font(.caption).foregroundStyle(.red)
                        }
                        let ready = !model.state.isRunning() && (!hasPIN || currentPIN.count == 6) &&
                            newPIN.count == 6 && confirmPIN.count == 6
                        WalletAction(key: "pin.save", icon: "lock.shield", disabled: !ready) {
                            savePIN(hasPIN: hasPIN)
                        }
                        WalletAction(key: "action.cancel", prominent: false, disabled: model.state.isRunning()) {
                            currentPIN = ""
                            newPIN = ""
                            confirmPIN = ""
                            pinMismatch = false
                            editingPIN = false
                            model.clearIssue()
                        }
                    }
                }
            }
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
            WalletCard {
                WalletRow(key: "rights.title", icon: "hand.raised") {
                    model.open(.rights(.overview))
                }
            }
        }
        .onChange(of: newPIN) { _, _ in pinMismatch = false }
        .onChange(of: confirmPIN) { _, _ in pinMismatch = false }
        .onDisappear {
            currentPIN = ""
            newPIN = ""
            confirmPIN = ""
        }
    }

    private func savePIN(hasPIN: Bool) {
        guard newPIN == confirmPIN else {
            pinMismatch = true
            confirmPIN = ""
            return
        }
        pinMismatch = false
        let existing = hasPIN ? Data(currentPIN.utf8) : nil
        let updated = Data(newPIN.utf8)
        currentPIN = ""
        newPIN = ""
        confirmPIN = ""
        Task {
            var currentBytes = existing
            var nextBytes = updated
            defer {
                currentBytes?.resetBytes(in: 0..<(currentBytes?.count ?? 0))
                nextBytes.resetBytes(in: 0..<nextBytes.count)
            }
            if await model.perform({ try await $0.configurePaymentPIN(currentPIN: currentBytes, newPIN: nextBytes) }) != nil {
                editingPIN = false
                pinSaved = true
            }
        }
    }
}
