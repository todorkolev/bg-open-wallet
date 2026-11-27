import IOSWalletCore
import SwiftUI

struct ActivationView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language

    var body: some View {
        WalletPage {
            WalletCard {
                WalletSectionTitle("activation.title")
                WalletStatus(key: "activation." + model.state.snapshot.activation.rawValue, icon: "lock.shield")
                switch model.state.snapshot.activation {
                case .device, .failed, .cancelled:
                    WalletLabel("activation.device.detail")
                    WalletAction(key: "activation.device.action", icon: "key", disabled: model.state.isRunning()) {
                        Task {
                            await model.perform { gateway in
                                let challenge = try await gateway.beginActivation()
                                let evidence = try await SecureEnclaveOperationFacade.enroll(
                                    challenge: challenge, reason: walletText("activation.device.action", language)
                                )
                                try await gateway.submitDeviceEvidence(evidence)
                            }
                        }
                    }
                case .recovery:
                    WalletLabel("activation.recovery.detail")
                    WalletAction(key: "activation.recovery.action", icon: "person.badge.key", disabled: model.state.isRunning()) {
                        Task { await model.perform { try await $0.confirmRecovery() } }
                    }
                case .ready:
                    WalletAction(key: "activation.finish", icon: "checkmark.shield", disabled: model.state.isRunning()) {
                        Task { await model.perform { try await $0.finishActivation(failBootstrap: false) } }
                    }
                    if model.state.mode == .demo {
                        WalletAction(key: "activation.testFailure", prominent: false, disabled: model.state.isRunning()) {
                            Task { await model.perform { try await $0.finishActivation(failBootstrap: true) } }
                        }
                    }
                case .active:
                    WalletAction(key: "activation.documents", icon: "wallet.bifold") { model.selectTab(.documents) }
                }
                if !model.state.snapshot.isActive {
                    WalletAction(key: "action.cancel", prominent: false, disabled: model.state.isRunning()) {
                        Task { await model.perform { try await $0.cancelActivation() } }
                    }
                }
            }
            WalletProblem(model: model)
        }
        .navigationTitle(walletText("activation.title", language))
        .navigationBarTitleDisplayMode(.inline)
    }
}
