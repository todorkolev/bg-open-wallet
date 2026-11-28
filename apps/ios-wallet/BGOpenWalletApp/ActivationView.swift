import IOSWalletCore
import SwiftUI

struct ActivationView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @Environment(\.walletEnrollmentKeys) private var enrollmentKeys
    @State private var enrollmentChallenge: String?
    @State private var enrollmentTask: Task<Void, Never>?

    var body: some View {
        WalletPage {
            WalletCard {
                WalletSectionTitle("activation.title")
                WalletStatus(key: "activation." + model.state.snapshot.activation.rawValue, icon: "lock.shield")
                switch model.state.snapshot.activation {
                case .device, .failed, .cancelled, .reenrollmentRequired:
                    WalletLabel("activation.device.detail")
                    WalletAction(key: "activation.device.action", icon: "key", disabled: model.state.isRunning()) {
                        enrollmentTask = Task {
                            _ = await model.perform { gateway in
                                let challenge = try await gateway.beginActivation()
                                enrollmentChallenge = challenge
                                do {
                                    try Task.checkCancellation()
                                    let keyReference = try await gateway.activationKeyReference(challenge: challenge)
                                    let evidence = try await SecureEnclaveOperationFacade.enroll(
                                        challenge: challenge, keyReference: keyReference,
                                        reason: walletText("activation.device.action", language),
                                        staging: enrollmentKeys
                                    )
                                    try Task.checkCancellation()
                                    try await gateway.submitDeviceEvidence(evidence)
                                    if model.state.mode == .live { enrollmentChallenge = nil }
                                } catch {
                                    await gateway.discardActivation(challenge: challenge)
                                    throw error
                                }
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
        .onDisappear {
            enrollmentTask?.cancel()
            if let enrollmentChallenge {
                Task { await model.discardActivation(challenge: enrollmentChallenge) }
            }
        }
    }
}
