import IOSWalletCore
import SwiftUI

struct ActivationView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @Environment(\.walletEnrollmentKeys) private var enrollmentKeys
    @State private var enrollmentChallenge: String?
    @State private var enrollmentTask: Task<Void, Never>?

    var body: some View {
        let step = model.state.snapshot.activation
        WalletPage {
            WalletProblem(model: model)
            WalletCard {
                WalletStatus(key: "activation." + step.rawValue, icon: statusIcon(step), tint: statusTint(step))
                if model.state.isRunning() {
                    ProgressView(walletText("action.loading", language))
                }
                switch step {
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
                                    enrollmentChallenge = nil
                                } catch {
                                    enrollmentChallenge = nil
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
                    WalletLabel("activation.ready.detail")
                    WalletAction(key: "activation.finish", icon: "checkmark.shield", disabled: model.state.isRunning()) {
                        Task { await model.perform { try await $0.finishActivation(failBootstrap: false) } }
                    }
                    if model.state.mode == .demo {
                        WalletAction(key: "activation.testFailure", prominent: false, disabled: model.state.isRunning()) {
                            Task { await model.perform { try await $0.finishActivation(failBootstrap: true) } }
                        }
                    }
                case .active:
                    WalletAction(key: "activation.documents", icon: "wallet.pass") {
                        model.popToRoot()
                        model.selectTab(.documents)
                    }
                }
                if step == .recovery || step == .ready {
                    WalletAction(key: "action.cancel", prominent: false, disabled: model.state.isRunning()) {
                        Task { await model.perform { try await $0.cancelActivation() } }
                    }
                }
            }
        }
        .navigationTitle(walletText("activation.title", language))
        .navigationBarTitleDisplayMode(.inline)
        .onDisappear {
            enrollmentTask?.cancel()
            if let enrollmentChallenge {
                self.enrollmentChallenge = nil
                Task { await model.discardActivation(challenge: enrollmentChallenge) }
            }
        }
    }

    private func statusIcon(_ step: WalletActivationStep) -> String {
        switch step {
        case .device: "lock.shield"
        case .recovery: "key.horizontal"
        case .ready: "checkmark.shield"
        case .active: "checkmark.shield.fill"
        case .cancelled: "xmark.circle.fill"
        case .failed: "exclamationmark.triangle.fill"
        case .reenrollmentRequired: "exclamationmark.shield.fill"
        }
    }

    private func statusTint(_ step: WalletActivationStep) -> Color? {
        switch step {
        case .device: nil
        case .recovery, .ready, .cancelled, .reenrollmentRequired: .orange
        case .active: .green
        case .failed: .red
        }
    }
}
