import IOSWalletCore
import SwiftUI

struct SecondDeviceView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @Environment(\.walletEnrollmentKeys) private var enrollmentKeys
    @State private var challenge: SecondDeviceEnrollment?
    @State private var recovery = false
    @State private var enrolled = false

    var body: some View {
        WalletCard {
            WalletField(key: "field.units", value: model.state.snapshot.units.count.formatted() + " / 2")
            if !model.state.snapshot.units.isEmpty {
                DisclosureGroup(walletText("details.technical", language)) {
                    VStack(alignment: .leading, spacing: 10) {
                        ForEach(Array(model.state.snapshot.units.enumerated()), id: \.element.id) { index, unit in
                            if index > 0 { Divider() }
                            WalletField(key: "field.unitKey", value: "#\(index + 1) · " + unit.keyDigest)
                                .textSelection(.enabled)
                        }
                    }
                    .padding(.top, 8)
                }
            }
            if enrolled {
                WalletStatus(key: "device.enrolled", icon: "checkmark.shield.fill", tint: .green)
            }
            if model.state.snapshot.units.count >= 2 {
                WalletStatus(key: "device.maxUnits", icon: "checkmark.circle", tint: .green)
            } else if challenge == nil {
                WalletAction(key: "device.begin", icon: "iphone.gen3",
                             disabled: model.state.isRunning() || model.state.snapshot.units.count != 1) {
                    recovery = false
                    enrolled = false
                    Task { challenge = await model.perform { try await $0.beginSecondDevice() } }
                }
            }
            if let challenge {
                Toggle(isOn: $recovery) { WalletLabel("device.recovery") }
                WalletAction(key: "device.enroll", disabled: !recovery || model.state.isRunning()) {
                    Task {
                        let succeeded = await model.perform { gateway in
                            do {
                                let evidence = try await SecureEnclaveOperationFacade.enroll(
                                    challenge: challenge.challenge, reason: walletText("device.enroll", language),
                                    staging: enrollmentKeys
                                )
                                try Task.checkCancellation()
                                try await gateway.enrollSecondDevice(challenge: challenge.challenge, evidence: evidence, confirmedRecovery: recovery)
                                return true
                            } catch {
                                await gateway.cancelSecondDevice(challenge: challenge.challenge)
                                throw error
                            }
                        }
                        if succeeded == true { enrolled = true }
                        if self.challenge == challenge { self.challenge = nil }
                    }
                }
                WalletAction(key: "action.cancel", prominent: false, disabled: model.state.isRunning()) {
                    let pending = challenge
                    self.challenge = nil
                    recovery = false
                    Task { await model.cancelSecondDevice(challenge: pending.challenge) }
                }
            }
            Divider()
            WalletRow(key: "full.migration", icon: "arrow.left.arrow.right.square") { model.open(.feature(.migration)) }
        }
        .onDisappear {
            if let challenge {
                self.challenge = nil
                Task { await model.cancelSecondDevice(challenge: challenge.challenge) }
            }
        }
    }
}
