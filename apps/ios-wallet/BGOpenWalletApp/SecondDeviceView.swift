import IOSWalletCore
import SwiftUI

struct SecondDeviceView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @Environment(\.walletEnrollmentKeys) private var enrollmentKeys
    @State private var challenge: SecondDeviceEnrollment?
    @State private var recovery = false

    var body: some View {
        WalletCard {
            WalletField(key: "field.units", value: model.state.snapshot.units.count.formatted() + " / 2")
            ForEach(model.state.snapshot.units) { unit in
                WalletField(key: "field.unitKey", value: unit.keyDigest)
            }
            WalletAction(key: "device.begin", icon: "iphone.gen3", disabled: model.state.isRunning() || model.state.snapshot.units.count >= 2) {
                recovery = false
                Task { challenge = await model.perform { try await $0.beginSecondDevice() } }
            }
            if let challenge {
                Toggle(isOn: $recovery) { WalletLabel("device.recovery") }
                WalletAction(key: "device.enroll", disabled: !recovery || model.state.isRunning()) {
                    Task {
                        await model.perform { gateway in
                            do {
                                let evidence = try await SecureEnclaveOperationFacade.enroll(
                                    challenge: challenge.challenge, reason: walletText("device.enroll", language),
                                    staging: enrollmentKeys
                                )
                                try Task.checkCancellation()
                                try await gateway.enrollSecondDevice(challenge: challenge.challenge, evidence: evidence, confirmedRecovery: recovery)
                            } catch {
                                await gateway.cancelSecondDevice(challenge: challenge.challenge)
                                throw error
                            }
                        }
                        if self.challenge == challenge { self.challenge = nil }
                    }
                }
            }
            WalletRow(key: "full.migration", icon: "arrow.left.arrow.right.square") { model.open(.feature(.migration)) }
        }
        .onDisappear {
            if let challenge {
                Task { await model.cancelSecondDevice(challenge: challenge.challenge) }
            }
        }
    }
}
