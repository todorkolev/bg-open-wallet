import IOSWalletCore
import SwiftUI

struct AgePredicateView: View {
    let model: WalletViewModel
    @State private var request: AgePredicateRequest?
    @State private var approved = false
    @State private var result: AgePredicateProof?

    var body: some View {
        WalletCard {
            WalletAction(key: "age.begin", disabled: model.state.isRunning()) {
                approved = false
                result = nil
                Task { request = await model.perform { try await $0.beginAgePredicate() } }
            }
            if let request {
                Toggle(isOn: $approved) { WalletLabel("claim.age_at_least_18_v1") }
                WalletDecision(allow: approved && !model.state.isRunning(), didDeny: { finish(request, consent: false) },
                               didAllow: { finish(request, consent: true) })
                    .disabled(model.state.isRunning())
            }
            if result?.satisfied == true {
                WalletStatus(key: "age.satisfied", icon: "checkmark.shield")
            }
        }
    }

    private func finish(_ request: AgePredicateRequest, consent: Bool) {
        Task {
            let outcome = await model.perform { try await $0.finishAgePredicate(id: request.id, consent: consent) }
            result = outcome ?? nil
            self.request = nil
        }
    }
}
