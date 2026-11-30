import IOSWalletCore
import SwiftUI

struct AgePredicateView: View {
    let model: WalletViewModel
    @State private var request: AgePredicateRequest?
    @State private var approved = false
    @State private var result: AgePredicateProof?
    @State private var denied = false

    var body: some View {
        WalletCard {
            if request == nil {
                WalletAction(key: "age.begin", disabled: model.state.isRunning()) {
                    approved = false
                    result = nil
                    denied = false
                    Task { request = await model.perform { try await $0.beginAgePredicate() } }
                }
            }
            if let request {
                WalletLabel("age.consent.detail")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Toggle(isOn: $approved) { WalletLabel("claim.age_at_least_18_v1") }
                WalletDecision(allow: approved,
                               busy: model.state.isRunning(),
                               didDeny: { finish(request, consent: false) },
                               didAllow: { finish(request, consent: true) })
            }
            if result?.satisfied == true {
                WalletStatus(key: "age.satisfied", icon: "checkmark.shield", tint: .green)
            } else if denied {
                WalletStatus(key: "disclosure.denied", icon: "hand.raised", tint: .orange)
            }
        }
    }

    private func finish(_ request: AgePredicateRequest, consent: Bool) {
        Task {
            let outcome = await model.perform { try await $0.finishAgePredicate(id: request.id, consent: consent) }
            result = outcome ?? nil
            denied = !consent && model.state.issueCode == nil
            self.request = nil
        }
    }
}
