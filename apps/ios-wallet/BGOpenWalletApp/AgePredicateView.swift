import IOSWalletCore
import SwiftUI

struct AgePredicateView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var request: AgePredicateRequest?
    @State private var approved = false
    @State private var result: AgePredicateProof?
    @State private var denied = false

    var body: some View {
        WalletCard {
            WalletLabel("age.privacy.description")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            if let ageDoc = model.state.snapshot.documents.first(where: { $0.kind == .age }) {
                let remaining = ageDoc.remainingCount ?? ageDoc.count
                WalletField(key: "field.pool", value: "\(remaining.formatted()) / \(ageDoc.count.formatted())")
            }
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
        WalletCard {
            DisclosureGroup(walletText("details.technical", language)) {
                VStack(alignment: .leading, spacing: 10) {
                    WalletField(key: "field.proofMethod", value: walletText("details.age.method", language))
                }
                .padding(.top, 8)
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
