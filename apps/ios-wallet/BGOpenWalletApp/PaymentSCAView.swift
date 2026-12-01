import IOSWalletCore
import SwiftUI

struct PaymentSCAView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var type = PaymentType.payment
    @State private var scenario = PaymentScenario.signed
    @State private var status = PaymentStatus.current
    @State private var review: PaymentReview?
    @State private var authorization: PaymentAuthorization?
    @State private var outcome: PaymentOutcome?
    @State private var confirmedUnsigned = false

    private var inProgressFlow: Bool {
        review != nil || (authorization != nil && outcome == .walletAuthenticated) || outcome != nil
    }

    var body: some View {
        WalletCard {
            if !inProgressFlow {
                LabeledContent(walletText("payment.type", language)) {
                    Picker(walletText("payment.type", language), selection: $type) {
                        ForEach(PaymentType.allCases, id: \.self) { type in WalletLabel("payment.type." + type.rawValue).tag(type) }
                    }
                    .labelsHidden()
                }
                if model.state.mode == .demo {
                    LabeledContent(walletText("payment.scenario", language)) {
                        Picker(walletText("payment.scenario", language), selection: $scenario) {
                            ForEach(PaymentScenario.allCases, id: \.self) { scenario in WalletLabel("payment.scenario." + scenario.rawValue).tag(scenario) }
                        }
                        .labelsHidden()
                    }
                }
                WalletAction(key: "payment.review", disabled: model.state.isRunning()) { prepare() }
            }
            if let review, authorization == nil {
                if let amount = review.fields["amount"], let currency = review.fields["currency"] {
                    VStack(alignment: .leading, spacing: 2) {
                        WalletLabel("payment.field.amount")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Text("\(amount) \(currency)")
                            .font(.title2.bold())
                    }
                    Divider()
                }
                let hasCombinedAmount = review.fields["amount"] != nil && review.fields["currency"] != nil
                let detailKeys = review.fields.keys.sorted().filter {
                    !hasCombinedAmount || ($0 != "amount" && $0 != "currency")
                }
                ForEach(detailKeys, id: \.self) { name in
                    let value = review.localizationKey(forField: name).map { walletText($0, language) }
                    WalletField(key: "payment.field." + name, value: value ?? review.fields[name] ?? "")
                }
                DisclosureGroup(walletText("details.technical", language)) {
                    WalletField(key: "field.reference", value: review.id)
                        .padding(.top, 8)
                }
                if review.unsigned {
                    Toggle(isOn: $confirmedUnsigned) { WalletLabel("payment.unsignedConfirm") }
                }
                WalletAction(key: "payment.authenticate", icon: "lock.shield",
                             disabled: model.state.isRunning() || (review.unsigned && !confirmedUnsigned)) {
                    authenticate(review)
                }
                WalletAction(key: "action.cancel", prominent: false, disabled: model.state.isRunning()) {
                    Task {
                        if await model.perform({ try await $0.cancelPayment(reviewID: review.id) }) != nil {
                            self.review = nil
                            confirmedUnsigned = false
                        }
                    }
                }
            }
            if let authorization, outcome == .walletAuthenticated {
                WalletStatus(key: "payment.authenticated", icon: "checkmark.shield", tint: .green)
                if model.state.mode == .demo {
                    LabeledContent(walletText("payment.status", language)) {
                        Picker(walletText("payment.status", language), selection: $status) {
                            ForEach(PaymentStatus.allCases, id: \.self) { state in WalletLabel("payment.status." + state.rawValue).tag(state) }
                        }
                        .labelsHidden()
                    }
                    WalletAction(key: "payment.verify", disabled: model.state.isRunning()) {
                        Task { if let result = await model.perform({ try await $0.acceptPayment(authorization, status: status) }) { outcome = result } }
                    }
                } else {
                    WalletAction(key: "payment.another", prominent: false) { resetFlow() }
                }
            } else if let outcome {
                switch outcome {
                case .verifierAccepted:
                    WalletStatus(key: "payment.accepted", icon: "checkmark.circle", tint: .green)
                case let .verifierRefused(status):
                    WalletStatus(key: "payment.refused", icon: "exclamationmark.circle", tint: .red)
                    WalletLabel("payment.status." + status.rawValue)
                case .walletAuthenticated: EmptyView()
                }
                WalletAction(key: "payment.another", prominent: false) { resetFlow() }
            }
        }
    }

    private func resetFlow() {
        review = nil
        authorization = nil
        outcome = nil
        confirmedUnsigned = false
        model.clearIssue()
    }

    private func prepare() {
        confirmedUnsigned = false
        authorization = nil
        outcome = nil
        let activeScenario = model.state.mode == .demo ? scenario : .signed
        Task { review = await model.perform { try await $0.beginPayment(type: type, scenario: activeScenario) } }
    }

    private func authenticate(_ review: PaymentReview) {
        Task {
            authorization = await model.perform { gateway in
                let challenge = try await gateway.authorizationChallenge(for: .payment(review.id))
                let (authKind, proof) = try await SecureEnclaveOperationFacade.authorizeDevicePayment(
                    challenge: challenge,
                    reason: walletText("payment.authenticate", language),
                    unit: model.state.snapshot.units.first
                )
                return try await gateway.confirmPaymentWithDevice(
                    review: review,
                    authKind: authKind,
                    authorization: proof,
                    unsignedConfirmed: confirmedUnsigned
                )
            }
            outcome = authorization?.outcome
            if authorization == nil,
               model.state.issueCode == WalletIssue.requestExpired.rawValue {
                self.review = nil
                self.confirmedUnsigned = false
            }
        }
    }
}
