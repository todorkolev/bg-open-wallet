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
    @State private var pin = ""
    @State private var confirmedUnsigned = false

    var body: some View {
        WalletCard {
            Picker(walletText("payment.type", language), selection: $type) {
                ForEach(PaymentType.allCases, id: \.self) { type in WalletLabel("payment.type." + type.rawValue).tag(type) }
            }
            Picker(walletText("payment.scenario", language), selection: $scenario) {
                ForEach(PaymentScenario.allCases, id: \.self) { scenario in WalletLabel("payment.scenario." + scenario.rawValue).tag(scenario) }
            }
            WalletAction(key: "payment.review", disabled: model.state.isRunning()) { prepare() }
            if let review, authorization == nil {
                WalletField(key: "field.reference", value: review.id)
                ForEach(review.fields.keys.sorted(), id: \.self) { name in
                    let value = review.localizationKey(forField: name).map { walletText($0, language) }
                    WalletField(key: "payment.field." + name, value: value ?? review.fields[name] ?? "")
                }
                if review.unsigned {
                    Toggle(isOn: $confirmedUnsigned) { WalletLabel("payment.unsignedConfirm") }
                }
                SecureField(walletText("payment.pin", language), text: Binding(
                    get: { pin },
                    set: { pin = String($0.filter { $0.isASCII && $0.isNumber }.prefix(6)) }
                ))
                    .keyboardType(.numberPad).textContentType(nil).autocorrectionDisabled()
                    .accessibilityIdentifier("payment-pin")
                if model.state.mode == .demo {
                    WalletLabel("payment.demoPIN").font(.caption).foregroundStyle(.secondary)
                }
                WalletAction(key: "payment.authenticate", icon: "lock.shield",
                             disabled: model.state.isRunning() || pin.count != 6 || (review.unsigned && !confirmedUnsigned)) {
                    authenticate(review)
                }
                WalletAction(key: "action.cancel", prominent: false, disabled: model.state.isRunning()) {
                    Task {
                        if await model.perform({ try await $0.cancelPayment(reviewID: review.id) }) != nil {
                            self.review = nil
                            pin = ""
                            confirmedUnsigned = false
                        }
                    }
                }
            }
            if let authorization, outcome == .walletAuthenticated {
                WalletStatus(key: "payment.authenticated", icon: "checkmark.shield")
                Picker(walletText("payment.status", language), selection: $status) {
                    ForEach(PaymentStatus.allCases, id: \.self) { state in WalletLabel("payment.status." + state.rawValue).tag(state) }
                }
                WalletAction(key: "payment.verify", disabled: model.state.isRunning()) {
                    Task { if let result = await model.perform({ try await $0.acceptPayment(authorization, status: status) }) { outcome = result } }
                }
            } else if let outcome {
                switch outcome {
                case .verifierAccepted: WalletStatus(key: "payment.accepted", icon: "checkmark.circle")
                case let .verifierRefused(status):
                    WalletStatus(key: "payment.refused", icon: "exclamationmark.circle")
                    WalletLabel("payment.status." + status.rawValue)
                case .walletAuthenticated: EmptyView()
                }
            }
        }
        .onDisappear { pin = "" }
    }

    private func prepare() {
        confirmedUnsigned = false
        pin = ""
        authorization = nil
        outcome = nil
        Task { review = await model.perform { try await $0.beginPayment(type: type, scenario: scenario) } }
    }

    private func authenticate(_ review: PaymentReview) {
        let initialPIN = Data(pin.utf8)
        pin = ""
        Task {
            var suppliedPIN = initialPIN
            defer { suppliedPIN.resetBytes(in: 0..<suppliedPIN.count) }
            authorization = await model.perform { gateway in
                let challenge = try await gateway.authorizationChallenge(for: .payment(review.id))
                let proof = try await SecureEnclaveOperationFacade.authorize(
                    challenge: challenge, reason: walletText("payment.authenticate", language),
                    unit: model.state.snapshot.units.first
                )
                return try await gateway.authorizePayment(review: review, possession: proof, pin: suppliedPIN,
                                                          unsignedConfirmed: confirmedUnsigned)
            }
            outcome = authorization?.outcome
        }
    }
}
