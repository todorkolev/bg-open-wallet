import IOSWalletCore
import SwiftUI

struct WalletPINField: View {
    let labelKey: String
    @Binding var pin: String
    let identifier: String
    var isError = false
    @Environment(\.walletLanguage) private var language
    @Environment(\.colorScheme) private var scheme
    @FocusState private var focused: Bool

    var body: some View {
        let accent = WalletTheme.accent(scheme)
        VStack(alignment: .leading, spacing: 8) {
            WalletLabel(labelKey)
                .font(.subheadline.weight(.semibold))
            ZStack {
                HStack(spacing: 8) {
                    ForEach(0..<6, id: \.self) { index in
                        let filled = index < pin.count
                        let active = focused && (index == pin.count || (pin.count == 6 && index == 5))
                        RoundedRectangle(cornerRadius: 12)
                            .fill(isError
                                  ? Color.red.opacity(0.08)
                                  : (active ? accent.opacity(0.14) : Color(.secondarySystemGroupedBackground)))
                            .overlay(
                                RoundedRectangle(cornerRadius: 12)
                                    .strokeBorder(isError
                                                  ? Color.red
                                                  : (active ? accent : (filled ? accent.opacity(0.6) : Color.secondary.opacity(0.35))),
                                                  lineWidth: active || isError ? 2 : 1)
                            )
                            .overlay {
                                if filled {
                                    Circle()
                                        .fill(Color.primary)
                                        .frame(width: 11, height: 11)
                                }
                            }
                            .frame(maxWidth: .infinity)
                            .frame(height: 52)
                    }
                }
                .accessibilityHidden(true)
                SecureField(walletText(labelKey, language), text: Binding(
                    get: { pin },
                    set: { pin = String($0.filter { $0.isASCII && $0.isNumber }.prefix(6)) }
                ))
                .keyboardType(.numberPad)
                .textContentType(nil)
                .autocorrectionDisabled()
                .focused($focused)
                .opacity(0.015)
                .frame(maxWidth: .infinity, minHeight: 52)
                .accessibilityLabel(walletText(labelKey, language))
                .accessibilityValue("\(pin.count) / 6")
                .accessibilityIdentifier(identifier)
            }
            .contentShape(Rectangle())
            .onTapGesture { focused = true }
            .toolbar {
                ToolbarItemGroup(placement: .keyboard) {
                    if focused {
                        Spacer()
                        Button(walletText("action.done", language)) { focused = false }
                    }
                }
            }
        }
    }
}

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
    @State private var newPIN = ""
    @State private var confirmPIN = ""
    @State private var pinMismatch = false
    @State private var pinJustSaved = false
    @State private var confirmedUnsigned = false

    private var needsPINSetup: Bool {
        model.state.mode == .demo && model.state.snapshot.isActive && !model.state.snapshot.hasPaymentPIN
    }

    private var inProgressFlow: Bool {
        review != nil || (authorization != nil && outcome == .walletAuthenticated) || outcome != nil
    }

    var body: some View {
        WalletCard {
            if needsPINSetup {
                WalletSectionTitle("pin.setup.title")
                WalletLabel("pin.setup.detail").font(.subheadline).foregroundStyle(.secondary)
                WalletPINField(labelKey: "pin.new", pin: $newPIN, identifier: "payment-pin-new", isError: pinMismatch)
                WalletPINField(labelKey: "pin.confirm", pin: $confirmPIN, identifier: "payment-pin-confirm", isError: pinMismatch)
                if pinMismatch {
                    WalletLabel("pin.mismatch").font(.caption).foregroundStyle(.red)
                }
                WalletAction(key: "pin.save", icon: "lock.shield",
                             disabled: model.state.isRunning() || newPIN.count != 6 || confirmPIN.count != 6) {
                    saveInitialPIN()
                }
            } else {
                if pinJustSaved && !inProgressFlow {
                    WalletStatus(key: "pin.saved", icon: "checkmark.circle", tint: .green)
                }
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
                    WalletPINField(labelKey: "payment.pin", pin: $pin, identifier: "payment-pin",
                                   isError: model.state.issueCode == WalletIssue.missingFactor.rawValue)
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
        .onChange(of: newPIN) { _, _ in pinMismatch = false }
        .onChange(of: confirmPIN) { _, _ in pinMismatch = false }
        .onDisappear {
            pin = ""
            newPIN = ""
            confirmPIN = ""
        }
    }

    private func resetFlow() {
        review = nil
        authorization = nil
        outcome = nil
        pin = ""
        confirmedUnsigned = false
        model.clearIssue()
    }

    private func saveInitialPIN() {
        guard newPIN == confirmPIN else {
            pinMismatch = true
            confirmPIN = ""
            return
        }
        pinMismatch = false
        let initial = Data(newPIN.utf8)
        newPIN = ""
        confirmPIN = ""
        Task {
            var supplied = initial
            defer { supplied.resetBytes(in: 0..<supplied.count) }
            if await model.perform({ try await $0.configurePaymentPIN(currentPIN: nil, newPIN: supplied) }) != nil {
                pinJustSaved = true
            }
        }
    }

    private func prepare() {
        pinJustSaved = false
        confirmedUnsigned = false
        pin = ""
        authorization = nil
        outcome = nil
        let activeScenario = model.state.mode == .demo ? scenario : .signed
        Task { review = await model.perform { try await $0.beginPayment(type: type, scenario: activeScenario) } }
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
            if authorization == nil,
               model.state.issueCode == WalletIssue.pinLocked.rawValue ||
               model.state.issueCode == WalletIssue.requestExpired.rawValue {
                self.review = nil
                self.confirmedUnsigned = false
            }
        }
    }
}
