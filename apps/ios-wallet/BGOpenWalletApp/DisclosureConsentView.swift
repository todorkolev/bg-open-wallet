import IOSWalletCore
import SwiftUI

struct DisclosureConsentView: View {
    let model: WalletViewModel
    var browserOnly = false
    @Environment(\.walletLanguage) private var language
    @State private var outcome: Bool?
    @State private var report: WalletHandoffResult?

    private static let reportableCodes: Set<String> = [
        WalletIssue.outsideRegistration.rawValue,
        WalletIssue.retentionMismatch.rawValue,
        WalletIssue.downgrade.rawValue,
        WalletIssue.untrusted.rawValue,
        WalletIssue.intermediaryUnverified.rawValue,
    ]

    var body: some View {
        WalletPage {
            WalletProblem(model: model)
            if let code = model.state.issueCode, Self.reportableCodes.contains(code),
               model.state.disclosure == nil, report == nil {
                WalletAction(key: "disclosure.report", icon: "flag", prominent: false, disabled: model.state.isRunning()) {
                    Task { report = await model.perform { try await $0.handoff(.blockedRequest) } }
                }
            }
            if let report { HandoffReceiptCard(receipt: report) }
            if let request = model.state.disclosure {
                review(request)
            } else if let outcome {
                WalletCard {
                    WalletStatus(key: outcome ? "disclosure.shared" : "disclosure.denied",
                                 icon: outcome ? "checkmark.circle" : "hand.raised",
                                 tint: outcome ? .green : .orange)
                    WalletAction(key: "disclosure.another", prominent: false) {
                        self.outcome = nil
                        model.clearIssue()
                    }
                }
            } else if model.state.isRunning(.disclosure) {
                ProgressView(walletText("action.loading", language))
                WalletAction(key: "action.cancel", prominent: false) {
                    Task { await model.cancelDisclosure() }
                }
            } else {
                WalletCard {
                    WalletLabel(browserOnly ? "full.browser.detail" : "disclosure.choose")
                    let primaryOptions: [DisclosureScenario] = browserOnly
                        ? [.browser]
                        : (model.state.mode == .demo ? [.standard, .mdlCarRental, .ehicHealthcare, .proximity] : [.standard])
                    ForEach(primaryOptions, id: \.self) { scenario in
                        WalletAction(key: "disclosure." + scenario.rawValue, prominent: scenario == .standard || scenario == .browser,
                                     disabled: model.state.isRunning(.disclosure)) {
                            report = nil
                            Task { await model.beginDisclosure(scenario) }
                        }
                    }
                    if model.state.mode == .demo {
                        let negativeOptions: [DisclosureScenario] = browserOnly
                            ? [.intermediaryMismatch]
                            : [.outsideRegistration, .excessiveRetention, .downgrade, .untrusted]
                        DisclosureGroup(walletText("disclosure.scenarios", language)) {
                            VStack(spacing: 10) {
                                ForEach(negativeOptions, id: \.self) { scenario in
                                    WalletAction(key: "disclosure." + scenario.rawValue, prominent: false,
                                                 disabled: model.state.isRunning(.disclosure)) {
                                        report = nil
                                        Task { await model.beginDisclosure(scenario) }
                                    }
                                }
                            }
                            .padding(.top, 8)
                        }
                    }
                }
            }
        }
        .navigationTitle(walletText(browserOnly ? "full.browser" : "disclosure.title", language))
        .navigationBarTitleDisplayMode(.inline)
        .onDisappear {
            Task { await model.cancelDisclosure() }
        }
    }

    private func review(_ request: WalletConsent) -> some View {
        let allKeys = Set(request.claims.keys)
        let allSelected = !allKeys.isEmpty && allKeys.isSubset(of: model.state.selection.selected)
        return Group {
            WalletCard {
                WalletStatus(key: "disclosure.verified", icon: "checkmark.shield.fill", tint: .green)
                let relyingPartyDisplay = request.relyingPartyLocalizationKey.map {
                    walletText($0, language, fallback: request.relyingParty)
                }
                WalletField(key: "field.rp", value: relyingPartyDisplay ?? request.relyingParty)
                WalletField(key: "field.purpose", value: walletText("purpose." + request.purpose, language, fallback: request.purpose))
                WalletField(key: "field.retention", value: request.retentionSeconds.formatted(.number) + " " + walletText("value.seconds", language))
                DisclosureGroup(walletText("disclosure.moreDetails", language)) {
                    VStack(alignment: .leading, spacing: 10) {
                        if request.relyingPartyLocalizationKey != nil {
                            WalletField(key: "field.rpHost", value: request.relyingParty)
                        }
                        WalletField(key: "field.controller", value: request.controller)
                        WalletField(key: "field.recipients", value: request.recipients.joined(separator: ", "))
                        if let lawfulBasis = request.lawfulBasis {
                            WalletField(key: "field.basis", value: lawfulBasis)
                        }
                    }
                    .padding(.top, 8)
                }
                if let intermediary = request.intermediary {
                    Divider()
                    WalletSectionTitle("disclosure.intermediary")
                    WalletField(key: "field.browser", value: intermediary.browserOrigin)
                    WalletField(key: "field.intermediary", value: intermediary.name + " · " + intermediary.authority)
                    WalletField(key: "field.intermediaryPurpose", value: walletText("purpose." + intermediary.purpose, language, fallback: intermediary.purpose))
                    WalletField(key: "field.rpFields", value: intermediary.relyingPartyClaims.sorted().map { walletText("claim." + $0, language, fallback: $0) }.joined(separator: ", "))
                    WalletField(key: "field.intermediaryFields", value: intermediary.intermediaryClaims.isEmpty ?
                                walletText("value.none", language) :
                                intermediary.intermediaryClaims.sorted().map { walletText("claim." + $0, language, fallback: $0) }.joined(separator: ", "))
                }
            }
            WalletCard {
                HStack {
                    WalletSectionTitle("disclosure.fields")
                    Spacer()
                    if request.claims.count > 1 {
                        Button {
                            for name in request.claims.keys {
                                model.setClaim(name, enabled: !allSelected)
                            }
                        } label: {
                            WalletLabel(allSelected ? "disclosure.clearAll" : "disclosure.selectAll")
                                .font(.subheadline.weight(.semibold))
                        }
                        .disabled(model.state.isRunning(.disclosure))
                    }
                }
                WalletLabel("disclosure.selectRequired")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                ForEach(request.claims.keys.sorted(), id: \.self) { name in
                    Toggle(isOn: Binding(get: { model.state.selection.selected.contains(name) },
                                         set: { model.setClaim(name, enabled: $0) })) {
                        let display = request.claims[name].map {
                            localizedClaimDisplay(name: name, value: $0, language: language)
                        } ?? ""
                        WalletField(key: "claim." + name, value: display,
                                    fallbackLabel: walletText("claim.unknown", language))
                    }
                    .disabled(model.state.isRunning(.disclosure))
                    .accessibilityIdentifier("disclosure-claim-" + name)
                }
            }
            WalletDecision(allow: model.state.selection.allows,
                           busy: model.state.isRunning(.disclosure),
                           didDeny: {
                               Task {
                                   _ = await model.decideDisclosure(allow: false)
                                   if model.state.issueCode == nil { outcome = false }
                               }
                           },
                           didAllow: { Task { if await model.decideDisclosure(allow: true) { outcome = true } } })
        }
    }
}
