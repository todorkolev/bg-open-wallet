import IOSWalletCore
import SwiftUI

struct DisclosureConsentView: View {
    let model: WalletViewModel
    var browserOnly = false
    @Environment(\.walletLanguage) private var language
    @State private var outcome: Bool?
    @State private var report: WalletHandoffResult?

    var body: some View {
        WalletPage {
            if let request = model.state.disclosure {
                review(request)
            } else if let outcome {
                WalletCard {
                    WalletStatus(key: outcome ? "disclosure.shared" : "disclosure.denied", icon: outcome ? "checkmark.circle" : "hand.raised")
                    WalletAction(key: "disclosure.another", prominent: false) {
                        self.outcome = nil
                        model.clearIssue()
                    }
                }
            } else {
                WalletCard {
                    WalletSectionTitle(browserOnly ? "full.browser" : "disclosure.title")
                    WalletLabel(browserOnly ? "full.browser.detail" : "disclosure.choose")
                    let options: [DisclosureScenario] = browserOnly ? [.browser, .intermediaryMismatch] :
                        (model.state.mode == .demo ? DisclosureScenario.allCases.filter { $0 != .browser && $0 != .intermediaryMismatch } : [.standard])
                    ForEach(options, id: \.self) { scenario in
                        WalletAction(key: "disclosure." + scenario.rawValue, prominent: scenario == .standard || scenario == .browser,
                                     disabled: model.state.busy) {
                            report = nil
                            Task { await model.beginDisclosure(scenario) }
                        }
                    }
                }
            }
            WalletProblem(model: model)
            if let code = model.state.issueCode, code != WalletIssue.pidRequired.rawValue,
               code != WalletIssue.activationRequired.rawValue, model.state.disclosure == nil, report == nil {
                WalletAction(key: "disclosure.report", icon: "flag", prominent: false, disabled: model.state.busy) {
                    Task { report = await model.perform { try await $0.handoff(.blockedRequest) } }
                }
            }
            if let report { HandoffReceiptCard(receipt: report) }
        }
        .navigationTitle(walletText(browserOnly ? "full.browser" : "disclosure.title", language))
        .navigationBarTitleDisplayMode(.inline)
        .onDisappear {
            if model.state.disclosure != nil { Task { await model.decideDisclosure(allow: false) } }
        }
    }

    private func review(_ request: WalletConsent) -> some View {
        Group {
            WalletCard {
                WalletStatus(key: "disclosure.verified", icon: "checkmark.shield.fill")
                WalletField(key: "field.rp", value: request.relyingParty)
                WalletField(key: "field.purpose", value: walletText("purpose." + request.purpose, language))
                WalletField(key: "field.controller", value: request.controller)
                WalletField(key: "field.recipients", value: request.recipients.joined(separator: ", "))
                WalletField(key: "field.retention", value: request.retentionSeconds.formatted(.number) + " " + walletText("value.seconds", language))
                WalletField(key: "field.basis", value: request.lawfulBasis)
                if let intermediary = request.intermediary {
                    Divider()
                    WalletSectionTitle("disclosure.intermediary")
                    WalletField(key: "field.browser", value: intermediary.browserOrigin)
                    WalletField(key: "field.intermediary", value: intermediary.name + " · " + intermediary.authority)
                    WalletField(key: "field.intermediaryPurpose", value: walletText("purpose." + intermediary.purpose, language))
                    WalletField(key: "field.rpFields", value: intermediary.relyingPartyClaims.sorted().map { walletText("claim." + $0, language) }.joined(separator: ", "))
                    WalletField(key: "field.intermediaryFields", value: intermediary.intermediaryClaims.isEmpty ?
                                walletText("value.none", language) : intermediary.intermediaryClaims.sorted().joined(separator: ", "))
                }
            }
            WalletCard {
                WalletSectionTitle("disclosure.fields")
                ForEach(request.claims.keys.sorted(), id: \.self) { name in
                    Toggle(isOn: Binding(get: { model.state.selection.selected.contains(name) },
                                         set: { model.setClaim(name, enabled: $0) })) {
                        WalletField(key: "claim." + name, value: claimValue(request.claims[name]))
                    }
                    .accessibilityIdentifier("disclosure-claim-" + name)
                }
            }
            WalletDecision(allow: model.state.selection.allows && !model.state.busy,
                           didDeny: { Task { _ = await model.decideDisclosure(allow: false); outcome = false } },
                           didAllow: { Task { if await model.decideDisclosure(allow: true) { outcome = true } } })
                .disabled(model.state.busy)
        }
    }

    private func claimValue(_ value: DisclosureValue?) -> String {
        switch value {
        case let .text(text):
            if language == .bg && text == "Elena" { return walletText("fixture.given_name", language) }
            if language == .bg && text == "Ivanova" { return walletText("fixture.family_name", language) }
            return text
        case let .boolean(value): return walletText(value ? "value.yes" : "value.no", language)
        case nil: return ""
        }
    }
}
