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
            } else if model.state.isRunning(.disclosure) {
                ProgressView(walletText("action.loading", language))
                WalletAction(key: "action.cancel", prominent: false) {
                    Task { await model.cancelDisclosure() }
                }
            } else {
                WalletCard {
                    WalletSectionTitle(browserOnly ? "full.browser" : "disclosure.title")
                    WalletLabel(browserOnly ? "full.browser.detail" : "disclosure.choose")
                    let options: [DisclosureScenario] = browserOnly ? [.browser, .intermediaryMismatch] :
                        (model.state.mode == .demo ? DisclosureScenario.allCases.filter { $0 != .browser && $0 != .intermediaryMismatch } : [.standard])
                    ForEach(options, id: \.self) { scenario in
                        WalletAction(key: "disclosure." + scenario.rawValue, prominent: scenario == .standard || scenario == .browser,
                                     disabled: model.state.isRunning(.disclosure)) {
                            report = nil
                            Task { await model.beginDisclosure(scenario) }
                        }
                    }
                }
            }
            WalletProblem(model: model)
            if let code = model.state.issueCode, code != WalletIssue.pidRequired.rawValue,
               code != WalletIssue.activationRequired.rawValue, model.state.disclosure == nil, report == nil {
                WalletAction(key: "disclosure.report", icon: "flag", prominent: false, disabled: model.state.isRunning()) {
                    Task { report = await model.perform { try await $0.handoff(.blockedRequest) } }
                }
            }
            if let report { HandoffReceiptCard(receipt: report) }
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
                WalletStatus(key: "disclosure.verified", icon: "checkmark.shield.fill")
                WalletField(key: "field.rp", value: request.relyingParty)
                WalletField(key: "field.purpose", value: walletText("purpose." + request.purpose, language, fallback: request.purpose))
                WalletField(key: "field.retention", value: request.retentionSeconds.formatted(.number) + " " + walletText("value.seconds", language))
                DisclosureGroup(walletText("disclosure.moreDetails", language)) {
                    VStack(alignment: .leading, spacing: 10) {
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
                    let intermediaryName = intermediary.name == "Synthetic Civic Intermediary"
                        ? walletText("disclosure.intermediary.sample", language)
                        : intermediary.name
                    WalletField(key: "field.intermediary", value: intermediaryName + " · " + intermediary.authority)
                    WalletField(key: "field.intermediaryPurpose", value: walletText("purpose." + intermediary.purpose, language, fallback: intermediary.purpose))
                    WalletField(key: "field.rpFields", value: intermediary.relyingPartyClaims.sorted().map { walletText("claim." + $0, language, fallback: $0) }.joined(separator: ", "))
                    WalletField(key: "field.intermediaryFields", value: intermediary.intermediaryClaims.isEmpty ?
                                walletText("value.none", language) : intermediary.intermediaryClaims.sorted().joined(separator: ", "))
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
                ForEach(request.claims.keys.sorted(), id: \.self) { name in
                    Toggle(isOn: Binding(get: { model.state.selection.selected.contains(name) },
                                         set: { model.setClaim(name, enabled: $0) })) {
                        WalletField(key: "claim." + name, value: request.claims[name]?.displayValue(locale: language) ?? "",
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
