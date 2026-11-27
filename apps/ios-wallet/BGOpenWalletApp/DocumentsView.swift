import IOSWalletCore
import SwiftUI

struct DocumentsView: View {
    let model: WalletViewModel

    var body: some View {
        WalletPage {
            if !model.state.snapshot.isActive {
                WalletCard {
                    WalletStatus(key: "error.ACTIVATION_PENDING", icon: "lock")
                    WalletAction(key: "activation.start") { model.open(.activation) }
                }
            } else {
                if model.state.snapshot.documents.isEmpty { WalletLabel("documents.empty") }
                ForEach(model.state.snapshot.documents) { document in
                    DocumentCard(item: document) { model.open(.document(document.id)) }
                }
                WalletAction(key: "quick.issue", icon: "plus") { model.open(.issuance) }
            }
        }
    }
}

struct DocumentCard: View {
    let item: WalletDocument
    let action: () -> Void
    @Environment(\.walletLanguage) private var language

    var body: some View {
        Button(action: action) {
            WalletCard {
                HStack(alignment: .top, spacing: 12) {
                    Image(systemName: icon)
                        .foregroundStyle(WalletTheme.teal)
                        .padding(11)
                        .background(WalletTheme.mint, in: RoundedRectangle(cornerRadius: 12))
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 3) {
                        WalletLabel("credential." + item.kind.rawValue).font(.headline)
                        Text(item.formats.joined(separator: " + ")).font(.caption).foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    Image(systemName: "chevron.forward").font(.caption).accessibilityHidden(true)
                }
                Divider()
                HStack(alignment: .top) {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        WalletLabel(item.isValid(at: context.date) ? "credential.valid" : "credential.expired")
                    }
                    Spacer()
                    Text(item.expires.formatted(date: .abbreviated, time: .omitted))
                }
                .font(.caption)
            }
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("document-" + item.kind.rawValue)
    }

    private var icon: String {
        switch item.kind {
        case .pid: "person.text.rectangle"
        case .age: "checkmark.seal"
        case .membership: "person.2"
        }
    }
}

struct IssuanceView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var step: PIDTransactionState?
    @State private var issued = false

    var body: some View {
        WalletPage {
            if !model.state.snapshot.isActive {
                WalletStatus(key: "error.ACTIVATION_PENDING", icon: "lock")
                WalletAction(key: "activation.start") { model.open(.activation) }
            } else {
                WalletCard {
                    WalletSectionTitle("credential.pid")
                    WalletLabel("issuance.pid.detail")
                    if let step, step != .active {
                        WalletStatus(key: stepKey(step), icon: "clock")
                        WalletAction(key: "issuance.advance", icon: "arrow.right", disabled: model.state.isRunning(.issuance)) {
                            Task { if let next = await model.perform(.issuance, { try await $0.advancePID() }) { self.step = next } }
                        }
                        WalletAction(key: "action.cancel", prominent: false) {
                            Task {
                                await model.cancelIssuance()
                                self.step = nil
                            }
                        }
                    } else {
                        TimelineView(.periodic(from: .now, by: 1)) { context in
                            pidAvailability(at: context.date)
                        }
                    }
                }
                WalletCard {
                    WalletSectionTitle("credential.age")
                    WalletLabel("issuance.age.detail")
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        ageAvailability(at: context.date)
                    }
                }
                WalletCard {
                    WalletRow(key: "credential.membership", icon: "person.2") { model.open(.feature(.issuers)) }
                }
            }
            WalletProblem(model: model)
        }
        .navigationTitle(walletText("issuance.title", language))
        .navigationBarTitleDisplayMode(.inline)
        .onDisappear { Task { await model.cancelIssuance() } }
    }

    @ViewBuilder
    private func pidAvailability(at now: Date) -> some View {
        if model.state.snapshot.documents.contains(where: { $0.kind == .pid && $0.isValid(at: now) }) {
            WalletStatus(key: "credential.valid", icon: "checkmark.circle")
        } else if model.state.isRunning(.issuance) {
            ProgressView(walletText("action.loading", language))
            WalletAction(key: "action.cancel", prominent: false) {
                Task { await model.cancelIssuance() }
            }
        } else {
            WalletAction(key: "issuance.begin", disabled: model.state.isRunning(.issuance)) { begin(.standard) }
            if model.state.mode == .demo {
                DisclosureGroup(walletText("issuance.scenarios", language)) {
                    ForEach(PIDScenario.allCases.filter { $0 != .standard }, id: \.self) { scenario in
                        WalletAction(key: "pid." + scenario.rawValue, prominent: false, disabled: model.state.isRunning(.issuance)) {
                            begin(scenario)
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func ageAvailability(at now: Date) -> some View {
        if model.state.snapshot.documents.contains(where: { $0.kind == .age && $0.isValid(at: now) }) {
            WalletStatus(key: "credential.valid", icon: "checkmark.circle")
        } else {
            WalletAction(key: "issuance.age", icon: "plus.circle", disabled: model.state.isRunning(.issuance)) {
                Task { issued = await model.perform(.issuance) { try await $0.issueAge() } != nil }
            }
            if issued { WalletStatus(key: "status.issued", icon: "checkmark.circle") }
        }
    }

    private func begin(_ scenario: PIDScenario) {
        Task { step = await model.perform(.issuance) { try await $0.beginPID(scenario) } }
    }

    private func stepKey(_ state: PIDTransactionState) -> String {
        switch state {
        case .mdocPending: "issuance.mdoc"
        case .sdJWTPending: "issuance.sdjwt"
        case .pairPending: "issuance.pair"
        default: "error.ACTIVATION_PENDING"
        }
    }
}
