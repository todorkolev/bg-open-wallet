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
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .top, spacing: 12) {
                    Image(systemName: icon)
                        .foregroundStyle(.white)
                        .padding(10)
                        .background(.white.opacity(0.16), in: RoundedRectangle(cornerRadius: 12))
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 3) {
                        WalletLabel("credential." + item.kind.rawValue)
                            .font(.headline.bold())
                            .foregroundStyle(.white)
                        Text(item.formats.joined(separator: " + "))
                            .font(.caption)
                            .foregroundStyle(WalletTheme.ice)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    WalletLabel(badgeKey)
                        .font(.caption.bold())
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(.white.opacity(0.18), in: Capsule())
                        .foregroundStyle(.white)
                }
                Divider().overlay(.white.opacity(0.20))
                HStack(alignment: .center) {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        let valid = item.isValid(at: context.date)
                        WalletLabel(valid ? "credential.valid" : "credential.expired")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(valid ? Color.green.opacity(0.35) : Color.red.opacity(0.55), in: Capsule())
                            .foregroundStyle(.white)
                    }
                    Spacer()
                    Text(item.expires.formatted(date: .abbreviated, time: .omitted))
                        .font(.caption)
                        .foregroundStyle(WalletTheme.ice)
                }
            }
            .padding(18)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                LinearGradient(colors: gradientColors, startPoint: .leading, endPoint: .trailing),
                in: RoundedRectangle(cornerRadius: 22)
            )
            .overlay(alignment: .top) {
                if item.kind == .pid {
                    HStack(spacing: 0) {
                        Color.white.opacity(0.75)
                        Color(red: 0.06, green: 0.72, blue: 0.50).opacity(0.85)
                        Color(red: 0.94, green: 0.27, blue: 0.27).opacity(0.85)
                    }
                    .frame(height: 3)
                    .clipShape(RoundedRectangle(cornerRadius: 22))
                }
            }
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("document-" + item.kind.rawValue)
    }

    private var gradientColors: [Color] {
        switch item.kind {
        case .pid: [WalletTheme.navy, WalletTheme.navyLight]
        case .age: [WalletTheme.emeraldStart, WalletTheme.emeraldEnd]
        case .membership: [WalletTheme.slateStart, WalletTheme.slateEnd]
        }
    }

    private var badgeKey: String {
        switch item.kind {
        case .pid: "credential.badge.pid"
        case .age: "credential.badge.age"
        case .membership: "credential.badge.membership"
        }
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
