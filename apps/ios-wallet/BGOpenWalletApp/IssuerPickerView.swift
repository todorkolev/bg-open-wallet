import IOSWalletCore
import SwiftUI

struct IssuerPickerView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var issuers: [FullIssuer] = []
    @State private var selected: FullIssuer?
    @State private var mode = MembershipMode.immediate
    @State private var progress: MembershipProgress?

    var body: some View {
        WalletCard {
            WalletAction(key: "issuer.refresh", icon: "arrow.clockwise", prominent: false, disabled: model.state.isRunning()) {
                Task { await load() }
            }
            ForEach(issuers, id: \.self) { issuer in
                WalletRow(key: "issuer." + issuer.rawValue, icon: issuer == selected ? "checkmark.circle.fill" : "building.columns") {
                    progress = nil
                    selected = issuer
                    model.clearIssue()
                    if issuer == .crossBorder {
                        Task { await model.perform { try await $0.startMembership(issuer: issuer, mode: .immediate) } }
                    }
                }
                .accessibilityAddTraits(issuer == selected ? .isSelected : [])
                Text(issuer.authority).font(.caption).foregroundStyle(.secondary)
            }
            if let selected, selected != .crossBorder {
                Picker(walletText("issuer.mode", language), selection: $mode) {
                    ForEach(MembershipMode.allCases, id: \.self) { mode in WalletLabel("issuer.mode." + mode.rawValue).tag(mode) }
                }
                WalletAction(key: "issuer.issue", disabled: model.state.isRunning() || progress?.pending == true) {
                    Task { progress = await model.perform { try await $0.startMembership(issuer: selected, mode: mode) } }
                }
            }
            if let progress {
                if progress.pending {
                    WalletStatus(key: "issuer.pending", icon: "clock")
                    WalletAction(key: "issuer.finish", disabled: model.state.isRunning()) {
                        Task { self.progress = await model.perform { try await $0.finishMembership(reference: progress.reference) } }
                    }
                } else {
                    WalletStatus(key: "status.issued", icon: "checkmark.circle")
                    WalletField(key: "field.issuedCount", value: progress.count.formatted())
                }
            }
        }
        .task { await load() }
    }

    private func load() async {
        issuers = await model.perform { try await $0.issuers() } ?? []
        if let selected, !issuers.contains(selected) { self.selected = nil }
    }
}
