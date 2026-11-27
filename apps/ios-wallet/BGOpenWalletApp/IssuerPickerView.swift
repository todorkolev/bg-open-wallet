import IOSWalletCore
import SwiftUI

struct IssuerPickerView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var issuers: [FullIssuer] = []
    @State private var selected: FullIssuer?
    @State private var mode = MembershipMode.immediate

    var body: some View {
        let progress = model.state.membershipProgress
        let pending = progress?.pending == true ? progress : nil
        let displayedSelection = pending?.issuer ?? selected
        WalletCard {
            WalletAction(key: "issuer.refresh", icon: "arrow.clockwise", prominent: false, disabled: model.state.isRunning()) {
                Task { await load() }
            }
            ForEach(issuers, id: \.self) { issuer in
                WalletRow(key: issuer.localizationKey, icon: issuer == displayedSelection ? "checkmark.circle.fill" : "building.columns") {
                    model.clearCompletedMembership()
                    selected = issuer
                    model.clearIssue()
                    if issuer == .crossBorder {
                        Task { await model.startMembership(issuer: issuer, mode: .immediate) }
                    }
                }
                .disabled(pending != nil || model.state.isRunning(.membership))
                .accessibilityAddTraits(issuer == displayedSelection ? .isSelected : [])
                Text(issuer.authority).font(.caption).foregroundStyle(.secondary)
            }
            if pending == nil, let selected, selected != .crossBorder {
                Picker(walletText("issuer.mode", language), selection: $mode) {
                    ForEach(MembershipMode.allCases, id: \.self) { mode in WalletLabel("issuer.mode." + mode.rawValue).tag(mode) }
                }
                WalletAction(key: "issuer.issue", disabled: model.state.isRunning(.membership)) {
                    Task { await model.startMembership(issuer: selected, mode: mode) }
                }
            }
            if let progress {
                if progress.pending {
                    WalletStatus(key: "issuer.pending", icon: "clock")
                    WalletField(key: "field.issuer", value: walletText(progress.issuer.localizationKey, language))
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        let waiting = (progress.nextPollAt ?? .distantPast) > context.date
                        WalletAction(key: "issuer.finish", disabled: waiting || model.state.isRunning(.membership)) {
                            Task { await model.finishMembership(reference: progress.reference) }
                        }
                    }
                } else {
                    WalletStatus(key: "status.issued", icon: "checkmark.circle")
                    WalletField(key: "field.issuedCount", value: progress.count.formatted())
                }
            }
        }
        .task {
            await model.restoreMembership()
            await load()
        }
        .task(id: pending?.authorizationExpiresAt) {
            guard let expiresAt = pending?.authorizationExpiresAt else { return }
            do {
                try await Task.sleep(for: .seconds(max(0, expiresAt.timeIntervalSinceNow)))
            } catch { return }
            await model.restoreMembership()
        }
    }

    private func load() async {
        issuers = await model.perform { try await $0.issuers() } ?? []
        if let selected, !issuers.contains(selected) { self.selected = nil }
    }
}
