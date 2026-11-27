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
                    mode = availableModes(for: issuer).first ?? .immediate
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
                let modes = availableModes(for: selected)
                let activeMode = modes.contains(mode) ? mode : (modes.first ?? .immediate)
                Picker(walletText("issuer.mode", language), selection: Binding(
                    get: { activeMode },
                    set: { mode = $0 }
                )) {
                    ForEach(modes, id: \.self) { option in
                        WalletLabel("issuer.mode." + option.rawValue).tag(option)
                    }
                }
                WalletAction(key: "issuer.issue", disabled: model.state.isRunning(.membership)) {
                    Task { await model.startMembership(issuer: selected, mode: activeMode) }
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
        .onChange(of: model.state.snapshot.documents) { _, _ in
            guard let selected else { return }
            let modes = availableModes(for: selected)
            if !modes.contains(mode), let first = modes.first { mode = first }
        }
    }

    private func availableModes(for issuer: FullIssuer) -> [MembershipMode] {
        let hasExisting = model.state.snapshot.documents.contains {
            $0.kind == .membership && $0.issuer == issuer.rawValue
        }
        return hasExisting ? [.reissue] : [.immediate, .deferred, .batch]
    }

    private func load() async {
        issuers = await model.perform { try await $0.issuers() } ?? []
        if let selected, !issuers.contains(selected) { self.selected = nil }
    }
}
