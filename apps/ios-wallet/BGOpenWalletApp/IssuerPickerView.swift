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
            WalletAction(key: "issuer.refresh", icon: "arrow.clockwise", prominent: false,
                         disabled: model.state.isRunning() || model.state.isRunning(.membership)) {
                Task { await load() }
            }
            if model.state.isRunning() || model.state.isRunning(.membership) {
                ProgressView(walletText("action.loading", language))
            }
            ForEach(Array(issuers.enumerated()), id: \.element) { index, issuer in
                if index > 0 { Divider() }
                let isSelected = issuer == displayedSelection && issuer != .crossBorder
                VStack(alignment: .leading, spacing: 2) {
                    WalletRow(key: issuer.localizationKey, icon: isSelected ? "checkmark.circle.fill" : "building.columns") {
                        model.clearCompletedMembership()
                        model.clearIssue()
                        if issuer == .crossBorder {
                            selected = nil
                            Task { await model.startMembership(issuer: issuer, mode: .immediate) }
                        } else {
                            selected = issuer
                            mode = availableModes(for: issuer).first ?? .immediate
                        }
                    }
                    .disabled(pending != nil || model.state.isRunning(.membership))
                    .accessibilityAddTraits(isSelected ? .isSelected : [])
                    if let authority = model.issuerAuthority(issuer) {
                        Text(authority).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            if pending == nil, let selected, selected != .crossBorder {
                let modes = availableModes(for: selected)
                let activeMode = modes.contains(mode) ? mode : (modes.first ?? .immediate)
                if modes.count > 1 {
                    LabeledContent(walletText("issuer.mode", language)) {
                        Picker(walletText("issuer.mode", language), selection: Binding(
                            get: { activeMode },
                            set: { mode = $0 }
                        )) {
                            ForEach(modes, id: \.self) { option in
                                WalletLabel("issuer.mode." + option.rawValue).tag(option)
                            }
                        }
                        .labelsHidden()
                    }
                } else {
                    WalletField(key: "issuer.mode", value: walletText("issuer.mode." + activeMode.rawValue, language))
                }
                WalletAction(key: "issuer.issue", disabled: model.state.isRunning(.membership)) {
                    Task { await model.startMembership(issuer: selected, mode: activeMode) }
                }
            }
            if let progress {
                if progress.pending {
                    WalletStatus(key: "issuer.pending", icon: "clock", tint: .orange)
                    WalletField(key: "field.issuer", value: walletText(progress.issuer.localizationKey, language))
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        let waiting = (progress.nextPollAt ?? .distantPast) > context.date
                        WalletAction(key: "issuer.finish", disabled: waiting || model.state.isRunning(.membership)) {
                            Task { await model.finishMembership(reference: progress.reference) }
                        }
                    }
                } else {
                    WalletStatus(key: "status.issued", icon: "checkmark.circle", tint: .green)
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
        .onDisappear {
            model.clearCompletedMembership()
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
