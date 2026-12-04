import IOSWalletCore
import SwiftUI

func walletValiditySchedule(for documents: [WalletDocument], now: Date = .now) -> [Date] {
    let transitions = documents.flatMap { [$0.issuedAt, $0.expires] }.filter { $0 > now }.sorted()
    return [now] + transitions
}

func localizedClaimDisplay(name: String, value: DisclosureValue, language: WalletLocale) -> String {
    if name == "authentic_source", case let .text(code) = value {
        let fallback = WalletClaimDisplay.format(name: name, value: value, locale: language)
        return walletText("ehic.institution." + code, language, fallback: fallback)
    }
    return WalletClaimDisplay.format(name: name, value: value, locale: language)
}

struct DocumentsView: View {
    let model: WalletViewModel

    var body: some View {
        let realDocuments = model.state.snapshot.documents.filter { $0.kind != .age }
        WalletPage {
            if !model.state.snapshot.isActive {
                WalletCard {
                    WalletStatus(key: "error.ACTIVATION_PENDING", icon: "lock", tint: .orange)
                    WalletAction(key: "activation.start") { model.open(.activation) }
                }
            } else {
                if realDocuments.isEmpty {
                    WalletCard {
                        WalletLabel("documents.empty")
                        WalletAction(key: "quick.issue", icon: "plus") { model.open(.issuance) }
                    }
                } else {
                    ForEach(realDocuments) { document in
                        DocumentCard(item: document, claims: model.state.snapshot.documentClaims[document.id]) {
                            model.open(.document(document.id))
                        }
                    }
                    WalletAction(key: "quick.issue", icon: "plus") { model.open(.issuance) }
                }
                WalletSectionTitle("documents.privacy")
                AgePrivacyRow(model: model, compact: false)
            }
        }
    }
}

struct AgePrivacyRow: View {
    let model: WalletViewModel
    let compact: Bool
    @Environment(\.walletLanguage) private var language

    var body: some View {
        let schedule = walletValiditySchedule(for: model.state.snapshot.documents.filter { $0.kind == .age || $0.kind == .pid })
        TimelineView(.explicit(schedule)) { context in
            let now = context.date
            let ageDoc = model.state.snapshot.documents.first(where: { $0.kind == .age && $0.isValid(at: now) })
            let hasValidPID = model.state.snapshot.documents.contains(where: { $0.kind == .pid && $0.isValid(at: now) })
            let remaining = ageDoc.map { $0.remainingCount ?? $0.count } ?? 0
            let isReady = ageDoc != nil && remaining > 0

            WalletCard {
                Button {
                    if isReady {
                        model.open(.feature(.agePredicate))
                    } else {
                        model.open(.issuance)
                    }
                } label: {
                    HStack(spacing: 12) {
                        Image(systemName: isReady ? "checkmark.seal.fill" : "checkmark.seal")
                            .font(.title3)
                            .foregroundStyle(isReady ? WalletTheme.teal : .secondary)
                            .frame(width: 36, height: 36)
                            .background((isReady ? WalletTheme.teal : Color.secondary).opacity(0.12),
                                        in: RoundedRectangle(cornerRadius: 10))
                            .accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 3) {
                            WalletLabel(compact ? "age.privacy.homeTitle" : "age.privacy.title")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.primary)
                            Text(statusText(ageDoc: ageDoc, remaining: remaining, hasValidPID: hasValidPID))
                                .font(.caption)
                                .foregroundStyle(isReady ? WalletTheme.teal : .secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        Image(systemName: "chevron.forward")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .accessibilityHidden(true)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("age-privacy-row")

                if !compact {
                    WalletLabel("age.privacy.description")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if let ageDoc {
                        Divider()
                        Button {
                            model.open(.document(ageDoc.id))
                        } label: {
                            HStack {
                                WalletLabel("documents.detail")
                                    .font(.caption.weight(.semibold))
                                Spacer()
                                Image(systemName: "chevron.forward")
                                    .font(.caption2)
                                    .accessibilityHidden(true)
                            }
                            .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("document-age")
                    }
                }
            }
        }
    }

    private func statusText(ageDoc: WalletDocument?, remaining: Int, hasValidPID: Bool) -> String {
        if ageDoc != nil && remaining > 0 {
            return String(format: walletText("age.privacy.readyCount", language), remaining)
        } else if ageDoc != nil {
            return walletText("age.privacy.empty", language)
        } else if hasValidPID {
            return walletText("age.privacy.prepare", language)
        } else {
            return walletText("age.privacy.autoHint", language)
        }
    }
}

struct DocumentCard: View {
    let item: WalletDocument
    var claims: [String: DisclosureValue]? = nil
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
                        Text(subtitle)
                            .font(.caption)
                            .foregroundStyle(WalletTheme.ice)
                            .lineLimit(2)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    WalletLabel(badgeKey)
                        .font(.caption.bold())
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(badgeBackground, in: Capsule())
                        .foregroundStyle(badgeForeground)
                }
                if item.kind == .mdl && !drivingCategories.isEmpty {
                    HStack(spacing: 6) {
                        ForEach(drivingCategories, id: \.self) { category in
                            Text(verbatim: category)
                                .font(.caption2.bold())
                                .padding(.horizontal, 9)
                                .padding(.vertical, 3)
                                .background(.white.opacity(0.20), in: Capsule())
                                .foregroundStyle(.white)
                        }
                    }
                }
                Divider().overlay(.white.opacity(0.20))
                HStack(alignment: .center) {
                    TimelineView(.explicit(walletValiditySchedule(for: [item]))) { context in
                        let valid = item.isValid(at: context.date)
                        WalletLabel(valid ? "credential.valid" : "credential.expired")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(valid ? Color.green.opacity(0.35) : Color.red.opacity(0.55), in: Capsule())
                            .foregroundStyle(.white)
                    }
                    Spacer()
                    Text(walletText("field.expires", language) + ": " +
                         item.expires.formatted(Date.FormatStyle(date: .abbreviated, time: .omitted).locale(walletLocale(language))))
                        .font(.caption)
                        .foregroundStyle(WalletTheme.ice)
                }
            }
            .padding(18)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                LinearGradient(colors: gradientColors, startPoint: .leading, endPoint: .trailing)
            )
            .overlay(alignment: .top) {
                if item.kind == .pid {
                    HStack(spacing: 0) {
                        Color.white.opacity(0.75)
                        Color(red: 0.06, green: 0.72, blue: 0.50).opacity(0.85)
                        Color(red: 0.94, green: 0.27, blue: 0.27).opacity(0.85)
                    }
                    .frame(height: 3)
                } else if item.kind == .ehic {
                    WalletTheme.ehicGold.opacity(0.90)
                        .frame(height: 3)
                }
            }
            .clipShape(RoundedRectangle(cornerRadius: 22))
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier(item.kind == .membership ? "document-membership-" + item.id : "document-" + item.kind.rawValue)
    }

    private var holderName: String? {
        guard let claims else { return nil }
        let parts = ["given_name", "family_name"].compactMap { name in
            claims[name].map { localizedClaimDisplay(name: name, value: $0, language: language) }
        }
        return parts.isEmpty ? nil : parts.joined(separator: " ")
    }

    private var drivingCategories: [String] {
        guard let raw = claims?["driving_privileges"]?.displayValue(locale: language) else { return [] }
        return raw.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
    }

    private var subtitle: String {
        switch item.kind {
        case .membership:
            return item.issuerLocalizationKey.map { walletText($0, language, fallback: item.issuer) } ?? item.issuer
        case .pid:
            return holderName ?? walletText("credential.pid.subtitle", language)
        case .mdl:
            return holderName ?? walletText("credential.mdl.subtitle", language)
        case .ehic:
            let source = claims?["authentic_source"].map {
                localizedClaimDisplay(name: "authentic_source", value: $0, language: language)
            }
            let parts = [holderName, source].compactMap { $0 }
            return parts.isEmpty ? walletText("credential.ehic.subtitle", language) : parts.joined(separator: " · ")
        case .age:
            return walletText("age.privacy.description", language)
        }
    }

    private var gradientColors: [Color] {
        switch item.kind {
        case .pid: [WalletTheme.navy, WalletTheme.navyLight]
        case .mdl: [WalletTheme.mdlStart, WalletTheme.mdlEnd]
        case .ehic: [WalletTheme.ehicStart, WalletTheme.ehicEnd]
        case .age: [WalletTheme.emeraldStart, WalletTheme.emeraldEnd]
        case .membership: [WalletTheme.slateStart, WalletTheme.slateEnd]
        }
    }

    private var badgeKey: String {
        switch item.kind {
        case .pid: "credential.badge.pid"
        case .mdl: "credential.badge.mdl"
        case .ehic: "credential.badge.ehic"
        case .age: "credential.badge.age"
        case .membership: "credential.badge.membership"
        }
    }

    private var badgeBackground: Color {
        item.kind == .ehic ? WalletTheme.ehicGold.opacity(0.28) : .white.opacity(0.18)
    }

    private var badgeForeground: Color {
        item.kind == .ehic ? WalletTheme.ehicGold : .white
    }

    private var icon: String {
        switch item.kind {
        case .pid: "person.text.rectangle"
        case .mdl: "car.fill"
        case .ehic: "cross.case.fill"
        case .age: "checkmark.seal"
        case .membership: "person.2"
        }
    }
}

struct IssuanceView: View {
    let model: WalletViewModel
    let beginCredentialAuthorization: @MainActor (CredentialKind) -> Void
    @Environment(\.walletLanguage) private var language
    @State private var step: PIDTransactionState?

    var body: some View {
        WalletPage {
            WalletProblem(model: model)
            if !model.state.snapshot.isActive {
                WalletCard {
                    WalletStatus(key: "error.ACTIVATION_PENDING", icon: "lock", tint: .orange)
                    WalletAction(key: "activation.start") { model.open(.activation) }
                }
            } else {
                WalletCard {
                    WalletSectionTitle("credential.pid")
                    WalletLabel("issuance.pid.detail")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    if let step, step != .active {
                        WalletStatus(key: stepKey(step), icon: "clock", tint: .orange)
                        WalletAction(key: "issuance.advance", icon: "arrow.right", disabled: model.state.isRunning(.issuance)) {
                            Task {
                                let next = await model.perform(.issuance) { try await $0.advancePID() }
                                if let next {
                                    self.step = next == .active ? nil : next
                                } else if model.state.issueCode != WalletIssue.invalidNonce.rawValue {
                                    self.step = nil
                                }
                            }
                        }
                        WalletAction(key: "action.cancel", prominent: false) {
                            Task {
                                await model.cancelIssuance()
                                self.step = nil
                            }
                        }
                    } else {
                        TimelineView(.explicit(walletValiditySchedule(for: model.state.snapshot.documents.filter { $0.kind == .pid }))) { context in
                            pidAvailability(at: context.date)
                        }
                    }
                }
                WalletCard {
                    WalletSectionTitle("credential.mdl")
                    WalletLabel("issuance.mdl.detail")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    TimelineView(.explicit(walletValiditySchedule(for: model.state.snapshot.documents.filter { $0.kind == .mdl }))) { context in
                        mdlAvailability(at: context.date)
                    }
                }
                WalletCard {
                    WalletSectionTitle("credential.ehic")
                    WalletLabel("issuance.ehic.detail")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    TimelineView(.explicit(walletValiditySchedule(for: model.state.snapshot.documents.filter { $0.kind == .ehic }))) { context in
                        ehicAvailability(at: context.date)
                    }
                }
                WalletCard {
                    WalletRow(key: "credential.membership", icon: "person.2") { model.open(.feature(.issuers)) }
                }
                WalletCard {
                    WalletSectionTitle("age.privacy.title")
                    TimelineView(.explicit(walletValiditySchedule(for: model.state.snapshot.documents.filter { $0.kind == .age || $0.kind == .pid }))) { context in
                        ageAvailability(at: context.date)
                    }
                }
            }
        }
        .navigationTitle(walletText("issuance.title", language))
        .navigationBarTitleDisplayMode(.inline)
        .onDisappear {
            step = nil
            Task { await model.cancelIssuance() }
        }
    }

    @ViewBuilder
    private func pidAvailability(at now: Date) -> some View {
        if model.state.snapshot.documents.contains(where: { $0.kind == .pid && $0.isValid(at: now) }) {
            WalletStatus(key: "credential.valid", icon: "checkmark.circle", tint: .green)
        } else if model.state.isRunning(.issuance) {
            ProgressView(walletText("action.loading", language))
            WalletAction(key: "action.cancel", prominent: false) {
                Task { await model.cancelIssuance() }
            }
        } else {
            WalletAction(key: "issuance.begin", disabled: model.state.isRunning(.issuance)) { begin(.standard) }
            if model.state.mode == .demo {
                DisclosureGroup(walletText("issuance.scenarios", language)) {
                    VStack(spacing: 10) {
                        ForEach(PIDScenario.allCases.filter { $0 != .standard }, id: \.self) { scenario in
                            WalletAction(key: "pid." + scenario.rawValue, prominent: false, disabled: model.state.isRunning(.issuance)) {
                                begin(scenario)
                            }
                        }
                    }
                    .padding(.top, 8)
                }
            }
        }
    }

    @ViewBuilder
    private func mdlAvailability(at now: Date) -> some View {
        if model.state.snapshot.documents.contains(where: { $0.kind == .mdl && $0.isValid(at: now) }) {
            WalletStatus(key: "credential.valid", icon: "checkmark.circle", tint: .green)
        } else {
            WalletAction(key: "issuance.mdl", icon: "car.fill",
                         disabled: model.state.isRunning(.issuance)) {
                if model.state.mode == .live { beginCredentialAuthorization(.mdl) }
                else { Task { _ = await model.perform(.issuance) { try await $0.issueMDL() } } }
            }
        }
    }

    @ViewBuilder
    private func ehicAvailability(at now: Date) -> some View {
        if model.state.snapshot.documents.contains(where: { $0.kind == .ehic && $0.isValid(at: now) }) {
            WalletStatus(key: "credential.valid", icon: "checkmark.circle", tint: .green)
        } else {
            WalletAction(key: "issuance.ehic", icon: "cross.case.fill",
                         disabled: model.state.isRunning(.issuance)) {
                if model.state.mode == .live { beginCredentialAuthorization(.ehic) }
                else { Task { _ = await model.perform(.issuance) { try await $0.issueEHIC() } } }
            }
        }
    }

    @ViewBuilder
    private func ageAvailability(at now: Date) -> some View {
        let hasValidPID = model.state.snapshot.documents.contains(where: { $0.kind == .pid && $0.isValid(at: now) })
        let validAge = model.state.snapshot.documents.first(where: { $0.kind == .age && $0.isValid(at: now) })
        let remaining = validAge.map { $0.remainingCount ?? $0.count } ?? 0
        if validAge != nil && remaining > 0 {
            WalletStatus(key: "issuance.age.autoReady", icon: "checkmark.seal.fill", tint: .green)
        } else {
            WalletLabel(hasValidPID ? "issuance.age.ready" : "issuance.age.detail")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            if model.canTriggerManualPoaReplenishment {
                WalletAction(key: "issuance.age", icon: "arrow.clockwise", prominent: false,
                             disabled: !hasValidPID || model.state.isRunning(.issuance)) {
                    Task { _ = await model.perform(.issuance) { try await $0.issueAge() } }
                }
            }
        }
    }

    private func begin(_ scenario: PIDScenario) {
        if model.state.mode == .live {
            beginCredentialAuthorization(.pid)
        } else {
            Task { step = await model.perform(.issuance) { try await $0.beginPID(scenario) } }
        }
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
