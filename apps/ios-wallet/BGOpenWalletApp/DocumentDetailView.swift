import IOSWalletCore
import SwiftUI

struct DocumentDetailView: View {
    let model: WalletViewModel
    let id: String
    @Environment(\.dismiss) private var dismiss
    @Environment(\.walletLanguage) private var language
    @State private var confirm = false

    var body: some View {
        WalletPage {
            WalletProblem(model: model)
            if let item = model.state.snapshot.documents.first(where: { $0.id == id }) {
                WalletCard {
                    WalletSectionTitle("credential." + item.kind.rawValue)
                    TimelineView(.explicit(walletValiditySchedule(for: [item]))) { context in
                        let valid = item.isValid(at: context.date)
                        WalletStatus(key: valid ? "credential.valid" : "credential.expired",
                                     icon: valid ? "checkmark.circle" : "clock",
                                     tint: valid ? .green : .red)
                    }
                    let issuer = item.issuerLocalizationKey.map { walletText($0, language, fallback: item.issuer) }
                    WalletField(key: "field.issuer", value: issuer ?? item.issuer)
                    WalletField(key: "field.issued",
                                value: item.issuedAt.formatted(Date.FormatStyle(date: .abbreviated, time: .shortened).locale(walletLocale(language))))
                    WalletField(key: "field.expires",
                                value: item.expires.formatted(Date.FormatStyle(date: .abbreviated, time: .shortened).locale(walletLocale(language))))
                    if item.kind == .ehic {
                        WalletStatus(key: "ehic.offline", icon: "wifi.slash", tint: WalletTheme.ehicEnd)
                    }
                    if item.kind == .age {
                        WalletLabel("age.privacy.description")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    if let claims = model.state.snapshot.documentClaims[id] {
                        ForEach(orderedClaimKeys(claims.keys), id: \.self) { name in
                            if let value = claims[name] {
                                WalletField(key: "claim." + name,
                                            value: localizedClaimDisplay(name: name, value: value, language: language),
                                            fallbackLabel: walletText("claim.unknown", language))
                            }
                        }
                    }
                    if item.kind == .age {
                        let remaining = item.remainingCount ?? item.count
                        WalletField(key: "field.pool", value: "\(remaining.formatted()) / \(item.count.formatted())")
                    } else if item.kind == .membership {
                        WalletField(key: "field.issuedCount", value: item.count.formatted())
                    }
                }
                if item.kind == .pid {
                    pidAgeSection
                }
                if item.receipt != nil || !item.formats.isEmpty || item.kind == .age || item.issuerLocalizationKey != nil {
                    WalletCard {
                        DisclosureGroup(walletText("details.technical", language)) {
                            VStack(alignment: .leading, spacing: 12) {
                                if item.issuerLocalizationKey != nil {
                                    WalletField(key: "field.issuerHost", value: item.issuer)
                                }
                                if !item.formats.isEmpty {
                                    WalletField(key: "field.format", value: item.formats.joined(separator: " + "))
                                }
                                if item.kind == .age {
                                    WalletField(key: "field.proofMethod", value: walletText("details.age.method", language))
                                }
                                if let receipt = item.receipt {
                                    WalletField(key: "field.receipt", value: receipt)
                                }
                            }
                            .padding(.top, 8)
                        }
                        .accessibilityIdentifier("document-technical-details")
                    }
                }
                WalletAction(key: "documents.delete", icon: "trash", prominent: false,
                             disabled: model.state.isRunning(), destructive: true) { confirm = true }
            } else {
                WalletCard {
                    WalletStatus(key: "document.unavailable", icon: "doc", tint: .secondary)
                }
                .task { dismiss() }
            }
        }
        .navigationTitle(walletText("documents.detail", language))
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog(walletText("documents.delete", language), isPresented: $confirm, titleVisibility: .visible) {
            Button(walletText("action.delete", language), role: .destructive) {
                Task { if await model.perform({ try await $0.deleteDocument(id) }) != nil { dismiss() } }
            }
            Button(walletText("action.cancel", language), role: .cancel) {}
        } message: {
            WalletLabel("documents.delete.warning")
        }
    }

    private static let claimOrder: [String] = [
        "family_name", "given_name", "personal_administrative_number",
        "birth_date", "birth_place", "sex", "nationality", "resident_address",
        "document_number", "driving_privileges", "authentic_source",
        "issuance_date", "issue_date", "starting_date", "expiry_date", "ending_date",
        "issuing_authority", "issuing_country", "un_distinguishing_sign",
    ]

    private func orderedClaimKeys(_ keys: Dictionary<String, DisclosureValue>.Keys) -> [String] {
        let rank = Dictionary(uniqueKeysWithValues: Self.claimOrder.enumerated().map { ($1, $0) })
        return keys.sorted { lhs, rhs in
            let leftRank = rank[lhs] ?? Int.max
            let rightRank = rank[rhs] ?? Int.max
            if leftRank != rightRank { return leftRank < rightRank }
            return lhs < rhs
        }
    }

    private var pidAgeSection: some View {
        WalletCard {
            WalletSectionTitle("age.privacy.title")
            WalletLabel("age.privacy.description")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            TimelineView(.explicit(walletValiditySchedule(for: model.state.snapshot.documents.filter { $0.kind == .age }))) { context in
                let now = context.date
                let ageDoc = model.state.snapshot.documents.first(where: { $0.kind == .age && $0.isValid(at: now) })
                let remaining = ageDoc.map { $0.remainingCount ?? $0.count } ?? 0
                if ageDoc != nil && remaining > 0 {
                    Text(String(format: walletText("age.privacy.readyCount", language), remaining))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(WalletTheme.teal)
                    WalletAction(key: "age.privacy.open", icon: "checkmark.seal.fill", prominent: false) {
                        model.open(.feature(.agePredicate))
                    }
                } else {
                    WalletLabel("age.privacy.empty")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    if model.canTriggerManualPoaReplenishment {
                        WalletAction(key: "issuance.age", icon: "arrow.clockwise", prominent: false,
                                     disabled: model.state.isRunning(.issuance)) {
                            Task { _ = await model.perform(.issuance) { try await $0.issueAge() } }
                        }
                    }
                }
            }
        }
    }
}
