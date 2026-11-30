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
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        let valid = item.isValid(at: context.date)
                        WalletStatus(key: valid ? "credential.valid" : "credential.expired",
                                     icon: valid ? "checkmark.circle" : "clock",
                                     tint: valid ? .green : .red)
                    }
                    let issuer = item.issuerLocalizationKey.map { walletText($0, language, fallback: item.issuer) }
                    WalletField(key: "field.issuer", value: issuer ?? item.issuer)
                    WalletField(key: "field.issued", value: item.issuedAt.formatted(date: .abbreviated, time: .shortened))
                    WalletField(key: "field.expires", value: item.expires.formatted(date: .abbreviated, time: .shortened))
                    if item.kind == .ehic {
                        WalletStatus(key: "ehic.offline", icon: "wifi.slash", tint: WalletTheme.ehicEnd)
                    }
                    if item.kind == .age {
                        WalletLabel("age.privacy.description")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    if let claims = model.state.snapshot.documentClaims[id] {
                        ForEach(claims.keys.sorted(), id: \.self) { name in
                            if let value = claims[name] {
                                WalletField(key: "claim." + name, value: value.displayValue(locale: language),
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
                if item.receipt != nil || !item.formats.isEmpty || item.kind == .age {
                    WalletCard {
                        DisclosureGroup(walletText("details.technical", language)) {
                            VStack(alignment: .leading, spacing: 12) {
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

    private var pidAgeSection: some View {
        WalletCard {
            WalletSectionTitle("age.privacy.title")
            WalletLabel("age.privacy.description")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            TimelineView(.periodic(from: .now, by: 1)) { context in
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
                    WalletAction(key: "issuance.age", icon: "arrow.clockwise", prominent: false,
                                 disabled: model.state.isRunning(.issuance)) {
                        Task { _ = await model.perform(.issuance) { try await $0.issueAge() } }
                    }
                }
            }
        }
    }
}
