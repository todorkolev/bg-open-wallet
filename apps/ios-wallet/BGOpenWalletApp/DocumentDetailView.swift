import IOSWalletCore
import SwiftUI

struct DocumentDetailView: View {
    let model: WalletViewModel
    let id: String
    @Environment(\.dismiss) private var dismiss
    @Environment(\.walletLanguage) private var language
    @State private var confirm = false
    @State private var format = "mDoc"

    var body: some View {
        WalletPage {
            if let item = model.state.snapshot.documents.first(where: { $0.id == id }) {
                WalletCard {
                    WalletSectionTitle("credential." + item.kind.rawValue)
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        let valid = item.isValid(at: context.date)
                        WalletStatus(key: valid ? "credential.valid" : "credential.expired",
                                     icon: valid ? "checkmark.circle" : "clock")
                    }
                    let issuer = item.issuerLocalizationKey.map { walletText($0, language, fallback: item.issuer) }
                    WalletField(key: "field.issuer", value: issuer ?? item.issuer)
                    WalletField(key: "field.issued", value: item.issuedAt.formatted(date: .abbreviated, time: .shortened))
                    WalletField(key: "field.expires", value: item.expires.formatted(date: .abbreviated, time: .shortened))
                    if let claims = model.state.snapshot.documentClaims[id] {
                        ForEach(claims.keys.sorted(), id: \.self) { name in
                            if let value = claims[name] {
                                WalletField(key: "claim." + name, value: value.displayValue(locale: language),
                                            fallbackLabel: walletText("claim.unknown", language))
                            }
                        }
                    }
                    if item.kind == .age {
                        WalletField(key: "field.pool", value: item.count.formatted())
                    } else if item.kind == .membership {
                        WalletField(key: "field.issuedCount", value: item.count.formatted())
                    }
                }
                if item.kind == .pid || item.receipt != nil || !item.formats.isEmpty {
                    WalletCard {
                        DisclosureGroup(walletText("details.technical", language)) {
                            VStack(alignment: .leading, spacing: 12) {
                                if item.kind == .pid {
                                    Picker(walletText("field.format", language), selection: $format) {
                                        ForEach(item.formats, id: \.self) { Text($0).tag($0) }
                                    }
                                    .pickerStyle(.segmented)
                                    .accessibilityIdentifier("pid-format")
                                    WalletField(key: "field.format", value: format)
                                } else if !item.formats.isEmpty {
                                    WalletField(key: "field.format", value: item.formats.joined(separator: " + "))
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
                WalletAction(key: "documents.delete", icon: "trash", prominent: false, disabled: model.state.isRunning()) { confirm = true }
            }
            WalletProblem(model: model)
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
}
