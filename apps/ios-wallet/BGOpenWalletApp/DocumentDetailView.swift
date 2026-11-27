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
                    WalletStatus(key: item.expires > Date() ? "credential.valid" : "credential.expired",
                                 icon: item.expires > Date() ? "checkmark.circle" : "clock")
                    WalletField(key: "field.issuer", value: item.issuer)
                    WalletField(key: "field.issued", value: item.issuedAt.formatted(date: .abbreviated, time: .shortened))
                    WalletField(key: "field.expires", value: item.expires.formatted(date: .abbreviated, time: .shortened))
                    if item.kind == .pid {
                        Picker(walletText("field.format", language), selection: $format) {
                            ForEach(item.formats, id: \.self) { Text($0).tag($0) }
                        }
                        .pickerStyle(.segmented)
                        .accessibilityIdentifier("pid-format")
                        WalletField(key: "field.format", value: format)
                        WalletField(key: "claim.given_name", value: walletText("fixture.given_name", language))
                        WalletField(key: "claim.family_name", value: walletText("fixture.family_name", language))
                    } else if item.kind == .age {
                        WalletField(key: "claim.age_over_18", value: walletText("value.yes", language))
                        WalletField(key: "field.pool", value: item.count.formatted())
                    } else {
                        WalletField(key: "claim.member", value: walletText("value.yes", language))
                        WalletField(key: "field.issuedCount", value: item.count.formatted())
                    }
                    if let receipt = item.receipt {
                        WalletField(key: "field.receipt", value: receipt)
                    }
                }
                WalletAction(key: "documents.delete", icon: "trash", prominent: false, disabled: model.state.busy) { confirm = true }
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
