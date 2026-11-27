import IOSWalletCore
import SwiftUI
import UniformTypeIdentifiers

struct HistoryView: View {
    let model: WalletViewModel

    var body: some View {
        WalletPage {
            WalletCard {
                WalletSectionTitle("history.retention")
                WalletLabel("history.retention.detail")
                WalletRow(key: "history.export", icon: "lock.doc") { model.open(.historyExport) }
            }
            if model.state.snapshot.history.isEmpty { WalletLabel("history.empty") }
            ForEach(model.state.snapshot.history) { entry in
                Button { model.open(.activity(entry.id)) } label: {
                    WalletCard { ActivitySummary(entry: entry) }
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("activity-" + entry.kind.rawValue)
            }
            if let quarantine = model.state.snapshot.quarantine {
                WalletCard {
                    WalletStatus(key: "history.quarantined", icon: "exclamationmark.shield")
                    WalletField(key: "field.digest", value: quarantine.digest)
                    WalletField(key: "field.bytes", value: quarantine.size.formatted())
                    WalletLabel("history.quarantine.detail")
                }
            } else if model.state.mode == .demo, !model.state.snapshot.history.isEmpty {
                WalletAction(key: "history.quarantine", icon: "tray", prominent: false) {
                    Task { await model.perform { try await $0.quarantineHistory() } }
                }
            }
            WalletProblem(model: model)
        }
    }
}

private struct ActivitySummary: View {
    let entry: WalletActivity
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            WalletLabel("activity." + entry.kind.rawValue).font(.headline)
            Text(entry.date, format: .dateTime.day().month().year().hour().minute()).font(.caption).foregroundStyle(.secondary)
            WalletStatus(key: "disposition." + entry.disposition.rawValue, icon: icon)
        }
        .accessibilityElement(children: .combine)
    }

    private var icon: String {
        switch entry.disposition {
        case .success: "checkmark.circle"
        case .pending: "clock"
        case .failure: "exclamationmark.circle"
        }
    }
}

struct HistoryDetailView: View {
    let model: WalletViewModel
    let id: String
    @Environment(\.walletLanguage) private var language
    @Environment(\.dismiss) private var dismiss
    @State private var confirm = false

    var body: some View {
        WalletPage {
            if let entry = model.state.snapshot.history.first(where: { $0.id == id }) {
                WalletCard {
                    ActivitySummary(entry: entry)
                    WalletField(key: "field.reference", value: entry.id)
                    if let reason = entry.reason { WalletField(key: "field.reason", value: reason) }
                }
                WalletAction(key: "history.delete", icon: "trash", prominent: false, disabled: model.state.busy) { confirm = true }
            }
            WalletProblem(model: model)
        }
        .navigationTitle(walletText("history.detail", language))
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog(walletText("history.delete", language), isPresented: $confirm, titleVisibility: .visible) {
            Button(walletText("action.delete", language), role: .destructive) {
                let warning = ConsequenceWarning(shown: true, text: walletText("history.delete.warning", language))
                Task { if await model.perform({ try await $0.deleteActivity(id, warning: warning) }) != nil { dismiss() } }
            }
            Button(walletText("action.cancel", language), role: .cancel) {}
        } message: { WalletLabel("history.delete.warning") }
    }
}

struct HistoryExportView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var scope: Set<String> = []
    @State private var password = ""
    @State private var output: JWEFile?
    @State private var saving = false
    @State private var saved = false

    var body: some View {
        WalletPage {
            WalletCard {
                WalletSectionTitle("history.export")
                WalletLabel("history.export.detail")
                ForEach(model.state.snapshot.history) { entry in
                    Toggle(isOn: Binding(get: { scope.contains(entry.id) }, set: { value in
                        if value { scope.insert(entry.id) } else { scope.remove(entry.id) }
                    })) {
                        WalletLabel("activity." + entry.kind.rawValue)
                        Text(entry.date, format: .dateTime.day().month().hour().minute())
                    }
                }
                SecureField(walletText("field.passphrase", language), text: $password)
                    .textContentType(.newPassword).autocorrectionDisabled()
                WalletAction(key: "history.export.authorize", icon: "lock.shield",
                             disabled: scope.isEmpty || password.count < 14 || model.state.busy) { exportFile() }
                if saved { WalletStatus(key: "file.saved", icon: "checkmark.circle") }
            }
            WalletProblem(model: model)
        }
        .navigationTitle(walletText("history.export", language))
        .navigationBarTitleDisplayMode(.inline)
        .fileExporter(isPresented: $saving, document: output, contentType: .data, defaultFilename: "wallet-history.jwe") { result in
            if case .success = result { saved = true }
            output = nil
        }
        .onDisappear { password = "" }
    }

    private func exportFile() {
        let selection = scope
        let passphrase = Data(password.utf8)
        password = ""
        Task {
            if let bytes = await model.perform({ gateway in
                let proof = try await SecureEnclaveOperationFacade.authorize(
                    challenge: WalletAuthorizationScope.history(selection), reason: walletText("history.export.authorize", language)
                )
                return try await gateway.exportHistory(scope: selection, passphrase: passphrase, authorization: proof)
            }) {
                output = JWEFile(bytes: bytes)
                saving = true
            }
        }
    }
}

struct RightsView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var receipt: WalletHandoffResult?

    var body: some View {
        WalletPage {
            WalletCard {
                WalletSectionTitle("rights.title")
                WalletLabel("rights.detail")
                ForEach(WalletHandoff.allCases.filter { $0 != .blockedRequest }, id: \.self) { kind in
                    WalletAction(key: "rights." + kind.rawValue, prominent: false, disabled: model.state.busy) {
                        Task { receipt = await model.perform { try await $0.handoff(kind) } }
                    }
                }
            }
            if let receipt { HandoffReceiptCard(receipt: receipt) }
            WalletProblem(model: model)
        }
        .navigationTitle(walletText("rights.title", language))
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct HandoffReceiptCard: View {
    let receipt: WalletHandoffResult
    @Environment(\.walletLanguage) private var language

    var body: some View {
        WalletCard {
            WalletStatus(key: "rights.receipt", icon: "arrow.up.right.square")
            WalletField(key: "field.reference", value: receipt.reference)
            WalletField(key: "field.destination", value: receipt.authority)
            WalletField(key: "field.transport", value: walletText("transport." + receipt.transport.rawValue, language))
            if let disposition = receipt.disposition {
                WalletField(key: "field.disposition", value: walletText("rights.state." + disposition.rawValue, language))
            }
        }
    }
}

struct JWEFile: FileDocument {
    static let readableContentTypes: [UTType] = [.data]
    let bytes: Data

    init(bytes: Data) { self.bytes = bytes }
    init(configuration: ReadConfiguration) throws {
        guard let data = configuration.file.regularFileContents, data.count <= TS10Migration.maximumBytes
        else { throw MigrationReason.tooLarge }
        bytes = data
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: bytes)
    }
}
