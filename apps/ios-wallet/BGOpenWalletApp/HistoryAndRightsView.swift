import IOSWalletCore
import SwiftUI
import UniformTypeIdentifiers

private enum HistoryCategory: String, CaseIterable {
    case all
    case shares
    case signs
    case issuance

    func matches(_ kind: ActivityKind) -> Bool {
        switch self {
        case .all: true
        case .shares: kind == .disclosure || kind == .peer || kind == .predicate
        case .signs: kind == .signing || kind == .payment
        case .issuance: kind == .issuance || kind == .deletion
        }
    }
}

struct HistoryView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var filter: HistoryCategory = .all

    var body: some View {
        let activeFilter: HistoryCategory = model.state.snapshot.history.count > 1 ? filter : .all
        let filtered = model.state.snapshot.history.filter { activeFilter.matches($0.kind) }
        WalletPage {
            WalletCard {
                WalletSectionTitle("history.retention")
                WalletLabel("history.retention.detail")
                WalletRow(key: "history.export", icon: "lock.doc") { model.open(.historyExport) }
            }
            if model.state.snapshot.history.isEmpty {
                WalletLabel("history.empty")
            } else {
                if model.state.snapshot.history.count > 1 {
                    Picker(walletText("history.filter.all", language), selection: $filter) {
                        ForEach(HistoryCategory.allCases, id: \.self) { category in
                            WalletLabel("history.filter." + category.rawValue).tag(category)
                        }
                    }
                    .pickerStyle(.segmented)
                    .accessibilityIdentifier("history-filter")
                }
                if filtered.isEmpty {
                    WalletLabel("history.filter.empty").foregroundStyle(.secondary)
                } else {
                    ForEach(filtered) { entry in
                        Button { model.open(.activity(entry.id)) } label: {
                            WalletCard { ActivitySummary(entry: entry) }
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("activity-" + entry.kind.rawValue)
                    }
                }
            }
            if let quarantine = model.state.snapshot.quarantine {
                WalletCard {
                    WalletStatus(key: "history.quarantined", icon: "exclamationmark.shield")
                    WalletField(key: "field.digest", value: quarantine.digest)
                    WalletField(key: "field.bytes", value: quarantine.size.formatted())
                    WalletLabel("history.quarantine.detail")
                }
            }
            WalletProblem(model: model)
        }
    }
}

struct ActivitySummary: View {
    let entry: WalletActivity
    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: kindIcon)
                .foregroundStyle(WalletTheme.teal)
                .frame(width: 36, height: 36)
                .background(WalletTheme.mint.opacity(0.45), in: RoundedRectangle(cornerRadius: 10))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                WalletLabel("activity." + entry.kind.rawValue).font(.headline)
                Text(entry.date, format: .dateTime.day().month().year().hour().minute())
                    .font(.caption)
                    .foregroundStyle(.secondary)
                WalletStatus(key: "disposition." + entry.disposition.rawValue, icon: dispositionIcon)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private var kindIcon: String {
        switch entry.kind {
        case .activation: "lock.shield"
        case .issuance, .deletion: "doc.text"
        case .disclosure, .peer, .predicate: "person.badge.key"
        case .signing: "signature"
        case .payment: "creditcard"
        case .rights, .recovery, .support, .report: "hand.raised"
        case .secondDevice: "iphone.gen3"
        case .migrationExport, .migrationImport: "arrow.left.arrow.right"
        }
    }

    private var dispositionIcon: String {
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
                    if let reason = entry.reason {
                        WalletField(key: "field.reason", value: walletText(WalletIssuePresentation.localizationKey(for: reason), language))
                    }
                }
                WalletAction(key: "history.delete", icon: "trash", prominent: false, disabled: model.state.isRunning()) { confirm = true }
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
                    .textContentType(nil).autocorrectionDisabled()
                WalletAction(key: "history.export.authorize", icon: "lock.shield",
                             disabled: scope.isEmpty || !isValidWalletPassphrase(password) || model.state.isRunning()) { exportFile() }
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
        .onDisappear { password = ""; output = nil }
    }

    private func exportFile() {
        let selection = scope
        let initialPassphrase = Data(password.utf8)
        password = ""
        Task {
            var passphrase = initialPassphrase
            defer { passphrase.resetBytes(in: 0..<passphrase.count) }
            if let bytes = await model.perform({ gateway in
                let challenge = try await gateway.authorizationChallenge(for: .history(selection))
                let proof = try await SecureEnclaveOperationFacade.authorize(
                    challenge: challenge, reason: walletText("history.export.authorize", language),
                    unit: model.state.snapshot.units.first
                )
                return try await gateway.exportHistory(scope: selection, passphrase: passphrase, authorization: proof)
            }) {
                output = JWEFile(bytes: bytes)
                saving = true
            }
        }
    }
}

enum RightsFocus: Equatable {
    case overview
    case replacement
    case recovery
    case rightsAndSupport

    var titleKey: String {
        switch self {
        case .overview: "rights.title"
        case .replacement: "flow.replacement"
        case .recovery: "flow.recovery"
        case .rightsAndSupport: "flow.rights"
        }
    }

    var detailKey: String {
        switch self {
        case .overview: "rights.detail"
        case .replacement: "rights.replacement.detail"
        case .recovery: "rights.recovery.detail"
        case .rightsAndSupport: "rights.supportRights.detail"
        }
    }

    var primaryHandoffs: [WalletHandoff] {
        switch self {
        case .overview: [.recovery, .support, .controller, .dpa]
        case .replacement: [.recovery, .support]
        case .recovery: [.recovery]
        case .rightsAndSupport: [.controller, .support, .dpa]
        }
    }

    var otherHandoffs: [WalletHandoff] {
        let primary = Set(primaryHandoffs)
        return WalletHandoff.allCases.filter { $0 != .blockedRequest && !primary.contains($0) }
    }
}

struct RightsView: View {
    let model: WalletViewModel
    var focus: RightsFocus = .overview
    @Environment(\.walletLanguage) private var language
    @State private var receipt: WalletHandoffResult?

    var body: some View {
        WalletPage {
            WalletCard {
                WalletSectionTitle(focus.titleKey)
                WalletLabel(focus.detailKey)
                ForEach(focus.primaryHandoffs, id: \.self) { kind in
                    WalletAction(key: "rights." + kind.rawValue,
                                 prominent: focus != .overview && kind == focus.primaryHandoffs.first,
                                 disabled: model.state.isRunning()) {
                        Task { receipt = await model.perform { try await $0.handoff(kind) } }
                    }
                }
            }
            if !focus.otherHandoffs.isEmpty {
                WalletCard {
                    DisclosureGroup(walletText("rights.otherChannels", language)) {
                        VStack(alignment: .leading, spacing: 10) {
                            ForEach(focus.otherHandoffs, id: \.self) { kind in
                                WalletAction(key: "rights." + kind.rawValue, prominent: false, disabled: model.state.isRunning()) {
                                    Task { receipt = await model.perform { try await $0.handoff(kind) } }
                                }
                            }
                        }
                        .padding(.top, 8)
                    }
                }
            }
            if let receipt { HandoffReceiptCard(receipt: receipt) }
            WalletProblem(model: model)
        }
        .navigationTitle(walletText(focus.titleKey, language))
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
