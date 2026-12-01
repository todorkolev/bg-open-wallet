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
    @Environment(\.colorScheme) private var scheme
    @State private var filter: HistoryCategory = .all

    var body: some View {
        let activeFilter: HistoryCategory = model.state.snapshot.history.count > 1 ? filter : .all
        let filtered = model.state.snapshot.history.filter { activeFilter.matches($0.kind) }
        WalletPage {
            WalletProblem(model: model)
            WalletCard {
                WalletSectionTitle("history.retention")
                WalletLabel("history.retention.detail")
                if !model.state.snapshot.history.isEmpty {
                    WalletRow(key: "history.export", icon: "lock.doc") { model.open(.historyExport) }
                }
            }
            if model.state.snapshot.history.isEmpty {
                WalletCard {
                    WalletLabel("history.empty").foregroundStyle(.secondary)
                }
            } else {
                if model.state.snapshot.history.count > 1 {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            ForEach(HistoryCategory.allCases, id: \.self) { category in
                                let selected = filter == category
                                Button { filter = category } label: {
                                    WalletLabel("history.filter." + category.rawValue)
                                        .font(.subheadline.weight(.semibold))
                                        .padding(.horizontal, 14)
                                        .padding(.vertical, 8)
                                        .background(
                                            selected ? WalletTheme.accent(scheme) : Color(.secondarySystemGroupedBackground),
                                            in: Capsule()
                                        )
                                        .foregroundStyle(selected ? (scheme == .dark ? WalletTheme.navy : .white) : .primary)
                                        .overlay(Capsule().strokeBorder(selected ? .clear : .primary.opacity(0.12)))
                                }
                                .buttonStyle(.plain)
                                .accessibilityAddTraits(selected ? .isSelected : [])
                            }
                        }
                        .padding(.vertical, 2)
                    }
                    .accessibilityIdentifier("history-filter")
                }
                if filtered.isEmpty {
                    WalletCard {
                        WalletLabel("history.filter.empty").foregroundStyle(.secondary)
                    }
                } else {
                    ForEach(filtered) { entry in
                        Button { model.open(.activity(entry.id)) } label: {
                            WalletCard { ActivitySummary(entry: entry, showChevron: true) }
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("activity-" + entry.kind.rawValue)
                    }
                }
            }
            if let quarantine = model.state.snapshot.quarantine {
                WalletCard {
                    WalletStatus(key: "history.quarantined", icon: "exclamationmark.shield", tint: .orange)
                    WalletField(key: "field.digest", value: quarantine.digest)
                    WalletField(key: "field.bytes", value: quarantine.size.formatted())
                    WalletLabel("history.quarantine.detail")
                }
            }
        }
    }
}

struct ActivitySummary: View {
    let entry: WalletActivity
    var showChevron = false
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
                WalletStatus(key: "disposition." + entry.disposition.rawValue, icon: dispositionIcon, tint: dispositionTint)
            }
            if showChevron {
                Spacer(minLength: 4)
                Image(systemName: "chevron.forward")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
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

    private var dispositionTint: Color {
        switch entry.disposition {
        case .success: .green
        case .pending: .orange
        case .failure: .red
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
            WalletProblem(model: model)
            if let entry = model.state.snapshot.history.first(where: { $0.id == id }) {
                WalletCard {
                    ActivitySummary(entry: entry)
                    if let reason = entry.reason {
                        WalletField(key: "field.reason", value: walletText(WalletIssuePresentation.localizationKey(for: reason), language))
                    }
                    DisclosureGroup(walletText("details.technical", language)) {
                        WalletField(key: "field.reference", value: entry.id)
                            .textSelection(.enabled)
                            .padding(.top, 8)
                    }
                }
                WalletAction(key: "history.delete", icon: "trash", prominent: false,
                             disabled: model.state.isRunning(), destructive: true) { confirm = true }
            } else {
                WalletCard {
                    WalletStatus(key: "history.unavailable", icon: "clock", tint: .secondary)
                }
                .task { dismiss() }
            }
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
    @State private var confirmPassword = ""
    @State private var output: JWEFile?
    @State private var saving = false
    @State private var saved = false

    private var passphraseMismatch: Bool {
        !confirmPassword.isEmpty && password != confirmPassword
    }

    var body: some View {
        WalletPage {
            WalletProblem(model: model)
            WalletCard {
                if model.state.snapshot.history.isEmpty {
                    WalletStatus(key: "history.empty", icon: "clock")
                } else {
                    let allIDs = Set(model.state.snapshot.history.map(\.id))
                    let allSelected = !allIDs.isEmpty && allIDs.isSubset(of: scope)
                    HStack {
                        WalletSectionTitle("history.export")
                        Spacer()
                        if model.state.snapshot.history.count > 1 {
                            Button {
                                scope = allSelected ? [] : allIDs
                            } label: {
                                WalletLabel(allSelected ? "disclosure.clearAll" : "disclosure.selectAll")
                                    .font(.subheadline.weight(.semibold))
                            }
                            .disabled(model.state.isRunning())
                        }
                    }
                    WalletLabel("history.export.detail")
                    ForEach(model.state.snapshot.history) { entry in
                        Toggle(isOn: Binding(get: { scope.contains(entry.id) }, set: { value in
                            if value { scope.insert(entry.id) } else { scope.remove(entry.id) }
                        })) {
                            WalletLabel("activity." + entry.kind.rawValue)
                            Text(entry.date, format: .dateTime.day().month().hour().minute())
                        }
                    }
                    WalletPassphraseField(text: $password, identifier: "history-export-passphrase", isError: passphraseMismatch)
                    WalletPassphraseField(
                        labelKey: "field.passphraseConfirm",
                        text: $confirmPassword,
                        identifier: "history-export-passphrase-confirm",
                        isError: passphraseMismatch,
                        showCounter: false
                    )
                    if passphraseMismatch {
                        WalletLabel("passphrase.mismatch").font(.caption).foregroundStyle(.red)
                    }
                    WalletAction(key: "history.export.authorize", icon: "lock.shield",
                                 disabled: scope.isEmpty || !isValidWalletPassphrase(password) || password != confirmPassword ||
                                    model.state.isRunning()) { exportFile() }
                    if saved { WalletStatus(key: "file.saved", icon: "checkmark.circle", tint: .green) }
                }
            }
        }
        .navigationTitle(walletText("history.export", language))
        .navigationBarTitleDisplayMode(.inline)
        .fileExporter(
            isPresented: $saving,
            document: output,
            contentType: .data,
            defaultFilename: "wallet-history.jwe",
            onCompletion: { result in
                switch result {
                case .success: saved = true
                case let .failure(error): model.reportIssue(error)
                }
                output = nil
            },
            onCancellation: {
                output = nil
            }
        )
        .onDisappear { password = ""; confirmPassword = ""; output = nil }
    }

    private func exportFile() {
        let selection = scope
        let passphraseBuffer = SecretBuffer(utf8: password)
        password = ""
        confirmPassword = ""
        saved = false
        Task {
            defer { passphraseBuffer.erase() }
            if let bytes = await model.perform({ gateway in
                let challenge = try await gateway.authorizationChallenge(for: .history(selection))
                let proof = try await SecureEnclaveOperationFacade.authorize(
                    challenge: challenge, reason: walletText("history.export.authorize", language),
                    unit: model.state.snapshot.units.first
                )
                return try await gateway.exportHistory(
                    scope: selection, passphrase: passphraseBuffer.unsafeUnownedDataView, authorization: proof
                )
            }) {
                output = JWEFile(bytes: bytes)
                saving = true
            }
        }
    }
}

extension WalletRightsFocus {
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
    var focus: WalletRightsFocus = .overview
    @Environment(\.walletLanguage) private var language
    @State private var receipt: WalletHandoffResult?

    var body: some View {
        WalletPage {
            WalletProblem(model: model)
            WalletCard {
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
            HStack(alignment: .top, spacing: 8) {
                WalletField(key: "field.reference", value: receipt.reference)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                WalletCopyButton(value: receipt.reference)
            }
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
