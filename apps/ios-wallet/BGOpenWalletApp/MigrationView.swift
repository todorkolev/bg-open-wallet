import IOSWalletCore
import SwiftUI
import UniformTypeIdentifiers

struct MigrationView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var choices: [String: MigrationChoice] = [:]
    @State private var password = ""
    @State private var confirmPassword = ""
    @State private var importPassword = ""
    @State private var output: JWEFile?
    @State private var pendingOwnerDigest = ""
    @State private var ownerDigest = ""
    @State private var expectedDigest = ""
    @State private var saving = false
    @State private var importing = false
    @State private var saved = false
    @State private var results: [MigrationImportedItem] = []

    private var normalizedExpectedDigest: String {
        expectedDigest.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    private var isValidExpectedDigest: Bool {
        normalizedExpectedDigest.count == 64 && normalizedExpectedDigest.unicodeScalars.allSatisfy { scalar in
            (48...57).contains(scalar.value) || (97...102).contains(scalar.value)
        }
    }

    private var passphraseMismatch: Bool {
        !confirmPassword.isEmpty && password != confirmPassword
    }

    var body: some View {
        WalletCard {
            WalletSectionTitle("migration.export")
            if model.state.snapshot.documents.isEmpty {
                WalletStatus(key: "migration.empty", icon: "doc")
            } else {
                WalletLabel("migration.selection")
                ForEach(Array(model.state.snapshot.documents.enumerated()), id: \.element.id) { index, document in
                    if index > 0 { Divider() }
                    LabeledContent {
                        Picker(documentTitle(document), selection: Binding(
                            get: { choices[document.id] }, set: { choices[document.id] = $0 }
                        )) {
                            WalletLabel("migration.skip").tag(Optional<MigrationChoice>.none)
                            WalletLabel("migration.metadata").tag(Optional(MigrationChoice.metadataAndReissue))
                            if document.kind == .membership && document.count == 1 {
                                WalletLabel("migration.transfer").tag(Optional(MigrationChoice.fullTransfer))
                            }
                        }
                        .labelsHidden()
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(documentTitle(document)).font(.subheadline.weight(.medium))
                            if let subtitle = documentSubtitle(document) {
                                Text(subtitle).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                WalletPassphraseField(text: $password, identifier: "migration-export-passphrase", isError: passphraseMismatch)
                WalletPassphraseField(labelKey: "field.passphraseConfirm", text: $confirmPassword,
                                      identifier: "migration-export-passphrase-confirm",
                                      isError: passphraseMismatch, showCounter: false)
                if passphraseMismatch {
                    WalletLabel("passphrase.mismatch").font(.caption).foregroundStyle(.red)
                }
                WalletAction(key: "migration.authorize", icon: "lock.shield",
                             disabled: !isValidWalletPassphrase(password) || password != confirmPassword ||
                                choices.isEmpty || model.state.isRunning()) { exportFile() }
            }
            if saved { WalletStatus(key: "file.saved", icon: "checkmark.circle", tint: .green) }
            if saved && !ownerDigest.isEmpty {
                HStack(alignment: .top, spacing: 8) {
                    WalletField(key: "migration.ownerDigest", value: ownerDigest)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    WalletCopyButton(value: ownerDigest)
                }
                WalletLabel("migration.ownerDigest.detail").font(.caption).foregroundStyle(.secondary)
            }
        }
        WalletCard {
            WalletSectionTitle("migration.import")
            WalletLabel("migration.import.detail")
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    WalletLabel("migration.ownerDigest")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("\(normalizedExpectedDigest.count) / 64")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(isValidExpectedDigest ? .green : .secondary)
                }
                TextField(walletText("migration.ownerDigest", language), text: $expectedDigest)
                    .font(.footnote.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .padding(12)
                    .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
                    .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.secondary.opacity(0.35)))
                    .accessibilityIdentifier("migration-owner-digest")
            }
            WalletPassphraseField(text: $importPassword, identifier: "migration-import-passphrase")
            WalletAction(key: "migration.open", icon: "folder",
                         disabled: !isValidExpectedDigest || !isValidWalletPassphrase(importPassword) || model.state.isRunning()) {
                importing = true
            }
            ForEach(results, id: \.position) { item in
                Divider()
                WalletField(key: "field.document", value: importedDocumentName(item.credentialType))
                WalletField(key: "field.disposition", value: walletText("disposition." + item.disposition.rawValue, language))
                if let reason = item.reason {
                    WalletLabel(WalletIssuePresentation.localizationKey(for: reason.rawValue))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .fileExporter(
            isPresented: $saving,
            document: output,
            contentType: .data,
            defaultFilename: "wallet-migration.jwe",
            onCompletion: { result in
                switch result {
                case .success:
                    ownerDigest = pendingOwnerDigest
                    saved = true
                case let .failure(error):
                    model.reportIssue(error)
                }
                pendingOwnerDigest = ""
                output = nil
            },
            onCancellation: {
                pendingOwnerDigest = ""
                output = nil
            }
        )
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
            switch result {
            case let .success(url): importFile(url)
            case let .failure(error): model.reportIssue(error)
            }
        }
        .onDisappear { password = ""; confirmPassword = ""; importPassword = ""; pendingOwnerDigest = ""; output = nil }
    }

    private func documentTitle(_ document: WalletDocument) -> String {
        walletText("credential." + document.kind.rawValue, language)
    }

    private func documentSubtitle(_ document: WalletDocument) -> String? {
        guard document.kind == .membership else { return nil }
        return document.issuerLocalizationKey.map { walletText($0, language, fallback: document.issuer) } ?? document.issuer
    }

    private func importedDocumentName(_ type: String?) -> String {
        switch type {
        case "eu.europa.ec.eudi.pid.1": walletText("credential.pid", language)
        case "org.iso.18013.5.1.mDL": walletText("credential.mdl", language)
        case "urn:eudi:ehic:1": walletText("credential.ehic", language)
        case DisclosureMinimizer.ageDocumentType: walletText("credential.age", language)
        case "SyntheticMembershipCredential", "urn:bg-open-wallet:synthetic:demo-membership:1":
            walletText("credential.membership", language)
        case let value? where !value.isEmpty: value
        default: walletText("claim.unknown", language)
        }
    }

    private func exportFile() {
        let chosen = choices
        let passphraseBuffer = SecretBuffer(utf8: password)
        password = ""
        confirmPassword = ""
        saved = false
        ownerDigest = ""
        pendingOwnerDigest = ""
        Task {
            defer { passphraseBuffer.erase() }
            if let packet = await model.perform({ gateway in
                let challenge = try await gateway.authorizationChallenge(for: .migration(chosen))
                let proof = try await SecureEnclaveOperationFacade.authorize(
                    challenge: challenge, reason: walletText("migration.authorize", language),
                    unit: model.state.snapshot.units.first
                )
                return try await gateway.exportMigration(
                    choices: chosen, passphrase: passphraseBuffer.unsafeUnownedDataView, authorization: proof
                )
            }) {
                pendingOwnerDigest = packet.ownerLock.objectSHA256
                output = JWEFile(bytes: packet.encryptedBytes)
                saving = true
            }
        }
    }

    private func importFile(_ url: URL) {
        let passphraseBuffer = SecretBuffer(utf8: importPassword)
        importPassword = ""
        let expected = normalizedExpectedDigest
        results = []
        Task {
            defer { passphraseBuffer.erase() }
            if let result = await model.perform({ gateway in
                let compact = try await Task.detached(priority: .userInitiated) {
                    let accessed = url.startAccessingSecurityScopedResource()
                    defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                    let file = try FileHandle(forReadingFrom: url)
                    defer { try? file.close() }
                    let bytes = try file.read(upToCount: TS10Migration.maximumBytes + 1) ?? Data()
                    guard bytes.count <= TS10Migration.maximumBytes else { throw MigrationReason.tooLarge }
                    return bytes
                }.value
                try Task.checkCancellation()
                let lock = try MigrationOwnerLock(profileID: TS10Migration.profileID, schemaSHA256: TS10Migration.schemaDigest,
                                                  objectSHA256: expected)
                return try await gateway.importMigration(compact: compact, lock: lock, passphrase: passphraseBuffer.unsafeUnownedDataView)
            }) { results = result.items }
        }
    }
}
