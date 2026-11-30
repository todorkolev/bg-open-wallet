import IOSWalletCore
import SwiftUI
import UniformTypeIdentifiers

struct MigrationView: View {
    let model: WalletViewModel
    @Environment(\.walletLanguage) private var language
    @State private var choices: [String: MigrationChoice] = [:]
    @State private var password = ""
    @State private var importPassword = ""
    @State private var output: JWEFile?
    @State private var ownerDigest = ""
    @State private var expectedDigest = ""
    @State private var saving = false
    @State private var importing = false
    @State private var saved = false
    @State private var results: [MigrationImportedItem] = []

    var body: some View {
        WalletCard {
            WalletSectionTitle("migration.export")
            if model.state.snapshot.documents.isEmpty {
                WalletStatus(key: "migration.empty", icon: "doc")
            } else {
                WalletLabel("migration.selection")
                ForEach(model.state.snapshot.documents) { document in
                    Picker(walletText("credential." + document.kind.rawValue, language), selection: Binding(
                        get: { choices[document.id] }, set: { choices[document.id] = $0 }
                    )) {
                        WalletLabel("migration.skip").tag(Optional<MigrationChoice>.none)
                        WalletLabel("migration.metadata").tag(Optional(MigrationChoice.metadataAndReissue))
                        if document.kind == .membership && document.count == 1 {
                            WalletLabel("migration.transfer").tag(Optional(MigrationChoice.fullTransfer))
                        }
                    }
                }
                SecureField(walletText("field.passphrase", language), text: $password)
                    .textContentType(nil).autocorrectionDisabled()
                WalletAction(key: "migration.authorize", icon: "lock.shield",
                             disabled: !isValidWalletPassphrase(password) || choices.isEmpty || model.state.isRunning()) { exportFile() }
            }
            if !ownerDigest.isEmpty {
                WalletField(key: "migration.ownerDigest", value: ownerDigest).textSelection(.enabled)
                WalletLabel("migration.ownerDigest.detail").font(.caption)
            }
            if saved { WalletStatus(key: "file.saved", icon: "checkmark.circle") }
        }
        WalletCard {
            WalletSectionTitle("migration.import")
            WalletLabel("migration.import.detail")
            TextField(walletText("migration.ownerDigest", language), text: $expectedDigest)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
                .accessibilityIdentifier("migration-owner-digest")
            SecureField(walletText("field.passphrase", language), text: $importPassword)
                .textContentType(nil).autocorrectionDisabled()
            WalletAction(key: "migration.open", icon: "folder",
                         disabled: expectedDigest.utf8.count != 64 || !isValidWalletPassphrase(importPassword) || model.state.isRunning()) {
                importing = true
            }
            ForEach(results, id: \.position) { item in
                Divider()
                WalletField(key: "field.disposition", value: walletText("disposition." + item.disposition.rawValue, language))
                if let reason = item.reason { WalletLabel(WalletIssuePresentation.localizationKey(for: reason.rawValue)) }
            }
        }
        .fileExporter(isPresented: $saving, document: output, contentType: .data, defaultFilename: "wallet-migration.jwe") { result in
            if case .success = result { saved = true }
            output = nil
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
            if case let .success(url) = result { importFile(url) }
        }
        .onDisappear { password = ""; importPassword = ""; output = nil }
    }

    private func exportFile() {
        let chosen = choices
        let initialPassphrase = Data(password.utf8)
        password = ""
        saved = false
        Task {
            var passphrase = initialPassphrase
            defer { passphrase.resetBytes(in: 0..<passphrase.count) }
            if let packet = await model.perform({ gateway in
                let challenge = try await gateway.authorizationChallenge(for: .migration(chosen))
                let proof = try await SecureEnclaveOperationFacade.authorize(
                    challenge: challenge, reason: walletText("migration.authorize", language),
                    unit: model.state.snapshot.units.first
                )
                return try await gateway.exportMigration(choices: chosen, passphrase: passphrase, authorization: proof)
            }) {
                ownerDigest = packet.ownerLock.objectSHA256
                output = JWEFile(bytes: packet.encryptedBytes)
                saving = true
            }
        }
    }

    private func importFile(_ url: URL) {
        let initialPassphrase = Data(importPassword.utf8)
        importPassword = ""
        let expected = expectedDigest
        results = []
        Task {
            var passphrase = initialPassphrase
            defer { passphrase.resetBytes(in: 0..<passphrase.count) }
            if let result = await model.perform({ gateway in
                let accessed = url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                let file = try FileHandle(forReadingFrom: url)
                defer { try? file.close() }
                let compact = try file.read(upToCount: TS10Migration.maximumBytes + 1) ?? Data()
                guard compact.count <= TS10Migration.maximumBytes else { throw MigrationReason.tooLarge }
                let lock = try MigrationOwnerLock(profileID: TS10Migration.profileID, schemaSHA256: TS10Migration.schemaDigest,
                                                  objectSHA256: expected)
                return try await gateway.importMigration(compact: compact, lock: lock, passphrase: passphrase)
            }) { results = result.items }
        }
    }
}
