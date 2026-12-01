import Foundation

extension SyntheticDemoGateway {
    var activityEntries: [WalletActivity] { Self.mergingActivity(vault.pendingActivity ?? [], into: journal.entries) }

    func updateVault(_ kind: ActivityKind, _ disposition: MigrationDisposition = .success, reason: String? = nil,
                     transactionID: String? = nil, _ change: (inout DemoVault) -> Void) throws {
        try updateVault(activities: [(kind, disposition, reason, transactionID)], change)
    }

    func updateVault(activities: [(kind: ActivityKind, disposition: MigrationDisposition, reason: String?, transactionID: String?)],
                     _ change: (inout DemoVault) -> Void) throws {
        let entries = try activities.map { try activity($0.kind, $0.disposition, reason: $0.reason, transactionID: $0.transactionID) }
        var next = vault
        change(&next)
        next.pendingActivity = (vault.pendingActivity ?? []) + entries
        try saveVault(next)

        // The vault already committed. Keep the receipt in its outbox until history accepts it.
        try? flushActivity()
    }

    func saveVault(_ next: DemoVault) throws {
        try storage.save(JSONEncoder().encode(next), partition: .vault)
        vault = next
    }

    static func mergingActivity(_ pending: [WalletActivity], into entries: [WalletActivity]) -> [WalletActivity] {
        var ids = Set(entries.map(\.id))
        return entries + pending.filter { ids.insert($0.id).inserted }
    }

    static func flushActivity(storage: any DemoWalletStorage, vault: inout DemoVault, journal: inout DemoActivityJournal) throws {
        guard let pending = vault.pendingActivity, !pending.isEmpty else { return }
        let entries = mergingActivity(pending, into: journal.entries)
        let encoder = JSONEncoder()
        if entries != journal.entries {
            var next = journal
            next.entries = entries
            try storage.save(encoder.encode(next), partition: .history)
            journal = next
        }

        var next = vault
        next.pendingActivity = nil
        try storage.save(encoder.encode(next), partition: .vault)
        vault = next
    }

    func flushActivity() throws {
        try Self.flushActivity(storage: storage, vault: &vault, journal: &journal)
    }

    func updateJournal(_ change: (inout DemoActivityJournal) -> Void) throws {
        try flushActivity()
        var next = journal
        change(&next)
        try storage.save(JSONEncoder().encode(next), partition: .history)
        journal = next
    }

    func record(_ kind: ActivityKind, _ disposition: MigrationDisposition = .success, reason: String? = nil,
                transactionID: String? = nil) throws {
        let entry = try activity(kind, disposition, reason: reason, transactionID: transactionID)
        try updateJournal { $0.entries.append(entry) }
    }

    private func activity(_ kind: ActivityKind, _ disposition: MigrationDisposition, reason: String?,
                          transactionID: String?) throws -> WalletActivity {
        WalletActivity(id: try transactionID ?? walletReference(), date: clock(), kind: kind,
                       disposition: disposition, reason: reason)
    }
}
