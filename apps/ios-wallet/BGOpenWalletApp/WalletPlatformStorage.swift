import CryptoKit
import Foundation
import IOSWalletCore
import Security

final class WalletPlatformStorage: DemoWalletStorage {
    #if PRODUCTION_BUILD
    private static let storageDirectoryName = "BGOpenWallet"
    private static let storageAADPrefix = "bg.openwallet.wallet.v1:"
    private static let keychainService = "bg.openwallet.wallet"
    private static let keychainAccount = "wallet-storage"
    #else
    private static let storageDirectoryName = "SyntheticWallet"
    private static let storageAADPrefix = "bg.openwallet.demo.v1:"
    private static let keychainService = "bg.openwallet.synthetic"
    private static let keychainAccount = "demo-wallet-storage"
    #endif

    private let directory: URL
    private let lock = NSLock()
    private let key: SymmetricKey

    init() throws {
        let root = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                               appropriateFor: nil, create: true)
        var destination = root.appendingPathComponent(Self.storageDirectoryName, isDirectory: true)
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true,
                                                attributes: [.protectionKey: FileProtectionType.complete])
        var storagePolicy = URLResourceValues()
        storagePolicy.isExcludedFromBackup = true
        try destination.setResourceValues(storagePolicy)
        directory = destination
        key = try Self.keychainKey(in: destination)
    }

    func load(_ partition: DemoWalletPartition) throws -> Data? {
        try lock.withLock {
            let url = file(partition)
            guard FileManager.default.fileExists(atPath: url.path) else { return nil }
            let bytes = try Data(contentsOf: url)
            do { return try AES.GCM.open(AES.GCM.SealedBox(combined: bytes), using: key, authenticating: aad(partition)) }
            catch { throw DemoWalletStorageError.corruptPartition }
        }
    }

    func save(_ bytes: Data, partition: DemoWalletPartition) throws {
        try lock.withLock {
            guard let ciphertext = try AES.GCM.seal(bytes, using: key, authenticating: aad(partition)).combined
            else { throw WalletIssue.storage }
            try ciphertext.write(to: file(partition), options: [.atomic, .completeFileProtection])
        }
    }

    func quarantineHistory() throws -> WalletQuarantine? {
        try lock.withLock {
            let original = file(.history)
            guard FileManager.default.fileExists(atPath: original.path) else { return nil }
            let bytes = try Data(contentsOf: original, options: [.mappedIfSafe])
            let digest = try WalletEncoding.sha256Hex(bytes)
            let destination = directory.appendingPathComponent("history-" + digest + ".quarantine")
            if FileManager.default.fileExists(atPath: destination.path) { try FileManager.default.removeItem(at: original) }
            else { try FileManager.default.moveItem(at: original, to: destination) }
            return WalletQuarantine(digest: digest, size: bytes.count)
        }
    }

    private func file(_ partition: DemoWalletPartition) -> URL {
        directory.appendingPathComponent(partition.rawValue + ".sealed")
    }

    private func aad(_ partition: DemoWalletPartition) -> Data {
        Data((Self.storageAADPrefix + partition.rawValue).utf8)
    }

    private static func keychainKey(in directory: URL) throws -> SymmetricKey {
        let identity: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrService: Self.keychainService,
            kSecAttrAccount: Self.keychainAccount, kSecAttrSynchronizable: false,
        ]
        var lookup = identity
        lookup[kSecReturnData] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(lookup as CFDictionary, &result)
        if status == errSecSuccess, var bytes = result as? Data, bytes.count == 32 {
            defer { bytes.resetBytes(in: 0..<bytes.count) }
            return SymmetricKey(data: bytes)
        }
        guard status == errSecItemNotFound else { throw WalletIssue.storage }
        let existing = (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []
        if existing.contains(where: { $0.hasSuffix(".sealed") }) { throw WalletIssue.storage }
        let key = SymmetricKey(size: .bits256)
        var raw = key.withUnsafeBytes { Data($0) }
        defer { raw.resetBytes(in: 0..<raw.count) }
        var attributes = identity
        attributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        attributes[kSecValueData] = raw
        guard SecItemAdd(attributes as CFDictionary, nil) == errSecSuccess else { throw WalletIssue.storage }
        return key
    }
}

final class WalletPlatformCatalogueCheckpoints: CatalogueCheckpointStore {
    private let storage: WalletPlatformStorage
    private let scopeKey: String
    private let lock = NSLock()

    init(storage: WalletPlatformStorage, runID: String = "", releaseKeyFingerprint: String = "") {
        self.storage = storage
        self.scopeKey = "\(runID)|\(releaseKeyFingerprint)"
    }

    func read() throws -> CatalogueCheckpoint? { try lock.withLock { try loadAll()[scopeKey] } }

    func commit(expected: CatalogueCheckpoint?, next: CatalogueCheckpoint) throws -> Bool {
        try lock.withLock {
            var all = try loadAll()
            guard all[scopeKey] == expected else { return false }
            all[scopeKey] = next
            try storage.save(JSONEncoder().encode(all), partition: .catalogue)
            return true
        }
    }

    private func loadAll() throws -> [String: CatalogueCheckpoint] {
        guard let bytes = try storage.load(.catalogue) else { return [:] }
        if let map = try? JSONDecoder().decode([String: CatalogueCheckpoint].self, from: bytes) {
            return map
        }
        let legacy = try JSONDecoder().decode(CatalogueCheckpoint.self, from: bytes)
        let legacyKey = (legacy.runID == nil && legacy.releaseKeyFingerprint == nil)
            ? scopeKey
            : "\(legacy.runID ?? "")|\(legacy.releaseKeyFingerprint ?? "")"
        return [legacyKey: legacy]
    }
}

final class WalletPlatformPidBatchPoolStore: PidBatchPoolPersistence, @unchecked Sendable {
    private let storage: WalletPlatformStorage
    private let lock = NSLock()

    init(storage: WalletPlatformStorage) {
        self.storage = storage
    }

    func load() throws -> PidBatchPoolSnapshot? {
        try lock.withLock {
            guard var bytes = try storage.load(.pidBatchPool) else { return nil }
            defer { bytes.resetBytes(in: bytes.indices) }
            return try JSONDecoder().decode(PidBatchPoolSnapshot.self, from: bytes)
        }
    }

    func save(_ snapshot: PidBatchPoolSnapshot) throws {
        try lock.withLock {
            var encoded = try JSONEncoder().encode(snapshot)
            defer { encoded.resetBytes(in: encoded.indices) }
            try storage.save(encoded, partition: .pidBatchPool)
        }
    }
}
