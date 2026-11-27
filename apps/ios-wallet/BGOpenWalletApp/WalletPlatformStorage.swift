import CryptoKit
import Foundation
import IOSWalletCore
import Security

final class WalletPlatformStorage: DemoWalletStorage {
    private let directory: URL
    private let lock = NSLock()
    private let key: SymmetricKey

    init() throws {
        let root = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                               appropriateFor: nil, create: true)
        var destination = root.appendingPathComponent("SyntheticWallet", isDirectory: true)
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true,
                                                attributes: [.protectionKey: FileProtectionType.complete])
        var storagePolicy = URLResourceValues()
        storagePolicy.isExcludedFromBackup = true
        try destination.setResourceValues(storagePolicy)
        directory = destination
        key = try Self.keychainKey()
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
        Data(("bg.openwallet.demo.v1:" + partition.rawValue).utf8)
    }

    private static func keychainKey() throws -> SymmetricKey {
        let identity: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrService: "bg.openwallet.synthetic",
            kSecAttrAccount: "demo-wallet-storage", kSecAttrSynchronizable: false,
        ]
        var lookup = identity
        lookup[kSecReturnData] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(lookup as CFDictionary, &result)
        if status == errSecSuccess, let bytes = result as? Data, bytes.count == 32 { return SymmetricKey(data: bytes) }
        guard status == errSecItemNotFound else { throw WalletIssue.storage }
        let key = SymmetricKey(size: .bits256)
        var attributes = identity
        attributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        attributes[kSecValueData] = key.withUnsafeBytes { Data($0) }
        guard SecItemAdd(attributes as CFDictionary, nil) == errSecSuccess else { throw WalletIssue.storage }
        return key
    }
}

final class WalletPlatformCatalogueCheckpoints: CatalogueCheckpointStore {
    private let storage: WalletPlatformStorage
    private let lock = NSLock()

    init(storage: WalletPlatformStorage) { self.storage = storage }

    func read() throws -> CatalogueCheckpoint? { try lock.withLock { try load() } }

    func commit(expected: CatalogueCheckpoint?, next: CatalogueCheckpoint) throws -> Bool {
        try lock.withLock {
            guard try load() == expected else { return false }
            try storage.save(JSONEncoder().encode(next), partition: .catalogue)
            return true
        }
    }

    private func load() throws -> CatalogueCheckpoint? {
        guard let bytes = try storage.load(.catalogue) else { return nil }
        return try JSONDecoder().decode(CatalogueCheckpoint.self, from: bytes)
    }
}
