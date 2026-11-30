import Foundation

public struct HistoryExportMetadata: Equatable, Sendable {
    public let profileID: String
    public let schemaVersion: Int
    public let createdAt: String
    public let selectedRecordIDs: [String]

    public init(profileID: String, schemaVersion: Int, createdAt: String, selectedRecordIDs: [String]) {
        self.profileID = profileID
        self.schemaVersion = schemaVersion
        self.createdAt = createdAt
        self.selectedRecordIDs = selectedRecordIDs
    }
}

public protocol RandomOctets {
    mutating func next(count: Int) throws -> Data
}

public struct OSRandomOctets: RandomOctets {
    public init() {}

    public mutating func next(count: Int) throws -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    }
}

public enum SyntheticHistoryExport {
    public static let profileID = "synthetic-history-export-v1"
    public static let activeProfileID = "onboarding-synthetic-v1"
    public static let schemaVersion = 1
    public static let algorithm = "PBES2-HS256+A128KW"
    public static let encryption = "A128GCM"
    public static let iterationCount = 600_000
    public static let mediaType = "application/vnd.bg-open-wallet.synthetic-history-export.v1+jwe"
    public static let maximumHeaderBytes = 4_096
    public static let maximumPlaintextBytes = 1_048_576
    public static let maximumFileBytes = 2_097_152

    private static let scopeDomain = "BGOW_HISTORY_EXPORT_SCOPE_V1"
    private static let headerFields: Set<String> = [
        "alg", "enc", "p2s", "p2c", "typ", "crit", "profile_id",
        "schema_version", "created_at", "scope_digest",
    ]
    private static let plaintextFields: Set<String> = [
        "schema_version", "profile_id", "created_at", "selected_record_ids",
    ]
    private static let criticalFields = ["profile_id", "schema_version", "created_at", "scope_digest"]

    public static func pbes2SaltInput(p2s: Data) throws -> Data {
        try requireContract(p2s.count == 16, "p2s must be exactly 16 octets")
        return Data(algorithm.utf8) + Data([0]) + p2s
    }

    public static func deriveFixtureKey(passwordUTF8: Data, p2s: Data) throws -> Data {
        var password = try validatedPassword(passwordUTF8)
        defer { password.eraseWalletBytes() }
        return try WalletCrypto.pbkdf2SHA256(
            password: password, salt: pbes2SaltInput(p2s: p2s),
            iterations: iterationCount, bytes: 16
        )
    }

    public static func exportBytes<R: RandomOctets>(
        metadata: HistoryExportMetadata, passwordUTF8: Data, random: inout R
    ) throws -> Data {
        var result = Data()
        try export(metadata: metadata, passwordUTF8: passwordUTF8, random: &random) { result.append($0) }
        return result
    }

    /// The caller supplies the sink. The codec has no path, URL, Files, share,
    /// cache or database capability and emits compact-JWE chunks directly.
    public static func export<R: RandomOctets>(
        metadata: HistoryExportMetadata,
        passwordUTF8: Data,
        random: inout R,
        write: (Data) throws -> Void
    ) throws {
        try validate(metadata)
        var password = try validatedPassword(passwordUTF8)
        defer { password.eraseWalletBytes() }
        let p2s = try random.next(count: 16)
        let iv = try random.next(count: 12)
        var contentKey = try random.next(count: 16)
        defer { contentKey.eraseWalletBytes() }
        try requireContract(p2s.count == 16, "CSPRNG returned wrong p2s size")
        try requireContract(iv.count == 12, "CSPRNG returned wrong IV size")
        try requireContract(contentKey.count == 16, "CSPRNG returned wrong CEK size")

        let scopeDigest = try scopeDigest(metadata.selectedRecordIDs)
        let header = try CanonicalJSON.encode([
            "alg": algorithm,
            "enc": encryption,
            "p2s": WalletEncoding.base64URL(p2s),
            "p2c": iterationCount,
            "typ": mediaType,
            "crit": criticalFields,
            "profile_id": metadata.profileID,
            "schema_version": metadata.schemaVersion,
            "created_at": metadata.createdAt,
            "scope_digest": scopeDigest,
        ])
        try requireContract(header.count <= maximumHeaderBytes, "protected header exceeds limit")
        let protectedSegment = WalletEncoding.base64URL(header)
        var plaintext = try CanonicalJSON.encode([
            "schema_version": metadata.schemaVersion,
            "profile_id": metadata.profileID,
            "created_at": metadata.createdAt,
            "selected_record_ids": metadata.selectedRecordIDs,
        ])
        defer { plaintext.eraseWalletBytes() }
        try requireContract(plaintext.count <= maximumPlaintextBytes, "plaintext exceeds limit")

        var keyEncryptionKey = try WalletCrypto.pbkdf2SHA256(
            password: password, salt: pbes2SaltInput(p2s: p2s), iterations: iterationCount, bytes: 16
        )
        defer { keyEncryptionKey.eraseWalletBytes() }
        let wrappedKey = try WalletCrypto.aesWrap(key: keyEncryptionKey, plaintextKey: contentKey)
        let encrypted = try WalletCrypto.aesGCMEncrypt(
            key: contentKey, iv: iv, aad: Data(protectedSegment.utf8), plaintext: plaintext
        )
        let segments = [
            protectedSegment,
            WalletEncoding.base64URL(wrappedKey),
            WalletEncoding.base64URL(iv),
            WalletEncoding.base64URL(encrypted.0),
            WalletEncoding.base64URL(encrypted.1),
        ]
        let exactSize = segments.reduce(4) { $0 + $1.utf8.count }
        try requireContract(exactSize <= maximumFileBytes, "compact JWE exceeds limit")
        for index in segments.indices {
            if index > 0 { try write(Data([0x2e])) }
            try write(Data(segments[index].utf8))
        }
    }

    /// The caller supplies one bounded read. Structural and cryptographic-shape
    /// validation finishes before `passwordProvider` is invoked.
    public static func importStream(
        read: (_ maximumBytes: Int) throws -> Data,
        passwordProvider: () throws -> Data
    ) throws -> HistoryExportMetadata {
        let compact = try read(maximumFileBytes + 1)
        try requireContract(compact.count <= maximumFileBytes, "compact JWE exceeds limit")
        try requireContract(compact.allSatisfy { (0x21...0x7e).contains($0) }, "compact JWE must be visible ASCII")
        guard let compactString = String(data: compact, encoding: .ascii) else {
            throw WalletContractError.rejected("compact JWE is not ASCII")
        }
        let segments = compactString.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        try requireContract(segments.count == 5 && segments.allSatisfy { !$0.isEmpty }, "compact JWE must contain exactly five segments")

        let headerBytes = try WalletEncoding.decodeBase64URL(segments[0], field: "protected header")
        try requireContract(headerBytes.count <= maximumHeaderBytes, "protected header exceeds limit")
        let header = try CanonicalJSON.parseObject(headerBytes, field: "protected header")
        try requireContract(Set(header.keys) == headerFields, "protected header fields are not exact")
        let headerAlgorithm = try CanonicalJSON.string(header, "alg")
        let headerEncryption = try CanonicalJSON.string(header, "enc")
        let headerIterations = try CanonicalJSON.integer(header, "p2c")
        let headerType = try CanonicalJSON.string(header, "typ")
        let headerCriticalFields = try CanonicalJSON.strings(header, "crit")
        let headerProfileID = try CanonicalJSON.string(header, "profile_id")
        let headerSchemaVersion = try CanonicalJSON.integer(header, "schema_version")
        try requireContract(headerAlgorithm == algorithm, "wrong JWE alg")
        try requireContract(headerEncryption == encryption, "wrong JWE enc")
        try requireContract(headerIterations == iterationCount, "wrong JWE p2c")
        try requireContract(headerType == mediaType, "wrong JWE typ")
        try requireContract(headerCriticalFields == criticalFields, "wrong JWE crit")
        try requireContract(headerProfileID == activeProfileID, "wrong profile_id")
        try requireContract(headerSchemaVersion == schemaVersion, "wrong schema_version")
        let headerCreatedAt = try CanonicalJSON.string(header, "created_at")
        try WalletEncoding.requireUTCSeconds(headerCreatedAt)
        let headerScopeDigest = try CanonicalJSON.string(header, "scope_digest")
        try requireContract(headerScopeDigest.count == 64, "scope_digest has wrong length")
        _ = try WalletEncoding.decodeHex(headerScopeDigest, field: "scope_digest")

        let p2s = try WalletEncoding.decodeBase64URL(try CanonicalJSON.string(header, "p2s"), field: "p2s")
        try requireContract(p2s.count == 16, "p2s must decode to exactly 16 octets")
        let wrappedKey = try WalletEncoding.decodeBase64URL(segments[1], field: "encrypted key")
        try requireContract(wrappedKey.count == 24, "encrypted key has wrong size")
        let iv = try WalletEncoding.decodeBase64URL(segments[2], field: "IV")
        try requireContract(iv.count == 12, "IV must be 96 bits")
        let ciphertext = try WalletEncoding.decodeBase64URL(segments[3], field: "ciphertext")
        try requireContract(ciphertext.count <= maximumPlaintextBytes, "ciphertext exceeds plaintext limit")
        let tag = try WalletEncoding.decodeBase64URL(segments[4], field: "authentication tag")
        try requireContract(tag.count == 16, "authentication tag must be 128 bits")

        var rawPassword = try passwordProvider()
        defer { rawPassword.eraseWalletBytes() }
        var password = try validatedPassword(rawPassword)
        defer { password.eraseWalletBytes() }
        var keyEncryptionKey = try WalletCrypto.pbkdf2SHA256(
            password: password, salt: pbes2SaltInput(p2s: p2s), iterations: iterationCount, bytes: 16
        )
        defer { keyEncryptionKey.eraseWalletBytes() }
        var contentKey = try WalletCrypto.aesUnwrap(key: keyEncryptionKey, wrappedKey: wrappedKey)
        defer { contentKey.eraseWalletBytes() }
        var plaintextBytes = try WalletCrypto.aesGCMDecrypt(
            key: contentKey, iv: iv, aad: Data(segments[0].utf8), ciphertext: ciphertext, tag: tag
        )
        defer { plaintextBytes.eraseWalletBytes() }
        try requireContract(plaintextBytes.count <= maximumPlaintextBytes, "plaintext exceeds limit")
        let plaintext = try CanonicalJSON.parseObject(plaintextBytes, field: "plaintext")
        try requireContract(Set(plaintext.keys) == plaintextFields, "plaintext fields are not exact")
        let metadata = HistoryExportMetadata(
            profileID: try CanonicalJSON.string(plaintext, "profile_id"),
            schemaVersion: try CanonicalJSON.integer(plaintext, "schema_version"),
            createdAt: try CanonicalJSON.string(plaintext, "created_at"),
            selectedRecordIDs: try CanonicalJSON.strings(plaintext, "selected_record_ids")
        )
        try validate(metadata)
        try requireContract(metadata.profileID == activeProfileID, "profile metadata mismatch")
        try requireContract(metadata.schemaVersion == schemaVersion, "schema metadata mismatch")
        try requireContract(metadata.createdAt == headerCreatedAt, "created_at metadata mismatch")
        let plaintextScopeDigest = try scopeDigest(metadata.selectedRecordIDs)
        try requireContract(plaintextScopeDigest == headerScopeDigest, "scope digest mismatch")
        return metadata
    }

    public static func importBytes(
        _ compact: Data, passwordProvider: () throws -> Data
    ) throws -> HistoryExportMetadata {
        try importStream(read: { maximum in
            try requireContract(compact.count <= maximum, "compact JWE exceeds bounded read")
            return compact
        }, passwordProvider: passwordProvider)
    }

    private static func validatedPassword(_ passwordUTF8: Data) throws -> Data {
        guard let decoded = String(data: passwordUTF8, encoding: .utf8) else {
            throw WalletContractError.rejected("password is invalid UTF-8")
        }
        let normalized = decoded.precomposedStringWithCanonicalMapping
        let scalarCount = normalized.unicodeScalars.count
        try requireContract((14...128).contains(scalarCount), "password must contain 14...128 Unicode scalar values after NFC")
        try requireContract(normalized.unicodeScalars.allSatisfy {
            !((0x00...0x1f).contains($0.value) || (0x7f...0x9f).contains($0.value))
        }, "password contains C0/C1 control")
        let bytes = Data(normalized.utf8)
        try requireContract(bytes.count <= 512, "password exceeds 512 UTF-8 bytes")
        return bytes
    }

    private static func validate(_ metadata: HistoryExportMetadata) throws {
        try requireContract(metadata.profileID == activeProfileID, "profile_id must be \(activeProfileID)")
        try requireContract(metadata.schemaVersion == schemaVersion, "schema_version must be \(schemaVersion)")
        try WalletEncoding.requireUTCSeconds(metadata.createdAt)
        try requireContract((1...10_000).contains(metadata.selectedRecordIDs.count), "selected record count is out of range")
        for (index, id) in metadata.selectedRecordIDs.enumerated() {
            try WalletEncoding.requireVisibleASCII(id, bytes: 1...128, field: "selected_record_ids[\(index)]")
        }
        let sorted = metadata.selectedRecordIDs.sorted { Data($0.utf8).lexicographicallyPrecedes(Data($1.utf8)) }
        try requireContract(metadata.selectedRecordIDs == sorted, "selected_record_ids are not UTF-8 lexicographically ascending")
        try requireContract(Set(sorted).count == sorted.count, "selected_record_ids are not unique")
    }

    private static func scopeDigest(_ identifiers: [String]) throws -> String {
        let bytes = try CanonicalJSON.encode([
            "domain": scopeDomain,
            "selected_record_ids": identifiers,
        ])
        return WalletEncoding.lowercaseHex(try WalletCrypto.sha256(bytes))
    }
}
