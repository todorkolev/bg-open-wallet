import Foundation

public enum RunScopedIdentity {
    public static func bundleID(runID: String) throws -> String {
        let bytes = try WalletEncoding.decodeBase64URL(runID, field: "run_id")
        try requireContract(bytes.count == 16 && runID.utf8.count == 22, "run_id must encode exactly 16 octets")
        return "bg.openwallet.synthetic.r\(WalletEncoding.lowercaseHex(bytes)).wallet"
    }
}

public enum DistributionManifestUse: String, CaseIterable, Sendable {
    case managerPolicyOnly = "MANAGER_POLICY_ONLY"
}

public enum ArchiveMemberKind: Sendable { case directory, regularFile }

public struct ArchiveMember: Sendable {
    public let path: String
    public let kind: ArchiveMemberKind
    public let contents: Data

    public init(path: String, kind: ArchiveMemberKind, contents: Data = Data()) {
        self.path = path
        self.kind = kind
        self.contents = contents
    }
}

public enum DeterministicAppTar {
    private static let blockSize = 512

    public static func build(_ members: [ArchiveMember]) throws -> Data {
        try validateTree(members)
        var result = Data()
        for member in members {
            result.append(try header(for: member))
            if member.kind == .regularFile {
                result.append(member.contents)
                let padding = (blockSize - member.contents.count % blockSize) % blockSize
                result.append(Data(repeating: 0, count: padding))
            }
        }
        result.append(Data(repeating: 0, count: blockSize * 2))
        return result
    }

    public static func verify(_ bytes: Data) throws -> [ArchiveMember] {
        try requireContract(bytes.count >= blockSize * 3 && bytes.count.isMultiple(of: blockSize), "ustar is not block aligned")
        try requireContract(bytes.suffix(blockSize * 2).allSatisfy { $0 == 0 }, "ustar must end in exactly two zero blocks")
        let contentEnd = bytes.count - blockSize * 2
        if contentEnd >= blockSize {
            try requireContract(!bytes[(contentEnd - blockSize)..<contentEnd].allSatisfy { $0 == 0 }, "ustar has more than two final zero blocks")
        }
        var offset = 0
        var members = [ArchiveMember]()
        while offset < contentEnd {
            let headerBytes = Data(bytes[offset..<(offset + blockSize)])
            try requireContract(!headerBytes.allSatisfy { $0 == 0 }, "ustar contains an early zero header")
            let member = try parseHeader(headerBytes)
            offset += blockSize
            try requireContract(member.size >= 0 && member.size <= contentEnd - offset, "ustar payload exceeds archive bounds")
            let payloadEnd = offset + member.size
            let payload = Data(bytes[offset..<payloadEnd])
            let parsed = ArchiveMember(path: member.path, kind: member.kind, contents: payload)
            let normalizedHeader = try header(for: parsed)
            try requireContract(normalizedHeader == headerBytes, "ustar header is not exact normalized POSIX ustar")
            offset = payloadEnd
            let padding = (blockSize - payload.count % blockSize) % blockSize
            try requireContract(offset + padding <= contentEnd, "ustar padding exceeds archive bounds")
            try requireContract(bytes[offset..<(offset + padding)].allSatisfy { $0 == 0 }, "ustar payload padding is nonzero")
            offset += padding
            members.append(parsed)
        }
        try requireContract(offset == contentEnd, "ustar has trailing bytes")
        try validateTree(members)
        return members
    }

    /// Only regular files and directories are accepted, removing the link-
    /// following hazard before extraction. The destination must not exist;
    /// every error removes the newly created partial tree.
    public static func safeExtract(_ bytes: Data, to destination: URL) throws {
        let members = try verify(bytes)
        let manager = FileManager.default
        try requireContract(!manager.fileExists(atPath: destination.path), "extraction destination must be new")
        try manager.createDirectory(at: destination, withIntermediateDirectories: false)
        do {
            for member in members {
                let target = destination.appendingPathComponent(member.path, isDirectory: member.kind == .directory)
                try requireContract(target.path.hasPrefix(destination.path + "/"), "archive path escaped destination")
                switch member.kind {
                case .directory:
                    try manager.createDirectory(at: target, withIntermediateDirectories: false)
                case .regularFile:
                    try member.contents.write(to: target, options: [.withoutOverwriting])
                    try manager.setAttributes([.posixPermissions: 0o644], ofItemAtPath: target.path)
                }
            }
        } catch {
            if manager.fileExists(atPath: destination.path) { try? manager.removeItem(at: destination) }
            throw error
        }
    }

    private static func validateTree(_ members: [ArchiveMember]) throws {
        try requireContract(!members.isEmpty, "simulator archive is empty")
        let paths = members.map(\.path)
        try requireContract(Set(paths).count == paths.count, "archive contains duplicate paths")
        let sorted = paths.sorted { Data($0.utf8).lexicographicallyPrecedes(Data($1.utf8)) }
        try requireContract(paths == sorted, "archive members are not UTF-8 byte ordered")
        guard let root = members.first else { return }
        try requireContract(root.kind == .directory && !root.path.contains("/") && root.path.hasSuffix(".app"), "first member must be the app root")
        var directories: Set<String> = []
        for member in members {
            try validatePath(member.path, totalMaximum: 256, componentMaximum: 100)
            try requireContract(member.path == root.path || member.path.hasPrefix(root.path + "/"), "member is outside the app root")
            if member.path != root.path {
                let parent = String(member.path.prefix(upTo: member.path.lastIndex(of: "/")!))
                try requireContract(directories.contains(parent), "parent directory is absent or follows its child")
            }
            if member.kind == .directory {
                try requireContract(member.contents.isEmpty, "directory contains payload bytes")
                directories.insert(member.path)
            }
            _ = try splitUSTARPath(member.path)
        }
    }

    private static func header(for member: ArchiveMember) throws -> Data {
        let split = try splitUSTARPath(member.path)
        var bytes = [UInt8](repeating: 0, count: blockSize)
        try writeText(split.name, into: &bytes, offset: 0, count: 100)
        writeOctal(member.kind == .directory ? 0o755 : 0o644, into: &bytes, offset: 100, count: 8)
        writeOctal(0, into: &bytes, offset: 108, count: 8)
        writeOctal(0, into: &bytes, offset: 116, count: 8)
        writeOctal(member.kind == .directory ? 0 : member.contents.count, into: &bytes, offset: 124, count: 12)
        writeOctal(0, into: &bytes, offset: 136, count: 12)
        for index in 148..<156 { bytes[index] = 0x20 }
        bytes[156] = member.kind == .directory ? 0x35 : 0x30
        try writeText("ustar", into: &bytes, offset: 257, count: 6)
        bytes[262] = 0
        bytes[263] = 0x30
        bytes[264] = 0x30
        writeOctal(0, into: &bytes, offset: 329, count: 8)
        writeOctal(0, into: &bytes, offset: 337, count: 8)
        try writeText(split.prefix, into: &bytes, offset: 345, count: 155)
        let checksum = bytes.reduce(0) { $0 + Int($1) }
        let checksumText = String(format: "%06o", checksum)
        for (index, byte) in checksumText.utf8.enumerated() { bytes[148 + index] = byte }
        bytes[154] = 0
        bytes[155] = 0x20
        return Data(bytes)
    }

    private static func parseHeader(_ header: Data) throws -> (path: String, kind: ArchiveMemberKind, size: Int) {
        let bytes = [UInt8](header)
        try requireContract(Data(bytes[257..<263]) == Data([0x75, 0x73, 0x74, 0x61, 0x72, 0]), "PAX/GNU/non-ustar header rejected")
        try requireContract(Data(bytes[263..<265]) == Data([0x30, 0x30]), "wrong ustar version")
        let name = try readText(bytes, offset: 0, count: 100, field: "name")
        let prefix = try readText(bytes, offset: 345, count: 155, field: "prefix")
        let path = prefix.isEmpty ? name : prefix + "/" + name
        let type = bytes[156]
        try requireContract(type == 0x30 || type == 0x35, "closed ustar type allowlist rejects links and extensions")
        let size = try readOctal(bytes, offset: 124, count: 12, field: "size")
        if type == 0x35 { try requireContract(size == 0, "directory has nonzero size") }
        return (path: path, kind: type == 0x35 ? .directory : .regularFile, size: size)
    }

    private static func splitUSTARPath(_ path: String) throws -> (name: String, prefix: String) {
        let pathBytes = Data(path.utf8)
        if pathBytes.count <= 100 { return (path, "") }
        var candidates = [(String, String)]()
        for index in path.indices where path[index] == "/" {
            let prefix = String(path[..<index])
            let name = String(path[path.index(after: index)...])
            if Data(prefix.utf8).count <= 155 && Data(name.utf8).count <= 100 {
                candidates.append((name, prefix))
            }
        }
        guard let longest = candidates.max(by: { Data($0.1.utf8).count < Data($1.1.utf8).count }) else {
            throw WalletContractError.rejected("path has no valid POSIX ustar name/prefix split")
        }
        let longestCount = Data(longest.1.utf8).count
        try requireContract(candidates.filter { Data($0.1.utf8).count == longestCount }.count == 1, "ustar longest slash split is not unique")
        return longest
    }

    private static func writeText(_ value: String, into bytes: inout [UInt8], offset: Int, count: Int) throws {
        let encoded = [UInt8](value.utf8)
        try requireContract(encoded.count <= count, "ustar text field is too long")
        bytes.replaceSubrange(offset..<(offset + encoded.count), with: encoded)
    }

    private static func writeOctal(_ value: Int, into bytes: inout [UInt8], offset: Int, count: Int) {
        let encoded = [UInt8](String(format: "%0*o", count - 1, value).utf8)
        bytes.replaceSubrange(offset..<(offset + count - 1), with: encoded)
        bytes[offset + count - 1] = 0
    }

    private static func readText(_ bytes: [UInt8], offset: Int, count: Int, field: String) throws -> String {
        let slice = Array(bytes[offset..<(offset + count)])
        let end = slice.firstIndex(of: 0) ?? slice.endIndex
        try requireContract(slice[end...].allSatisfy { $0 == 0 }, "ustar \(field) has bytes after NUL")
        guard let result = String(bytes: slice[..<end], encoding: .utf8) else {
            throw WalletContractError.rejected("ustar \(field) is not UTF-8")
        }
        return result
    }

    private static func readOctal(_ bytes: [UInt8], offset: Int, count: Int, field: String) throws -> Int {
        let fieldBytes = Array(bytes[offset..<(offset + count)])
        try requireContract(fieldBytes.last == 0, "ustar \(field) is not NUL-terminated octal")
        let digits = fieldBytes.dropLast()
        try requireContract(!digits.isEmpty && digits.allSatisfy { (0x30...0x37).contains($0) }, "ustar \(field) is non-octal")
        guard let value = Int(String(bytes: digits, encoding: .ascii)!, radix: 8) else {
            throw WalletContractError.rejected("ustar \(field) overflows")
        }
        return value
    }
}

public struct PhysicalIPAAdmission: Sendable {
    public let bundleID: String
    public let storedBytesDigest: String
    public let nativeSignatureVerified: Bool
    public let provisioningProfileVerified: Bool
    public let entitlementsVerified: Bool
    public let nestedCodeVerified: Bool
    public let qualifiedMacOSRunner: Bool
    public let manifestUse: DistributionManifestUse

    public init(
        bundleID: String, storedBytesDigest: String, nativeSignatureVerified: Bool,
        provisioningProfileVerified: Bool, entitlementsVerified: Bool,
        nestedCodeVerified: Bool, qualifiedMacOSRunner: Bool, manifestUse: DistributionManifestUse
    ) {
        self.bundleID = bundleID
        self.storedBytesDigest = storedBytesDigest
        self.nativeSignatureVerified = nativeSignatureVerified
        self.provisioningProfileVerified = provisioningProfileVerified
        self.entitlementsVerified = entitlementsVerified
        self.nestedCodeVerified = nestedCodeVerified
        self.qualifiedMacOSRunner = qualifiedMacOSRunner
        self.manifestUse = manifestUse
    }
}

public enum PhysicalIPAContract {
    public static func verify(exactBytes: Data, admission: PhysicalIPAAdmission, runID: String) throws {
        let expectedBundleID = try RunScopedIdentity.bundleID(runID: runID)
        try requireContract(admission.bundleID == expectedBundleID, "IPA bundle identity is not run-derived")
        _ = try WalletEncoding.decodeHex(admission.storedBytesDigest, field: "IPA digest")
        let exactDigest = WalletEncoding.lowercaseHex(try WalletCrypto.sha256(exactBytes))
        try requireContract(
            exactDigest == admission.storedBytesDigest,
            "stored IPA bytes do not match the manifest digest"
        )
        try requireContract(
            admission.nativeSignatureVerified && admission.provisioningProfileVerified &&
                admission.entitlementsVerified && admission.nestedCodeVerified,
            "IPA native signing/profile/entitlement/nested-code verification is incomplete"
        )
        try requireContract(admission.qualifiedMacOSRunner, "physical IPA admission requires the qualified macOS runner")
        try requireContract(admission.manifestUse == .managerPolicyOnly, ".test manifest must remain manager policy only")
        try verifyStoredZipShape(exactBytes)
    }

    /// Structural byte decision for the portable lane. Only stored ZIP entries
    /// are admitted, eliminating decompression bombs and data descriptors.
    public static func verifyStoredZipShape(_ bytes: Data) throws {
        try requireContract(bytes.count >= 22, "IPA is not an exact ZIP archive")
        let end = bytes.count - 22
        try requireContract(read32(bytes, end) == 0x06054b50, "IPA EOCD is missing or has trailing bytes")
        try requireContract(read16(bytes, end + 4) == 0 && read16(bytes, end + 6) == 0, "multidisk IPA is prohibited")
        let entryCount = Int(read16(bytes, end + 10))
        try requireContract(Int(read16(bytes, end + 8)) == entryCount && entryCount > 0, "IPA entry count mismatch")
        let centralSize = Int(read32(bytes, end + 12))
        let centralOffset = Int(read32(bytes, end + 16))
        try requireContract(read16(bytes, end + 20) == 0, "IPA ZIP comment is prohibited")
        try requireContract(centralOffset + centralSize == end, "IPA central directory extent mismatch")

        var localOffset = 0
        var localRows = [(path: String, payload: Data, directory: Bool, headerOffset: UInt32, crc: UInt32, size: UInt32)]()
        while localOffset < centralOffset {
            let entryHeaderOffset = UInt32(localOffset)
            try requireContract(read32(bytes, localOffset) == 0x04034b50, "IPA local header is invalid")
            let flags = read16(bytes, localOffset + 6)
            let method = read16(bytes, localOffset + 8)
            try requireContract(flags == 0 && method == 0, "IPA permits only unencrypted stored entries without descriptors")
            try requireContract(read16(bytes, localOffset + 10) == 0 && read16(bytes, localOffset + 12) == 0, "IPA timestamps are not normalized")
            let crc = read32(bytes, localOffset + 14)
            let compressed = Int(read32(bytes, localOffset + 18))
            let uncompressed = Int(read32(bytes, localOffset + 22))
            try requireContract(compressed == uncompressed, "stored IPA sizes differ")
            let nameLength = Int(read16(bytes, localOffset + 26))
            let extraLength = Int(read16(bytes, localOffset + 28))
            try requireContract(extraLength == 0 && nameLength > 0, "IPA extra fields or empty paths are prohibited")
            let nameStart = localOffset + 30
            let payloadStart = nameStart + nameLength
            let payloadEnd = payloadStart + uncompressed
            try requireContract(payloadEnd <= centralOffset, "IPA entry exceeds local-data extent")
            guard let name = String(data: bytes[nameStart..<payloadStart], encoding: .utf8) else {
                throw WalletContractError.rejected("IPA path is not UTF-8")
            }
            let directory = name.hasSuffix("/")
            let path = directory ? String(name.dropLast()) : name
            try validatePath(path, totalMaximum: 1_024, componentMaximum: 255)
            let payload = Data(bytes[payloadStart..<payloadEnd])
            try requireContract(crc32(payload) == crc, "IPA CRC mismatch")
            if directory { try requireContract(payload.isEmpty, "IPA directory contains data") }
            localRows.append((path, payload, directory, entryHeaderOffset, crc, UInt32(uncompressed)))
            localOffset = payloadEnd
        }
        try requireContract(localOffset == centralOffset && localRows.count == entryCount, "IPA local entry count mismatch")

        var centralCursor = centralOffset
        for row in localRows {
            try requireContract(read32(bytes, centralCursor) == 0x02014b50, "IPA central header is invalid")
            try requireContract(read16(bytes, centralCursor + 8) == 0 && read16(bytes, centralCursor + 10) == 0, "IPA central flags/method drift")
            try requireContract(read16(bytes, centralCursor + 12) == 0 && read16(bytes, centralCursor + 14) == 0, "IPA central timestamps are not normalized")
            try requireContract(read32(bytes, centralCursor + 16) == row.crc, "IPA central CRC mismatch")
            try requireContract(read32(bytes, centralCursor + 20) == row.size && read32(bytes, centralCursor + 24) == row.size, "IPA central size mismatch")
            let nameLength = Int(read16(bytes, centralCursor + 28))
            let extraLength = Int(read16(bytes, centralCursor + 30))
            let commentLength = Int(read16(bytes, centralCursor + 32))
            let externalAttributes = read32(bytes, centralCursor + 38)
            let unixFileType = (externalAttributes >> 16) & 0o170000
            if unixFileType != 0 {
                let expectedType: UInt32 = row.directory ? 0o040000 : 0o100000
                try requireContract(unixFileType == expectedType, "IPA central file type mismatch or symlink rejected")
            }
            try requireContract(read32(bytes, centralCursor + 42) == row.headerOffset, "IPA central local-header offset mismatch")
            try requireContract(extraLength == 0 && commentLength == 0, "IPA central extras/comments are prohibited")
            let nameStart = centralCursor + 46
            let nameEnd = nameStart + nameLength
            try requireContract(nameEnd <= end, "IPA central name exceeds directory")
            let expectedName = row.directory ? row.path + "/" : row.path
            try requireContract(Data(expectedName.utf8) == bytes[nameStart..<nameEnd], "IPA local/central path mismatch")
            centralCursor = nameEnd
        }
        try requireContract(centralCursor == end, "IPA has unaccounted central-directory bytes")
        let paths = localRows.map(\.path)
        try requireContract(Set(paths).count == paths.count, "IPA contains duplicate paths")
        try requireContract(paths == paths.sorted { Data($0.utf8).lexicographicallyPrecedes(Data($1.utf8)) }, "IPA paths are not deterministic")
        let roots = localRows.filter { $0.directory && $0.path.split(separator: "/").count == 2 && $0.path.hasPrefix("Payload/") && $0.path.hasSuffix(".app") }
        try requireContract(roots.count == 1, "IPA must contain one Payload/*.app root")
        try requireContract(paths.allSatisfy { $0 == "Payload" || $0 == roots[0].path || $0.hasPrefix(roots[0].path + "/") }, "IPA member is outside its single app root")
    }

    private static func read16(_ data: Data, _ offset: Int) -> UInt16 {
        guard offset >= 0 && offset + 2 <= data.count else { return .max }
        return UInt16(data[offset]) | UInt16(data[offset + 1]) << 8
    }

    private static func read32(_ data: Data, _ offset: Int) -> UInt32 {
        guard offset >= 0 && offset + 4 <= data.count else { return .max }
        return UInt32(data[offset]) | UInt32(data[offset + 1]) << 8 |
            UInt32(data[offset + 2]) << 16 | UInt32(data[offset + 3]) << 24
    }
}

func validatePath(_ path: String, totalMaximum: Int, componentMaximum: Int) throws {
    let normalized = path.precomposedStringWithCanonicalMapping
    try requireContract(path == normalized, "archive path is not NFC")
    try requireContract(!path.isEmpty && !path.hasPrefix("/") && !path.contains("\\") && !path.contains("\0"), "archive path spelling is unsafe")
    let components = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
    try requireContract(!components.contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }), "archive path traverses or has an empty component")
    try requireContract(Data(path.utf8).count <= totalMaximum, "archive path exceeds byte limit")
    try requireContract(components.allSatisfy { Data($0.utf8).count <= componentMaximum }, "archive path component exceeds byte limit")
}

func crc32(_ data: Data) -> UInt32 {
    var value: UInt32 = 0xffff_ffff
    for byte in data {
        value ^= UInt32(byte)
        for _ in 0..<8 { value = (value >> 1) ^ (0xedb8_8320 & (0 &- (value & 1))) }
    }
    return value ^ 0xffff_ffff
}
