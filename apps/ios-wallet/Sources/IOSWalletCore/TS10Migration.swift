import CoreFoundation
import Foundation

public enum MigrationReason: String, Error, Sendable, Codable, CaseIterable {
    case unsupportedProfile = "UNSUPPORTED_PROFILE"
    case cancelled = "CANCELLED"
    case malformed = "MALFORMED"
    case conflict = "CONFLICT"
    case authenticationFailed = "AUTHENTICATION_FAILED"
    case ownerLockMismatch = "OWNER_LOCK_MISMATCH"
    case unauthorizedIssuer = "UNAUTHORIZED_ISSUER"
    case invalidSchema = "INVALID_SCHEMA"
    case invalidSignature = "INVALID_SIGNATURE"
    case expiredCredential = "EXPIRED_CREDENTIAL"
    case statusInvalid = "STATUS_INVALID"
    case issuerUnavailable = "ISSUER_UNAVAILABLE"
    case statusUnavailable = "STATUS_UNAVAILABLE"
    case reissuanceRequired = "REISSUANCE_REQUIRED"
    case storageFailure = "STORAGE_FAILURE"
    case partialImport = "PARTIAL_IMPORT"
    case tooLarge = "MIGRATION_TOO_LARGE"
}

public enum MigrationDisposition: String, Sendable, Codable { case pending, success, failure }
public enum MigrationChoice: String, Sendable, CaseIterable { case metadataAndReissue, fullTransfer }
public enum MigrationCredentialStatus: Sendable { case valid, invalid, unavailable }

public struct MigrationIssuerIdentifier: Hashable, Codable, Sendable {
    public let type: String
    public let identifier: String

    public init(type: String, identifier: String) {
        self.type = type
        self.identifier = identifier
    }
}

public struct MigrationCredentialInfo: Hashable, Codable, Sendable {
    public let credentialIdentifier: String
    public let format: String
    public let issuerIdentifier: [MigrationIssuerIdentifier]
    public let issuerType: String
    public let issuerName: String
    public let supplyPointURL: String

    public init(credentialIdentifier: String, format: String, issuerIdentifier: [MigrationIssuerIdentifier],
                issuerType: String, issuerName: String, supplyPointURL: String) {
        self.credentialIdentifier = credentialIdentifier
        self.format = format
        self.issuerIdentifier = issuerIdentifier
        self.issuerType = issuerType
        self.issuerName = issuerName
        self.supplyPointURL = supplyPointURL
    }

    fileprivate var identity: [String] { [credentialIdentifier, format, supplyPointURL] }

    fileprivate func validate() throws {
        func valid(_ value: String, _ limit: Int) -> Bool {
            (1...limit).contains(value.utf16.count) && !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
                !value.unicodeScalars.contains { $0.value <= 31 || (127...159).contains($0.value) }
        }
        guard valid(credentialIdentifier, 512), ["jwt_vc_json", "ldp_vc", "mso_mdoc", "dc+sd-jwt"].contains(format),
              ["QEAAProvider", "NonQEAAProvider", "PubEEAProvider", "PIDProvider"].contains(issuerType),
              valid(issuerName, 256), valid(supplyPointURL, 512), Self.https(supplyPointURL),
              (1...8).contains(issuerIdentifier.count), Set(issuerIdentifier).count == issuerIdentifier.count,
              issuerIdentifier.allSatisfy({ valid($0.type, 256) && valid($0.identifier, 256) })
        else { throw MigrationReason.invalidSchema }
    }

    fileprivate static func https(_ value: String) -> Bool {
        guard let components = URLComponents(string: value) else { return false }
        return components.scheme == "https" && !(components.host ?? "").isEmpty &&
            components.user == nil && components.password == nil && components.fragment == nil
    }
}

public struct MigrationExportItem: Sendable {
    public let info: MigrationCredentialInfo
    public let deviceBound: Bool
    public let choice: MigrationChoice
    fileprivate let credential: Data?

    public init(info: MigrationCredentialInfo, deviceBound: Bool, choice: MigrationChoice = .metadataAndReissue,
                credential: Data? = nil) {
        self.info = info
        self.deviceBound = deviceBound
        self.choice = choice
        self.credential = credential
    }
}

public struct MigrationOwnerLock: Codable, Equatable, Sendable {
    public let profileID: String
    public let schemaSHA256: String
    public let objectSHA256: String

    public init(profileID: String, schemaSHA256: String, objectSHA256: String) {
        self.profileID = profileID
        self.schemaSHA256 = schemaSHA256
        self.objectSHA256 = objectSHA256
    }
}

public struct MigrationExport: Sendable {
    public let encryptedBytes: Data
    public let ownerLock: MigrationOwnerLock
}

public struct MigrationImportedItem: Equatable, Codable, Sendable {
    public let position: Int
    public let credentialType: String?
    public let disposition: MigrationDisposition
    public let reason: MigrationReason?
}

public struct MigrationImportResult: Equatable, Sendable {
    public let items: [MigrationImportedItem]

    public var disposition: MigrationDisposition {
        if items.allSatisfy({ $0.disposition == .success }) { return .success }
        if items.allSatisfy({ $0.disposition == .failure }) { return .failure }
        return .pending
    }
}

public enum MigrationIssuerTrust: Sendable {
    case authorized(WalletECPublicKey, MigrationCredentialInfo)
    case unauthorized, unavailable
}

public protocol MigrationTrustView: Sendable {
    func issuer(_ issuer: String, keyID: String) -> MigrationIssuerTrust
    func status(issuer: String, credentialID: String, now: Date) -> MigrationCredentialStatus
}

public protocol MigrationDestination {
    func record(digest: String, item: MigrationImportedItem, reissuance: MigrationCredentialInfo?,
                verifiedCredential: Data?) throws -> MigrationImportedItem
}

public final class LocalMigrationInventory: MigrationDestination {
    private final class Entry {
        let result: MigrationImportedItem
        let reissuance: MigrationCredentialInfo?
        var credential: Data?

        init(result: MigrationImportedItem, reissuance: MigrationCredentialInfo?, credential: Data?) {
            self.result = result
            self.reissuance = reissuance
            self.credential = credential
        }

        deinit { credential?.eraseWalletBytes() }
    }
    private var entries: [String: [Int: Entry]] = [:]

    public init() {}

    public func record(digest: String, item: MigrationImportedItem, reissuance: MigrationCredentialInfo?,
                       verifiedCredential: Data?) throws -> MigrationImportedItem {
        guard fullyMatches(digest, "[0-9a-f]{64}"), item.position >= 0,
              (verifiedCredential != nil) == (item.disposition == .success),
              reissuance == nil || item.reason == .reissuanceRequired else { throw MigrationReason.storageFailure }
        if let prior = entries[digest]?[item.position], prior.result.disposition == .success { return prior.result }
        let copy = verifiedCredential?.withUnsafeBytes { Data($0) }
        entries[digest, default: [:]][item.position] = Entry(result: item, reissuance: reissuance, credential: copy)
        return item
    }

    public func items(for digest: String) -> [MigrationImportedItem] {
        (entries[digest] ?? [:]).values.map(\.result).sorted { $0.position < $1.position }
    }

    public func reissuance(for digest: String, position: Int) -> MigrationCredentialInfo? {
        entries[digest]?[position]?.reissuance
    }

    public func credential(for digest: String, position: Int) -> Data? {
        entries[digest]?[position]?.credential?.withUnsafeBytes { Data($0) }
    }
}

public struct TS10Migration {
    public static let profileID = "synthetic-ts10-migration-v1"
    public static let maximumBytes = 2 * 1_024 * 1_024
    public static let iterationCount = 600_000
    private static let algorithm = "PBES2-HS256+A128KW"
    private static let encryption = "A128GCM"
    private static let schema = "synthetic-ts10-migration-v1\nTS10 1.2:3.18,3.19.1,3.19.13,4.2,5\nDEC-027\n" +
        "credential-info-v1\njwt_vc_json:synthetic-membership-v1\nempty-transaction-log"

    public static var schemaDigest: String { get throws { try WalletEncoding.sha256Hex(Data(schema.utf8)) } }

    private let catalogue: AdmittedCatalogueSnapshot
    private let trust: any MigrationTrustView
    private let destination: any MigrationDestination
    private let history: LocalHistoryStore
    private let clock: () -> Date

    public init(catalogue: AdmittedCatalogueSnapshot, trust: any MigrationTrustView,
                destination: any MigrationDestination, history: LocalHistoryStore, clock: @escaping () -> Date = Date.init) {
        self.catalogue = catalogue
        self.trust = trust
        self.destination = destination
        self.history = history
        self.clock = clock
    }

    public func export<R: RandomOctets>(transactionID: String, items: [MigrationExportItem], password: inout Data,
                                       random: inout R, authorize: ([(MigrationCredentialInfo, MigrationChoice)]) -> Bool)
        throws -> MigrationExport {
        defer { password.eraseWalletBytes() }
        return try withHistory(transactionID, action: "Export") { now in
            guard items.count <= 128 else { throw MigrationReason.malformed }
            for item in items { try item.info.validate() }
            guard Set(items.map { $0.info.identity }).count == items.count else { throw MigrationReason.conflict }
            guard items.allSatisfy({ !$0.deviceBound || $0.choice == .metadataAndReissue })
            else { throw MigrationReason.invalidSchema }
            guard authorize(items.map { ($0.info, $0.choice) }) else { throw MigrationReason.cancelled }
            let metadata = items.filter { $0.choice == .metadataAndReissue }
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
            var payload = Data("{\"listOfCredentials\":".utf8)
            defer { payload.eraseWalletBytes() }
            payload.append(try encoder.encode(metadata.map(\.info)))
            payload.append(contentsOf: ",\"nonDeviceBoundCredentials\":[".utf8)
            for (index, item) in items.filter({ $0.choice == .fullTransfer }).enumerated() {
                guard var bytes = item.credential?.withUnsafeBytes({ Data($0) }) else { throw MigrationReason.invalidSchema }
                defer { bytes.eraseWalletBytes() }
                let checked = validate(bytes, format: item.info.format, now: now)
                if let reason = checked.reason { throw reason }
                guard checked.info?.identity == item.info.identity else { throw MigrationReason.conflict }
                if index > 0 { payload.append(0x2c) }
                payload.append(contentsOf: "{\"credential\":\"".utf8)
                payload.append(bytes)
                payload.append(contentsOf: "\",\"format\":\"jwt_vc_json\"}".utf8)
                guard payload.count <= Self.maximumBytes else { throw MigrationReason.tooLarge }
            }
            payload.append(contentsOf: "],\"transactionLog\":[]}".utf8)
            let encrypted = try Self.seal(payload, password: password, random: &random)
            let lock = MigrationOwnerLock(profileID: Self.profileID, schemaSHA256: try Self.schemaDigest,
                                          objectSHA256: try WalletEncoding.sha256Hex(encrypted))
            return (MigrationExport(encryptedBytes: encrypted, ownerLock: lock), .success, nil)
        }
    }

    public func importBytes(transactionID: String, compact: Data, ownerLock: MigrationOwnerLock,
                            password: inout Data, cancelled: () -> Bool = { false }) throws -> MigrationImportResult {
        try importStream(transactionID: transactionID, ownerLock: ownerLock, password: &password,
                         read: { _ in compact }, cancelled: cancelled)
    }

    public func importStream(transactionID: String, ownerLock: MigrationOwnerLock, password: inout Data,
                             read: (Int) throws -> Data, cancelled: () -> Bool = { false }) throws -> MigrationImportResult {
        defer { password.eraseWalletBytes() }
        return try withHistory(transactionID, action: "Import") { now in
            guard ownerLock.profileID == Self.profileID, try ownerLock.schemaSHA256 == Self.schemaDigest
            else { throw MigrationReason.unsupportedProfile }
            guard !cancelled() else { throw MigrationReason.cancelled }
            let compact = try read(Self.maximumBytes + 1)
            guard compact.count <= Self.maximumBytes else { throw MigrationReason.tooLarge }
            let digest = try WalletEncoding.sha256Hex(compact)
            guard digest == ownerLock.objectSHA256 else { throw MigrationReason.ownerLockMismatch }
            var payload = try Self.open(compact, password: password)
            defer { payload.eraseWalletBytes() }
            let result = try stageAndRecord(payload, digest: digest, now: now, cancelled: cancelled)
            let reason: MigrationReason? = result.items.contains { $0.disposition == .success } && result.disposition == .pending
                ? .partialImport : result.items.compactMap(\.reason).first
            return (result, result.disposition, reason)
        }
    }

    private func stageAndRecord(_ payload: Data, digest: String, now: Date,
                                cancelled: () -> Bool) throws -> MigrationImportResult {
        var credentials: [Data] = []
        defer { for index in credentials.indices { credentials[index].eraseWalletBytes() } }
        let metadataOnly = try Self.extractCredentialBytes(payload, into: &credentials)
        let object = try CanonicalJSON.parseObject(metadataOnly, field: "TS10 package")
        guard Set(object.keys) == ["transactionLog", "listOfCredentials", "nonDeviceBoundCredentials"],
              let log = object["transactionLog"] as? [Any], log.isEmpty,
              let rows = object["listOfCredentials"] as? [[String: Any]],
              let entries = object["nonDeviceBoundCredentials"] as? [[String: Any]], rows.count + entries.count <= 128
        else { throw MigrationReason.invalidSchema }
        let metadata = try rows.map { row in
            guard Set(row.keys) == ["credentialIdentifier", "format", "issuerIdentifier", "issuerType", "issuerName", "supplyPointURL"],
                  let identifiers = row["issuerIdentifier"] as? [[String: Any]],
                  identifiers.allSatisfy({ Set($0.keys) == ["type", "identifier"] })
            else { throw MigrationReason.invalidSchema }
            let info = try JSONDecoder().decode(MigrationCredentialInfo.self, from: CanonicalJSON.encode(row))
            try info.validate()
            return info
        }
        var identities = Set(metadata.map(\.identity))
        guard identities.count == metadata.count else { throw MigrationReason.conflict }
        var digests = Set<String>()
        var staged: [(Int?, Validation)] = []
        for entry in entries {
            guard !cancelled() else { throw MigrationReason.cancelled }
            guard Set(entry.keys) == ["format", "credential"] else { throw MigrationReason.invalidSchema }
            guard let format = entry["format"] as? String, let marker = entry["credential"] as? String,
                  let number = Int(marker), credentials.indices.contains(number) else {
                staged.append((nil, .failed(.invalidSchema)))
                continue
            }
            let bytes = credentials[number]
            guard digests.insert(try WalletEncoding.sha256Hex(bytes)).inserted else { throw MigrationReason.conflict }
            let decision = validate(bytes, format: format, now: now)
            if let info = decision.info, !identities.insert(info.identity).inserted { throw MigrationReason.conflict }
            staged.append((number, decision))
        }
        guard !cancelled() else { throw MigrationReason.cancelled }
        let pending = metadata.enumerated().map { position, info in
            record(digest, item: .init(position: position, credentialType: info.credentialIdentifier,
                                       disposition: .pending, reason: .reissuanceRequired), reissuance: info)
        }
        let full = staged.enumerated().map { index, entry in
            let (number, checked) = entry
            let bytes = checked.disposition == .success ? number.map { credentials[$0] } : nil
            return record(digest, item: .init(position: metadata.count + index, credentialType: checked.info?.credentialIdentifier,
                                              disposition: checked.disposition, reason: checked.reason),
                          credential: bytes)
        }
        return MigrationImportResult(items: pending + full)
    }

    /// Replaces compact JWT strings with opaque indices before Foundation parses the JSON.
    /// The canonical TS10 key cannot occur inside an escaped JSON string.
    private static func extractCredentialBytes(_ payload: Data, into credentials: inout [Data]) throws -> Data {
        let key = Data(#""credential":""#.utf8)
        var output = Data()
        var cursor = payload.startIndex
        while let property = payload.range(of: key, in: cursor..<payload.endIndex) {
            guard credentials.count < 128, let end = payload[property.upperBound...].firstIndex(of: 0x22)
            else { throw MigrationReason.invalidSchema }
            output.append(payload[cursor..<property.upperBound])
            output.append(contentsOf: String(credentials.count).utf8)
            credentials.append(payload[property.upperBound..<end].withUnsafeBytes { Data($0) })
            cursor = end
        }
        output.append(payload[cursor..<payload.endIndex])
        return output
    }

    private func record(_ digest: String, item: MigrationImportedItem, reissuance: MigrationCredentialInfo? = nil,
                        credential: Data? = nil) -> MigrationImportedItem {
        do { return try destination.record(digest: digest, item: item, reissuance: reissuance, verifiedCredential: credential) }
        catch {
            let failed = MigrationImportedItem(position: item.position, credentialType: item.credentialType,
                                               disposition: .failure, reason: .storageFailure)
            return (try? destination.record(digest: digest, item: failed, reissuance: nil, verifiedCredential: nil)) ?? failed
        }
    }

    private struct Validation {
        let info: MigrationCredentialInfo?
        let disposition: MigrationDisposition
        let reason: MigrationReason?

        static func failed(_ reason: MigrationReason) -> Self {
            Self(info: nil, disposition: .failure, reason: reason)
        }
    }

    private func validate(_ bytes: Data, format: String, now: Date) -> Validation {
        guard format == "jwt_vc_json", (1...65_536).contains(bytes.count), var jwt = try? TransferCredential(bytes)
        else { return .failed(.invalidSchema) }
        defer { jwt.signingInput.eraseWalletBytes(); jwt.signature.eraseWalletBytes() }
        switch trust.issuer(jwt.issuer, keyID: jwt.keyID) {
        case .unauthorized: return .failed(.unauthorizedIssuer)
        case .unavailable: return Validation(info: nil, disposition: .pending, reason: .issuerUnavailable)
        case let .authorized(key, info):
            guard (try? info.validate()) != nil, info.format == format,
                  info.credentialIdentifier == TransferCredential.type, info.supplyPointURL == jwt.issuer
            else { return .failed(.invalidSchema) }
            guard WalletECDSA.verifyRaw(jwt.signature, data: jwt.signingInput, publicKey: key)
            else { return .failed(.invalidSignature) }
            guard jwt.expiry > now else { return Validation(info: info, disposition: .failure, reason: .expiredCredential) }
            switch trust.status(issuer: jwt.issuer, credentialID: jwt.id, now: now) {
            case .valid: return Validation(info: info, disposition: .success, reason: nil)
            case .invalid: return Validation(info: info, disposition: .failure, reason: .statusInvalid)
            case .unavailable: return Validation(info: info, disposition: .pending, reason: .statusUnavailable)
            }
        }
    }

    static func verifiedMembershipFields(_ bytes: Data) throws -> (id: String, issuer: String, expires: Date) {
        var credential = try TransferCredential(bytes)
        defer { credential.signingInput.eraseWalletBytes(); credential.signature.eraseWalletBytes() }
        return (credential.id, credential.issuer, credential.expiry)
    }

    private struct TransferCredential {
        static let type = "SyntheticMembershipCredential"
        let issuer: String
        let id: String
        let keyID: String
        let expiry: Date
        var signingInput: Data
        var signature: Data

        init(_ bytes: Data) throws {
            let parts = bytes.split(separator: 0x2e, maxSplits: 3, omittingEmptySubsequences: false)
            guard parts.count == 3 else { throw MigrationReason.invalidSchema }
            var protected = try Self.decode(parts[0])
            defer { protected.eraseWalletBytes() }
            var claims = try Self.decode(parts[1])
            defer { claims.eraseWalletBytes() }
            let header = try CanonicalJSON.parseObject(protected, field: "JWT header")
            let payload = try CanonicalJSON.parseObject(claims, field: "JWT claims")
            guard Set(header.keys) == ["alg", "kid", "typ"], header["alg"] as? String == "ES256", header["typ"] as? String == "JWT",
                  Set(payload.keys) == ["iss", "jti", "exp", "vc"], let vc = payload["vc"] as? [String: Any],
                  Set(vc.keys) == ["type", "credentialSubject"], vc["type"] as? [String] == ["VerifiableCredential", Self.type],
                  let subject = vc["credentialSubject"] as? [String: Any], Set(subject.keys) == ["member"],
                  let member = subject["member"] as? NSNumber, CFGetTypeID(member) == CFBooleanGetTypeID()
            else { throw MigrationReason.invalidSchema }
            let seconds = try CanonicalJSON.integer(payload, "exp")
            issuer = try CanonicalJSON.string(payload, "iss")
            id = try CanonicalJSON.string(payload, "jti")
            keyID = try CanonicalJSON.string(header, "kid")
            guard (1...253_402_300_799).contains(seconds), issuer.utf8.count <= 512, MigrationCredentialInfo.https(issuer),
                  fullyMatches(id, "[A-Za-z0-9_-]{1,128}"), fullyMatches(keyID, "[A-Za-z0-9_.-]{1,128}")
            else { throw MigrationReason.invalidSchema }
            expiry = Date(timeIntervalSince1970: Double(seconds))
            signature = try Self.decode(parts[2])
            signingInput = bytes[..<parts[1].endIndex].withUnsafeBytes { Data($0) }
        }

        private static func decode(_ bytes: Data) throws -> Data {
            guard !bytes.isEmpty, bytes.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) ||
                (48...57).contains($0) || $0 == 0x2d || $0 == 0x5f })
            else { throw MigrationReason.invalidSchema }
            var standard = Data(bytes.map { byte in
                switch byte {
                case 0x2d: 0x2b
                case 0x5f: 0x2f
                default: byte
                }
            })
            defer { standard.eraseWalletBytes() }
            standard.append(contentsOf: repeatElement(0x3d, count: (4 - standard.count % 4) % 4))
            guard let decoded = Data(base64Encoded: standard), decoded.base64EncodedData() == standard
            else { throw MigrationReason.invalidSchema }
            return decoded
        }
    }

    private func withHistory<T>(_ id: String, action: String,
                                perform: (Date) throws -> (T, MigrationDisposition, MigrationReason?)) throws -> T {
        let now = clock()
        guard now >= catalogue.validFrom, now < catalogue.validUntil,
              try catalogue.migrationSchemaDigest == Self.schemaDigest else { throw MigrationReason.unsupportedProfile }
        guard history.record(id) == nil else { throw MigrationReason.conflict }
        func entry(_ disposition: MigrationDisposition, _ reason: MigrationReason?) -> LocalHistoryRecord {
            LocalHistoryWriters.otherTransaction(transactionIdentifier: id, time: ISO8601DateFormatter().string(from: now),
                completed: disposition == .success, description: "\(Self.profileID) \(action.lowercased())",
                projectFields: ["project_event": "\(Self.profileID).\(action.lowercased()).\(disposition.rawValue)"],
                nonCompletionReason: reason?.rawValue ?? disposition.rawValue.uppercased())
        }
        try LocalHistoryFieldOracle.verify(entry(.pending, nil))
        let outcome: (T, MigrationDisposition, MigrationReason?)
        do { outcome = try perform(now) }
        catch {
            let reason = error as? MigrationReason ?? .malformed
            try history.write(entry(.failure, reason))
            throw reason
        }
        try history.write(entry(outcome.1, outcome.2))
        return outcome.0
    }

    private static func seal<R: RandomOctets>(_ payload: Data, password: Data, random: inout R) throws -> Data {
        guard payload.count <= maximumBytes else { throw MigrationReason.tooLarge }
        let salt = try random.next(count: 16)
        let iv = try random.next(count: 12)
        var cek = try random.next(count: 16)
        defer { cek.eraseWalletBytes() }
        guard salt.count == 16, iv.count == 12, cek.count == 16 else { throw MigrationReason.authenticationFailed }
        let header = WalletEncoding.base64URL(try CanonicalJSON.encode([
            "alg": algorithm, "enc": encryption, "p2c": iterationCount, "p2s": WalletEncoding.base64URL(salt),
        ]))
        var kek = try SyntheticHistoryExport.deriveFixtureKey(passwordUTF8: password, p2s: salt)
        defer { kek.eraseWalletBytes() }
        let wrapped = try WalletCrypto.aesWrap(key: kek, plaintextKey: cek)
        let (ciphertext, tag) = try WalletCrypto.aesGCMEncrypt(key: cek, iv: iv, aad: Data(header.utf8), plaintext: payload)
        let result = Data(([header] + [wrapped, iv, ciphertext, tag].map(WalletEncoding.base64URL)).joined(separator: ".").utf8)
        guard result.count <= maximumBytes else { throw MigrationReason.tooLarge }
        return result
    }

    private static func open(_ compact: Data, password: Data) throws -> Data {
        guard let text = String(data: compact, encoding: .ascii), compact.allSatisfy({ (0x21...0x7e).contains($0) })
        else { throw MigrationReason.malformed }
        let segments = text.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard segments.count == 5, segments[0].count <= 1_024 else { throw MigrationReason.malformed }
        func decode(_ segment: String) throws -> Data { try WalletEncoding.decodeBase64URL(segment, field: "TS10 JWE") }
        let header = try CanonicalJSON.parseObject(decode(segments[0]), field: "TS10 header")
        guard Set(header.keys) == ["alg", "enc", "p2c", "p2s"], header["alg"] as? String == algorithm,
              header["enc"] as? String == encryption, try CanonicalJSON.integer(header, "p2c") == iterationCount
        else { throw MigrationReason.malformed }
        let salt = try decode(CanonicalJSON.string(header, "p2s"))
        let values = try segments.dropFirst().map(decode)
        guard salt.count == 16, values[0].count == 24, values[1].count == 12, values[3].count == 16
        else { throw MigrationReason.malformed }
        do {
            var kek = try SyntheticHistoryExport.deriveFixtureKey(passwordUTF8: password, p2s: salt)
            defer { kek.eraseWalletBytes() }
            var cek = try WalletCrypto.aesUnwrap(key: kek, wrappedKey: values[0])
            defer { cek.eraseWalletBytes() }
            return try WalletCrypto.aesGCMDecrypt(key: cek, iv: values[1], aad: Data(segments[0].utf8),
                                                  ciphertext: values[2], tag: values[3])
        } catch { throw MigrationReason.authenticationFailed }
    }
}

extension Data {
    mutating func eraseWalletBytes() {
        resetBytes(in: startIndex..<endIndex)
        removeAll(keepingCapacity: false)
    }
}
