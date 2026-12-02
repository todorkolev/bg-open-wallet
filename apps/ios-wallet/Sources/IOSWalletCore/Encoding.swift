import CoreFoundation
import Foundation

public enum WalletContractError: Error, Equatable, CustomStringConvertible {
    case rejected(String)

    public var description: String {
        switch self {
        case let .rejected(message): message
        }
    }
}

@inline(__always)
func requireContract(_ condition: @autoclosure () throws -> Bool, _ message: String) throws {
    guard try condition() else { throw WalletContractError.rejected(message) }
}

public enum WalletEncoding {
    private static let visibleASCII = CharacterSet(charactersIn: "!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~")

    public static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func decodeBase64URL(_ value: String, field: String) throws -> Data {
        try requireContract(!value.isEmpty, "\(field) is empty")
        try requireContract(!value.contains("="), "\(field) contains base64 padding")
        try requireContract(value.utf8.allSatisfy {
            (0x41...0x5a).contains($0) || (0x61...0x7a).contains($0) ||
                (0x30...0x39).contains($0) || $0 == 0x2d || $0 == 0x5f
        }, "\(field) is not base64url")
        let padding = String(repeating: "=", count: (4 - value.utf8.count % 4) % 4)
        let standard = value.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/") + padding
        guard let decoded = Data(base64Encoded: standard) else {
            throw WalletContractError.rejected("\(field) is invalid base64url")
        }
        try requireContract(base64URL(decoded) == value, "\(field) is not canonical base64url")
        return decoded
    }

    public static func lowercaseHex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    public static func sha256Hex(_ data: Data) throws -> String {
        lowercaseHex(try WalletCrypto.sha256(data))
    }

    public static func decodeHex(_ value: String, field: String) throws -> Data {
        try requireContract(value.utf8.count.isMultiple(of: 2), "\(field) has odd hex length")
        try requireContract(value.utf8.allSatisfy {
            (0x30...0x39).contains($0) || (0x61...0x66).contains($0)
        }, "\(field) is not lowercase hex")
        var bytes = [UInt8]()
        bytes.reserveCapacity(value.utf8.count / 2)
        var index = value.startIndex
        while index < value.endIndex {
            let end = value.index(index, offsetBy: 2)
            guard let byte = UInt8(value[index..<end], radix: 16) else {
                throw WalletContractError.rejected("\(field) is invalid hex")
            }
            bytes.append(byte)
            index = end
        }
        return Data(bytes)
    }

    public static func requireVisibleASCII(_ value: String, bytes: ClosedRange<Int>, field: String) throws {
        let encoded = Data(value.utf8)
        try requireContract(bytes.contains(encoded.count), "\(field) length is out of range")
        try requireContract(value.unicodeScalars.allSatisfy(visibleASCII.contains), "\(field) is not visible ASCII")
    }

    /// Validates UTF-8 claim text values (such as Cyrillic names and addresses):
    /// NFC-normalized, bounded UTF-8 byte length, non-blank, and free of control, format,
    /// surrogate, private-use, unassigned, and line/paragraph separator characters.
    public static func requireClaimText(_ value: String, bytes: ClosedRange<Int>, field: String) throws {
        let encoded = Data(value.utf8)
        try requireContract(bytes.contains(encoded.count), "\(field) length is out of range")
        let nfc = value.precomposedStringWithCanonicalMapping
        try requireContract(value.utf8.elementsEqual(nfc.utf8), "\(field) is not NFC normalized")
        try requireContract(!value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "\(field) is blank")
        try requireContract(value.unicodeScalars.allSatisfy { scalar in
            switch scalar.properties.generalCategory {
            case .control, .format, .surrogate, .privateUse, .unassigned, .lineSeparator, .paragraphSeparator:
                return false
            default:
                return true
            }
        }, "\(field) contains forbidden control or non-printable characters")
    }

    public static func requireUTCSeconds(_ value: String) throws {
        let expression = try NSRegularExpression(pattern: #"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"#)
        let range = NSRange(value.startIndex..<value.endIndex, in: value)
        try requireContract(expression.firstMatch(in: value, range: range) != nil, "timestamp is not RFC3339 UTC seconds")
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        try requireContract(formatter.date(from: value) != nil, "timestamp is not a real UTC instant")
    }

    /// The same instant as epoch seconds, after the canonical shape check.
    public static func utcSecondsToEpoch(_ value: String) throws -> Int64 {
        try requireUTCSeconds(value)
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        guard let date = formatter.date(from: value) else {
            throw WalletContractError.rejected("timestamp is not a real UTC instant")
        }
        return Int64(date.timeIntervalSince1970)
    }
}

enum CanonicalJSON {
    static func encode(_ value: Any) throws -> Data {
        try requireContract(JSONSerialization.isValidJSONObject(value), "value is not JSON")
        return try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    static func parseObject(_ data: Data, field: String) throws -> [String: Any] {
        try requireContract(!data.starts(with: [0xef, 0xbb, 0xbf]), "\(field) contains a BOM")
        let value: Any
        do {
            value = try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
        } catch {
            throw WalletContractError.rejected("\(field) is invalid JSON")
        }
        guard let object = value as? [String: Any] else {
            throw WalletContractError.rejected("\(field) is not an object")
        }
        let canonical = try encode(object)
        try requireContract(canonical == data, "\(field) is not exact RFC8785 JCS bytes")
        return object
    }

    static func string(_ object: [String: Any], _ key: String) throws -> String {
        guard let value = object[key] as? String else {
            throw WalletContractError.rejected("\(key) is not a string")
        }
        return value
    }

    static func integer(_ object: [String: Any], _ key: String) throws -> Int {
        guard let value = object[key] as? NSNumber,
              CFGetTypeID(value) != CFBooleanGetTypeID()
        else { throw WalletContractError.rejected("\(key) is not an integer") }
        let integer = value.intValue
        try requireContract(NSNumber(value: integer) == value, "\(key) is not an exact integer")
        return integer
    }

    static func strings(_ object: [String: Any], _ key: String) throws -> [String] {
        guard let values = object[key] as? [Any], values.allSatisfy({ $0 is String }) else {
            throw WalletContractError.rejected("\(key) is not a string array")
        }
        return values.compactMap { $0 as? String }
    }
}
