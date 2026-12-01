import Foundation

public enum PersonalIdKind: String, Equatable, Sendable {
    case egn = "EGN"
    case lnch = "LNCH"
    case syntheticTest = "SYNTHETIC_TEST"
}

public struct BulgarianBirthDate: Equatable, Sendable {
    public let year: Int
    public let month: Int
    public let day: Int

    public init(year: Int, month: Int, day: Int) {
        self.year = year
        self.month = month
        self.day = day
    }

    public var iso8601: String {
        String(format: "%04d-%02d-%02d", year, month, day)
    }
}

public struct ParsedPersonalId: Equatable, Sendable {
    public let kind: PersonalIdKind
    public let value: String
    public let birthDate: BulgarianBirthDate?

    public init(kind: PersonalIdKind, value: String, birthDate: BulgarianBirthDate? = nil) {
        self.kind = kind
        self.value = value
        self.birthDate = birthDate
    }
}

/// Validates Bulgarian national personal identifiers (EGN / ЕГН and LNCh / ЛНЧ)
/// per the Bulgarian Civil Registration Act, with explicit opt-in separation for
/// synthetic test identifiers so production admission never accepts test markers.
public enum BulgarianPersonalId {
    private static let egnWeights = [2, 4, 8, 5, 10, 9, 7, 3, 6]
    private static let lnchWeights = [21, 19, 17, 13, 11, 9, 7, 3, 1]

    public static func parse(_ value: String, allowSynthetic: Bool = false) -> ParsedPersonalId? {
        if let egn = parseEGN(value) { return egn }
        if let lnch = parseLNCh(value) { return lnch }
        if allowSynthetic && isSyntheticTestId(value) {
            return ParsedPersonalId(kind: .syntheticTest, value: value)
        }
        return nil
    }

    public static func isValidProductionId(_ value: String) -> Bool {
        parse(value, allowSynthetic: false) != nil
    }

    public static func parseEGN(_ value: String) -> ParsedPersonalId? {
        guard let digits = tenASCIIDigits(value) else { return nil }
        let yy = digits[0] * 10 + digits[1]
        let rawMonth = digits[2] * 10 + digits[3]
        let day = digits[4] * 10 + digits[5]

        let year: Int
        let month: Int
        switch rawMonth {
        case 1...12:
            year = 1900 + yy
            month = rawMonth
        case 21...32:
            year = 1800 + yy
            month = rawMonth - 20
        case 41...52:
            year = 2000 + yy
            month = rawMonth - 40
        default:
            return nil
        }

        guard isValidDate(year: year, month: month, day: day) else { return nil }

        var sum = 0
        for index in 0..<9 {
            sum += digits[index] * egnWeights[index]
        }
        let remainder = sum % 11
        let expectedCheck = remainder == 10 ? 0 : remainder
        guard digits[9] == expectedCheck else { return nil }

        return ParsedPersonalId(
            kind: .egn,
            value: value,
            birthDate: BulgarianBirthDate(year: year, month: month, day: day)
        )
    }

    public static func parseLNCh(_ value: String) -> ParsedPersonalId? {
        guard value != "0000000000", let digits = tenASCIIDigits(value) else { return nil }
        var sum = 0
        for index in 0..<9 {
            sum += digits[index] * lnchWeights[index]
        }
        let expectedCheck = sum % 10
        guard digits[9] == expectedCheck else { return nil }
        return ParsedPersonalId(kind: .lnch, value: value)
    }

    public static func isSyntheticTestId(_ value: String) -> Bool {
        if matchesSyntheticPrefix(value) { return true }
        if matchesImpossibleEGNShape(value) && parseEGN(value) == nil && parseLNCh(value) == nil {
            return true
        }
        return false
    }

    private static func tenASCIIDigits(_ value: String) -> [Int]? {
        let bytes = Array(value.utf8)
        guard bytes.count == 10 else { return nil }
        var digits = [Int]()
        digits.reserveCapacity(10)
        for byte in bytes {
            guard byte >= 0x30 && byte <= 0x39 else { return nil }
            digits.append(Int(byte - 0x30))
        }
        return digits
    }

    private static func isValidDate(year: Int, month: Int, day: Int) -> Bool {
        guard (1...12).contains(month), day >= 1 else { return false }
        let maxDay: Int
        switch month {
        case 1, 3, 5, 7, 8, 10, 12:
            maxDay = 31
        case 4, 6, 9, 11:
            maxDay = 30
        case 2:
            let isLeap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
            maxDay = isLeap ? 29 : 28
        default:
            return false
        }
        return day <= maxDay
    }

    private static func matchesSyntheticPrefix(_ value: String) -> Bool {
        guard value.hasPrefix("SYN-") else { return false }
        let suffix = value.utf8.dropFirst(4)
        guard (4...32).contains(suffix.count) else { return false }
        return suffix.allSatisfy { byte in
            (0x41...0x5A).contains(byte) || (0x61...0x7A).contains(byte) ||
                (0x30...0x39).contains(byte) || byte == 0x2D
        }
    }

    private static func matchesImpossibleEGNShape(_ value: String) -> Bool {
        guard let digits = tenASCIIDigits(value) else { return false }
        return digits[2] == 9 && digits[3] == 9 && digits[4] == 9 && digits[5] == 9
    }
}
