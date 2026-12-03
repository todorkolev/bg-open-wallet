import Foundation

/// Checks the original wire bytes before Foundation can discard duplicate object members.
public enum LiveResponseJSON {
    public static func decodeObject<T: Decodable>(_ type: T.Type, from data: Data,
                                                  using decoder: JSONDecoder = JSONDecoder()) throws -> T {
        _ = try object(data)
        do { return try decoder.decode(type, from: data) }
        catch { throw LiveWalletError.unexpectedResponse }
    }

    static func object(_ data: Data) throws -> [String: Any] {
        guard let object = try decode(data) as? [String: Any]
        else { throw LiveWalletError.unexpectedResponse }
        return object
    }

    static func array(_ data: Data) throws -> [Any] {
        guard let array = try decode(data) as? [Any] else { throw LiveWalletError.unexpectedResponse }
        return array
    }

    private static func decode(_ data: Data) throws -> Any {
        guard String(data: data, encoding: .utf8) != nil else { throw LiveWalletError.unexpectedResponse }
        var scanner = Scanner(bytes: Array(data))
        try scanner.document()
        guard let value = try? JSONSerialization.jsonObject(with: data) else { throw LiveWalletError.unexpectedResponse }
        return value
    }

    private struct Scanner {
        let bytes: [UInt8]
        private var position = 0

        init(bytes: [UInt8]) { self.bytes = bytes }

        private var next: UInt8? { position < bytes.count ? bytes[position] : nil }

        mutating func document() throws {
            // The opening byte must be an object or array opener after JSON whitespace.
            whitespace()
            switch next {
            case 0x7B: try object(depth: 0)
            case 0x5B: try array(depth: 0)
            default: throw LiveWalletError.unexpectedResponse
            }
            whitespace()
            guard next == nil else { throw LiveWalletError.unexpectedResponse }
        }

        private mutating func object(depth: Int) throws {
            try expect(0x7B) // {
            whitespace()
            if consume(0x7D) { return }
            var rawKeys: Set<Data> = []
            var stringKeys: Set<String> = []
            repeat {
                whitespace()
                let start = position
                let escaped = try string()
                let raw = bytes[start..<position]
                let keyData: Data
                let keyString: String
                if escaped {
                    guard let decoded = try? JSONDecoder().decode(String.self, from: Data(raw))
                    else { throw LiveWalletError.unexpectedResponse }
                    keyString = decoded
                    keyData = Data(decoded.utf8)
                } else {
                    keyData = Data(raw.dropFirst().dropLast())
                    guard let decoded = String(data: keyData, encoding: .utf8)
                    else { throw LiveWalletError.unexpectedResponse }
                    keyString = decoded
                }
                guard rawKeys.insert(keyData).inserted, stringKeys.insert(keyString).inserted
                else { throw LiveWalletError.unexpectedResponse }
                whitespace()
                try expect(0x3A) // :
                try value(depth: depth + 1)
                whitespace()
            } while consume(0x2C) // ,
            try expect(0x7D) // }
        }

        private mutating func array(depth: Int) throws {
            try expect(0x5B) // [
            whitespace()
            if consume(0x5D) { return }
            repeat {
                try value(depth: depth + 1)
                whitespace()
            } while consume(0x2C) // ,
            try expect(0x5D) // ]
        }

        private mutating func value(depth: Int) throws {
            guard depth <= 512 else { throw LiveWalletError.unexpectedResponse }
            whitespace()
            switch next {
            case 0x7B: try object(depth: depth)
            case 0x5B: try array(depth: depth)
            case 0x22: _ = try string()
            case 0x74: try literal("true")
            case 0x66: try literal("false")
            case 0x6E: try literal("null")
            default: try number()
            }
        }

        /// Returns whether the string contained an escape sequence.
        private mutating func string() throws -> Bool {
            try expect(0x22)
            var escaped = false
            while let byte = next {
                position += 1
                switch byte {
                case 0x22: return escaped
                case 0x00...0x1F: throw LiveWalletError.unexpectedResponse
                case 0x5C:
                    escaped = true
                    if consume(0x75) { // u
                        try unicodeEscape()
                    } else {
                        guard let escape = next, "\"\\/bfnrt".utf8.contains(escape)
                        else { throw LiveWalletError.unexpectedResponse }
                        position += 1
                    }
                default: break
                }
            }
            throw LiveWalletError.unexpectedResponse
        }

        private mutating func unicodeEscape() throws {
            let code = try hexQuad()
            if (0xD800...0xDBFF).contains(code) {
                try expect(0x5C)
                try expect(0x75)
                guard try (0xDC00...0xDFFF).contains(hexQuad()) else { throw LiveWalletError.unexpectedResponse }
            } else if (0xDC00...0xDFFF).contains(code) {
                throw LiveWalletError.unexpectedResponse
            }
        }

        private mutating func hexQuad() throws -> Int {
            var code = 0
            for _ in 0..<4 {
                guard let byte = next else { throw LiveWalletError.unexpectedResponse }
                let digit: Int
                switch byte {
                case 0x30...0x39: digit = Int(byte - 0x30)
                case 0x41...0x46: digit = Int(byte - 0x41) + 10
                case 0x61...0x66: digit = Int(byte - 0x61) + 10
                default: throw LiveWalletError.unexpectedResponse
                }
                code = code * 16 + digit
                position += 1
            }
            return code
        }

        private mutating func number() throws {
            _ = consume(0x2D) // -
            if !consume(0x30) { try digits() }
            if consume(0x2E) { try digits() }
            if consume(0x65) || consume(0x45) {
                if !consume(0x2B) { _ = consume(0x2D) }
                try digits()
            }
        }

        private mutating func digits() throws {
            let start = position
            while let byte = next, (0x30...0x39).contains(byte) { position += 1 }
            guard position > start else { throw LiveWalletError.unexpectedResponse }
        }

        private mutating func literal(_ text: String) throws {
            for byte in text.utf8 { try expect(byte) }
        }

        private mutating func whitespace() {
            while let byte = next, [0x20, 0x09, 0x0A, 0x0D].contains(byte) { position += 1 }
        }

        private mutating func expect(_ byte: UInt8) throws {
            guard consume(byte) else { throw LiveWalletError.unexpectedResponse }
        }

        private mutating func consume(_ byte: UInt8) -> Bool {
            guard next == byte else { return false }
            position += 1
            return true
        }
    }
}
