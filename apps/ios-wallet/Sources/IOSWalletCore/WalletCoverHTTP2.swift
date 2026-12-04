import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public protocol WalletCoverConnection: Sendable {
    func write(_ data: Data) async throws
    func read(exactly count: Int) async throws -> Data
}

/// The PoA profile fixes both the HPACK representation and DATA frame sizes.
public enum WalletCoverHTTP2 {
    private static let frameSize = 16_384

    public static func exchange(_ request: URLRequest, limit: Int, over connection: any WalletCoverConnection) async throws -> WalletHTTPResponse {
        guard let url = request.url, let host = url.host, url.scheme == "https", url.query == nil,
              url.fragment == nil, url.user == nil, url.password == nil, let body = request.httpBody,
              [16_384, 32_768, 65_536].contains(body.count), (16_384...1_048_576).contains(limit),
              request.httpMethod == "POST"
        else { throw LiveWalletError.unexpectedResponse }
        let authority = host + (url.port.map { ":" + String($0) } ?? "")
        var fields = [(":method", "POST"), (":scheme", "https"), (":authority", authority), (":path", url.path)]
        for field in ["Wallet-Unit-Authorization", "Authorization", "DPoP", "OAuth-Client-Attestation", "OAuth-Client-Attestation-PoP",
                      "Content-Type", "Content-Encoding", "Accept-Encoding", "Content-Length", "Cache-Control"] {
            if let value = request.value(forHTTPHeaderField: field) { fields.append((field.lowercased(), value)) }
        }
        let state = Exchange(connection: connection)
        var preface = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        preface.append(frame(4, flags: 0, stream: 0, payload: Data([0, 1, 0, 0, 0, 0, 0, 4]) + be32(limit)))
        preface.append(frame(8, flags: 0, stream: 0, payload: be32(max(1, limit - 65_535))))
        try await connection.write(preface)
        let first = try await state.read()
        guard first.type == 4, first.flags == 0 else { throw LiveWalletError.unexpectedResponse }
        try await state.control(first)

        var encoded = Data()
        for (field, value) in fields {
            encoded.append(0x10)
            try appendASCII(field, to: &encoded)
            try appendASCII(value, to: &encoded)
        }
        defer { encoded.eraseWalletBytes() }
        for start in stride(from: 0, to: encoded.count, by: frameSize) {
            let end = min(start + frameSize, encoded.count)
            try await connection.write(frame(start == 0 ? 1 : 9, flags: end == encoded.count ? 4 : 0,
                                             stream: 1, payload: encoded.subdata(in: start..<end)))
        }
        for start in stride(from: 0, to: body.count, by: frameSize) {
            let end = min(start + frameSize, body.count)
            let count = end - start
            try await state.claimRequestCredit(count)
            try await connection.write(frame(0, flags: end == body.count ? 1 : 0, stream: 1, payload: body.subdata(in: start..<end)))
        }
        var header = try await state.read()
        while header.type != 1 {
            try await state.control(header)
            header = try await state.read()
        }
        guard header.flags == 4, header.stream == 1 else { throw LiveWalletError.unexpectedResponse }
        let orderedFields = try decodeFields(header.payload)
        let responseFields = Dictionary(uniqueKeysWithValues: orderedFields)
        guard let wireStatus = responseFields[":status"], let status = Int(wireStatus) else {
            throw LiveWalletError.unexpectedResponse
        }
        try verifyResponseHeaders(
            requestPath: url.path,
            status: status,
            headerOrder: orderedFields.map(\.0),
            headers: responseFields,
            responseSize: limit
        )
        var result = Data(capacity: limit)
        while result.count < limit {
            let next = try await state.read()
            if next.type != 0 {
                try await state.control(next)
                continue
            }
            guard next.stream == 1, next.payload.count == min(frameSize, limit - result.count),
                  next.flags == (result.count + next.payload.count == limit ? 1 : 0)
            else { throw LiveWalletError.unexpectedResponse }
            result.append(next.payload)
        }
        return WalletHTTPResponse(status: status, contentType: responseFields["content-type"], body: result, headers: responseFields)
    }

    private struct Frame {
        let type: UInt8
        let flags: UInt8
        let stream: Int
        let payload: Data
    }

    private actor Exchange {
        let connection: any WalletCoverConnection
        var sendWindow = 65_535
        var streamWindow = 65_535

        init(connection: any WalletCoverConnection) { self.connection = connection }

        func read() async throws -> Frame {
            let bytes = [UInt8](try await connection.read(exactly: 9))
            guard bytes.count == 9 else { throw LiveWalletError.unexpectedResponse }
            let size = integer(bytes.prefix(3))
            guard size <= frameSize else { throw LiveWalletError.unexpectedResponse }
            let payload = try await connection.read(exactly: size)
            guard payload.count == size else { throw LiveWalletError.unexpectedResponse }
            return Frame(type: bytes[3], flags: bytes[4], stream: integer(bytes.suffix(4)) & 0x7fff_ffff, payload: payload)
        }

        func control(_ incoming: Frame) async throws {
            let bytes = [UInt8](incoming.payload)
            switch incoming.type {
            case 4:
                guard incoming.stream == 0, incoming.flags <= 1, bytes.count.isMultiple(of: 6),
                      incoming.flags == 0 || bytes.isEmpty else { throw LiveWalletError.unexpectedResponse }
                if incoming.flags == 1 { return }
                for index in stride(from: 0, to: bytes.count, by: 6) {
                    if integer(bytes[index..<(index + 2)]) == 4 {
                        streamWindow = integer(bytes[(index + 2)..<(index + 6)])
                        guard streamWindow <= 0x7fff_ffff else { throw LiveWalletError.unexpectedResponse }
                    }
                }
                try await connection.write(frame(4, flags: 1, stream: 0, payload: Data()))
            case 8:
                guard bytes.count == 4, (0...1).contains(incoming.stream) else { throw LiveWalletError.unexpectedResponse }
                let increment = integer(bytes) & 0x7fff_ffff
                guard increment > 0 else { throw LiveWalletError.unexpectedResponse }
                if incoming.stream == 0 { sendWindow += increment } else { streamWindow += increment }
                guard sendWindow <= 0x7fff_ffff, streamWindow <= 0x7fff_ffff else { throw LiveWalletError.unexpectedResponse }
            case 6:
                guard incoming.stream == 0, bytes.count == 8 else { throw LiveWalletError.unexpectedResponse }
                if incoming.flags == 0 { try await connection.write(frame(6, flags: 1, stream: 0, payload: incoming.payload)) }
            default:
                throw LiveWalletError.unexpectedResponse
            }
        }

        func claimRequestCredit(_ count: Int) async throws {
            while count > sendWindow || count > streamWindow { try await control(read()) }
            sendWindow -= count
            streamWindow -= count
        }
    }

    private static func frame(_ type: UInt8, flags: UInt8, stream: Int, payload: Data) -> Data {
        Data(be32(payload.count).dropFirst()) + Data([type, flags]) + be32(stream) + payload
    }

    private static func be32(_ value: Int) -> Data {
        Data([24, 16, 8, 0].map { UInt8(truncatingIfNeeded: value >> $0) })
    }

    private static func integer(_ bytes: some Sequence<UInt8>) -> Int {
        bytes.reduce(0) { ($0 << 8) | Int($1) }
    }

    private static func appendASCII(_ value: String, to encoded: inout Data) throws {
        let bytes = Array(value.utf8)
        guard bytes.allSatisfy({ (0x20...0x7e).contains($0) }) else { throw LiveWalletError.unexpectedResponse }
        var length = bytes.count
        if length >= 127 {
            encoded.append(127)
            length -= 127
            while length >= 128 {
                encoded.append(UInt8(length & 127) | 128)
                length >>= 7
            }
        }
        encoded.append(UInt8(length))
        encoded.append(contentsOf: bytes)
    }

    static func verifyResponseHeaders(
        requestPath: String,
        status: Int,
        headerOrder: [String],
        headers: [String: String],
        responseSize: Int
    ) throws {
        let isTokenRefresh = requestPath.hasSuffix("/token")
        let isCredentialBatch = requestPath.hasSuffix("/credential")
        let base = isTokenRefresh
            ? [":status", "content-type", "content-encoding", "content-length", "cache-control", "pragma"]
            : [":status", "content-type", "content-encoding", "content-length", "cache-control"]
        let allowWWWAuth = status == 401 && (isTokenRefresh || isCredentialBatch)
        let orderMatches = headerOrder == base || (allowWWWAuth && headerOrder == base + ["www-authenticate"])
        guard orderMatches,
              headers["content-encoding"] == "bgow-pad-v1",
              headers["content-length"] == String(responseSize),
              headers["cache-control"] == "no-store",
              (!isTokenRefresh || headers["pragma"] == "no-cache")
        else { throw LiveWalletError.unexpectedResponse }
    }

    private static func decodeFields(_ data: Data) throws -> [(String, String)] {
        let bytes = [UInt8](data)
        var index = 0
        func next() throws -> UInt8 {
            guard index < bytes.count else { throw LiveWalletError.unexpectedResponse }
            defer { index += 1 }
            return bytes[index]
        }
        func ascii() throws -> String {
            var count = Int(try next())
            guard count < 128 else { throw LiveWalletError.unexpectedResponse }
            if count == 127 {
                for shift in stride(from: 0, through: 14, by: 7) {
                    let octet = try next()
                    count += Int(octet & 127) << shift
                    if octet < 128 { break }
                    guard shift < 14 else { throw LiveWalletError.unexpectedResponse }
                }
            }
            guard count <= bytes.count - index, let text = String(bytes: bytes[index..<(index + count)], encoding: .ascii)
            else { throw LiveWalletError.unexpectedResponse }
            index += count
            return text
        }
        var seen: Set<String> = []
        var fields: [(String, String)] = []
        while index < bytes.count {
            guard try next() == 0x10 else { throw LiveWalletError.unexpectedResponse }
            let name = try ascii()
            let value = try ascii()
            guard seen.insert(name).inserted else { throw LiveWalletError.unexpectedResponse }
            fields.append((name, value))
        }
        return fields
    }
}
