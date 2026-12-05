import Foundation

#if canImport(CryptoKit) && !os(Linux)
import CryptoKit
#endif

#if os(Linux)

@_silgen_name("EC_KEY_new_by_curve_name")
private func EC_KEY_new_by_curve_name(_ nid: Int32) -> OpaquePointer?
@_silgen_name("EC_KEY_generate_key")
private func EC_KEY_generate_key(_ key: OpaquePointer?) -> Int32
@_silgen_name("EC_KEY_free")
private func EC_KEY_free(_ key: OpaquePointer?)
@_silgen_name("EVP_PKEY_new")
private func EVP_PKEY_new() -> OpaquePointer?
@_silgen_name("EVP_PKEY_set1_EC_KEY")
private func EVP_PKEY_set1_EC_KEY(_ key: OpaquePointer?, _ ecKey: OpaquePointer?) -> Int32
@_silgen_name("EVP_PKEY_free")
private func EVP_PKEY_free(_ key: OpaquePointer?)
@_silgen_name("EVP_PKEY_get1_EC_KEY")
private func EVP_PKEY_get1_EC_KEY(_ key: OpaquePointer?) -> OpaquePointer?
@_silgen_name("EC_KEY_get0_group")
private func EC_KEY_get0_group(_ key: OpaquePointer?) -> OpaquePointer?
@_silgen_name("EC_KEY_get0_public_key")
private func EC_KEY_get0_public_key(_ key: OpaquePointer?) -> OpaquePointer?
@_silgen_name("EC_POINT_point2oct")
private func EC_POINT_point2oct(
    _ group: OpaquePointer?, _ point: OpaquePointer?, _ conversionForm: Int32,
    _ output: UnsafeMutablePointer<UInt8>?, _ outputCapacity: Int, _ context: OpaquePointer?
) -> Int
@_silgen_name("i2d_PUBKEY")
private func i2d_PUBKEY(
    _ key: OpaquePointer?, _ output: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?
) -> Int32
@_silgen_name("d2i_PUBKEY")
private func d2i_PUBKEY(
    _ key: UnsafeMutablePointer<OpaquePointer?>?, _ input: UnsafeMutablePointer<UnsafePointer<UInt8>?>?,
    _ inputCount: Int
) -> OpaquePointer?
@_silgen_name("i2d_PrivateKey")
private func i2d_PrivateKey(
    _ key: OpaquePointer?, _ output: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?
) -> Int32
@_silgen_name("d2i_AutoPrivateKey")
private func d2i_AutoPrivateKey(
    _ key: UnsafeMutablePointer<OpaquePointer?>?, _ input: UnsafeMutablePointer<UnsafePointer<UInt8>?>?, _ count: Int
) -> OpaquePointer?
@_silgen_name("EVP_MD_CTX_new")
private func EVP_MD_CTX_new() -> OpaquePointer?
@_silgen_name("EVP_MD_CTX_free")
private func EVP_MD_CTX_free(_ context: OpaquePointer?)
@_silgen_name("EVP_DigestSignInit")
private func EVP_DigestSignInit(
    _ context: OpaquePointer?, _ keyContext: UnsafeMutablePointer<OpaquePointer?>?,
    _ digest: OpaquePointer?, _ engine: OpaquePointer?, _ key: OpaquePointer?
) -> Int32
@_silgen_name("EVP_DigestSign")
private func EVP_DigestSign(
    _ context: OpaquePointer?, _ signature: UnsafeMutablePointer<UInt8>?,
    _ signatureCount: UnsafeMutablePointer<Int>?, _ data: UnsafePointer<UInt8>?, _ dataCount: Int
) -> Int32
@_silgen_name("EVP_DigestVerifyInit")
private func EVP_DigestVerifyInit(
    _ context: OpaquePointer?, _ keyContext: UnsafeMutablePointer<OpaquePointer?>?,
    _ digest: OpaquePointer?, _ engine: OpaquePointer?, _ key: OpaquePointer?
) -> Int32
@_silgen_name("EVP_DigestVerify")
private func EVP_DigestVerify(
    _ context: OpaquePointer?, _ signature: UnsafePointer<UInt8>?, _ signatureCount: Int,
    _ data: UnsafePointer<UInt8>?, _ dataCount: Int
) -> Int32
@_silgen_name("EVP_sha256")
private func cryptoStructuresEVPSHA256() -> OpaquePointer?
@_silgen_name("EVP_PKEY_CTX_new")
private func EVP_PKEY_CTX_new(_ key: OpaquePointer?, _ engine: OpaquePointer?) -> OpaquePointer?
@_silgen_name("EVP_PKEY_CTX_free")
private func EVP_PKEY_CTX_free(_ context: OpaquePointer?)
@_silgen_name("EVP_PKEY_derive_init")
private func EVP_PKEY_derive_init(_ context: OpaquePointer?) -> Int32
@_silgen_name("EVP_PKEY_derive_set_peer")
private func EVP_PKEY_derive_set_peer(_ context: OpaquePointer?, _ peer: OpaquePointer?) -> Int32
@_silgen_name("EVP_PKEY_derive")
private func EVP_PKEY_derive(
    _ context: OpaquePointer?, _ output: UnsafeMutablePointer<UInt8>?, _ outputCount: UnsafeMutablePointer<Int>?
) -> Int32

#endif

public struct WalletECPublicKey: Hashable, Sendable {
    public let x: Data
    public let y: Data
    public let spkiDER: Data

    fileprivate init(x: Data, y: Data, spkiDER: Data) throws {
        try requireContract(x.count == 32 && y.count == 32, "public key is not P-256")
        self.x = x
        self.y = y
        self.spkiDER = spkiDER
    }

    public var rfc7638Thumbprint: String {
        get throws {
            let canonical = try CanonicalJSON.encode([
                "crv": "P-256",
                "kty": "EC",
                "x": WalletEncoding.base64URL(x),
                "y": WalletEncoding.base64URL(y),
            ])
            return WalletEncoding.base64URL(try WalletCrypto.sha256(canonical))
        }
    }
}

#if os(Linux)
public final class WalletECDSAKey: @unchecked Sendable {
    fileprivate let key: OpaquePointer
    public let publicKey: WalletECPublicKey

    fileprivate init(key: OpaquePointer, publicKey: WalletECPublicKey) {
        self.key = key
        self.publicKey = publicKey
    }

    deinit { EVP_PKEY_free(key) }
}

public enum WalletECDSA {
    /// Published synthetic Android/iOS membership issuer fixture. Keep it out of Live Mode.
    static func demoMembershipKey() throws -> WalletECDSAKey {
        try fixtureKey(from: WalletEncoding.decodeBase64URL(
            "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFDy8iYuqRi-xZEXoVTe0lvMNBsG35RCBDbJU7gbxBV6hRANCAAR4AqTjFsSVNqtmWds1yspKDHdBMVE9FUIUlrcHl9uUAR9rsdrV17nyypRAabmJSQP35kRQ9r3pDhi1xaZBvEs1",
            field: "synthetic membership signing fixture"
        ))
    }

    static func fixtureKey(from der: Data) throws -> WalletECDSAKey {
        let imported = der.withUnsafeBytes { bytes in
            var cursor = bytes.bindMemory(to: UInt8.self).baseAddress
            return d2i_AutoPrivateKey(nil, &cursor, der.count)
        }
        guard let imported else { throw WalletIssue.invalidSignature }
        do { return try WalletECDSAKey(key: imported, publicKey: exportPublicKey(imported)) }
        catch { EVP_PKEY_free(imported); throw error }
    }

    static func fixturePrivateEncoding(_ key: WalletECDSAKey) throws -> Data {
        let count = Int(i2d_PrivateKey(key.key, nil))
        try requireContract((1...256).contains(count), "fixture private key length is invalid")
        var output = Data(count: count)
        let written = output.withUnsafeMutableBytes { bytes in
            var cursor = bytes.bindMemory(to: UInt8.self).baseAddress
            return i2d_PrivateKey(key.key, &cursor)
        }
        try requireContract(written == count, "fixture private key encoding failed")
        return output
    }

    public static func generate() throws -> WalletECDSAKey {
        guard let ecKey = EC_KEY_new_by_curve_name(415) else {
            throw WalletContractError.rejected("OpenSSL P-256 EC allocation failed")
        }
        defer { EC_KEY_free(ecKey) }
        try requireContract(EC_KEY_generate_key(ecKey) == 1, "OpenSSL P-256 key generation failed")
        guard let key = EVP_PKEY_new() else {
            throw WalletContractError.rejected("OpenSSL EVP key allocation failed")
        }
        do {
            try requireContract(EVP_PKEY_set1_EC_KEY(key, ecKey) == 1, "OpenSSL P-256 EVP binding failed")
            let publicKey = try exportPublicKey(key)
            return WalletECDSAKey(key: key, publicKey: publicKey)
        } catch {
            EVP_PKEY_free(key)
            throw error
        }
    }

    public static func signDER(_ data: Data, with key: WalletECDSAKey) throws -> Data {
        guard let context = EVP_MD_CTX_new() else {
            throw WalletContractError.rejected("OpenSSL signing context allocation failed")
        }
        defer { EVP_MD_CTX_free(context) }
        try requireContract(
            EVP_DigestSignInit(context, nil, cryptoStructuresEVPSHA256(), nil, key.key) == 1,
            "OpenSSL ECDSA signing initialization failed"
        )
        var signatureCount = 0
        let countStatus = data.withUnsafeBytes {
            EVP_DigestSign(
                context, nil, &signatureCount, $0.bindMemory(to: UInt8.self).baseAddress, data.count
            )
        }
        try requireContract(countStatus == 1 && (64...80).contains(signatureCount), "OpenSSL ECDSA signature length failed")
        var signature = [UInt8](repeating: 0, count: signatureCount)
        let status = data.withUnsafeBytes { input in
            signature.withUnsafeMutableBufferPointer {
                EVP_DigestSign(
                    context, $0.baseAddress, &signatureCount,
                    input.bindMemory(to: UInt8.self).baseAddress, data.count
                )
            }
        }
        try requireContract(status == 1, "OpenSSL ECDSA signing failed")
        return Data(signature.prefix(signatureCount))
    }

    public static func signRaw(_ data: Data, with key: WalletECDSAKey) throws -> Data {
        try ECDSASignatureCodec.derToRawLowS(signDER(data, with: key))
    }

    public static func verifyDER(_ signature: Data, data: Data, publicKey: WalletECPublicKey) -> Bool {
        guard let key = importPublicKey(publicKey.spkiDER), let context = EVP_MD_CTX_new() else { return false }
        defer {
            EVP_PKEY_free(key)
            EVP_MD_CTX_free(context)
        }
        guard EVP_DigestVerifyInit(context, nil, cryptoStructuresEVPSHA256(), nil, key) == 1 else { return false }
        return signature.withUnsafeBytes { signatureBytes in
            data.withUnsafeBytes { dataBytes in
                EVP_DigestVerify(
                    context, signatureBytes.bindMemory(to: UInt8.self).baseAddress, signature.count,
                    dataBytes.bindMemory(to: UInt8.self).baseAddress, data.count
                ) == 1
            }
        }
    }

    public static func verifyRaw(_ signature: Data, data: Data, publicKey: WalletECPublicKey) -> Bool {
        guard let der = try? ECDSASignatureCodec.rawToDER(signature) else { return false }
        return verifyDER(der, data: data, publicKey: publicKey)
    }

    public static func publicKey(fromSPKI spki: Data) throws -> WalletECPublicKey {
        guard let key = importPublicKey(spki) else {
            throw WalletContractError.rejected("OpenSSL SPKI import failed")
        }
        defer { EVP_PKEY_free(key) }
        let exported = try exportPublicKey(key)
        try requireContract(exported.spkiDER == spki, "public key SPKI is not canonical P-256")
        return exported
    }

    public static func publicKey(x: Data, y: Data) throws -> WalletECPublicKey {
        try requireContract(x.count == 32 && y.count == 32, "public key coordinates are not P-256")
        let algorithm = DerEncoding.sequence(
            DerEncoding.oid("1.2.840.10045.2.1"),
            DerEncoding.oid("1.2.840.10045.3.1.7")
        )
        return try publicKey(fromSPKI: DerEncoding.sequence(algorithm, DerEncoding.bitString(Data([0x04]) + x + y)))
    }

    public static func sharedSecret(privateKey: WalletECDSAKey, peerPublicKey: WalletECPublicKey) throws -> Data {
        guard let peer = importPublicKey(peerPublicKey.spkiDER),
              let context = EVP_PKEY_CTX_new(privateKey.key, nil)
        else { throw WalletContractError.rejected("OpenSSL ECDH allocation failed") }
        defer {
            EVP_PKEY_free(peer)
            EVP_PKEY_CTX_free(context)
        }
        try requireContract(EVP_PKEY_derive_init(context) == 1, "OpenSSL ECDH initialization failed")
        try requireContract(EVP_PKEY_derive_set_peer(context, peer) == 1, "OpenSSL ECDH peer validation failed")
        var count = 0
        try requireContract(EVP_PKEY_derive(context, nil, &count) == 1 && count == 32, "OpenSSL ECDH length failed")
        var output = [UInt8](repeating: 0, count: count)
        let status = output.withUnsafeMutableBufferPointer { EVP_PKEY_derive(context, $0.baseAddress, &count) }
        try requireContract(status == 1 && count == 32, "OpenSSL ECDH derivation failed")
        return Data(output)
    }

    private static func exportPublicKey(_ key: OpaquePointer) throws -> WalletECPublicKey {
        guard let ecKey = EVP_PKEY_get1_EC_KEY(key),
              let group = EC_KEY_get0_group(ecKey),
              let publicPoint = EC_KEY_get0_public_key(ecKey)
        else { throw WalletContractError.rejected("OpenSSL P-256 public point is absent") }
        defer { EC_KEY_free(ecKey) }
        let pointCount = EC_POINT_point2oct(group, publicPoint, 4, nil, 0, nil)
        try requireContract(pointCount == 65, "OpenSSL P-256 public point length failed")
        var point = [UInt8](repeating: 0, count: pointCount)
        let written = point.withUnsafeMutableBufferPointer {
            EC_POINT_point2oct(group, publicPoint, 4, $0.baseAddress, $0.count, nil)
        }
        try requireContract(written == pointCount && point[0] == 0x04, "OpenSSL P-256 public point export failed")
        return try WalletECPublicKey(
            x: Data(point[1..<33]), y: Data(point[33..<65]), spkiDER: exportSPKI(key)
        )
    }

    private static func exportSPKI(_ key: OpaquePointer) throws -> Data {
        let count = Int(i2d_PUBKEY(key, nil))
        try requireContract(count > 0, "OpenSSL SPKI length failed")
        var output = [UInt8](repeating: 0, count: count)
        let written = output.withUnsafeMutableBufferPointer { buffer -> Int32 in
            var cursor = buffer.baseAddress
            return i2d_PUBKEY(key, &cursor)
        }
        try requireContract(written == count, "OpenSSL SPKI export failed")
        return Data(output)
    }

    private static func importPublicKey(_ spki: Data) -> OpaquePointer? {
        spki.withUnsafeBytes { bytes in
            var cursor = bytes.bindMemory(to: UInt8.self).baseAddress
            return d2i_PUBKEY(nil, &cursor, spki.count)
        }
    }
}

#else
public final class WalletECDSAKey: Sendable {
    fileprivate let key: P256.Signing.PrivateKey
    public let publicKey: WalletECPublicKey

    fileprivate init(key: P256.Signing.PrivateKey) throws {
        self.key = key
        self.publicKey = try WalletECDSA.publicKey(fromSPKI: key.publicKey.derRepresentation)
    }
}

public enum WalletECDSA {
    /// Same published synthetic membership fixture as the Linux and Android lanes.
    static func demoMembershipKey() throws -> WalletECDSAKey {
        let scalar = Data(hex: "143cbc898baa462fb16445e85537b496f30d06c1b7e510810db254ee06f1055e")
        return try WalletECDSAKey(key: P256.Signing.PrivateKey(rawRepresentation: scalar))
    }

    static func fixtureKey(from der: Data) throws -> WalletECDSAKey {
        try WalletECDSAKey(key: P256.Signing.PrivateKey(derRepresentation: der))
    }

    static func fixturePrivateEncoding(_ key: WalletECDSAKey) throws -> Data {
        key.key.derRepresentation
    }

    public static func generate() throws -> WalletECDSAKey {
        try WalletECDSAKey(key: P256.Signing.PrivateKey())
    }

    public static func signDER(_ data: Data, with key: WalletECDSAKey) throws -> Data {
        try key.key.signature(for: data).derRepresentation
    }

    public static func signRaw(_ data: Data, with key: WalletECDSAKey) throws -> Data {
        try ECDSASignatureCodec.derToRawLowS(signDER(data, with: key))
    }

    public static func verifyDER(_ signature: Data, data: Data, publicKey: WalletECPublicKey) -> Bool {
        guard let key = try? P256.Signing.PublicKey(derRepresentation: publicKey.spkiDER),
              let sig = try? P256.Signing.ECDSASignature(derRepresentation: signature) else { return false }
        return key.isValidSignature(sig, for: data)
    }

    public static func verifyRaw(_ signature: Data, data: Data, publicKey: WalletECPublicKey) -> Bool {
        guard let der = try? ECDSASignatureCodec.rawToDER(signature) else { return false }
        return verifyDER(der, data: data, publicKey: publicKey)
    }

    public static func publicKey(fromSPKI spki: Data) throws -> WalletECPublicKey {
        let key = try P256.Signing.PublicKey(derRepresentation: spki)
        try requireContract(key.derRepresentation == spki, "public key SPKI is not canonical P-256")
        return try WalletECPublicKey(x: Data(key.rawRepresentation.prefix(32)),
                                     y: Data(key.rawRepresentation.suffix(32)), spkiDER: spki)
    }

    public static func publicKey(x: Data, y: Data) throws -> WalletECPublicKey {
        try requireContract(x.count == 32 && y.count == 32, "public key coordinates are not P-256")
        let key = try P256.Signing.PublicKey(rawRepresentation: x + y)
        return try publicKey(fromSPKI: key.derRepresentation)
    }

    public static func sharedSecret(privateKey: WalletECDSAKey, peerPublicKey: WalletECPublicKey) throws -> Data {
        let own = try P256.KeyAgreement.PrivateKey(rawRepresentation: privateKey.key.rawRepresentation)
        let peer = try P256.KeyAgreement.PublicKey(derRepresentation: peerPublicKey.spkiDER)
        return try own.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Data($0) }
    }
}
#endif

public extension WalletECDSA {
    static func publicKey(x963 point: Data) throws -> WalletECPublicKey {
        let bytes = Data(point)
        try requireContract(bytes.count == 65 && bytes.first == 4, "invalid uncompressed P-256 point")
        return try publicKey(x: Data(bytes[1..<33]), y: Data(bytes[33..<65]))
    }
}

public enum ECDSASignatureCodec {
    private static let order = Array(Data(hex: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"))
    private static let halfOrder = Array(Data(hex: "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8"))

    public static func derToRawLowS(_ der: Data) throws -> Data {
        var reader = DERReader(der)
        let sequence = try reader.read(tag: 0x30)
        try requireContract(reader.isAtEnd, "ECDSA DER signature has trailing bytes")
        var integers = DERReader(sequence)
        let r = try scalar(integers.read(tag: 0x02))
        var s = try scalar(integers.read(tag: 0x02))
        try requireContract(integers.isAtEnd, "ECDSA DER signature has extra scalars")
        if compare(s, halfOrder) == .orderedDescending { s = subtract(order, s) }
        return Data(r + s)
    }

    public static func rawToDER(_ raw: Data) throws -> Data {
        try requireContract(raw.count == 64, "ES256 signature is not 64-byte P-1363")
        let bytes = Array(raw)
        return DerEncoding.sequence(
            DerEncoding.unsignedInteger(Data(bytes[0..<32])),
            DerEncoding.unsignedInteger(Data(bytes[32..<64]))
        )
    }

    private static func scalar(_ encoded: Data) throws -> [UInt8] {
        var bytes = Array(encoded)
        try requireContract(!bytes.isEmpty && bytes.count <= 33, "ECDSA scalar length is invalid")
        if bytes.count == 33 {
            try requireContract(bytes.removeFirst() == 0, "ECDSA scalar is negative")
        }
        while bytes.count > 1 && bytes.first == 0 { bytes.removeFirst() }
        try requireContract(bytes.count <= 32, "ECDSA scalar exceeds P-256")
        let fixed = [UInt8](repeating: 0, count: 32 - bytes.count) + bytes
        try requireContract(fixed.contains(where: { $0 != 0 }) && compare(fixed, order) == .orderedAscending, "ECDSA scalar is out of range")
        return fixed
    }

    private static func compare(_ left: [UInt8], _ right: [UInt8]) -> ComparisonResult {
        for (a, b) in zip(left, right) where a != b { return a < b ? .orderedAscending : .orderedDescending }
        return .orderedSame
    }

    private static func subtract(_ left: [UInt8], _ right: [UInt8]) -> [UInt8] {
        var result = [UInt8](repeating: 0, count: left.count)
        var borrow = 0
        for index in left.indices.reversed() {
            var value = Int(left[index]) - Int(right[index]) - borrow
            if value < 0 { value += 256; borrow = 1 } else { borrow = 0 }
            result[index] = UInt8(value)
        }
        return result
    }
}

public enum DerEncoding {
    public static func value(tag: UInt8, _ content: Data) -> Data {
        Data([tag]) + length(content.count) + content
    }

    public static func sequence(_ values: Data...) -> Data { value(tag: 0x30, join(values)) }

    public static func set(_ values: Data...) -> Data {
        let sorted = values.sorted { Array($0).lexicographicallyPrecedes(Array($1)) }
        return value(tag: 0x31, join(sorted))
    }

    public static func integer(_ value: UInt64) -> Data {
        var bytes = withUnsafeBytes(of: value.bigEndian, Array.init)
        while bytes.count > 1 && bytes[0] == 0 { bytes.removeFirst() }
        return unsignedInteger(Data(bytes))
    }

    public static func unsignedInteger(_ bytes: Data) -> Data {
        var value = Array(bytes)
        while value.count > 1 && value[0] == 0 { value.removeFirst() }
        if value.isEmpty { value = [0] }
        if value[0] & 0x80 != 0 { value.insert(0, at: 0) }
        return self.value(tag: 0x02, Data(value))
    }

    public static func oid(_ oid: String) -> Data {
        let arcs = oid.split(separator: ".").compactMap { UInt64($0) }
        precondition(arcs.count >= 2 && arcs[0] <= 2)
        var bytes = base128(arcs[0] * 40 + arcs[1])
        for arc in arcs.dropFirst(2) { bytes += base128(arc) }
        return value(tag: 0x06, Data(bytes))
    }

    public static func octetString(_ bytes: Data) -> Data { value(tag: 0x04, bytes) }
    public static func bitString(_ bytes: Data, unusedBits: UInt8 = 0) -> Data { value(tag: 0x03, Data([unusedBits]) + bytes) }
    public static func boolean(_ value: Bool) -> Data { self.value(tag: 0x01, Data([value ? 0xff : 0])) }
    public static func utf8(_ value: String) -> Data { self.value(tag: 0x0c, Data(value.utf8)) }
    public static func utcTime(_ date: Date) -> Data {
        let wholeSecond = Date(timeIntervalSince1970: floor(date.timeIntervalSince1970))
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyMMddHHmmss'Z'"
        return value(tag: 0x17, Data(formatter.string(from: wholeSecond).utf8))
    }
    public static func context(_ tag: UInt8, _ content: Data) -> Data { value(tag: 0xa0 + tag, content) }
    public static func join(_ values: [Data]) -> Data { values.reduce(into: Data()) { $0.append($1) } }

    private static func length(_ count: Int) -> Data {
        if count < 128 { return Data([UInt8(count)]) }
        var value = count
        var bytes = [UInt8]()
        while value > 0 { bytes.insert(UInt8(value & 0xff), at: 0); value >>= 8 }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }

    private static func base128(_ value: UInt64) -> [UInt8] {
        var current = value
        var result = [UInt8(current & 0x7f)]
        current >>= 7
        while current > 0 { result.insert(UInt8(current & 0x7f) | 0x80, at: 0); current >>= 7 }
        return result
    }
}

struct DERReader {
    private let bytes: Data
    private(set) var offset = 0
    var isAtEnd: Bool { offset == bytes.count }
    var nextTag: UInt8? { isAtEnd ? nil : bytes[offset] }

    init(_ bytes: Data) { self.bytes = bytes }

    mutating func read(tag expectedTag: UInt8) throws -> Data {
        try requireContract(offset < bytes.count && bytes[offset] == expectedTag, "unexpected DER tag")
        offset += 1
        try requireContract(offset < bytes.count, "truncated DER length")
        let first = Int(bytes[offset]); offset += 1
        let count: Int
        if first & 0x80 == 0 {
            count = first
        } else {
            let octets = first & 0x7f
            try requireContract((1...4).contains(octets) && offset + octets <= bytes.count, "invalid DER length")
            try requireContract(bytes[offset] != 0, "non-minimal DER length")
            var value = 0
            for _ in 0..<octets { value = (value << 8) | Int(bytes[offset]); offset += 1 }
            try requireContract(value >= 128, "non-minimal DER length")
            count = value
        }
        try requireContract(offset + count <= bytes.count, "truncated DER value")
        defer { offset += count }
        return Data(bytes[offset..<(offset + count)])
    }
}

public enum SyntheticLeafPurpose: Sendable { case documentSigning, readerAuth }

public struct SyntheticLeafOptions: Sendable {
    public var purpose: SyntheticLeafPurpose
    public var validityDays: Int
    public var identityFreeSubject: Bool
    public var digitalSignatureOnly: Bool
    public var includeQCStatements: Bool
    public var serialOctets: Int
    /// Adds the ISO/IEC 18013-5 mdoc Document Signer EKU (`1.0.18013.5.1.2`) to a signing leaf.
    public var documentSignerEKU: Bool = false
    /// Optional Subject Alternative Name `dNSName` entries (tag 2) added to a signing leaf.
    public var sanDNSNames: [String] = []
    /// Optional Subject Alternative Name `uniformResourceIdentifier` entries (tag 6) added to a signing leaf.
    public var sanURIs: [String] = []

    public init(
        purpose: SyntheticLeafPurpose, validityDays: Int = 30, identityFreeSubject: Bool = true,
        digitalSignatureOnly: Bool = true, includeQCStatements: Bool = false, serialOctets: Int = 16,
        documentSignerEKU: Bool = false, sanDNSNames: [String] = [], sanURIs: [String] = []
    ) {
        self.documentSignerEKU = documentSignerEKU
        self.sanDNSNames = sanDNSNames
        self.sanURIs = sanURIs
        self.purpose = purpose
        self.validityDays = validityDays
        self.identityFreeSubject = identityFreeSubject
        self.digitalSignatureOnly = digitalSignatureOnly
        self.includeQCStatements = includeQCStatements
        self.serialOctets = serialOctets
    }
}

public struct SyntheticCertificate: Sendable {
    public let der: Data
    public let publicKey: WalletECPublicKey
    public let issuerCommonName: String
    public let subjectCommonName: String
    public let serial: Data
    public let notBefore: Date
    public let notAfter: Date
    public let digitalSignatureOnly: Bool
    public let readerAuthEKU: Bool
    public let containsQCStatements: Bool
    public let isCA: Bool
    fileprivate let tbs: Data
    fileprivate let signature: Data
}

public struct SyntheticCertificateChain: Sendable {
    public let leaf: SyntheticCertificate
    public let root: SyntheticCertificate
    public var leafDER: Data { leaf.der }
    public var rootDER: Data { root.der }
}

public enum X509SyntheticIssuer {
    public static let ecdsaSHA256OID = "1.2.840.10045.4.3.2"
    public static let readerAuthEKUOID = "1.0.18013.5.1.6"
    public static let documentSignerEKUOID = "1.0.18013.5.1.2"
    public static let qcStatementsOID = "1.3.6.1.5.5.7.1.3"

    public static func issue(
        publicKey: WalletECPublicKey, options: SyntheticLeafOptions, now: Date = Date()
    ) throws -> SyntheticCertificateChain {
        try requireContract(options.validityDays > 0 && options.serialOctets > 0, "certificate validity or serial is invalid")
        let issuerKey = try WalletECDSA.generate()
        let issuerName = options.purpose == .documentSigning ? "synthetic-signing-ca-v1" : "rp-access-ca-v1"
        let notBefore = Date(timeIntervalSince1970: floor(now.timeIntervalSince1970)).addingTimeInterval(-60)
        let root = try certificate(
            publicKey: issuerKey.publicKey, signingKey: issuerKey,
            issuerName: issuerName, subjectName: issuerName,
            serial: random(count: 16), notBefore: notBefore,
            notAfter: notBefore.addingTimeInterval(31 * 86_400), digitalSignatureOnly: false,
            readerAuthEKU: false, includeQCStatements: false, isCA: true
        )
        let subject = options.identityFreeSubject ? "Synthetic Test Signer No Identity" : "Person Identity"
        let leaf = try certificate(
            publicKey: publicKey, signingKey: issuerKey,
            issuerName: issuerName, subjectName: subject,
            serial: random(count: options.serialOctets), notBefore: notBefore,
            notAfter: notBefore.addingTimeInterval(TimeInterval(options.validityDays * 86_400)),
            digitalSignatureOnly: options.digitalSignatureOnly,
            readerAuthEKU: options.purpose == .readerAuth,
            includeQCStatements: options.includeQCStatements, isCA: false,
            documentSignerEKU: options.purpose == .documentSigning && options.documentSignerEKU,
            sanDNSNames: options.sanDNSNames, sanURIs: options.sanURIs
        )
        return SyntheticCertificateChain(leaf: leaf, root: root)
    }

    static func validateChain(_ chain: SyntheticCertificateChain, now: Date, purpose: SyntheticLeafPurpose) throws {
        let expectedIssuer = purpose == .documentSigning ? "synthetic-signing-ca-v1" : "rp-access-ca-v1"
        try requireContract(chain.root.isCA && chain.root.subjectCommonName == expectedIssuer, "synthetic certificate root is outside its purpose domain")
        try requireContract(chain.root.issuerCommonName == chain.root.subjectCommonName, "synthetic root is not self-issued")
        try requireContract(chain.leaf.issuerCommonName == chain.root.subjectCommonName, "synthetic leaf issuer mismatch")
        try requireContract(now >= chain.leaf.notBefore && now <= chain.leaf.notAfter, "synthetic leaf is not currently valid")
        try requireContract(now >= chain.root.notBefore && now <= chain.root.notAfter, "synthetic root is not currently valid")
        try requireContract(WalletECDSA.verifyDER(chain.root.signature, data: chain.root.tbs, publicKey: chain.root.publicKey), "synthetic root signature is invalid")
        try requireContract(WalletECDSA.verifyDER(chain.leaf.signature, data: chain.leaf.tbs, publicKey: chain.root.publicKey), "synthetic leaf does not chain to its issuer")
    }

    private static func certificate(
        publicKey: WalletECPublicKey, signingKey: WalletECDSAKey,
        issuerName: String, subjectName: String, serial: Data,
        notBefore: Date, notAfter: Date, digitalSignatureOnly: Bool,
        readerAuthEKU: Bool, includeQCStatements: Bool, isCA: Bool, documentSignerEKU: Bool = false,
        sanDNSNames: [String] = [], sanURIs: [String] = []
    ) throws -> SyntheticCertificate {
        let algorithm = DerEncoding.sequence(DerEncoding.oid(ecdsaSHA256OID))
        var extensions = [Data]()
        extensions.append(extensionValue(
            oid: "2.5.29.19", critical: true,
            inner: isCA ? DerEncoding.sequence(DerEncoding.boolean(true)) : DerEncoding.sequence()
        ))
        let keyUsage = isCA
            ? DerEncoding.bitString(Data([0x04]), unusedBits: 2)
            : DerEncoding.bitString(Data([digitalSignatureOnly ? 0x80 : 0x88]), unusedBits: digitalSignatureOnly ? 7 : 3)
        extensions.append(extensionValue(oid: "2.5.29.15", critical: true, inner: keyUsage))
        if readerAuthEKU {
            extensions.append(extensionValue(
                oid: "2.5.29.37", critical: false,
                inner: DerEncoding.sequence(DerEncoding.oid(readerAuthEKUOID))
            ))
        }
        if documentSignerEKU {
            extensions.append(extensionValue(
                oid: "2.5.29.37", critical: false,
                inner: DerEncoding.sequence(DerEncoding.oid(documentSignerEKUOID))
            ))
        }
        if includeQCStatements {
            extensions.append(extensionValue(oid: qcStatementsOID, critical: false, inner: DerEncoding.sequence()))
        }
        if !sanDNSNames.isEmpty || !sanURIs.isEmpty {
            let generalNames = sanDNSNames.map { DerEncoding.value(tag: 0x82, Data($0.utf8)) }
                + sanURIs.map { DerEncoding.value(tag: 0x86, Data($0.utf8)) }
            extensions.append(extensionValue(
                oid: "2.5.29.17", critical: false,
                inner: DerEncoding.value(tag: 0x30, DerEncoding.join(generalNames))
            ))
        }
        let tbs = DerEncoding.sequence(
            DerEncoding.context(0, DerEncoding.integer(2)),
            DerEncoding.unsignedInteger(serial), algorithm,
            name(issuerName), DerEncoding.sequence(DerEncoding.utcTime(notBefore), DerEncoding.utcTime(notAfter)),
            name(subjectName), publicKey.spkiDER,
            DerEncoding.context(3, DerEncoding.value(tag: 0x30, DerEncoding.join(extensions)))
        )
        let signature = try WalletECDSA.signDER(tbs, with: signingKey)
        let der = DerEncoding.sequence(tbs, algorithm, DerEncoding.bitString(signature))
        return SyntheticCertificate(
            der: der, publicKey: publicKey, issuerCommonName: issuerName, subjectCommonName: subjectName,
            serial: serial, notBefore: notBefore, notAfter: notAfter,
            digitalSignatureOnly: digitalSignatureOnly, readerAuthEKU: readerAuthEKU,
            containsQCStatements: includeQCStatements, isCA: isCA, tbs: tbs, signature: signature
        )
    }

    private static func extensionValue(oid: String, critical: Bool, inner: Data) -> Data {
        if critical { return DerEncoding.sequence(DerEncoding.oid(oid), DerEncoding.boolean(true), DerEncoding.octetString(inner)) }
        return DerEncoding.sequence(DerEncoding.oid(oid), DerEncoding.octetString(inner))
    }

    private static func name(_ commonName: String) -> Data {
        DerEncoding.sequence(DerEncoding.set(DerEncoding.sequence(DerEncoding.oid("2.5.4.3"), DerEncoding.utf8(commonName))))
    }

    private static func random(count: Int) throws -> Data {
        var random = OSRandomOctets()
        var bytes = try random.next(count: count)
        if bytes.allSatisfy({ $0 == 0 }) { bytes[bytes.count - 1] = 1 }
        return Data(bytes)
    }
}

public enum CborEncoding {
    public static func array(_ values: Data...) -> Data { array(values) }
    public static func array(_ values: [Data]) -> Data { major(4, UInt64(values.count)) + DerEncoding.join(values) }
    public static func map(_ pairs: [(Data, Data)] = []) -> Data {
        major(5, UInt64(pairs.count)) + pairs.reduce(into: Data()) { $0.append($1.0); $0.append($1.1) }
    }
    public static func bytes(_ value: Data) -> Data { major(2, UInt64(value.count)) + value }
    public static func text(_ value: String) -> Data { bytesForMajor(3, Data(value.utf8)) }
    public static func integer(_ value: Int64) -> Data {
        value >= 0 ? major(0, UInt64(value)) : major(1, UInt64(-1 - value))
    }
    public static func tag(_ number: UInt64, _ content: Data) -> Data { major(6, number) + content }
    public static let null = Data([0xf6])

    private static func bytesForMajor(_ type: UInt8, _ value: Data) -> Data { major(type, UInt64(value.count)) + value }
    private static func major(_ type: UInt8, _ value: UInt64) -> Data {
        switch value {
        case 0..<24: return Data([(type << 5) | UInt8(truncatingIfNeeded: value)])
        case 24...0xff: return Data([(type << 5) | 24, UInt8(truncatingIfNeeded: value)])
        case 0x100...0xffff:
            return Data([(type << 5) | 25, UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value)])
        case 0x1_0000...0xffff_ffff:
            return Data([
                (type << 5) | 26, UInt8(truncatingIfNeeded: value >> 24),
                UInt8(truncatingIfNeeded: value >> 16), UInt8(truncatingIfNeeded: value >> 8),
                UInt8(truncatingIfNeeded: value),
            ])
        default:
            return Data([(type << 5) | 27]) + withUnsafeBytes(of: value.bigEndian) { Data($0) }
        }
    }
}

public enum CoseSign1 {
    private static let protectedHeader = CborEncoding.map([(CborEncoding.integer(1), CborEncoding.integer(-7))])

    public static func signDetached(_ payload: Data, key: WalletECDSAKey) throws -> Data {
        try signDetached(payload) { try WalletECDSA.signRaw($0, with: key) }
    }

    public static func signDetached(_ payload: Data, signRaw: (Data) throws -> Data) throws -> Data {
        try requireContract(!payload.isEmpty, "COSE detached payload is absent")
        let signature = try signRaw(signatureStructure(payload))
        try requireContract(signature.count == 64, "COSE ES256 signature must be 64 bytes")
        return CborEncoding.array(
            CborEncoding.bytes(protectedHeader), CborEncoding.map(), CborEncoding.null,
            CborEncoding.bytes(signature)
        )
    }

    public static func signEmbedded(_ payload: Data, key: WalletECDSAKey) throws -> Data {
        try requireContract(!payload.isEmpty, "COSE embedded payload is absent")
        let signature = try WalletECDSA.signRaw(signatureStructure(payload), with: key)
        return CborEncoding.array(
            CborEncoding.bytes(protectedHeader), CborEncoding.map(), CborEncoding.bytes(payload),
            CborEncoding.bytes(signature)
        )
    }

    public static func verifyDetached(_ coseSign1: Data, payload: Data, publicKey: WalletECPublicKey) -> Bool {
        var reader = CoseReader(coseSign1)
        guard !payload.isEmpty, let parsed = try? reader.read(),
              parsed.protectedHeader == protectedHeader, parsed.signature.count == 64
        else { return false }
        return WalletECDSA.verifyRaw(parsed.signature, data: signatureStructure(payload), publicKey: publicKey)
    }

    public static func verifyEmbedded(_ coseSign1: Data, publicKey: WalletECPublicKey) -> Data? {
        var reader = CoseReader(coseSign1)
        guard let parsed = try? reader.readEmbedded(),
              parsed.protectedHeader == protectedHeader,
              !parsed.payload.isEmpty,
              parsed.signature.count == 64,
              WalletECDSA.verifyRaw(parsed.signature, data: signatureStructure(parsed.payload), publicKey: publicKey)
        else { return nil }
        return parsed.payload
    }

    private static func signatureStructure(_ payload: Data) -> Data {
        CborEncoding.array(
            CborEncoding.text("Signature1"), CborEncoding.bytes(protectedHeader),
            CborEncoding.bytes(Data()), CborEncoding.bytes(payload)
        )
    }
}

struct CoseReader {
    let bytes: Data
    var offset = 0
    init(_ bytes: Data) { self.bytes = Data(bytes) }

    mutating func read() throws -> (protectedHeader: Data, signature: Data) {
        let itemCount = try readHead(major: 4)
        try requireContract(itemCount == 4, "COSE_Sign1 is not a four-item array")
        let protectedHeader = try readBytes()
        let unprotectedCount = try readHead(major: 5)
        try requireContract(unprotectedCount == 0, "COSE unprotected header is not empty")
        let payloadMarker = try readByte()
        try requireContract(payloadMarker == 0xf6, "COSE payload is not detached")
        let signature = try readBytes()
        try requireContract(offset == bytes.count, "COSE_Sign1 has trailing data")
        return (protectedHeader, signature)
    }

    mutating func readEmbedded() throws -> (protectedHeader: Data, payload: Data, signature: Data) {
        let itemCount = try readHead(major: 4)
        try requireContract(itemCount == 4, "COSE_Sign1 is not a four-item array")
        let protectedHeader = try readBytes()
        let unprotectedCount = try readHead(major: 5)
        try requireContract(unprotectedCount == 0, "COSE unprotected header is not empty")
        let payload = try readBytes()
        let signature = try readBytes()
        try requireContract(offset == bytes.count, "COSE_Sign1 has trailing data")
        return (protectedHeader, payload, signature)
    }

    mutating func peekMajor() throws -> UInt8 {
        try requireContract(offset < bytes.count, "truncated CBOR item")
        return bytes[offset] >> 5
    }

    mutating func readText() throws -> String {
        let raw = try readString(major: 3)
        guard let text = String(data: raw, encoding: .utf8) else {
            throw WalletContractError.rejected("invalid UTF-8 in CBOR text")
        }
        return text
    }

    mutating func readInteger() throws -> Int64 {
        let major = try peekMajor()
        if major == 0 {
            let value = try readHead(major: 0)
            try requireContract(value <= UInt64(Int64.max), "CBOR unsigned integer overflow")
            return Int64(value)
        } else if major == 1 {
            let value = try readHead(major: 1)
            try requireContract(value <= UInt64(Int64.max), "CBOR negative integer overflow")
            return -1 - Int64(value)
        } else {
            throw WalletContractError.rejected("unexpected CBOR integer major type")
        }
    }

    mutating func readTag() throws -> UInt64 {
        try readHead(major: 6)
    }

    mutating func readRawItem() throws -> Data {
        let start = offset
        try skipItem(depth: 0)
        return Data(bytes[start..<offset])
    }

    private mutating func skipItem(depth: Int) throws {
        try requireContract(depth < 32, "CBOR nesting depth exceeded")
        let head = try readByte()
        let major = head >> 5
        let ai = head & 0x1f
        if major == 7 {
            switch ai {
            case 0...23: return
            case 24: _ = try readByte(); return
            case 25: offset += 2
            case 26: offset += 4
            case 27: offset += 8
            default: throw WalletContractError.rejected("unsupported CBOR simple value")
            }
            try requireContract(offset <= bytes.count, "truncated CBOR simple value")
            return
        }
        offset -= 1
        let value = try readHead(major: major)
        switch major {
        case 0, 1: return
        case 2, 3:
            try requireContract(value <= UInt64(bytes.count - offset), "truncated CBOR string")
            offset += Int(value)
        case 4:
            for _ in 0..<value { try skipItem(depth: depth + 1) }
        case 5:
            for _ in 0..<value {
                try skipItem(depth: depth + 1)
                try skipItem(depth: depth + 1)
            }
        case 6:
            try skipItem(depth: depth + 1)
        default:
            throw WalletContractError.rejected("unsupported CBOR major type")
        }
    }

    mutating func readBytes() throws -> Data {
        try readString(major: 2)
    }

    mutating func readString(major: UInt8) throws -> Data {
        let count = try readHead(major: major)
        try requireContract(count <= UInt64(bytes.count - offset), "truncated CBOR string")
        defer { offset += Int(count) }
        return Data(bytes[offset..<(offset + Int(count))])
    }

    mutating func readHead(major: UInt8) throws -> UInt64 {
        let head = try readByte()
        try requireContract(head >> 5 == major, "unexpected CBOR major type")
        switch head & 0x1f {
        case 0...23: return UInt64(head & 0x1f)
        case 24:
            let value = UInt64(try readByte())
            try requireContract(value >= 24, "non-minimal CBOR integer encoding")
            return value
        case 25:
            let value = (UInt64(try readByte()) << 8) | UInt64(try readByte())
            try requireContract(value >= 0x100, "non-minimal CBOR integer encoding")
            return value
        case 26:
            let value = (UInt64(try readByte()) << 24)
                | (UInt64(try readByte()) << 16)
                | (UInt64(try readByte()) << 8)
                | UInt64(try readByte())
            try requireContract(value >= 0x1_0000, "non-minimal CBOR integer encoding")
            return value
        case 27:
            var value: UInt64 = 0
            for _ in 0..<8 { value = (value << 8) | UInt64(try readByte()) }
            try requireContract(value >= 0x1_0000_0000, "non-minimal CBOR integer encoding")
            return value
        default: throw WalletContractError.rejected("unsupported CBOR length")
        }
    }

    mutating func readByte() throws -> UInt8 {
        try requireContract(offset < bytes.count, "truncated CBOR item")
        defer { offset += 1 }
        return bytes[offset]
    }
}

private extension Data {
    init(hex: String) {
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let end = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<end], radix: 16)!)
            index = end
        }
        self.init(bytes)
    }
}
