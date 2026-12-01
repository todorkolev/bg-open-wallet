import Foundation

#if os(Linux)

@_silgen_name("EVP_sha256")
private func EVP_sha256() -> OpaquePointer?
@_silgen_name("EVP_Digest")
private func EVP_Digest(
    _ data: UnsafeRawPointer?, _ count: Int, _ output: UnsafeMutablePointer<UInt8>?,
    _ outputCount: UnsafeMutablePointer<UInt32>?, _ digest: OpaquePointer?, _ engine: OpaquePointer?
) -> Int32
@_silgen_name("HMAC")
private func HMAC(
    _ digest: OpaquePointer?, _ key: UnsafeRawPointer?, _ keyCount: Int32,
    _ data: UnsafePointer<UInt8>?, _ dataCount: Int,
    _ output: UnsafeMutablePointer<UInt8>?, _ outputCount: UnsafeMutablePointer<UInt32>?
) -> UnsafeMutablePointer<UInt8>?
@_silgen_name("PKCS5_PBKDF2_HMAC")
private func PKCS5_PBKDF2_HMAC(
    _ password: UnsafePointer<CChar>?, _ passwordCount: Int32,
    _ salt: UnsafePointer<UInt8>?, _ saltCount: Int32, _ iterations: Int32,
    _ digest: OpaquePointer?, _ keyCount: Int32, _ output: UnsafeMutablePointer<UInt8>?
) -> Int32
@_silgen_name("EVP_CIPHER_CTX_new")
private func EVP_CIPHER_CTX_new() -> OpaquePointer?
@_silgen_name("EVP_CIPHER_CTX_free")
private func EVP_CIPHER_CTX_free(_ context: OpaquePointer?)
@_silgen_name("EVP_aes_128_wrap")
private func EVP_aes_128_wrap() -> OpaquePointer?
@_silgen_name("EVP_aes_128_gcm")
private func EVP_aes_128_gcm() -> OpaquePointer?
@_silgen_name("EVP_aes_256_gcm")
private func EVP_aes_256_gcm() -> OpaquePointer?
@_silgen_name("EVP_EncryptInit_ex")
private func EVP_EncryptInit_ex(
    _ context: OpaquePointer?, _ cipher: OpaquePointer?, _ engine: OpaquePointer?,
    _ key: UnsafePointer<UInt8>?, _ iv: UnsafePointer<UInt8>?
) -> Int32
@_silgen_name("EVP_EncryptUpdate")
private func EVP_EncryptUpdate(
    _ context: OpaquePointer?, _ output: UnsafeMutablePointer<UInt8>?,
    _ outputCount: UnsafeMutablePointer<Int32>?, _ input: UnsafePointer<UInt8>?, _ inputCount: Int32
) -> Int32
@_silgen_name("EVP_EncryptFinal_ex")
private func EVP_EncryptFinal_ex(
    _ context: OpaquePointer?, _ output: UnsafeMutablePointer<UInt8>?,
    _ outputCount: UnsafeMutablePointer<Int32>?
) -> Int32
@_silgen_name("EVP_DecryptInit_ex")
private func EVP_DecryptInit_ex(
    _ context: OpaquePointer?, _ cipher: OpaquePointer?, _ engine: OpaquePointer?,
    _ key: UnsafePointer<UInt8>?, _ iv: UnsafePointer<UInt8>?
) -> Int32
@_silgen_name("EVP_DecryptUpdate")
private func EVP_DecryptUpdate(
    _ context: OpaquePointer?, _ output: UnsafeMutablePointer<UInt8>?,
    _ outputCount: UnsafeMutablePointer<Int32>?, _ input: UnsafePointer<UInt8>?, _ inputCount: Int32
) -> Int32
@_silgen_name("EVP_DecryptFinal_ex")
private func EVP_DecryptFinal_ex(
    _ context: OpaquePointer?, _ output: UnsafeMutablePointer<UInt8>?,
    _ outputCount: UnsafeMutablePointer<Int32>?
) -> Int32
@_silgen_name("EVP_CIPHER_CTX_ctrl")
private func EVP_CIPHER_CTX_ctrl(
    _ context: OpaquePointer?, _ operation: Int32, _ argument: Int32, _ pointer: UnsafeMutableRawPointer?
) -> Int32

enum WalletCrypto {
    private static let gcmSetIVLength: Int32 = 0x9
    private static let gcmGetTag: Int32 = 0x10
    private static let gcmSetTag: Int32 = 0x11

    static func sha256(_ data: Data) throws -> Data {
        var output = [UInt8](repeating: 0, count: 32)
        var count: UInt32 = 0
        let status = data.withUnsafeBytes { input in
            output.withUnsafeMutableBufferPointer { result in
                EVP_Digest(input.baseAddress, data.count, result.baseAddress, &count, EVP_sha256(), nil)
            }
        }
        try requireContract(status == 1 && count == 32, "OpenSSL SHA-256 failed")
        return Data(output)
    }

    static func hmacSHA256(key: Data, data: Data) throws -> Data {
        var output = [UInt8](repeating: 0, count: 32)
        var count: UInt32 = 0
        let result = key.withUnsafeBytes { keyBytes in
            data.withUnsafeBytes { input in
                output.withUnsafeMutableBufferPointer { outputBytes in
                    HMAC(
                        EVP_sha256(), keyBytes.baseAddress, Int32(key.count),
                        input.bindMemory(to: UInt8.self).baseAddress, data.count,
                        outputBytes.baseAddress, &count
                    )
                }
            }
        }
        try requireContract(result != nil && count == 32, "OpenSSL HMAC-SHA256 failed")
        return Data(output)
    }

    static func pbkdf2SHA256(password: Data, salt: Data, iterations: Int, bytes: Int) throws -> Data {
        var output = [UInt8](repeating: 0, count: bytes)
        let status = password.withUnsafeBytes { passwordBytes in
            salt.withUnsafeBytes { saltBytes in
                output.withUnsafeMutableBufferPointer { outputBytes in
                    PKCS5_PBKDF2_HMAC(
                        passwordBytes.bindMemory(to: CChar.self).baseAddress, Int32(password.count),
                        saltBytes.bindMemory(to: UInt8.self).baseAddress, Int32(salt.count),
                        Int32(iterations), EVP_sha256(), Int32(bytes), outputBytes.baseAddress
                    )
                }
            }
        }
        try requireContract(status == 1, "OpenSSL PBKDF2-HMAC-SHA256 failed")
        return Data(output)
    }

    static func aesWrap(key: Data, plaintextKey: Data) throws -> Data {
        try cipher(
            encrypting: true, cipher: EVP_aes_128_wrap(), key: key, iv: nil,
            input: plaintextKey, expectedCount: plaintextKey.count + 8
        )
    }

    static func aesUnwrap(key: Data, wrappedKey: Data) throws -> Data {
        try cipher(
            encrypting: false, cipher: EVP_aes_128_wrap(), key: key, iv: nil,
            input: wrappedKey, expectedCount: wrappedKey.count - 8
        )
    }

    static func aesGCMEncrypt(key: Data, iv: Data, aad: Data, plaintext: Data) throws -> (Data, Data) {
        try requireContract(iv.count == 12, "AES-GCM IV must be 96 bits")
        guard let context = EVP_CIPHER_CTX_new() else { throw WalletContractError.rejected("OpenSSL context allocation failed") }
        defer { EVP_CIPHER_CTX_free(context) }
        let cipher = key.count == 16 ? EVP_aes_128_gcm() : key.count == 32 ? EVP_aes_256_gcm() : nil
        try requireContract(cipher != nil, "AES-GCM key must be 128 or 256 bits")
        try requireContract(EVP_EncryptInit_ex(context, cipher, nil, nil, nil) == 1, "AES-GCM init failed")
        try requireContract(EVP_CIPHER_CTX_ctrl(context, gcmSetIVLength, Int32(iv.count), nil) == 1, "AES-GCM IV length failed")
        let initialized = key.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                EVP_EncryptInit_ex(
                    context, nil, nil,
                    keyBytes.bindMemory(to: UInt8.self).baseAddress,
                    ivBytes.bindMemory(to: UInt8.self).baseAddress
                )
            }
        }
        try requireContract(initialized == 1, "AES-GCM key init failed")
        var ignored: Int32 = 0
        let aadStatus = aad.withUnsafeBytes { bytes in
            EVP_EncryptUpdate(context, nil, &ignored, bytes.bindMemory(to: UInt8.self).baseAddress, Int32(aad.count))
        }
        try requireContract(aadStatus == 1, "AES-GCM AAD failed")
        var output = [UInt8](repeating: 0, count: plaintext.count + 16)
        var count: Int32 = 0
        let update = plaintext.withUnsafeBytes { input in
            output.withUnsafeMutableBufferPointer { bytes in
                EVP_EncryptUpdate(context, bytes.baseAddress, &count, input.bindMemory(to: UInt8.self).baseAddress, Int32(plaintext.count))
            }
        }
        try requireContract(update == 1, "AES-GCM encryption failed")
        var finalCount: Int32 = 0
        let final = output.withUnsafeMutableBufferPointer { bytes in
            EVP_EncryptFinal_ex(context, bytes.baseAddress?.advanced(by: Int(count)), &finalCount)
        }
        try requireContract(final == 1, "AES-GCM finalization failed")
        output.removeSubrange(Int(count + finalCount)..<output.count)
        var tag = [UInt8](repeating: 0, count: 16)
        let tagStatus = tag.withUnsafeMutableBytes {
            EVP_CIPHER_CTX_ctrl(context, gcmGetTag, 16, $0.baseAddress)
        }
        try requireContract(tagStatus == 1, "AES-GCM tag read failed")
        return (Data(output), Data(tag))
    }

    static func aesGCMDecrypt(key: Data, iv: Data, aad: Data, ciphertext: Data, tag: Data) throws -> Data {
        try requireContract(iv.count == 12, "AES-GCM IV must be 96 bits")
        try requireContract(tag.count == 16, "AES-GCM tag must be 128 bits")
        guard let context = EVP_CIPHER_CTX_new() else { throw WalletContractError.rejected("OpenSSL context allocation failed") }
        defer { EVP_CIPHER_CTX_free(context) }
        let cipher = key.count == 16 ? EVP_aes_128_gcm() : key.count == 32 ? EVP_aes_256_gcm() : nil
        try requireContract(cipher != nil, "AES-GCM key must be 128 or 256 bits")
        try requireContract(EVP_DecryptInit_ex(context, cipher, nil, nil, nil) == 1, "AES-GCM init failed")
        try requireContract(EVP_CIPHER_CTX_ctrl(context, gcmSetIVLength, Int32(iv.count), nil) == 1, "AES-GCM IV length failed")
        let initialized = key.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                EVP_DecryptInit_ex(
                    context, nil, nil,
                    keyBytes.bindMemory(to: UInt8.self).baseAddress,
                    ivBytes.bindMemory(to: UInt8.self).baseAddress
                )
            }
        }
        try requireContract(initialized == 1, "AES-GCM key init failed")
        var ignored: Int32 = 0
        let aadStatus = aad.withUnsafeBytes { bytes in
            EVP_DecryptUpdate(context, nil, &ignored, bytes.bindMemory(to: UInt8.self).baseAddress, Int32(aad.count))
        }
        try requireContract(aadStatus == 1, "AES-GCM AAD failed")
        var output = [UInt8](repeating: 0, count: ciphertext.count + 16)
        var count: Int32 = 0
        let update = ciphertext.withUnsafeBytes { input in
            output.withUnsafeMutableBufferPointer { bytes in
                EVP_DecryptUpdate(context, bytes.baseAddress, &count, input.bindMemory(to: UInt8.self).baseAddress, Int32(ciphertext.count))
            }
        }
        try requireContract(update == 1, "AES-GCM decryption failed")
        var mutableTag = [UInt8](tag)
        let tagStatus = mutableTag.withUnsafeMutableBytes {
            EVP_CIPHER_CTX_ctrl(context, gcmSetTag, Int32(tag.count), $0.baseAddress)
        }
        try requireContract(tagStatus == 1, "AES-GCM tag set failed")
        var finalCount: Int32 = 0
        let final = output.withUnsafeMutableBufferPointer { bytes in
            EVP_DecryptFinal_ex(context, bytes.baseAddress?.advanced(by: Int(count)), &finalCount)
        }
        try requireContract(final == 1, "wrong password or tampered JWE")
        output.removeSubrange(Int(count + finalCount)..<output.count)
        return Data(output)
    }

    private static func cipher(
        encrypting: Bool, cipher: OpaquePointer?, key: Data, iv: Data?, input: Data, expectedCount: Int
    ) throws -> Data {
        guard let context = EVP_CIPHER_CTX_new() else { throw WalletContractError.rejected("OpenSSL context allocation failed") }
        defer { EVP_CIPHER_CTX_free(context) }
        let initialized = key.withUnsafeBytes { keyBytes in
            if encrypting {
                EVP_EncryptInit_ex(context, cipher, nil, keyBytes.bindMemory(to: UInt8.self).baseAddress, nil)
            } else {
                EVP_DecryptInit_ex(context, cipher, nil, keyBytes.bindMemory(to: UInt8.self).baseAddress, nil)
            }
        }
        try requireContract(initialized == 1, "AES key-wrap init failed")
        var output = [UInt8](repeating: 0, count: input.count + 16)
        var count: Int32 = 0
        let update = input.withUnsafeBytes { inputBytes in
            output.withUnsafeMutableBufferPointer { outputBytes in
                if encrypting {
                    EVP_EncryptUpdate(context, outputBytes.baseAddress, &count, inputBytes.bindMemory(to: UInt8.self).baseAddress, Int32(input.count))
                } else {
                    EVP_DecryptUpdate(context, outputBytes.baseAddress, &count, inputBytes.bindMemory(to: UInt8.self).baseAddress, Int32(input.count))
                }
            }
        }
        try requireContract(update == 1, "AES key-wrap update failed")
        var finalCount: Int32 = 0
        let final = output.withUnsafeMutableBufferPointer { bytes in
            if encrypting {
                EVP_EncryptFinal_ex(context, bytes.baseAddress?.advanced(by: Int(count)), &finalCount)
            } else {
                EVP_DecryptFinal_ex(context, bytes.baseAddress?.advanced(by: Int(count)), &finalCount)
            }
        }
        try requireContract(final == 1, "wrong password or wrapped key")
        output.removeSubrange(Int(count + finalCount)..<output.count)
        try requireContract(output.count == expectedCount, "AES key-wrap length mismatch")
        return Data(output)
    }
}

#else
import CommonCrypto
import CryptoKit

enum WalletCrypto {
    static func sha256(_ data: Data) throws -> Data { Data(SHA256.hash(data: data)) }

    static func hmacSHA256(key: Data, data: Data) throws -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
    }

    static func pbkdf2SHA256(password: Data, salt: Data, iterations: Int, bytes: Int) throws -> Data {
        var output = Data(count: bytes)
        let status = output.withUnsafeMutableBytes { result in
            password.withUnsafeBytes { pass in
                salt.withUnsafeBytes { seed in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2), pass.bindMemory(to: CChar.self).baseAddress, password.count,
                        seed.bindMemory(to: UInt8.self).baseAddress, salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(iterations),
                        result.bindMemory(to: UInt8.self).baseAddress, bytes
                    )
                }
            }
        }
        try requireContract(status == kCCSuccess, "PBKDF2 failed")
        return output
    }

    static func aesWrap(key: Data, plaintextKey: Data) throws -> Data {
        try AES.KeyWrap.wrap(SymmetricKey(data: plaintextKey), using: SymmetricKey(data: key))
    }

    static func aesUnwrap(key: Data, wrappedKey: Data) throws -> Data {
        try AES.KeyWrap.unwrap(wrappedKey, using: SymmetricKey(data: key)).withUnsafeBytes { Data($0) }
    }

    static func aesGCMEncrypt(key: Data, iv: Data, aad: Data, plaintext: Data) throws -> (Data, Data) {
        try requireContract(iv.count == 12, "AES-GCM IV must be 96 bits")
        let box = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key), nonce: AES.GCM.Nonce(data: iv), authenticating: aad)
        return (box.ciphertext, box.tag)
    }

    static func aesGCMDecrypt(key: Data, iv: Data, aad: Data, ciphertext: Data, tag: Data) throws -> Data {
        try requireContract(iv.count == 12, "AES-GCM IV must be 96 bits")
        try requireContract(tag.count == 16, "AES-GCM tag must be 128 bits")
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: ciphertext, tag: tag)
        return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad)
    }
}
#endif
