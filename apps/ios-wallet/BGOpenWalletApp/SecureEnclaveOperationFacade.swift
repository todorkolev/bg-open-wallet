import CryptoKit
import Foundation
import IOSWalletCore
import LocalAuthentication
import Security

@MainActor
protocol WalletOperationSigner {
    func sign(challenge: String, keyReference: String, reason: String, enroll: Bool) async throws -> WalletDeviceEvidence
}

@MainActor
enum SecureEnclaveOperationFacade {
    static func enroll(challenge: String, reason: String, staging: EnrollmentKeyStaging?,
                       signer: (any WalletOperationSigner)? = nil) async throws -> WalletDeviceEvidence {
        try await (signer ?? PlatformOperationSigner(staging: staging)).sign(
            challenge: challenge, keyReference: challenge, reason: reason, enroll: true
        )
    }

    static func authorize(challenge: String, reason: String, unit: WalletUnitSummary?,
                          signer: (any WalletOperationSigner)? = nil) async throws -> WalletDeviceEvidence {
        guard let reference = unit?.keyReference else { throw WalletIssue.reauthentication }
        return try await (signer ?? PlatformOperationSigner()).sign(
            challenge: challenge, keyReference: reference, reason: reason, enroll: false
        )
    }

    nonisolated static func deleteEnrollmentKey(reference: String) throws {
        let status = SecItemDelete(PlatformOperationSigner.keyIdentity(reference) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw WalletIssue.storage }
    }
}

private struct PlatformOperationSigner: WalletOperationSigner {
    var staging: EnrollmentKeyStaging? = nil

    func sign(challenge: String, keyReference: String, reason: String, enroll: Bool) async throws -> WalletDeviceEvidence {
        let message = WalletDeviceEvidence.message(challenge: challenge, keyReference: keyReference)
        #if targetEnvironment(simulator)
        let (point, signature) = try useEnrollmentKey(reference: keyReference, enroll: enroll) {
            let key = try simulatorKey(reference: keyReference, enroll: enroll)
            return (key.publicKey.x963Representation, try key.signature(for: message).derRepresentation)
        }
        #else
        let context = LAContext()
        context.localizedReason = reason
        context.touchIDAuthenticationAllowableReuseDuration = 0
        defer { context.invalidate() }
        do {
            guard try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
            else { throw WalletIssue.reauthentication }
        } catch {
            throw WalletIssue.reauthentication
        }
        let (point, signature) = try useEnrollmentKey(reference: keyReference, enroll: enroll) {
            try enclaveSignature(message: message, reference: keyReference, context: context, enroll: enroll)
        }
        #endif
        guard point.count == 65, point.first == 4 else { throw WalletIssue.reauthentication }
        let publicKey = try WalletECDSA.publicKey(x: Data(point[1..<33]), y: Data(point[33..<65]))
        return WalletDeviceEvidence(publicKey: publicKey, signature: signature, keyReference: keyReference)
    }

    private func useEnrollmentKey<T>(reference: String, enroll: Bool, operation: () throws -> T) throws -> T {
        try Task.checkCancellation()
        if !enroll { return try operation() }
        guard let staging else { throw WalletIssue.storage }
        return try staging.withStagedKey(reference, operation: operation)
    }

    nonisolated static func keyIdentity(_ reference: String) -> [CFString: Any] {
        #if targetEnvironment(simulator)
        return [
            kSecClass: kSecClassGenericPassword, kSecAttrService: "bg.openwallet.simulator-unit",
            kSecAttrAccount: reference, kSecAttrSynchronizable: false,
        ]
        #else
        return [
            kSecClass: kSecClassKey, kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag: keyTag(reference), kSecAttrKeyClass: kSecAttrKeyClassPrivate,
        ]
        #endif
    }

    #if !targetEnvironment(simulator)
    nonisolated private static func keyTag(_ reference: String) -> Data {
        Data(("bg.openwallet.unit." + reference).utf8)
    }

    private func enclaveSignature(message: Data, reference: String, context: LAContext, enroll: Bool) throws -> (Data, Data) {
        var query = Self.keyIdentity(reference)
        query[kSecReturnRef] = true
        query[kSecUseAuthenticationContext] = context
        var item: CFTypeRef?
        var status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound, enroll {
            try createEnclaveKey(tag: Self.keyTag(reference))
            status = SecItemCopyMatching(query as CFDictionary, &item)
        }
        guard status == errSecSuccess, let item, CFGetTypeID(item) == SecKeyGetTypeID()
        else { throw WalletIssue.reauthentication }
        let key = item as! SecKey
        var keyError: Unmanaged<CFError>?
        guard let enclavePublicKey = SecKeyCopyPublicKey(key),
              let point = SecKeyCopyExternalRepresentation(enclavePublicKey, &keyError) as Data? else {
            throw failure(keyError)
        }
        guard let signature = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256,
                                                   message as CFData, &keyError) as Data? else {
            throw failure(keyError)
        }
        return (point, signature)
    }
    #endif

    #if targetEnvironment(simulator)
    private func simulatorKey(reference: String, enroll: Bool) throws -> P256.Signing.PrivateKey {
        let identity = Self.keyIdentity(reference)
        var lookup = identity
        lookup[kSecReturnData] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(lookup as CFDictionary, &item)
        if status == errSecSuccess, let bytes = item as? Data {
            return try P256.Signing.PrivateKey(rawRepresentation: bytes)
        }
        guard status == errSecItemNotFound, enroll else { throw WalletIssue.reauthentication }
        let key = P256.Signing.PrivateKey()
        var attributes = identity
        attributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        attributes[kSecValueData] = key.rawRepresentation
        guard SecItemAdd(attributes as CFDictionary, nil) == errSecSuccess else { throw WalletIssue.storage }
        return key
    }
    #else
    private func createEnclaveKey(tag: Data) throws {
        var keyError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &keyError
        ) else { throw failure(keyError) }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs: [
                kSecAttrIsPermanent: true, kSecAttrApplicationTag: tag, kSecAttrAccessControl: access,
            ],
        ]
        guard SecKeyCreateRandomKey(attributes as CFDictionary, &keyError) != nil else { throw failure(keyError) }
    }

    private func failure(_ error: Unmanaged<CFError>?) -> WalletIssue {
        _ = error?.takeRetainedValue()
        return .reauthentication
    }
    #endif
}
