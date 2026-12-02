#if os(iOS) && !targetEnvironment(simulator) && canImport(Security) && canImport(LocalAuthentication)
import Foundation
import IOSWalletCore
import LocalAuthentication
import Security

final class SecureEnclaveKeyBridge: PhysicalSecureKeyAdapter, @unchecked Sendable {
    private let appleOperations: AppleSecureEnclaveOperations

    init() {
        let operations = AppleSecureEnclaveOperations()
        self.appleOperations = operations
        super.init(operations: operations)
    }

    func signWithAuthenticatedContext(
        _ payload: Data,
        unitID: String,
        expectedDigest: String,
        context: LAContext
    ) throws -> (publicKey: WalletECPublicKey, signature: Data) {
        try signUnitFresh(payload, unitID: unitID, expectedDigest: expectedDigest) { data, tag in
            try appleOperations.sign(data, tag: tag, context: context)
        }
    }
}

private struct AppleSecureEnclaveOperations: SecureEnclaveKeyOperations {
    func create(tag: String) throws -> Data {
        let identity = Self.keyIdentity(tag)
        var lookup = identity
        let context = Self.readOnlyContext()
        defer { context.invalidate() }
        lookup[kSecUseAuthenticationContext] = context
        guard SecItemCopyMatching(lookup as CFDictionary, nil) == errSecItemNotFound else {
            throw WalletIssue.storage
        }

        let flags: SecAccessControlCreateFlags = Self.isTransportKey(tag)
            ? [.privateKeyUsage] : [.privateKeyUsage, .userPresence]
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error
        ) else { throw Self.failure(error) }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs: [
                kSecAttrIsPermanent: true,
                kSecAttrApplicationTag: Data(tag.utf8),
                kSecAttrAccessControl: access,
                kSecAttrSynchronizable: false,
            ],
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else { throw Self.failure(error) }
        do { return try Self.publicKey(key) }
        catch {
            try remove(tag: tag)
            throw error
        }
    }

    func readPublicKey(tag: String) throws -> Data {
        let context = Self.readOnlyContext()
        defer { context.invalidate() }
        return try Self.publicKey(Self.lookup(tag, context: context))
    }

    func sign(_ payload: Data, tag: String) throws -> Data {
        if Self.isTransportKey(tag) {
            let context = Self.readOnlyContext()
            defer { context.invalidate() }
            return try sign(payload, tag: tag, context: context)
        }
        if tag.hasPrefix("bg.openwallet.se.holder."),
           let operation = CredentialUserPresence.current {
            return try sign(payload, tag: tag, context: operation.context)
        }
        let context = LAContext()
        context.localizedReason = Bundle.main.object(forInfoDictionaryKey: "NSFaceIDUsageDescription") as? String
            ?? "Verify wallet operation."
        context.touchIDAuthenticationAllowableReuseDuration = 0
        defer { context.invalidate() }
        return try sign(payload, tag: tag, context: context)
    }

    func sign(_ payload: Data, tag: String, context: LAContext) throws -> Data {
        // The context attached to the key lookup authorizes the operation under its ACL.
        let key = try Self.lookup(tag, context: context)
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            key, .ecdsaSignatureMessageX962SHA256, payload as CFData, &error
        ) as Data? else { throw Self.failure(error) }
        return signature
    }

    func remove(tag: String) throws {
        let context = Self.readOnlyContext()
        defer { context.invalidate() }
        var query = Self.keyIdentity(tag)
        query[kSecUseAuthenticationContext] = context
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw WalletIssue.storage }
    }

    private static func isTransportKey(_ tag: String) -> Bool {
        tag.hasPrefix("bg.openwallet.se.transport.")
    }

    private static func keyIdentity(_ tag: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassKey,
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrApplicationTag: Data(tag.utf8),
            kSecAttrSynchronizable: false,
        ]
    }

    private static func readOnlyContext() -> LAContext {
        let context = LAContext()
        context.interactionNotAllowed = true
        return context
    }

    private static func lookup(_ tag: String, context: LAContext) throws -> SecKey {
        var query = keyIdentity(tag)
        query[kSecReturnRef] = true
        query[kSecUseAuthenticationContext] = context
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { throw SecureEnclaveKeyLookupError.notFound }
        guard status == errSecSuccess,
              let result, CFGetTypeID(result) == SecKeyGetTypeID() else { throw WalletIssue.reauthentication }
        let key = result as! SecKey
        try requireEnclave(key)
        return key
    }

    private static func requireEnclave(_ key: SecKey) throws {
        guard let attributes = SecKeyCopyAttributes(key) as? [String: Any],
              attributes[kSecAttrTokenID as String] as? String == (kSecAttrTokenIDSecureEnclave as String),
              attributes[kSecAttrKeySizeInBits as String] as? Int == 256
        else { throw WalletIssue.reauthentication }
    }

    private static func publicKey(_ key: SecKey) throws -> Data {
        try requireEnclave(key)
        var error: Unmanaged<CFError>?
        guard let publicKey = SecKeyCopyPublicKey(key),
              let point = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            throw failure(error)
        }
        return try WalletECDSA.publicKey(x963: point).spkiDER
    }

    private static func failure(_ error: Unmanaged<CFError>?) -> WalletIssue {
        _ = error?.takeRetainedValue()
        return .reauthentication
    }
}
#endif
