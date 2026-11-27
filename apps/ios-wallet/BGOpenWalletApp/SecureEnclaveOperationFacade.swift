#if canImport(LocalAuthentication) && canImport(Security)
import Foundation
import IOSWalletCore
import LocalAuthentication
import Security

@MainActor
enum SecureEnclaveOperationFacade {
    static func authorize(challenge: String, reason: String, enroll: Bool = false) async throws -> WalletDeviceEvidence {
        #if targetEnvironment(simulator)
        return try WalletDeviceEvidence.synthetic(challenge: challenge)
        #else
        let tag = Data(("bg.openwallet.signing." + UUID().uuidString).utf8)
        let context = LAContext()
        context.localizedReason = reason
        context.touchIDAuthenticationAllowableReuseDuration = 0
        defer { context.invalidate() }
        guard try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        else { throw LAError(.authenticationFailed) }

        var keyError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &keyError
        ) else { throw failure(keyError) }
        let identity: [CFString: Any] = [
            kSecClass: kSecClassKey, kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag: tag,
        ]
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs: [
                kSecAttrIsPermanent: true, kSecAttrApplicationTag: tag, kSecAttrAccessControl: access,
            ],
        ]
        guard SecKeyCreateRandomKey(attributes as CFDictionary, &keyError) != nil else { throw failure(keyError) }
        var committed = false
        defer { if !committed { SecItemDelete(identity as CFDictionary) } }
        var query = identity
        query[kSecReturnRef] = true
        query[kSecUseAuthenticationContext] = context
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let item, CFGetTypeID(item) == SecKeyGetTypeID()
        else { throw WalletIssue.reauthentication }
        let key = item as! SecKey
        guard let publicKey = SecKeyCopyPublicKey(key),
              let point = SecKeyCopyExternalRepresentation(publicKey, &keyError) as Data?,
              point.count == 65, point.first == 4 else { throw failure(keyError) }
        let publicValue = try WalletECDSA.publicKey(x: Data(point[1..<33]), y: Data(point[33..<65]))
        guard let signature = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256,
                                                   Data(challenge.utf8) as CFData, &keyError) as Data?
        else { throw failure(keyError) }
        committed = enroll
        return WalletDeviceEvidence(publicKey: publicValue, signature: signature)
        #endif
    }

    private static func failure(_ error: Unmanaged<CFError>?) -> any Error {
        if let error { return error.takeRetainedValue() }
        return WalletIssue.reauthentication
    }
}
#endif
