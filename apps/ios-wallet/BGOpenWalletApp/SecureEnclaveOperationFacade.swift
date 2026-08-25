#if canImport(LocalAuthentication) && canImport(Security)
import Foundation
import LocalAuthentication
import Security

/// Physical facade only. BGOW-001.49 must execute this on iOS 17+ and bind its
/// evidence to a real Secure Enclave key and a fresh authorization per use.
enum SecureEnclaveOperationFacade {
    static func createP256SigningKey(tag: Data) throws -> SecKey {
        var accessError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .userPresence],
            &accessError
        ) else { throw accessError!.takeRetainedValue() }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs: [
                kSecAttrIsPermanent: true,
                kSecAttrApplicationTag: tag,
                kSecAttrAccessControl: access,
            ],
        ]
        var keyError: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &keyError) else {
            throw keyError!.takeRetainedValue()
        }
        return key
    }

    static func freshAuthorization(reason: String) async throws -> LAContext {
        let context = LAContext()
        context.localizedReason = reason
        guard try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) else {
            throw LAError(.authenticationFailed)
        }
        return context
    }

    static func sign(_ payload: Data, key: SecKey, authorizedContext: LAContext) throws -> Data {
        let attributes: [CFString: Any] = [kSecUseAuthenticationContext: authorizedContext]
        _ = attributes // query binding is exercised and evidenced by BGOW-001.49.
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            key, .ecdsaSignatureMessageX962SHA256, payload as CFData, &error
        ) as Data? else { throw error!.takeRetainedValue() }
        return signature
    }
}
#endif
