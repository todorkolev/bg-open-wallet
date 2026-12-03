import Foundation
import IOSWalletCore

#if os(iOS) && !targetEnvironment(simulator) && canImport(DeviceCheck) && canImport(Security)
import CryptoKit
import DeviceCheck
import Security

struct AppleAppAttestFacade: AppAttestProvider {
    func isSupported() async -> Bool { DCAppAttestService.shared.isSupported }

    func generateKey() async throws -> String {
        let service = DCAppAttestService.shared
        guard service.isSupported else { throw AppAttestError.unsupported }
        return try await service.generateKey()
    }

    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> (object: Data, environment: AppAttestEnvironment) {
        let service = DCAppAttestService.shared
        guard service.isSupported else { throw AppAttestError.unsupported }
        let object = try await service.attestKey(keyId, clientDataHash: clientDataHash)
        // Development uses Apple's default sandbox to keep the qualification
        // entitlement allowlist at five keys. The returned AAGUID gives the runtime environment.
        return try (object, AppAttestEnvironment(attestationObject: object))
    }

    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        let service = DCAppAttestService.shared
        guard service.isSupported else { throw AppAttestError.unsupported }
        return try await service.generateAssertion(keyId, clientDataHash: clientDataHash)
    }
}

struct AppAttestKeychain: AppAttestKeyStore {
    func keyId(for unitHandle: String) throws -> String? {
        var query = identity(unitHandle)
        query[kSecReturnData] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let bytes = result as? Data,
              let keyId = String(data: bytes, encoding: .utf8), !keyId.isEmpty else { throw WalletIssue.storage }
        return keyId
    }

    func save(keyId: String, for unitHandle: String) throws {
        var attributes = identity(unitHandle)
        attributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        attributes[kSecValueData] = Data(keyId.utf8)
        guard SecItemAdd(attributes as CFDictionary, nil) == errSecSuccess else { throw WalletIssue.storage }
    }

    func removeKeyId(for unitHandle: String) throws {
        let status = SecItemDelete(identity(unitHandle) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw WalletIssue.storage }
    }

    private func identity(_ unitHandle: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: "bg.openwallet.app-attest",
            kSecAttrAccount: unitHandle,
            kSecAttrSynchronizable: false,
        ]
    }
}
#endif

struct AppleAppAttestHolderHardwareAttester: LiveHolderHardwareAttester {
    var isSupported: Bool {
        #if os(iOS) && !targetEnvironment(simulator) && canImport(DeviceCheck)
        DCAppAttestService.shared.isSupported
        #else
        false
        #endif
    }

    func attest(holders: [LiveHolderKey], runID: String, nonce: String,
                context: LiveHolderAttestationContext) async throws -> [LiveAppleHolderAttestation] {
        #if os(iOS) && !targetEnvironment(simulator) && canImport(DeviceCheck)
        let service = DCAppAttestService.shared
        guard service.isSupported else { throw LiveWalletError.insufficientKeyAssurance }
        let orderedSPKI = holders.reduce(into: Data()) { $0.append($1.publicKey.spkiDER) }
        let transcript = try JSONSerialization.data(withJSONObject: [
            "c_nonce": nonce,
            "issuance_process_id": context.processID,
            "ordered_target_spki_sha256": try WalletEncoding.sha256Hex(orderedSPKI),
            "purpose": "bgow-apple-app-attest-ka-v1",
            "run_id": runID,
            "unit_handle": context.unitHandle,
        ], options: [.sortedKeys, .withoutEscapingSlashes])
        let clientDataHash = Data(SHA256.hash(data: transcript))
        var attestations: [LiveAppleHolderAttestation] = []
        for _ in holders {
            let keyID = try await service.generateKey()
            let evidence = try await service.attestKey(keyID, clientDataHash: clientDataHash)
            attestations.append(LiveAppleHolderAttestation(keyID: keyID, attestationObject: evidence))
        }
        return attestations
        #else
        throw LiveWalletError.insufficientKeyAssurance
        #endif
    }
}
