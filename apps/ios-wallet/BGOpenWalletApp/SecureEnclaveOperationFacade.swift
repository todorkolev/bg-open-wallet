#if targetEnvironment(simulator) && canImport(CryptoKit)
import CryptoKit
#endif
import Foundation
import IOSWalletCore
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif
#if canImport(Security)
import Security
#endif

@MainActor
protocol WalletOperationSigner {
    func sign(challenge: String, keyReference: String, reason: String, enroll: Bool) async throws -> WalletDeviceEvidence
}

@MainActor
enum SecureEnclaveOperationFacade {
    static func enroll(challenge: String, keyReference: String? = nil, reason: String, staging: EnrollmentKeyStaging?,
                       signer: (any WalletOperationSigner)? = nil) async throws -> WalletDeviceEvidence {
        try await (signer ?? PlatformOperationSigner(staging: staging)).sign(
            challenge: challenge, keyReference: keyReference ?? challenge, reason: reason, enroll: true
        )
    }

    static func authorize(challenge: String, reason: String, unit: WalletUnitSummary?,
                          signer: (any WalletOperationSigner)? = nil) async throws -> WalletDeviceEvidence {
        guard let unit, let reference = unit.keyReference else { throw WalletIssue.reauthentication }
        if let signer {
            return try await signer.sign(challenge: challenge, keyReference: reference, reason: reason, enroll: false)
        }
        #if targetEnvironment(simulator)
        return try await PlatformOperationSigner().sign(
            challenge: challenge, keyReference: reference, reason: reason, enroll: false
        )
        #else
        do {
            return try await appAttest.authorizeUnit(challenge: challenge, unit: unit, hardware: physicalKeys)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            if Task.isCancelled { throw CancellationError() }
            throw WalletIssue.reauthentication
        }
        #endif
    }

    static func authorizeDevicePayment(
        challenge: String,
        reason: String,
        unit: WalletUnitSummary?,
        signer: (any WalletOperationSigner)? = nil
    ) async throws -> (authKind: PaymentDeviceAuthKind, evidence: WalletDeviceEvidence) {
        guard let unit, let reference = unit.keyReference else { throw WalletIssue.reauthentication }
        if let signer {
            let evidence = try await signer.sign(challenge: challenge, keyReference: reference, reason: reason, enroll: false)
            return (.deviceCredential, evidence)
        }
        #if canImport(LocalAuthentication)
        try Task.checkCancellation()
        let probeContext = LAContext()
        probeContext.touchIDAuthenticationAllowableReuseDuration = 0
        let deviceCredentialReady = probeContext.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
        let biometricsReady = probeContext.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
            && probeContext.biometryType != .none

        let authKind: PaymentDeviceAuthKind
        let authenticatedContext: LAContext
        if deviceCredentialReady || biometricsReady {
            if !biometricsReady {
                probeContext.invalidate()
            }
            let outcome = try await PaymentDeviceAuthPolicy.authenticate(
                biometricsReady: biometricsReady,
                deviceCredentialReady: deviceCredentialReady,
                evaluateBiometrics: {
                    let box = AuthenticatedContextBox(context: probeContext)
                    do {
                        try Task.checkCancellation()
                        let verified = try await withTaskCancellationHandler {
                            try await box.context.evaluatePolicy(
                                .deviceOwnerAuthenticationWithBiometrics,
                                localizedReason: reason
                            )
                        } onCancel: {
                            box.context.invalidate()
                        }
                        try Task.checkCancellation()
                        guard verified else {
                            probeContext.invalidate()
                            return .failed
                        }
                        return .succeeded(probeContext)
                    } catch is CancellationError {
                        probeContext.invalidate()
                        return .cancelled
                    } catch let error as LAError {
                        probeContext.invalidate()
                        switch error.code {
                        case .userFallback, .biometryLockout:
                            return .fallbackToPasscode
                        case .userCancel, .appCancel, .systemCancel:
                            return .cancelled
                        default:
                            return .failed
                        }
                    } catch {
                        probeContext.invalidate()
                        return .failed
                    }
                },
                evaluateDeviceCredential: {
                    try Task.checkCancellation()
                    let fallbackContext = LAContext()
                    fallbackContext.touchIDAuthenticationAllowableReuseDuration = 0
                    let box = AuthenticatedContextBox(context: fallbackContext)
                    do {
                        try Task.checkCancellation()
                        let verified = try await withTaskCancellationHandler {
                            try await box.context.evaluatePolicy(
                                .deviceOwnerAuthentication,
                                localizedReason: reason
                            )
                        } onCancel: {
                            box.context.invalidate()
                        }
                        try Task.checkCancellation()
                        guard verified else {
                            fallbackContext.invalidate()
                            return .failed
                        }
                        return .succeeded(fallbackContext)
                    } catch is CancellationError {
                        fallbackContext.invalidate()
                        return .cancelled
                    } catch let error as LAError {
                        fallbackContext.invalidate()
                        switch error.code {
                        case .userCancel, .appCancel, .systemCancel:
                            return .cancelled
                        default:
                            return .failed
                        }
                    } catch {
                        fallbackContext.invalidate()
                        return .failed
                    }
                }
            )
            authKind = outcome.authKind
            authenticatedContext = outcome.context
        } else {
            probeContext.invalidate()
            #if targetEnvironment(simulator)
            authKind = .deviceCredential
            authenticatedContext = LAContext()
            #else
            throw WalletIssue.reauthentication
            #endif
        }
        defer { authenticatedContext.invalidate() }

        #if targetEnvironment(simulator)
        let evidence = try await PlatformOperationSigner().sign(
            challenge: challenge, keyReference: reference, reason: reason, enroll: false
        )
        return (authKind, evidence)
        #else
        let message = WalletDeviceEvidence.message(challenge: challenge, keyReference: reference)
        let box = AuthenticatedContextBox(context: authenticatedContext)
        let digest = unit.keyDigest
        let signing = Task.detached(priority: .userInitiated) {
            try SecureEnclaveOperationFacade.physicalKeys.signWithAuthenticatedContext(
                message, unitID: reference, expectedDigest: digest, context: box.context
            )
        }
        let (publicKey, signature): (WalletECPublicKey, Data)
        do {
            (publicKey, signature) = try await withTaskCancellationHandler {
                try await signing.value
            } onCancel: {
                signing.cancel()
                box.context.invalidate()
            }
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            if Task.isCancelled { throw CancellationError() }
            throw WalletIssue.reauthentication
        }
        let integrity: AppIntegritySignal
        do {
            do {
                integrity = try await appAttest.assertion(challenge: challenge, unitHandle: reference, requestData: message)
            } catch AppAttestError.notEnrolled {
                _ = try await appAttest.enroll(challenge: challenge, unitHandle: reference, unitPublicKeySpkiDer: publicKey.spkiDER)
                integrity = try await appAttest.assertion(challenge: challenge, unitHandle: reference, requestData: message)
            }
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            if Task.isCancelled { throw CancellationError() }
            throw WalletIssue.reauthentication
        }
        let evidence = WalletDeviceEvidence(
            publicKey: publicKey, signature: signature, keyReference: reference,
            keyLane: .physicalSecureEnclave, appIntegrity: integrity
        )
        return (authKind, evidence)
        #endif
        #else
        let evidence = try await authorize(challenge: challenge, reason: reason, unit: unit)
        return (.deviceCredential, evidence)
        #endif
    }

    #if os(iOS) && !targetEnvironment(simulator)
    nonisolated static let physicalKeys = SecureEnclaveKeyBridge()
    nonisolated static let appAttest = AppAttestEnrollment(provider: AppleAppAttestFacade(), keys: AppAttestKeychain())
    #endif

    nonisolated static func deleteEnrollmentKey(reference: String) throws {
        #if targetEnvironment(simulator)
        let status = SecItemDelete(PlatformOperationSigner.keyIdentity(reference) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw WalletIssue.storage }
        #else
        if let separator = reference.firstIndex(of: ":"),
           let purpose = WalletKeyPurpose(rawValue: String(reference[..<separator])) {
            try physicalKeys.removeKey(id: String(reference[reference.index(after: separator)...]), purpose: purpose)
        } else {
            try physicalKeys.removeKey(id: reference, purpose: .unit)
            try AppAttestKeychain().removeKeyId(for: reference)
        }
        #endif
    }

    /// `true` only when the device has owner authentication (passcode, optionally biometrics).
    /// Nearby sharing requires owner authentication before using the single-use holder key.
    nonisolated static func deviceOwnerAuthenticationAvailable() -> Bool {
        #if canImport(LocalAuthentication)
        return LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
        #else
        return false
        #endif
    }

    /// Fresh OS device-owner authentication scoped to one issuance or nearby presentation.
    static func authenticateDeviceOwner(reason: String) async -> AuthenticatedContextBox? {
        let context = LAContext()
        context.localizedReason = reason
        context.touchIDAuthenticationAllowableReuseDuration = 0
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
            context.invalidate()
            return nil
        }
        let box = AuthenticatedContextBox(context: context)
        do {
            try Task.checkCancellation()
            let verified = try await withTaskCancellationHandler {
                try await box.context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
            } onCancel: {
                box.context.invalidate()
            }
            try Task.checkCancellation()
            if verified {
                context.interactionNotAllowed = true
                return box
            }
        } catch { }
        context.invalidate()
        return nil
    }

    static func withCredentialUserPresence<T: Sendable>(
        reason: String, operation: @MainActor () async throws -> T
    ) async throws -> T {
        #if targetEnvironment(simulator)
        return try await operation()
        #else
        guard let context = await authenticateDeviceOwner(reason: reason) else { throw WalletIssue.reauthentication }
        defer { context.context.invalidate() }
        return try await CredentialUserPresence.$current.withValue(context) { try await operation() }
        #endif
    }

    nonisolated static func deletePidKey(alias: String) throws {
        #if targetEnvironment(simulator)
        let status = SecItemDelete(PlatformOperationSigner.keyIdentity(alias) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw WalletIssue.storage }
        #else
        if let separator = alias.firstIndex(of: ":"),
           let purpose = WalletKeyPurpose(rawValue: String(alias[..<separator])) {
            try physicalKeys.removeKey(id: String(alias[alias.index(after: separator)...]), purpose: purpose)
        } else {
            try physicalKeys.removeKey(id: alias, purpose: LiveWalletCredentialAuthorizer.keyPurpose(for: alias))
        }
        #endif
    }

    /// Holder keys for live OpenID4VCI issuance (one fresh hardware key per issued credential).
    nonisolated static let credentialKeys: any LiveCredentialKeys = PlatformCredentialKeys()

    /// Creates a fresh holder key for `alias` (Secure Enclave on device, keychain-held on simulator).
    nonisolated static func createPidKey(alias: String) throws -> WalletECPublicKey {
        guard !alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, !alias.contains(":") else {
            throw WalletIssue.storage
        }
        #if targetEnvironment(simulator)
        let key = P256.Signing.PrivateKey()
        var attributes = PlatformOperationSigner.keyIdentity(alias)
        attributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        attributes[kSecValueData] = key.rawRepresentation
        guard SecItemAdd(attributes as CFDictionary, nil) == errSecSuccess else { throw WalletIssue.storage }
        return try WalletECDSA.publicKey(x963: key.publicKey.x963Representation)
        #else
        let handle = try physicalKeys.createKey(id: alias, purpose: LiveWalletCredentialAuthorizer.keyPurpose(for: alias))
        return try WalletECDSA.publicKey(fromSPKI: try physicalKeys.publicKey(for: handle))
        #endif
    }

    /// Public key of a single-use PID key alias, used to check the issued MSO `deviceKey` binding
    /// before a batch is admitted. `nil` when the key does not exist.
    nonisolated static func pidPublicKey(alias: String) -> WalletECPublicKey? {
        guard !alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        #if targetEnvironment(simulator)
        var lookup = PlatformOperationSigner.keyIdentity(alias)
        lookup[kSecReturnData] = true
        var item: CFTypeRef?
        guard SecItemCopyMatching(lookup as CFDictionary, &item) == errSecSuccess, var rawKey = item as? Data else { return nil }
        defer { rawKey.resetBytes(in: rawKey.indices) }
        guard let key = try? P256.Signing.PrivateKey(rawRepresentation: rawKey) else { return nil }
        return try? WalletECDSA.publicKey(x963: key.publicKey.x963Representation)
        #else
        let keyID: String
        let purpose: WalletKeyPurpose
        if let separator = alias.firstIndex(of: ":"),
           let parsed = WalletKeyPurpose(rawValue: String(alias[..<separator])) {
            keyID = String(alias[alias.index(after: separator)...])
            purpose = parsed
        } else {
            keyID = alias
            purpose = LiveWalletCredentialAuthorizer.keyPurpose(for: alias)
        }
        guard let handle = try? physicalKeys.openKey(id: keyID, purpose: purpose),
              let spki = try? physicalKeys.publicKey(for: handle) else { return nil }
        return try? WalletECDSA.publicKey(fromSPKI: spki)
        #endif
    }

    /// Signs ISO/IEC 18013-5 `DeviceAuthentication` COSE_Sign1 `Sig_structure` payload using the
    /// single-use PID key alias and returns a canonical 64-byte raw IEEE P1363 low-S signature.
    /// Fails closed (throws) if the key is missing or signing fails.
    nonisolated static func signPidDeviceAuth(alias: String, payload: Data) throws -> Data {
        guard !alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, !payload.isEmpty else {
            throw WalletIssue.reauthentication
        }
        #if targetEnvironment(simulator)
        var lookup = PlatformOperationSigner.keyIdentity(alias)
        lookup[kSecReturnData] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(lookup as CFDictionary, &item)
        guard status == errSecSuccess, var rawKey = item as? Data else {
            throw WalletIssue.reauthentication
        }
        defer { rawKey.resetBytes(in: rawKey.indices) }
        do {
            let key = try P256.Signing.PrivateKey(rawRepresentation: rawKey)
            let der = try key.signature(for: payload).derRepresentation
            return try ECDSASignatureCodec.derToRawLowS(der)
        } catch {
            throw WalletIssue.reauthentication
        }
        #else
        do {
            let keyID: String
            let purpose: WalletKeyPurpose
            if let separator = alias.firstIndex(of: ":"),
               let parsed = WalletKeyPurpose(rawValue: String(alias[..<separator])) {
                keyID = String(alias[alias.index(after: separator)...])
                purpose = parsed
            } else {
                keyID = alias
                purpose = LiveWalletCredentialAuthorizer.keyPurpose(for: alias)
            }
            let handle = try physicalKeys.openKey(id: keyID, purpose: purpose)
            let der = try physicalKeys.signFresh(payload, with: handle)
            return try ECDSASignatureCodec.derToRawLowS(der)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw WalletIssue.reauthentication
        }
        #endif
    }
}

#if canImport(LocalAuthentication)
final class AuthenticatedContextBox: @unchecked Sendable {
    let context: LAContext
    init(context: LAContext) { self.context = context }
}

enum CredentialUserPresence {
    @TaskLocal static var current: AuthenticatedContextBox?
}
#endif

private struct PlatformOperationSigner: WalletOperationSigner {
    var staging: EnrollmentKeyStaging? = nil

    func sign(challenge: String, keyReference: String, reason: String, enroll: Bool) async throws -> WalletDeviceEvidence {
        let message = WalletDeviceEvidence.message(challenge: challenge, keyReference: keyReference)
        try Task.checkCancellation()
        #if targetEnvironment(simulator)
        let key: P256.Signing.PrivateKey
        if enroll {
            guard let staging else { throw WalletIssue.storage }
            key = try staging.withStagedKey(keyReference) { try simulatorKey(reference: keyReference, enroll: true) }
        } else {
            key = try simulatorKey(reference: keyReference, enroll: false)
        }
        let publicKey = try WalletECDSA.publicKey(x963: key.publicKey.x963Representation)
        let signature = try key.signature(for: message).derRepresentation
        return WalletDeviceEvidence(publicKey: publicKey, signature: signature, keyReference: keyReference)
        #else
        guard enroll, let staging else { throw WalletIssue.storage }
        let keys = SecureEnclaveOperationFacade.physicalKeys
        let signing = Task.detached(priority: .userInitiated) {
            let handle = try staging.withStagedKey(keyReference) {
                try keys.createKey(id: keyReference, purpose: .unit)
            }
            let publicKey = try WalletECDSA.publicKey(fromSPKI: keys.publicKey(for: handle))
            return (publicKey, try keys.signFresh(message, with: handle))
        }
        let (publicKey, signature) = try await withTaskCancellationHandler {
            try await signing.value
        } onCancel: {
            signing.cancel()
        }
        let integrity: AppIntegritySignal
        do {
            integrity = try await SecureEnclaveOperationFacade.appAttest.enroll(
                challenge: challenge, unitHandle: keyReference, unitPublicKeySpkiDer: publicKey.spkiDER, staging: staging
            )
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            if Task.isCancelled { throw CancellationError() }
            throw WalletIssue.reauthentication
        }
        return WalletDeviceEvidence(publicKey: publicKey, signature: signature, keyReference: keyReference,
                                    keyLane: .physicalSecureEnclave, appIntegrity: integrity)
        #endif
    }

    #if targetEnvironment(simulator)
    nonisolated static func keyIdentity(_ reference: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword, kSecAttrService: "bg.openwallet.simulator-unit",
            kSecAttrAccount: reference, kSecAttrSynchronizable: false,
        ]
    }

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
    #endif
}

/// `LiveCredentialKeys` over the platform holder keys used for single-use PID and extended credentials.
private struct PlatformCredentialKeys: LiveCredentialKeys {
    func generate(alias: String) throws -> WalletECPublicKey {
        try SecureEnclaveOperationFacade.createPidKey(alias: alias)
    }

    func publicKey(alias: String) -> WalletECPublicKey? {
        SecureEnclaveOperationFacade.pidPublicKey(alias: alias)
    }

    func sign(alias: String, payload: Data) throws -> Data {
        try SecureEnclaveOperationFacade.signPidDeviceAuth(alias: alias, payload: payload)
    }

    func delete(alias: String) throws {
        try SecureEnclaveOperationFacade.deletePidKey(alias: alias)
    }
}
