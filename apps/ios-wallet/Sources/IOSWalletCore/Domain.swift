import Foundation

public enum WalletLocale: CaseIterable, Sendable { case bg, en }
public enum CriticalFlow: CaseIterable, Sendable {
    case unitActivation
    case pidIssuanceActivation
    case onlineAuthorization
    case proximityAuthorization
    case lostUnitReplacement
    case selfCareRecovery
    case syntheticSigningValidation
    case rightsSupportHandoff
}
public enum ShellSurface: CaseIterable, Sendable { case title, syntheticBanner, flowAction, status }
public enum AccessibilityRole: CaseIterable, Sendable { case header, alert, button, status }
public enum CertificationAssertion: CaseIterable, Sendable { case absent, syntheticNotCertified, selfAsserted }

public struct AccessibleElement: Equatable, Sendable {
    public let surface: ShellSurface
    public let role: AccessibilityRole
    public let text: String
    public let accessibilityLabel: String
    public let accessibilityValue: String?
    public let colorOnlyMeaning: Bool
}

public struct EncryptedStoreBoundary: Equatable, Sendable {
    public var encryptedAtRest: Bool
    public var integrityProtected: Bool
    public var excludedFromBackup: Bool
    public var defaultSyncDisabled: Bool
    public var platformIndexingDisabled: Bool
    public var plaintextSidecarPresent: Bool

    public init(
        encryptedAtRest: Bool, integrityProtected: Bool, excludedFromBackup: Bool,
        defaultSyncDisabled: Bool, platformIndexingDisabled: Bool, plaintextSidecarPresent: Bool
    ) {
        self.encryptedAtRest = encryptedAtRest
        self.integrityProtected = integrityProtected
        self.excludedFromBackup = excludedFromBackup
        self.defaultSyncDisabled = defaultSyncDisabled
        self.platformIndexingDisabled = platformIndexingDisabled
        self.plaintextSidecarPresent = plaintextSidecarPresent
    }
}

public struct ShellPlatformControls: Equatable, Sendable {
    public var snapshotProtectionApplied: Bool
    public var screenCaptureMitigationApplied: Bool
    public var appSwitcherObscured: Bool
    public var clipboardDisabled: Bool
    public var genericShareDisabled: Bool
    public var sensitiveNotificationsDisabled: Bool
    public var store: EncryptedStoreBoundary

    public init(
        snapshotProtectionApplied: Bool, screenCaptureMitigationApplied: Bool,
        appSwitcherObscured: Bool, clipboardDisabled: Bool, genericShareDisabled: Bool,
        sensitiveNotificationsDisabled: Bool, store: EncryptedStoreBoundary
    ) {
        self.snapshotProtectionApplied = snapshotProtectionApplied
        self.screenCaptureMitigationApplied = screenCaptureMitigationApplied
        self.appSwitcherObscured = appSwitcherObscured
        self.clipboardDisabled = clipboardDisabled
        self.genericShareDisabled = genericShareDisabled
        self.sensitiveNotificationsDisabled = sensitiveNotificationsDisabled
        self.store = store
    }
}

public enum WalletShell {
    public static func render(
        locale: WalletLocale,
        flow: CriticalFlow,
        certification _: CertificationAssertion
    ) -> [AccessibleElement] {
        let banner = locale == .bg
            ? "Синтетичен тестов профил — не е реален портфейл"
            : "Synthetic test profile — not a real wallet"
        let flowLabel: String = switch (locale, flow) {
        case (.bg, .unitActivation): "Активиране на портфейл"
        case (.en, .unitActivation): "Activate wallet"
        case (.bg, .pidIssuanceActivation): "Издаване и активиране на PID"
        case (.en, .pidIssuanceActivation): "Issue and activate PID"
        case (.bg, .onlineAuthorization): "Разрешаване на онлайн споделяне"
        case (.en, .onlineAuthorization): "Authorize online disclosure"
        case (.bg, .proximityAuthorization): "Разрешаване на споделяне наблизо"
        case (.en, .proximityAuthorization): "Authorize proximity disclosure"
        case (.bg, .lostUnitReplacement): "Замяна на изгубено устройство"
        case (.en, .lostUnitReplacement): "Replace lost device"
        case (.bg, .selfCareRecovery): "Независимо възстановяване"
        case (.en, .selfCareRecovery): "Independent recovery"
        case (.bg, .syntheticSigningValidation): "Синтетично подписване и проверка"
        case (.en, .syntheticSigningValidation): "Synthetic signing and validation"
        case (.bg, .rightsSupportHandoff): "Права и поддръжка"
        case (.en, .rightsSupportHandoff): "Rights and support"
        }
        return [
            element(.title, .header, "BG Open Wallet"),
            element(.syntheticBanner, .alert, banner),
            element(.flowAction, .button, flowLabel),
            element(.status, .status, locale == .bg ? "Готово" : "Ready", value: "READY"),
        ]
    }

    public static func validate(_ controls: ShellPlatformControls) throws {
        try requireContract(
            controls.snapshotProtectionApplied && controls.screenCaptureMitigationApplied && controls.appSwitcherObscured,
            "snapshot, capture or app-switcher protection is missing"
        )
        try requireContract(
            controls.clipboardDisabled && controls.genericShareDisabled && controls.sensitiveNotificationsDisabled,
            "clipboard, generic share or notification boundary is missing"
        )
        let store = controls.store
        try requireContract(store.encryptedAtRest && store.integrityProtected, "encrypted-store boundary is missing")
        try requireContract(
            store.excludedFromBackup && store.defaultSyncDisabled && store.platformIndexingDisabled,
            "store can escape through backup, sync or indexing"
        )
        try requireContract(!store.plaintextSidecarPresent, "plaintext store sidecar is prohibited")
    }

    private static func element(
        _ surface: ShellSurface, _ role: AccessibilityRole, _ text: String, value: String? = nil
    ) -> AccessibleElement {
        AccessibleElement(
            surface: surface, role: role, text: text, accessibilityLabel: text,
            accessibilityValue: value, colorOnlyMeaning: false
        )
    }
}

public struct PayloadFreeDiagnostic: Equatable, Sendable {
    public let appID: String
    public let buildID: String
    public let profileID: String
    public let platformMajor: String
    public let deviceClass: String
    public let typedHealthOrExitCode: String
    public let runScopedRotatingReference: String
    public let ageHours: Int

    public init(
        appID: String, buildID: String, profileID: String, platformMajor: String,
        deviceClass: String, typedHealthOrExitCode: String,
        runScopedRotatingReference: String, ageHours: Int
    ) {
        self.appID = appID
        self.buildID = buildID
        self.profileID = profileID
        self.platformMajor = platformMajor
        self.deviceClass = deviceClass
        self.typedHealthOrExitCode = typedHealthOrExitCode
        self.runScopedRotatingReference = runScopedRotatingReference
        self.ageHours = ageHours
    }

    public func validate() throws {
        for (index, value) in [
            appID, buildID, profileID, platformMajor, deviceClass,
            typedHealthOrExitCode, runScopedRotatingReference,
        ].enumerated() {
            try WalletEncoding.requireVisibleASCII(value, bytes: 1...128, field: "diagnostic[\(index)]")
        }
        try requireContract((0...24).contains(ageHours), "local diagnostic exceeds 24-hour TTL")
    }
}

public enum AdmissionProfile: Sendable { case synthetic, nonSynthetic }
public enum KeyLane: CaseIterable, Sendable { case physicalSecureEnclave, syntheticOpaque }
public enum AssuranceClaim: String, CaseIterable, Sendable { case none = "NONE" }

public struct OpaqueKeyHandle: Hashable, Sendable {
    fileprivate let rawValue: String
    public var description: String { "opaque-key-handle" }

    fileprivate init(_ rawValue: String) { self.rawValue = rawValue }
}

public struct FreshAuthorization: Equatable, Sendable {
    fileprivate let handle: OpaqueKeyHandle
    fileprivate let operation: String
    fileprivate let sequence: UInt64
    fileprivate let token: String
}

public protocol SecureKeyAdapter: AnyObject {
    var lane: KeyLane { get }
    var assuranceClaim: AssuranceClaim { get }
    func createSigningKey(id: String) throws -> OpaqueKeyHandle
    func publicKey(for handle: OpaqueKeyHandle) throws -> Data
    func freshAuthorization(for handle: OpaqueKeyHandle, operation: String, sequence: UInt64) throws -> FreshAuthorization
    func sign(_ payload: Data, with handle: OpaqueKeyHandle, authorization: FreshAuthorization) throws -> Data
    func destroy(_ handle: OpaqueKeyHandle) throws
}

/// Apple-platform implementation is a structural facade here. BGOW-001.49 owns
/// Secure Enclave and fresh LocalAuthentication execution evidence.
public protocol PhysicalSecureEnclaveBridge: SecureKeyAdapter {}

public struct KeyLaneManifest: Sendable {
    public let signatureVerified: Bool
    public let selectedLanes: [KeyLane]
    public let profile: AdmissionProfile

    public init(signatureVerified: Bool, selectedLanes: [KeyLane], profile: AdmissionProfile) {
        self.signatureVerified = signatureVerified
        self.selectedLanes = selectedLanes
        self.profile = profile
    }
}

public enum KeyAdapterSelector {
    public static func select(
        manifest: KeyLaneManifest,
        synthetic: SecureKeyAdapter,
        physical: PhysicalSecureEnclaveBridge?
    ) throws -> SecureKeyAdapter {
        try requireContract(manifest.signatureVerified, "unsigned key-lane manifest")
        try requireContract(manifest.selectedLanes.count == 1, "manifest must select exactly one key lane")
        switch manifest.selectedLanes[0] {
        case .syntheticOpaque:
            try requireContract(manifest.profile == .synthetic, "synthetic adapter rejects non-synthetic admission")
            try requireContract(
                synthetic.lane == .syntheticOpaque && synthetic.assuranceClaim == .none,
                "synthetic adapter contract mismatch"
            )
            return synthetic
        case .physicalSecureEnclave:
            guard let physical else {
                throw WalletContractError.rejected("physical Secure Enclave bridge unavailable; runtime fallback is prohibited")
            }
            return physical
        }
    }
}

public final class SyntheticOpaqueKeyAdapter: SecureKeyAdapter {
    public let lane = KeyLane.syntheticOpaque
    public let assuranceClaim = AssuranceClaim.none
    private var keys: [OpaqueKeyHandle: WalletECDSAKey] = [:]
    private var authorizations: [String: FreshAuthorization] = [:]
    private var issuedTokens: Set<String> = []

    public init(profile: AdmissionProfile) throws {
        try requireContract(profile == .synthetic, "synthetic key adapter is prohibited outside synthetic admission")
    }

    public func createSigningKey(id: String) throws -> OpaqueKeyHandle {
        try WalletEncoding.requireVisibleASCII(id, bytes: 1...96, field: "key id")
        let handle = OpaqueKeyHandle("synthetic-" + WalletEncoding.lowercaseHex(try WalletCrypto.sha256(Data(id.utf8))).prefix(32))
        try requireContract(keys[handle] == nil, "duplicate key id")
        keys[handle] = try WalletECDSA.generate()
        return handle
    }

    public func publicKey(for handle: OpaqueKeyHandle) throws -> Data {
        guard let key = keys[handle] else { throw WalletContractError.rejected("unknown key handle") }
        return Data(key.publicKey.spkiDER)
    }

    public func freshAuthorization(
        for handle: OpaqueKeyHandle, operation: String, sequence: UInt64
    ) throws -> FreshAuthorization {
        guard let key = keys[handle] else { throw WalletContractError.rejected("unknown key handle") }
        try WalletEncoding.requireVisibleASCII(operation, bytes: 1...64, field: "operation")
        try requireContract(sequence > 0, "authorization sequence must be positive")
        let binding = Data("BGOW_SYNTHETIC_FRESH_AUTH_V1\0\(handle.rawValue)\0\(operation)\0\(sequence)".utf8)
        let token = WalletEncoding.base64URL(try WalletCrypto.sha256(binding + key.publicKey.spkiDER))
        try requireContract(!issuedTokens.contains(token), "authorization is not fresh")
        issuedTokens.insert(token)
        let authorization = FreshAuthorization(handle: handle, operation: operation, sequence: sequence, token: token)
        authorizations[token] = authorization
        return authorization
    }

    public func sign(
        _ payload: Data, with handle: OpaqueKeyHandle, authorization: FreshAuthorization
    ) throws -> Data {
        try requireContract(authorization.handle == handle, "authorization handle mismatch")
        try requireContract(authorization.operation == "SIGN", "authorization operation mismatch")
        try requireContract(authorizations.removeValue(forKey: authorization.token) == authorization, "authorization is stale or already used")
        guard let key = keys[handle] else { throw WalletContractError.rejected("unknown key handle") }
        return try WalletECDSA.signDER(payload, with: key)
    }

    public func destroy(_ handle: OpaqueKeyHandle) throws {
        try requireContract(keys.removeValue(forKey: handle) != nil, "unknown key handle")
        authorizations = authorizations.filter { $0.value.handle != handle }
    }
}

public enum SensitiveClass: CaseIterable, Sendable {
    case credential, privateKey, history, protocolState, trustCache, exportWorkingMaterial
}
public enum ExportOutcome: CaseIterable, Sendable { case success, cancellation, failure }

public struct ExportBoundaryObservation: Sendable {
    public var outcome: ExportOutcome
    public var userInitiated: Bool
    public var reauthenticated: Bool
    public var encrypted: Bool
    public var scoped: Bool
    public var plaintextResidueLocations: Set<String>

    public init(
        outcome: ExportOutcome, userInitiated: Bool, reauthenticated: Bool,
        encrypted: Bool, scoped: Bool, plaintextResidueLocations: Set<String>
    ) {
        self.outcome = outcome
        self.userInitiated = userInitiated
        self.reauthenticated = reauthenticated
        self.encrypted = encrypted
        self.scoped = scoped
        self.plaintextResidueLocations = plaintextResidueLocations
    }
}

public struct IOSBoundaryObservation: Sendable {
    public var profile: AdmissionProfile
    public var debugBuild: Bool
    public var testEntitlements: Bool
    public var jailbrokenDevice: Bool
    public var backupContents: Set<SensitiveClass>
    public var restoredContents: Set<SensitiveClass>
    public var defaultSyncContents: Set<SensitiveClass>
    public var platformIndexContents: Set<SensitiveClass>
    public var appSwitcherVisible: Set<SensitiveClass>
    public var captureVisible: Set<SensitiveClass>
    public var clipboardContents: Set<SensitiveClass>
    public var genericShareContents: Set<SensitiveClass>
    public var notificationContents: Set<SensitiveClass>
    public var crashContents: Set<SensitiveClass>
    public var biometricTemplateVisible: Bool
    public var biometricCategoryVisible: Bool
    public var biometricValueVisible: Bool
    public var appAttestAssuranceClaim: AssuranceClaim?
    public var deviceCheckAssuranceClaim: AssuranceClaim?
    public var export: ExportBoundaryObservation

    public init(
        profile: AdmissionProfile, debugBuild: Bool, testEntitlements: Bool, jailbrokenDevice: Bool,
        backupContents: Set<SensitiveClass>, restoredContents: Set<SensitiveClass>,
        defaultSyncContents: Set<SensitiveClass>, platformIndexContents: Set<SensitiveClass>,
        appSwitcherVisible: Set<SensitiveClass>, captureVisible: Set<SensitiveClass>,
        clipboardContents: Set<SensitiveClass>, genericShareContents: Set<SensitiveClass>,
        notificationContents: Set<SensitiveClass>, crashContents: Set<SensitiveClass>,
        biometricTemplateVisible: Bool, biometricCategoryVisible: Bool, biometricValueVisible: Bool,
        appAttestAssuranceClaim: AssuranceClaim?, deviceCheckAssuranceClaim: AssuranceClaim?,
        export: ExportBoundaryObservation
    ) {
        self.profile = profile
        self.debugBuild = debugBuild
        self.testEntitlements = testEntitlements
        self.jailbrokenDevice = jailbrokenDevice
        self.backupContents = backupContents
        self.restoredContents = restoredContents
        self.defaultSyncContents = defaultSyncContents
        self.platformIndexContents = platformIndexContents
        self.appSwitcherVisible = appSwitcherVisible
        self.captureVisible = captureVisible
        self.clipboardContents = clipboardContents
        self.genericShareContents = genericShareContents
        self.notificationContents = notificationContents
        self.crashContents = crashContents
        self.biometricTemplateVisible = biometricTemplateVisible
        self.biometricCategoryVisible = biometricCategoryVisible
        self.biometricValueVisible = biometricValueVisible
        self.appAttestAssuranceClaim = appAttestAssuranceClaim
        self.deviceCheckAssuranceClaim = deviceCheckAssuranceClaim
        self.export = export
    }
}

public enum IOSBoundaryPolicy {
    public static func validate(_ observation: IOSBoundaryObservation) throws {
        if observation.profile == .nonSynthetic {
            try requireContract(
                !observation.debugBuild && !observation.testEntitlements && !observation.jailbrokenDevice,
                "non-synthetic debug, test-entitled or jailbroken admission"
            )
        }
        let escapeSurfaces = [
            observation.backupContents, observation.restoredContents, observation.defaultSyncContents,
            observation.platformIndexContents, observation.appSwitcherVisible, observation.captureVisible,
            observation.clipboardContents, observation.genericShareContents,
            observation.notificationContents, observation.crashContents,
        ]
        try requireContract(escapeSurfaces.allSatisfy(\.isEmpty), "sensitive content crossed an iOS surface")
        try requireContract(
            !observation.biometricTemplateVisible && !observation.biometricCategoryVisible && !observation.biometricValueVisible,
            "biometric template, category or value became visible"
        )
        try requireContract(
            observation.appAttestAssuranceClaim == AssuranceClaim.none &&
                observation.deviceCheckAssuranceClaim == AssuranceClaim.none,
            "attestation API supplied an assurance claim"
        )
        let export = observation.export
        try requireContract(
            export.userInitiated && export.reauthenticated && export.encrypted && export.scoped,
            "export is not user-initiated, reauthenticated, encrypted and scoped"
        )
        try requireContract(export.plaintextResidueLocations.isEmpty, "export left plaintext residue")
    }
}
