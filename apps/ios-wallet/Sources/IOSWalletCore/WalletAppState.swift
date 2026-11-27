import Foundation
import Observation

public enum WalletMode: String, CaseIterable, Sendable { case demo, live }
public enum WalletTab: String, CaseIterable, Hashable, Sendable { case home, documents, history, settings }
public enum WalletRoute: Hashable, Sendable {
    case activation, issuance, document(String), disclosure, signing, activity(String), historyExport, rights
    case fullHub, feature(FullFeature)
}

public enum WalletActivationStep: String, Sendable { case device, recovery, ready, active, cancelled, failed }
public enum CredentialKind: String, Codable, CaseIterable, Sendable { case pid, age, membership }
public enum PIDScenario: String, CaseIterable, Sendable { case standard, invalidNonce, deniedAuthorization, expiredAttestation }

public struct WalletDocument: Identifiable, Equatable, Codable, Sendable {
    public let id: String
    public let kind: CredentialKind
    public let issuer: String
    public let issuedAt: Date
    public let expires: Date
    public let formats: [String]
    public let receipt: String?
    public let count: Int
}

public enum ActivityKind: String, Codable, Sendable {
    case activation, issuance, deletion, disclosure, signing, rights, recovery, support, report
    case peer, predicate, payment, secondDevice, migrationExport, migrationImport
}

public struct WalletActivity: Identifiable, Equatable, Codable, Sendable {
    public let id: String
    public let date: Date
    public let kind: ActivityKind
    public let disposition: MigrationDisposition
    public let reason: String?
}

public struct WalletQuarantine: Equatable, Codable, Sendable {
    public let digest: String
    public let size: Int

    public init(digest: String, size: Int) {
        self.digest = digest
        self.size = size
    }
}

public struct WalletSnapshot: Equatable, Sendable {
    public let activation: WalletActivationStep
    public let documents: [WalletDocument]
    public let history: [WalletActivity]
    public let units: [WalletUnitSummary]
    public let quarantine: WalletQuarantine?

    public static let empty = WalletSnapshot(activation: .device, documents: [], history: [], units: [], quarantine: nil)
    public var isActive: Bool { activation == .active }
}

public struct WalletSigningReview: Equatable, Sendable {
    public let id: String
    public let pdf: Data
    public let digest: String
    public var profile: String { SyntheticDeviceSigningClient.profileID }
}

public struct WalletSigningResult: Sendable {
    public let digest: String
    public let validation: TypedValidationResult
    public let assurance: AssuranceClaim
}

public enum WalletHandoff: String, CaseIterable, Sendable { case recovery, support, controller, dpa, blockedRequest }

public struct WalletHandoffResult: Sendable {
    public let reference: String
    public let authority: String
    public let transport: HandoffTransportState
    public let disposition: RightsRequestDisposition?
}

public struct WalletDeviceEvidence: Sendable {
    public let publicKey: WalletECPublicKey
    public let signature: Data

    public init(publicKey: WalletECPublicKey, signature: Data) {
        self.publicKey = publicKey
        self.signature = signature
    }

    public static func synthetic(challenge: String) throws -> Self {
        let key = try WalletECDSA.generate()
        return try Self(publicKey: key.publicKey, signature: WalletECDSA.signDER(Data(challenge.utf8), with: key))
    }

    func verify(challenge: String) throws -> String {
        guard WalletECDSA.verifyDER(signature, data: Data(challenge.utf8), publicKey: publicKey)
        else { throw WalletIssue.reauthentication }
        return try WalletEncoding.sha256Hex(publicKey.spkiDER)
    }
}

public struct WalletAppState {
    public var tab: WalletTab = .home
    public var routes: [WalletTab: [WalletRoute]] = [:]
    public var locale: WalletLocale
    public var mode: WalletMode
    public internal(set) var snapshot: WalletSnapshot = .empty
    public internal(set) var disclosure: WalletConsent?
    public internal(set) var selection = DisclosureSelection(required: [])
    public internal(set) var issueCode: String?
    public internal(set) var busy = false

    public init(locale: WalletLocale = .en, mode: WalletMode = .demo) {
        self.locale = locale
        self.mode = mode
    }
}

@MainActor @Observable
public final class WalletViewModel {
    public var state: WalletAppState
    @ObservationIgnored private let demo: any WalletFlowGateway
    @ObservationIgnored private let live: any WalletFlowGateway
    @ObservationIgnored private var revision = 0

    public init(demo: any WalletFlowGateway, live: any WalletFlowGateway, locale: WalletLocale = .en) {
        self.demo = demo
        self.live = live
        self.state = WalletAppState(locale: locale)
    }

    public func refresh() async {
        await perform { _ in true }
    }

    public func open(_ route: WalletRoute) {
        state.issueCode = nil
        state.routes[state.tab, default: []].append(route)
    }

    public func selectTab(_ tab: WalletTab) {
        state.tab = tab
        state.issueCode = nil
    }

    public func changeMode(_ mode: WalletMode) async {
        guard state.mode != mode else { return }
        let previous = gateway
        revision += 1
        state.mode = mode
        state.routes = [:]
        state.snapshot = .empty
        state.busy = false
        clearConsent()
        await previous.clearSession()
        await refresh()
    }

    public func beginDisclosure(_ scenario: DisclosureScenario) async {
        clearConsent()
        let epoch = revision
        if let request = await perform({ try await $0.requestDisclosure(scenario) }), epoch == revision {
            state.disclosure = request
            state.selection = DisclosureSelection(required: Set(request.claims.keys))
        }
    }

    public func setClaim(_ claim: String, enabled: Bool) {
        state.selection.set(claim, selected: enabled)
    }

    public func decideDisclosure(allow: Bool) async -> Bool {
        guard let request = state.disclosure, !allow || state.selection.allows else { return false }
        let chosen = allow ? state.selection.selected : []
        let result = await perform { try await $0.decideDisclosure(id: request.id, selected: chosen, allow: allow) }
        if result != nil || !allow || state.issueCode == WalletIssue.requestExpired.rawValue {
            clearConsent(keepIssue: true)
        }
        return result == true
    }

    public func clearSession() async {
        revision += 1
        state.busy = false
        state.routes.removeAll()
        clearConsent()
        await gateway.clearSession()
    }

    public func clearIssue() { state.issueCode = nil }
    public func reportIssue(_ error: any Error) { state.issueCode = Self.code(error) }

    @discardableResult
    public func perform<T: Sendable>(_ operation: (any WalletFlowGateway) async throws -> T) async -> T? {
        guard !state.busy else { return nil }
        let epoch = revision
        let active = gateway
        state.busy = true
        state.issueCode = nil
        defer { if revision == epoch { state.busy = false } }
        do {
            let result = try await operation(active)
            let projection = await active.snapshot()
            guard revision == epoch else { return nil }
            state.snapshot = projection
            return result
        } catch {
            let projection = await active.snapshot()
            guard revision == epoch else { return nil }
            state.snapshot = projection
            state.issueCode = Self.code(error)
            return nil
        }
    }

    private var gateway: any WalletFlowGateway { state.mode == .demo ? demo : live }

    private func clearConsent(keepIssue: Bool = false) {
        state.disclosure = nil
        state.selection = DisclosureSelection(required: [])
        if !keepIssue { state.issueCode = nil }
    }

    private static func code(_ error: any Error) -> String {
        if let typed = error as? WalletIssue { return typed.rawValue }
        if let typed = error as? MigrationReason { return typed.rawValue }
        if let typed = error as? LiveWalletError { return typed.rawValue }
        if let typed = error as? CatalogueAdmissionError { return "CATALOGUE_" + typed.rawValue }
        return WalletIssue.invalidTransition.rawValue
    }
}
