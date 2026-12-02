import Foundation

/// Base DNS domain of the live wallet services (`<service>.<base>`).
///
/// The app configures it per build through the `BGOWServiceDomain` Info.plist key, which the
/// xcconfig fills from `$(BGOW_SERVICE_DOMAIN)`. An absent, empty or unexpanded value selects the
/// build default: the production domain when compiled with `PRODUCTION_BUILD`, otherwise the
/// synthetic `.test` domain. Production builds never admit reserved test domains.
public struct LiveServiceDomains: Sendable, Equatable {
    public static let infoPlistKey = "BGOWServiceDomain"
    public static let syntheticBase = "bg-open-wallet.test"
    public static let productionBase = "bg-open-wallet.bg"
    #if PRODUCTION_BUILD
    public static let defaultBase = productionBase
    public static let defaultAllowsSyntheticDomains = false
    #else
    public static let defaultBase = syntheticBase
    public static let defaultAllowsSyntheticDomains = true
    #endif

    /// Domains resolved once from the running bundle's Info.plist.
    public static let current: LiveServiceDomains = {
        let configured = Bundle.main.object(forInfoDictionaryKey: infoPlistKey) as? String
        return (try? LiveServiceDomains(base: configured)) ?? LiveServiceDomains(trustedBase: defaultBase)
    }()

    public let base: String

    /// - Throws: `LiveWalletError.trustRequired` for a malformed domain, or for a reserved test
    ///   domain when `allowsSyntheticDomains` is false.
    public init(base configured: String?, allowsSyntheticDomains: Bool = defaultAllowsSyntheticDomains) throws {
        let trimmed = configured?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let candidate = trimmed.isEmpty || trimmed.hasPrefix("$(") ? Self.defaultBase : trimmed
        guard Self.isValidDomain(candidate) else { throw LiveWalletError.trustRequired }
        guard allowsSyntheticDomains || !Self.isReserved(candidate) else { throw LiveWalletError.trustRequired }
        base = candidate
    }

    private init(trustedBase: String) {
        base = trustedBase
    }

    /// True for reserved, never-public test domains (RFC 2606 / RFC 6761).
    public var isSynthetic: Bool { Self.isReserved(base) }

    public func authority(_ label: String) -> String { label + "." + base }

    static func isReserved(_ domain: String) -> Bool {
        let tld = domain.split(separator: ".").last.map(String.init) ?? domain
        return ["test", "localhost", "invalid", "example", "local"].contains(tld)
    }

    static func isValidDomain(_ domain: String) -> Bool {
        guard (3...253).contains(domain.utf8.count) else { return false }
        let labels = domain.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        return labels.allSatisfy { label in
            (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-"
                && label.utf8.allSatisfy { (0x61...0x7A).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2D }
        }
    }
}
