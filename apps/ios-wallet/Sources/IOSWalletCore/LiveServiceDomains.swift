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
        func setting(_ key: String) -> String? {
            guard let value = Bundle.main.object(forInfoDictionaryKey: key) as? String,
                  !value.isEmpty, !value.hasPrefix("$(") else { return nil }
            return value
        }
        return (try? LiveServiceDomains(
            base: setting(infoPlistKey),
            walletDomain: setting("BGOWWalletDomain"),
            selfCareDomain: setting("BGOWSelfCareDomain")
        )) ?? LiveServiceDomains(trustedBase: defaultBase)
    }()

    public let base: String
    private let walletDomain: String
    private let selfCareDomain: String

    /// Throws `LiveWalletError.trustRequired` for malformed or inadmissible DNS names.
    public init(base configured: String?, allowsSyntheticDomains: Bool = defaultAllowsSyntheticDomains,
                walletDomain: String? = nil, selfCareDomain: String? = nil) throws {
        let trimmed = configured?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let candidate = trimmed.isEmpty || trimmed.hasPrefix("$(") ? Self.defaultBase : trimmed
        let admittedBase = try Self.admittedDomain(candidate, allowsSyntheticDomains: allowsSyntheticDomains)
        base = admittedBase
        self.walletDomain = try Self.admittedDomain(walletDomain ?? "wallet." + admittedBase,
                                                    allowsSyntheticDomains: allowsSyntheticDomains)
        self.selfCareDomain = try Self.admittedDomain(selfCareDomain ?? "selfcare." + admittedBase,
                                                      allowsSyntheticDomains: allowsSyntheticDomains)
    }

    private init(trustedBase: String) {
        base = trustedBase
        walletDomain = "wallet." + trustedBase
        selfCareDomain = "selfcare." + trustedBase
    }

    /// True for reserved, never-public test domains (RFC 2606 / RFC 6761).
    public var isSynthetic: Bool { Self.isReserved(base) }

    public func authority(_ label: String) -> String {
        switch label {
        case "wallet": walletDomain
        case "selfcare": selfCareDomain
        default: label + "." + base
        }
    }

    private static func admittedDomain(_ domain: String, allowsSyntheticDomains: Bool) throws -> String {
        guard isValidDomain(domain), allowsSyntheticDomains || !isReserved(domain)
        else { throw LiveWalletError.trustRequired }
        return domain
    }

    static func isReserved(_ domain: String) -> Bool {
        let tld = domain.split(separator: ".").last.map(String.init) ?? domain
        return ["test", "localhost", "invalid", "example", "local"].contains(tld) ||
            ["example.com", "example.net", "example.org"].contains { domain == $0 || domain.hasSuffix("." + $0) }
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
