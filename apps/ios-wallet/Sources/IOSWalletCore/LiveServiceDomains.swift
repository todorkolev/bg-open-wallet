import Foundation

/// Base DNS domain of the live wallet services (`<service>.<base>`).
///
/// The hosting app supplies its resolved domain and whether reserved test domains are allowed.
public struct LiveServiceDomains: Sendable, Equatable {
    public static let infoPlistKey = "BGOWServiceDomain"
    public static let syntheticBase = "bg-open-wallet.test"
    public static let productionBase = "bg-open-wallet.bg"
    static let synthetic = LiveServiceDomains(validatedBase: syntheticBase)

    public let base: String
    private let walletDomain: String
    private let selfCareDomain: String
    private let attestationDomain: String
    private let attestationConfiguredAuthority: String

    /// Throws `LiveWalletError.trustRequired` for malformed or inadmissible DNS names.
    public init(base configured: String?, allowsSyntheticDomains: Bool = false,
                walletDomain: String? = nil, selfCareDomain: String? = nil,
                attestationAuthority: String? = nil) throws {
        guard let configured else { throw LiveWalletError.trustRequired }
        let admittedBase = try Self.admittedDomain(configured.trimmingCharacters(in: .whitespacesAndNewlines),
                                                   allowsSyntheticDomains: allowsSyntheticDomains)
        base = admittedBase
        self.walletDomain = try Self.admittedDomain(walletDomain ?? "wallet." + admittedBase,
                                                    allowsSyntheticDomains: allowsSyntheticDomains)
        self.selfCareDomain = try Self.admittedDomain(selfCareDomain ?? "selfcare." + admittedBase,
                                                      allowsSyntheticDomains: allowsSyntheticDomains)
        let authority = attestationAuthority ?? "attest." + admittedBase
        let hasExplicitDefaultPort = authority.hasSuffix(":443")
        let admittedAttestation = try Self.admittedDomain(
            hasExplicitDefaultPort ? String(authority.dropLast(4)) : authority,
            allowsSyntheticDomains: allowsSyntheticDomains)
        self.attestationDomain = admittedAttestation
        self.attestationConfiguredAuthority = hasExplicitDefaultPort ? admittedAttestation + ":443" : admittedAttestation
    }

    private init(validatedBase: String) {
        base = validatedBase
        walletDomain = "wallet." + validatedBase
        selfCareDomain = "selfcare." + validatedBase
        attestationDomain = "attest." + validatedBase
        attestationConfiguredAuthority = "attest." + validatedBase
    }

    /// True for reserved, never-public test domains (RFC 2606 / RFC 6761).
    public var isSynthetic: Bool { Self.isReserved(base) }

    public func authority(_ label: String) -> String {
        switch label {
        case "wallet": walletDomain
        case "selfcare": selfCareDomain
        case "attest": attestationDomain
        default: label + "." + base
        }
    }

    /// Exact configured HTTPS issuer identifier (retaining explicit `:443` when configured).
    public func issuerIdentifier(_ label: String) -> String {
        switch label {
        case "attest": "https://" + attestationConfiguredAuthority
        default: "https://" + authority(label)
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
