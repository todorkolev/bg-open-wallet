import Foundation
#if canImport(Security)
import Security
#elseif os(Linux)
@_silgen_name("d2i_X509")
private func decodeX509(_ certificate: OpaquePointer?, _ bytes: UnsafeMutablePointer<UnsafePointer<UInt8>?>,
                        _ count: Int) -> OpaquePointer?
@_silgen_name("X509_free")
private func freeX509(_ certificate: OpaquePointer)
#endif

public struct TrustEvaluationPlan: Sendable {
    public var authority: String
    public var anchorDERs: [Data]
    public var anchorsOnly: Bool
    public var sslPolicyHost: String?
    public var evaluationResultConsumed: Bool
    public var usedSystemAnchor: Bool

    public init(
        authority: String, anchorDERs: [Data], anchorsOnly: Bool,
        sslPolicyHost: String?, evaluationResultConsumed: Bool, usedSystemAnchor: Bool
    ) {
        self.authority = authority
        self.anchorDERs = anchorDERs
        self.anchorsOnly = anchorsOnly
        self.sslPolicyHost = sslPolicyHost
        self.evaluationResultConsumed = evaluationResultConsumed
        self.usedSystemAnchor = usedSystemAnchor
    }
}

public enum SyntheticTransportTrust {
    public static let bundledRootBase64 = "MIIB/DCCAaGgAwIBAgIUIS3Q4I7iS6XUwh6cCz9arIglNTEwCgYIKoZIzj0EAwIwUzEmMCQGA1UEAwwdQkdPVyBTeW50aGV0aWMgVHJhbnNwb3J0IFJvb3QxHDAaBgNVBAoME0JHIE9wZW4gV2FsbGV0IFRlc3QxCzAJBgNVBAYTAkJHMB4XDTI2MDgyNTA4MTg1NVoXDTM2MDgyMjA4MTg1NVowUzEmMCQGA1UEAwwdQkdPVyBTeW50aGV0aWMgVHJhbnNwb3J0IFJvb3QxHDAaBgNVBAoME0JHIE9wZW4gV2FsbGV0IFRlc3QxCzAJBgNVBAYTAkJHMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFBElfs9dMIG7vVrYAooGVgeJBITv/xhZLh9dy8scLkJAIcllDCFxhFQG5S1yZVnHma7W49Wk729dgteyye3H/KNTMFEwHQYDVR0OBBYEFLhufVL5pqDNvvJiY66jCz64rdhFMB8GA1UdIwQYMBaAFLhufVL5pqDNvvJiY66jCz64rdhFMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhALjq4WzDHwc8e09w5xK9bG2H7fg02OwiIpJ2q/zyQ2fjAiEAtNRC1XXfNJjvtgWEZF17a35bgE3GPblfCA8FcrKJS80="
    public static let bundledRootSHA256 = "900f4e780da2a33c32430bf631062c5d3ecd5ea53472f9b6b9bb5903c047c92c"
    public static let authorities = [
        "assisted.age-check.rp.bg-open-wallet.test",
        "assisted.egov-login.rp.bg-open-wallet.test",
        "attest.bg-open-wallet.test",
        "build.bg-open-wallet.test",
        "certification.bg-open-wallet.test",
        "dpa.bg-open-wallet.test",
        "egov-login.rp.bg-open-wallet.test",
        "incident.bg-open-wallet.test",
        "mailbox.bg-open-wallet.test",
        "pid.bg-open-wallet.test",
        "report.age-check.rp.bg-open-wallet.test",
        "report.egov-login.rp.bg-open-wallet.test",
        "rights.age-check.rp.bg-open-wallet.test",
        "rights.bg-open-wallet.test",
        "rights.egov-login.rp.bg-open-wallet.test",
        "selfcare.bg-open-wallet.test",
        "status.bg-open-wallet.test",
        "support.age-check.rp.bg-open-wallet.test",
        "support.bg-open-wallet.test",
        "support.egov-login.rp.bg-open-wallet.test",
        "trust.bg-open-wallet.test",
        "updates.bg-open-wallet.test",
        "wallet-provider.bg-open-wallet.test",
        "wallet.bg-open-wallet.test",
    ]

    public static func bundledRootDER() throws -> Data {
        guard let decoded = Data(base64Encoded: bundledRootBase64) else {
            throw WalletContractError.rejected("bundled transport root is invalid base64")
        }
        try requireContract(decoded.base64EncodedString() == bundledRootBase64, "transport root base64 does not round-trip")
        let decodedDigest = WalletEncoding.lowercaseHex(try WalletCrypto.sha256(decoded))
        try requireContract(
            decodedDigest == bundledRootSHA256,
            "bundled transport root DER digest mismatch"
        )
        return decoded
    }

    public static let fullAuthorities = authorities + [
        "catalogue.bg-open-wallet.test", "membership.issuer.bg-open-wallet.test",
    ]

    public static func plan(for authority: String, fullProfile: Bool = false) throws -> TrustEvaluationPlan {
        try LiveTrustStore().plan(for: authority, fullProfile: fullProfile)
    }

    public static func admit(_ plan: TrustEvaluationPlan, evaluationSucceeded: Bool, fullProfile: Bool = false) throws {
        try LiveTrustStore().admit(plan, evaluationSucceeded: evaluationSucceeded, fullProfile: fullProfile)
    }
}

public struct LiveTrustStore: Sendable {
    private let root: Data
    /// Base domain of the admitted authorities; configuration-driven (`LiveServiceDomains`).
    public let domains: LiveServiceDomains

    /// The bundled synthetic TLS root is admitted only when the hosting app explicitly allows demo
    /// mode. The app target decides this (its Release configuration defines `PRODUCTION_BUILD`; a
    /// local Swift package does not inherit the app's compilation conditions), so a Release app
    /// passes `false` and can only use a provisioned `pinnedRootDER`.
    public init(allowsBundledSyntheticRoot: Bool, domains: LiveServiceDomains? = nil) throws {
        #if PRODUCTION_BUILD
        throw LiveWalletError.trustRequired
        #else
        guard allowsBundledSyntheticRoot else { throw LiveWalletError.trustRequired }
        root = try SyntheticTransportTrust.bundledRootDER()
        let admitted = try domains ?? LiveServiceDomains(base: LiveServiceDomains.syntheticBase, allowsSyntheticDomains: true)
        guard admitted.isSynthetic else { throw LiveWalletError.trustRequired }
        self.domains = admitted
        #endif
    }

    init() throws {
        try self.init(allowsBundledSyntheticRoot: true)
    }

    public init(pinnedRootPEM: String, domains: LiveServiceDomains = .current) throws {
        let normalized = pinnedRootPEM.replacingOccurrences(of: "\r\n", with: "\n")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let lines = normalized.components(separatedBy: "\n")
        guard lines.count >= 3, lines.first == "-----BEGIN CERTIFICATE-----",
              lines.last == "-----END CERTIFICATE-----"
        else { throw LiveWalletError.trustRequired }
        let body = lines.dropFirst().dropLast()
        let encoded = body.joined()
        guard body.allSatisfy({ !$0.isEmpty }), let der = Data(base64Encoded: encoded),
              der.base64EncodedString() == encoded else { throw LiveWalletError.trustRequired }
        try self.init(pinnedRootDER: der, domains: domains)
    }

    public init(pinnedRootDER: Data, domains: LiveServiceDomains = .current) throws {
        let der = Data(pinnedRootDER)
        guard (1...65_536).contains(der.count) else { throw LiveWalletError.trustRequired }
        var reader = DERReader(der)
        guard (try? reader.read(tag: 0x30)) != nil, reader.isAtEnd,
              Self.isCertificate(der) else { throw LiveWalletError.trustRequired }
        root = der
        self.domains = domains
    }

    public func plan(for authority: String, fullProfile: Bool = false) throws -> TrustEvaluationPlan {
        try requireAuthority(authority, fullProfile: fullProfile)
        return TrustEvaluationPlan(
            authority: authority, anchorDERs: [root], anchorsOnly: true,
            sslPolicyHost: authority, evaluationResultConsumed: true, usedSystemAnchor: false
        )
    }

    public func admit(_ plan: TrustEvaluationPlan, evaluationSucceeded: Bool, fullProfile: Bool = false) throws {
        try requireAuthority(plan.authority, fullProfile: fullProfile)
        try requireContract(plan.anchorDERs.count == 1 && plan.anchorDERs[0] == root, "extra or wrong trust anchor")
        try requireContract(plan.anchorsOnly, "SecTrust anchors-only must be true")
        try requireContract(plan.sslPolicyHost == plan.authority, "SSL host policy is missing or mismatched")
        try requireContract(!plan.usedSystemAnchor, "system anchor satisfied a synthetic authority")
        try requireContract(plan.evaluationResultConsumed && evaluationSucceeded, "trust evaluation result was bypassed or failed")
    }

    /// The exact allowlist: the service labels of the trust profile in the configured base domain.
    public func authorities(fullProfile: Bool = false) -> [String] {
        let suffix = "." + LiveServiceDomains.syntheticBase
        let profile = fullProfile ? SyntheticTransportTrust.fullAuthorities : SyntheticTransportTrust.authorities
        return profile.map { domains.authority(String($0.dropLast(suffix.count))) }
    }

    private func requireAuthority(_ authority: String, fullProfile: Bool) throws {
        try requireContract(authorities(fullProfile: fullProfile).contains(authority),
                            "authority is outside the exact trust allowlist")
    }

    private static func isCertificate(_ der: Data) -> Bool {
        #if canImport(Security)
        SecCertificateCreateWithData(nil, der as CFData) != nil
        #elseif os(Linux)
        der.withUnsafeBytes { buffer in
            var cursor = buffer.bindMemory(to: UInt8.self).baseAddress
            guard let certificate = decodeX509(nil, &cursor, buffer.count) else { return false }
            freeX509(certificate)
            return true
        }
        #else
        false
        #endif
    }
}
