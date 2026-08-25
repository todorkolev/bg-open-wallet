#if canImport(Security)
import Foundation
import Security
import IOSWalletCore

enum AnchorsOnlyTrustEvaluator {
    static func evaluate(_ trust: SecTrust, requestedAuthority: String) throws {
        let plan = try SyntheticTransportTrust.plan(for: requestedAuthority)
        let certificates = try plan.anchorDERs.map { der -> SecCertificate in
            guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
                throw WalletContractError.rejected("bundled transport root is not DER X.509")
            }
            return certificate
        }
        let policy = SecPolicyCreateSSL(true, requestedAuthority as CFString)
        SecTrustSetPolicies(trust, policy)
        guard SecTrustSetAnchorCertificates(trust, certificates as CFArray) == errSecSuccess else {
            throw WalletContractError.rejected("SecTrustSetAnchorCertificates failed")
        }
        guard SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess else {
            throw WalletContractError.rejected("SecTrustSetAnchorCertificatesOnly failed")
        }
        var error: CFError?
        let succeeded = SecTrustEvaluateWithError(trust, &error)
        try SyntheticTransportTrust.admit(plan, evaluationSucceeded: succeeded)
    }
}
#endif
