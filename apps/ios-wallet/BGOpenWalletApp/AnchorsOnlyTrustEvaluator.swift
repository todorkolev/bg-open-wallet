#if canImport(Security)
import Foundation
import Security
import IOSWalletCore

enum AnchorsOnlyTrustEvaluator {
    static func evaluate(_ trust: SecTrust, requestedAuthority: String, store: LiveTrustStore) throws {
        let plan = try store.plan(for: requestedAuthority, fullProfile: true)
        let certificates = try plan.anchorDERs.map { der -> SecCertificate in
            guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
                throw LiveWalletError.trustRequired
            }
            return certificate
        }
        let policy = SecPolicyCreateSSL(true, requestedAuthority as CFString)
        guard SecTrustSetPolicies(trust, policy) == errSecSuccess,
              SecTrustSetAnchorCertificates(trust, certificates as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess else { throw LiveWalletError.trustRequired }
        try store.admit(plan, evaluationSucceeded: SecTrustEvaluateWithError(trust, nil), fullProfile: true)
    }
}

final class PinnedWalletTransport: NSObject, URLSessionTaskDelegate, WalletHTTPTransport, Sendable {
    private let trustStore: LiveTrustStore

    init(trustStore: LiveTrustStore) { self.trustStore = trustStore }

    func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse {
        guard request.url?.scheme?.lowercased() == "https" else { throw LiveWalletError.trustRequired }
        let settings = URLSessionConfiguration.ephemeral
        settings.urlCache = nil
        settings.httpCookieStorage = nil
        settings.httpShouldSetCookies = false
        settings.urlCredentialStorage = nil
        settings.timeoutIntervalForRequest = 10
        settings.timeoutIntervalForResource = 15
        let session = URLSession(configuration: settings, delegate: self, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let started = Date()
        let (bytes, response) = try await session.bytes(for: request)
        guard let http = response as? HTTPURLResponse, http.expectedContentLength <= limit,
              http.url?.scheme?.lowercased() == "https",
              http.url?.host == request.url?.host else { throw LiveWalletError.unexpectedResponse }
        var body = Data()
        for try await byte in bytes {
            guard Date().timeIntervalSince(started) <= 15 else { throw LiveWalletError.unexpectedResponse }
            guard body.count < limit else { throw LiveWalletError.unexpectedResponse }
            body.append(byte)
        }
        var headers: [String: String] = [:]
        if let transaction = http.value(forHTTPHeaderField: "BGOW-Issuance-Transaction-Id") {
            headers["BGOW-Issuance-Transaction-Id"] = transaction
        }
        return WalletHTTPResponse(status: http.statusCode, contentType: http.value(forHTTPHeaderField: "Content-Type"),
                                  body: body, headers: headers)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust, let trust = space.serverTrust,
              (try? AnchorsOnlyTrustEvaluator.evaluate(trust, requestedAuthority: space.host, store: trustStore)) != nil else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
}
#endif
