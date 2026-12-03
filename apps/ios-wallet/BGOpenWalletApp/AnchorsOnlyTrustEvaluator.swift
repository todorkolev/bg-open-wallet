#if canImport(Security)
import Foundation
import Security
import Network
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
/// Each cover exchange has its own TLS connection and the pinned wallet trust policy.
struct PinnedPoaTransport: WalletHTTPTransport {
    let trustStore: LiveTrustStore

    func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse {
        guard let url = request.url, url.scheme == "https", let host = url.host,
              let numericPort = UInt16(exactly: url.port ?? 443),
              let port = NWEndpoint.Port(rawValue: numericPort) else { throw LiveWalletError.trustRequired }
        _ = try trustStore.plan(for: host, fullProfile: true)
        let queue = DispatchQueue(label: "bgow.poa.connection")
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv13)
        sec_protocol_options_set_max_tls_protocol_version(options, .TLSv13)
        sec_protocol_options_add_tls_application_protocol(options, "h2")
        sec_protocol_options_set_tls_server_name(options, host)
        sec_protocol_options_set_verify_block(options, { _, trust, complete in
            let reference = sec_trust_copy_ref(trust).takeRetainedValue()
            let admitted = (try? AnchorsOnlyTrustEvaluator.evaluate(reference, requestedAuthority: host, store: trustStore)) != nil
            complete(admitted)
        }, queue)
        let raw = NWConnection(host: NWEndpoint.Host(host), port: port, using: NWParameters(tls: tls, tcp: NWProtocolTCP.Options()))
        let link = PoaCoverConnection(raw)
        return try await withTaskCancellationHandler {
            try await withThrowingTaskGroup(of: WalletHTTPResponse.self) { group in
                group.addTask {
                    try await link.start(on: queue)
                    return try await WalletCoverHTTP2.exchange(request, limit: limit, over: link)
                }
                group.addTask {
                    try await Task.sleep(for: .seconds(30))
                    throw LiveWalletError.unexpectedResponse
                }
                defer {
                    raw.cancel()
                    group.cancelAll()
                }
                guard let response = try await group.next() else { throw LiveWalletError.unexpectedResponse }
                return response
            }
        } onCancel: { raw.cancel() }
    }
}

private final class PoaCoverConnection: WalletCoverConnection, @unchecked Sendable {
    private let raw: NWConnection
    private let lock = NSLock()
    private var ready: CheckedContinuation<Void, any Error>?

    init(_ raw: NWConnection) { self.raw = raw }

    func start(on queue: DispatchQueue) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            lock.withLock { ready = continuation }
            raw.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    let tls = self.raw.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata
                    let protocolName = tls.flatMap { sec_protocol_metadata_get_negotiated_protocol($0.securityProtocolMetadata) }
                    let h2 = protocolName.map { String(cString: $0) } == "h2"
                    self.finishStart(h2 ? .success(()) : .failure(LiveWalletError.trustRequired))
                case let .failed(error): self.finishStart(.failure(error))
                case .cancelled: self.finishStart(.failure(CancellationError()))
                default: break
                }
            }
            raw.start(queue: queue)
        }
    }

    private func finishStart(_ result: Result<Void, any Error>) {
        let continuation = lock.withLock { () -> CheckedContinuation<Void, any Error>? in
            defer { ready = nil }
            return ready
        }
        continuation?.resume(with: result)
    }

    func write(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            raw.send(content: data, completion: .contentProcessed { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume() }
            })
        }
    }

    func read(exactly count: Int) async throws -> Data {
        if count == 0 { return Data() }
        return try await withCheckedThrowingContinuation { continuation in
            raw.receive(minimumIncompleteLength: count, maximumLength: count) { data, _, _, error in
                if let error { continuation.resume(throwing: error) }
                else if let data, data.count == count { continuation.resume(returning: data) }
                else { continuation.resume(throwing: LiveWalletError.unexpectedResponse) }
            }
        }
    }
}
#endif
