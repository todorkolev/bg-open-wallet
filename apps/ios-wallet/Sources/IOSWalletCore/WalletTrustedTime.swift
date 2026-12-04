import Foundation

/// Authorized trusted-time signer history entry for `synthetic-trusted-time-v1`.
public struct WalletTrustedTimeSigner: Sendable {
    public static let stateCurrent = "CURRENT"
    public static let stateRetiredValidationOnly = "RETIRED_VALIDATION_ONLY"
    public static let stateNext = "NEXT"
    public static let stateRevoked = "REVOKED"
    private static let validStates: Set<String> = [stateCurrent, stateRetiredValidationOnly, stateNext, stateRevoked]

    public let publicKey: WalletECPublicKey
    public let state: String
    public let signingNotBefore: Date
    public let signingNotAfter: Date
    public let kid: String

    public init(
        publicKey: WalletECPublicKey,
        state: String,
        signingNotBefore: Date,
        signingNotAfter: Date,
        kid: String? = nil
    ) throws {
        guard Self.validStates.contains(state) else { throw LiveWalletError.trustRequired }
        guard signingNotBefore < signingNotAfter else { throw LiveWalletError.trustRequired }
        let derivedKid = try WalletTrustedTime.keyVersion(publicKey)
        let resolvedKid = kid ?? derivedKid
        guard resolvedKid == derivedKid else { throw LiveWalletError.trustRequired }
        self.publicKey = publicKey
        self.state = state
        self.signingNotBefore = signingNotBefore
        self.signingNotAfter = signingNotAfter
        self.kid = resolvedKid
    }
}

/// Wallet-side `synthetic-trusted-time-v1` signed-UTC + OS monotonic clock state machine.
///
/// Computes `trustedNow = signedUtc + (monotonicNow - receivedMonotonic)` and returns `nil`
/// fail-closed before online refresh, after anchor expiry, on monotonic clock reset/regression,
/// or after signer revocation. Never falls back to adjustable device wall-clock time.
public final class WalletTrustedTime: @unchecked Sendable {
    public static let profileID = "onboarding-synthetic-v1"
    public static let signedChainObjectMediaType = "application/vnd.bg-open-wallet.signed-chain-object.v1+jws"
    public static let signedChainMediaType = "application/vnd.bg-open-wallet.signed-chain.v1+jcs"
    public static let refreshRequestMediaType = "application/vnd.bg-open-wallet.trusted-time-refresh-request.v1+jcs"
    public static let refreshProofMediaType = "application/vnd.bg-open-wallet.trusted-time-refresh-proof.v1+jws"
    public static let ordinaryLifetimeSeconds: Int64 = 86_400
    public static let finalTeardownLifetimeSeconds: Int64 = 31 * 86_400
    private static let maxSkewSeconds: TimeInterval = 300

    private struct Head: Equatable {
        let sequence: Int64
        let digest: String
        let from: Date
        let until: Date
    }

    private struct VerifiedAnchor {
        let head: Head
        let signerKid: String
        let signerSPKI: Data
    }

    private struct AnchorBinding {
        let signerKid: String
        let signerSPKI: Data
        let signedAt: Date
    }

    private struct CapturedChain {
        let anchors: [VerifiedAnchor]
        let head: Head
        let baseHead: Head?
    }

    private struct PendingRequest {
        let challenge: String
        let startedMonotonic: Int64
        let captured: CapturedChain
    }

    private struct Binding {
        let head: Head
        let signedUtc: Date
        let receivedMonotonic: Int64
        let proofSignerKid: String
        let proofSignerSPKI: Data
        let anchorBindings: [AnchorBinding]
    }

    public let runID: String
    public let plannedTeardown: Date?
    private let genesisDigest: String
    private let monotonicMillis: @Sendable () -> Int64
    private let lock = NSLock()
    private var signerHistory: [String: WalletTrustedTimeSigner]
    private var capturedChain: CapturedChain?
    private var pendingRequest: PendingRequest?
    private var binding: Binding?
    private var observedMonotonic: Int64?

    public static func defaultMonotonicMillis() -> Int64 {
        Int64(DispatchTime.now().uptimeNanoseconds / 1_000_000)
    }

    public static func keyVersion(_ publicKey: WalletECPublicKey) throws -> String {
        "trusted-time-signer." + WalletEncoding.base64URL(try WalletCrypto.sha256(publicKey.spkiDER))
    }

    public init(
        runID: String,
        signers: [WalletTrustedTimeSigner],
        genesisDigest: String,
        monotonicMillis: @escaping @Sendable () -> Int64 = WalletTrustedTime.defaultMonotonicMillis,
        plannedTeardown: Date? = nil
    ) throws {
        _ = try LiveCredentialWire.canonicalBase64URL(runID, bytes: 16)
        guard fullyMatches(genesisDigest, "[0-9a-f]{64}") else { throw LiveWalletError.trustRequired }
        self.runID = runID
        self.genesisDigest = genesisDigest
        self.monotonicMillis = monotonicMillis
        self.plannedTeardown = plannedTeardown
        self.signerHistory = try Self.indexSigners(signers)
    }

    public static func fromRelease(
        _ encodedBase64OrJSON: String,
        monotonicMillis: @escaping @Sendable () -> Int64 = WalletTrustedTime.defaultMonotonicMillis
    ) -> WalletTrustedTime? {
        let trimmed = encodedBase64OrJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let jsonData: Data
        if trimmed.hasPrefix("{") {
            jsonData = Data(trimmed.utf8)
        } else if let decoded = Data(base64Encoded: trimmed) {
            jsonData = decoded
        } else {
            return nil
        }
        guard let pins = try? LiveResponseJSON.object(jsonData),
              let runID = pins["run_id"] as? String,
              let genesis = pins["genesis_sha256"] as? String else {
            return nil
        }
        let teardown = (pins["planned_teardown"] as? String).flatMap(LivePIDPairActivation.parseRFC3339)
        let signers: [WalletTrustedTimeSigner]
        if let rows = pins["key_history"] as? [[String: Any]] {
            let allowed: Set<String> = ["run_id", "key_history", "genesis_sha256", "planned_teardown"]
            guard Set(pins.keys).isSubset(of: allowed) else { return nil }
            var parsed: [WalletTrustedTimeSigner] = []
            for row in rows {
                guard let spkiB64 = row["signer_spki"] as? String,
                      let spki = Data(base64Encoded: spkiB64),
                      let key = try? WalletECDSA.publicKey(fromSPKI: spki),
                      let state = row["state"] as? String,
                      let notBeforeRaw = row["signing_not_before"] as? String,
                      let notAfterRaw = row["signing_not_after"] as? String,
                      let notBefore = LivePIDPairActivation.parseRFC3339(notBeforeRaw),
                      let notAfter = LivePIDPairActivation.parseRFC3339(notAfterRaw),
                      let signer = try? WalletTrustedTimeSigner(
                          publicKey: key, state: state, signingNotBefore: notBefore,
                          signingNotAfter: notAfter, kid: row["key_version_id"] as? String
                      ) else {
                    return nil
                }
                parsed.append(signer)
            }
            signers = parsed
        } else {
            let allowed: Set<String> = [
                "run_id", "signer_spki", "genesis_sha256",
                "signing_not_before", "signing_not_after", "planned_teardown",
            ]
            guard Set(pins.keys).isSubset(of: allowed),
                  let spkiB64 = pins["signer_spki"] as? String,
                  let spki = Data(base64Encoded: spkiB64),
                  let key = try? WalletECDSA.publicKey(fromSPKI: spki),
                  let notBeforeRaw = pins["signing_not_before"] as? String,
                  let notAfterRaw = pins["signing_not_after"] as? String,
                  let notBefore = LivePIDPairActivation.parseRFC3339(notBeforeRaw),
                  let notAfter = LivePIDPairActivation.parseRFC3339(notAfterRaw),
                  let signer = try? WalletTrustedTimeSigner(
                      publicKey: key, state: WalletTrustedTimeSigner.stateCurrent,
                      signingNotBefore: notBefore, signingNotAfter: notAfter
                  ) else {
                return nil
            }
            signers = [signer]
        }
        return try? WalletTrustedTime(
            runID: runID,
            signers: signers,
            genesisDigest: genesis,
            monotonicMillis: monotonicMillis,
            plannedTeardown: teardown
        )
    }

    public func updateSigners(_ signers: [WalletTrustedTimeSigner]) throws {
        try lock.withLock {
            signerHistory = try Self.indexSigners(signers)
            if let captured = capturedChain, !capturedSignersValidLocked(captured) {
                capturedChain = nil
            }
            if let req = pendingRequest, !capturedSignersValidLocked(req.captured) {
                pendingRequest = nil
            }
            if let current = binding {
                let proofOk = signerAuthorizedLocked(current.proofSignerKid, current.proofSignerSPKI, current.signedUtc, allowRetired: true)
                let anchorsOk = current.anchorBindings.allSatisfy { anchor in
                    signerAuthorizedLocked(anchor.signerKid, anchor.signerSPKI, anchor.signedAt, allowRetired: true)
                }
                if !proofOk || !anchorsOk {
                    binding = nil
                }
            }
        }
    }

    public var acceptedHead: (sequence: Int64, digest: String)? {
        lock.withLock {
            binding.map { ($0.head.sequence, $0.head.digest) }
        }
    }

    public func captureChain(_ anchorChain: [String]) throws {
        try lock.withLock {
            guard (1...3_000).contains(anchorChain.count) else { throw LiveWalletError.trustRequired }
            let cached = binding?.head
            var verified: [VerifiedAnchor] = []
            var prior: Head?
            var sawCurrent = (cached == nil)
            let zeroDigest = String(repeating: "0", count: 64)
            for compact in anchorChain {
                let (claims, signer) = try verifySignedLocked(compact, type: "anchor", requireCurrentSigner: false)
                guard Set(claims.keys) == ["profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest"],
                      let issuedRaw = claims["issued_at"] as? String,
                      let expiresRaw = claims["expires_at"] as? String,
                      let from = LivePIDPairActivation.parseRFC3339(issuedRaw),
                      let until = LivePIDPairActivation.parseRFC3339(expiresRaw),
                      let prevDigest = claims["previous_digest"] as? String else {
                    throw LiveWalletError.trustRequired
                }
                let seq = try LiveCredentialWire.integer(claims["sequence"])
                let digest = try WalletEncoding.sha256Hex(Data(compact.trimmingCharacters(in: .whitespacesAndNewlines).utf8))
                let head = Head(sequence: seq, digest: digest, from: from, until: until)
                if let previous = prior {
                    guard head.sequence == previous.sequence + 1 && prevDigest == previous.digest else {
                        throw LiveWalletError.trustRequired
                    }
                } else if let cached, head == cached {
                    sawCurrent = true
                } else if head.sequence == 0 {
                    guard head.digest == genesisDigest && prevDigest == zeroDigest else {
                        throw LiveWalletError.trustRequired
                    }
                } else {
                    guard let cached, head.sequence == cached.sequence + 1 && prevDigest == cached.digest else {
                        throw LiveWalletError.trustRequired
                    }
                    sawCurrent = true
                }
                if head == cached { sawCurrent = true }
                verified.append(VerifiedAnchor(head: head, signerKid: signer.kid, signerSPKI: signer.publicKey.spkiDER))
                prior = head
            }
            guard sawCurrent, let finalHead = prior else { throw LiveWalletError.trustRequired }
            capturedChain = CapturedChain(anchors: verified, head: finalHead, baseHead: cached)
        }
    }

    public func begin() throws -> Data {
        try lock.withLock {
            guard let captured = capturedChain else { throw LiveWalletError.trustRequired }
            let tick = try observeLocked()
            var rng = SystemRandomNumberGenerator()
            let challengeBytes = Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &rng) })
            let challenge = WalletEncoding.base64URL(challengeBytes)
            pendingRequest = PendingRequest(challenge: challenge, startedMonotonic: tick, captured: captured)
            capturedChain = nil
            return try CanonicalJSON.encode([
                "client_challenge": challenge,
                "profile_id": Self.profileID,
                "run_id": runID,
            ])
        }
    }

    public func accept(_ refreshProofCompact: String) throws {
        try lock.withLock {
            let received = try observeLocked()
            guard let req = pendingRequest else { throw LiveWalletError.trustRequired }
            pendingRequest = nil
            let rtt = received - req.startedMonotonic
            guard (0...30_000).contains(rtt) else { throw LiveWalletError.trustRequired }
            let compact = refreshProofCompact.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !compact.contains("\n"), !compact.contains("\r") else { throw LiveWalletError.trustRequired }

            let (proof, proofSigner) = try verifySignedLocked(compact, type: "refresh-proof", requireCurrentSigner: true)
            guard Set(proof.keys) == [
                "profile_id", "run_id", "client_challenge", "anchor_sequence",
                "anchor_digest", "server_time", "expires_at",
            ],
                  proof["client_challenge"] as? String == req.challenge,
                  let serverTimeRaw = proof["server_time"] as? String,
                  let expiresRaw = proof["expires_at"] as? String,
                  let signedUtc = LivePIDPairActivation.parseRFC3339(serverTimeRaw),
                  let proofExpiresAt = LivePIDPairActivation.parseRFC3339(expiresRaw),
                  Int64(proofExpiresAt.timeIntervalSince(signedUtc)) == 60,
                  let anchorDigest = proof["anchor_digest"] as? String else {
                throw LiveWalletError.trustRequired
            }
            let anchorSequence = try LiveCredentialWire.integer(proof["anchor_sequence"])
            let captured = req.captured
            guard captured.head.sequence == anchorSequence && captured.head.digest == anchorDigest else {
                throw LiveWalletError.trustRequired
            }
            guard signedUtc >= proofSigner.signingNotBefore, signedUtc < proofSigner.signingNotAfter,
                  signedUtc < proofExpiresAt else {
                throw LiveWalletError.trustRequired
            }

            let maxFutureIssuedAt = signedUtc.addingTimeInterval(Self.maxSkewSeconds)
            var priorFrom: Date? = captured.anchors.first?.head.sequence == 0 ? nil : captured.baseHead?.from
            var sawFinalTeardown = false
            var anchorBindings: [AnchorBinding] = []
            for (index, entry) in captured.anchors.enumerated() {
                let anchor = entry.head
                let isLast = (index == captured.anchors.count - 1)
                guard !sawFinalTeardown else { throw LiveWalletError.trustRequired }
                guard let currentSigner = signerHistory[entry.signerKid],
                      currentSigner.publicKey.spkiDER == entry.signerSPKI,
                      (currentSigner.state == WalletTrustedTimeSigner.stateCurrent ||
                        currentSigner.state == WalletTrustedTimeSigner.stateRetiredValidationOnly),
                      anchor.from >= currentSigner.signingNotBefore,
                      anchor.from < currentSigner.signingNotAfter,
                      anchor.from <= maxFutureIssuedAt else {
                    throw LiveWalletError.trustRequired
                }
                if let prev = priorFrom, anchor.from < prev { throw LiveWalletError.trustRequired }
                let expectedUntil: Date
                if let teardown = plannedTeardown, anchor.from == teardown {
                    guard isLast else { throw LiveWalletError.trustRequired }
                    sawFinalTeardown = true
                    expectedUntil = anchor.from.addingTimeInterval(TimeInterval(Self.finalTeardownLifetimeSeconds))
                } else {
                    if let teardown = plannedTeardown, anchor.from >= teardown { throw LiveWalletError.trustRequired }
                    expectedUntil = anchor.from.addingTimeInterval(TimeInterval(Self.ordinaryLifetimeSeconds))
                }
                guard anchor.until == expectedUntil else { throw LiveWalletError.trustRequired }
                anchorBindings.append(AnchorBinding(signerKid: entry.signerKid, signerSPKI: entry.signerSPKI, signedAt: anchor.from))
                priorFrom = anchor.from
            }

            let head = captured.head
            guard signedUtc < head.until else { throw LiveWalletError.trustRequired }
            if let old = binding {
                let currentMonotonicNow = old.signedUtc.addingTimeInterval(Double(received - old.receivedMonotonic) / 1_000.0)
                guard signedUtc >= currentMonotonicNow && head.sequence >= old.head.sequence else {
                    throw LiveWalletError.trustRequired
                }
            }
            binding = Binding(
                head: head,
                signedUtc: signedUtc,
                receivedMonotonic: received,
                proofSignerKid: proofSigner.kid,
                proofSignerSPKI: proofSigner.publicKey.spkiDER,
                anchorBindings: anchorBindings
            )
        }
    }

    public func now() -> Date? {
        lock.withLock {
            guard let tick = try? observeLocked(), let current = binding else { return nil }
            let computed = current.signedUtc.addingTimeInterval(Double(tick - current.receivedMonotonic) / 1_000.0)
            return computed < current.head.until ? computed : nil
        }
    }

    private func observeLocked() throws -> Int64 {
        let tick = monotonicMillis()
        if tick < 0 || (observedMonotonic != nil && tick < observedMonotonic!) {
            binding = nil
            pendingRequest = nil
            capturedChain = nil
            observedMonotonic = nil
            throw LiveWalletError.trustRequired
        }
        observedMonotonic = tick
        return tick
    }

    private func capturedSignersValidLocked(_ captured: CapturedChain) -> Bool {
        captured.anchors.allSatisfy { entry in
            signerAuthorizedLocked(entry.signerKid, entry.signerSPKI, entry.head.from, allowRetired: true)
        }
    }

    private func signerAuthorizedLocked(_ kid: String, _ spki: Data, _ signedAt: Date, allowRetired: Bool) -> Bool {
        guard let signer = signerHistory[kid], signer.publicKey.spkiDER == spki else { return false }
        let stateAllowed = signer.state == WalletTrustedTimeSigner.stateCurrent ||
            (allowRetired && signer.state == WalletTrustedTimeSigner.stateRetiredValidationOnly)
        return stateAllowed && signedAt >= signer.signingNotBefore && signedAt < signer.signingNotAfter
    }

    private func verifySignedLocked(_ rawCompact: String, type: String, requireCurrentSigner: Bool) throws -> ([String: Any], WalletTrustedTimeSigner) {
        let compact = rawCompact.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...16_384).contains(compact.count) else { throw LiveWalletError.trustRequired }
        let parts = compact.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty && fullyMatches($0, "[A-Za-z0-9_-]+") }) else {
            throw LiveWalletError.trustRequired
        }
        let headerBytes = try WalletEncoding.decodeBase64URL(parts[0], field: "trusted time header")
        let payloadBytes = try WalletEncoding.decodeBase64URL(parts[1], field: "trusted time payload")
        let sigBytes = try WalletEncoding.decodeBase64URL(parts[2], field: "trusted time signature")
        guard WalletEncoding.base64URL(headerBytes) == parts[0],
              WalletEncoding.base64URL(payloadBytes) == parts[1],
              WalletEncoding.base64URL(sigBytes) == parts[2],
              LivePIDPairActivation.isLowSRaw(sigBytes) else {
            throw LiveWalletError.trustRequired
        }
        let header = try LiveResponseJSON.object(headerBytes)
        guard Set(header.keys) == ["alg", "kid", "typ"],
              try CanonicalJSON.encode(header) == headerBytes,
              header["alg"] as? String == "ES256",
              header["typ"] as? String == "application/vnd.bg-open-wallet.trusted-time-\(type).v1+jws",
              let kid = header["kid"] as? String,
              let signer = signerHistory[kid] else {
            throw LiveWalletError.trustRequired
        }
        if requireCurrentSigner {
            guard signer.state == WalletTrustedTimeSigner.stateCurrent else { throw LiveWalletError.trustRequired }
        } else {
            guard signer.state == WalletTrustedTimeSigner.stateCurrent ||
                signer.state == WalletTrustedTimeSigner.stateRetiredValidationOnly else {
                throw LiveWalletError.trustRequired
            }
        }
        guard WalletECDSA.verifyRaw(sigBytes, data: Data("\(parts[0]).\(parts[1])".utf8), publicKey: signer.publicKey) else {
            throw LiveWalletError.trustRequired
        }
        let claims = try LiveResponseJSON.object(payloadBytes)
        guard try CanonicalJSON.encode(claims) == payloadBytes,
              claims["profile_id"] as? String == Self.profileID,
              claims["run_id"] as? String == runID else {
            throw LiveWalletError.trustRequired
        }
        return (claims, signer)
    }

    private static func indexSigners(_ signers: [WalletTrustedTimeSigner]) throws -> [String: WalletTrustedTimeSigner] {
        guard !signers.isEmpty else { throw LiveWalletError.trustRequired }
        var map: [String: WalletTrustedTimeSigner] = [:]
        for entry in signers {
            guard map[entry.kid] == nil else { throw LiveWalletError.trustRequired }
            map[entry.kid] = entry
        }
        return map
    }
}
