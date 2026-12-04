import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Runs the release-bound cover exchange and obtains Wallet Provider attestations through its trusted evidence adapter.
public protocol LiveProofOfAgeTransport: WalletHTTPTransport {
    func attest(runID: String, nonce: String, holders: [LiveHolderKey]) async throws -> (LiveClientAttestation, String)
    func prepareAttestBody(runID: String, nonce: String, processID: String, holders: [LiveHolderKey]) async throws -> Data?
    func sendAttest(runID: String, processID: String, paddedBody: Data) async throws -> (LiveClientAttestation, String)
}

public extension LiveProofOfAgeTransport {
    func prepareAttestBody(runID: String, nonce: String, processID: String, holders: [LiveHolderKey]) async throws -> Data? { nil }
    func sendAttest(runID: String, processID: String, paddedBody: Data) async throws -> (LiveClientAttestation, String) {
        throw LiveWalletError.unexpectedResponse
    }
}

private struct PoaProtocolError: Error {
    let status: Int
    let errorCode: String
}

func armInitialPoaBootstrap(
    authorization: LiveWalletCredentialAuthorizer,
    grant: PIDReplenishmentGrant,
    clock: @escaping @Sendable () -> Date,
    armOfflineSlot: Bool = false
) async throws -> Int64 {
    var flow = try await DurablePoaFlow(authorization: authorization, grant: grant, clock: clock)
    let offset = try await flow.ensureDailyOffset()
    if armOfflineSlot && flow.fields["active_generation"] == nil && flow.fields["epoch"] == nil {
        let nowSec = Int64(clock().timeIntervalSince1970)
        let nextFiveMin = (floorDiv(nowSec, 300) + 1) * 300
        try await flow.put(["initial_armed_slot": String(nextFiveMin)])
    }
    return offset
}

func issueLiveProofOfAge(
    _ transport: any LiveProofOfAgeTransport, authorization: LiveWalletCredentialAuthorizer,
    keys: any LiveCredentialKeys, pool: PidBatchPool, grant persisted: PIDReplenishmentGrant,
    pidIssuer: String, attestationIssuer: String, statusOrigin: String, trust: LivePoaIssuerTrust,
    clock: @escaping @Sendable () -> Date,
    plannedTeardown: Date? = nil,
    refreshCRL: (@Sendable (String) async throws -> Void)? = nil
) async throws -> WalletDocument {
    let run = persisted.runID
    _ = try LiveCredentialWire.canonicalBase64URL(run, bytes: 16)
    func endpoint(_ issuer: String, _ path: String) throws -> URL {
        guard let resource = URL(string: issuer + path) else { throw LiveWalletError.unexpectedResponse }
        return resource
    }
    var currentGrant = persisted
    var flow = try await DurablePoaFlow(authorization: authorization, grant: currentGrant, clock: clock)
    let dailyOffset = try await flow.ensureDailyOffset()
    let effectiveTeardown = plannedTeardown ?? trust.plannedTeardown

    func remainingBeforeTeardown() -> Int64? {
        effectiveTeardown.map { Int64($0.timeIntervalSince1970) - Int64(clock().timeIntervalSince1970) }
    }

    func cleanupInFlightEpoch(keepRestartFlag: Bool = false) async throws {
        let oldAliases = flow.fields["aliases"]?.split(separator: ",").map(String.init) ?? []
        for alias in oldAliases {
            if keys.publicKey(alias: alias) != nil { try? keys.delete(alias: alias) }
        }
        try await flow.clearInFlight(keepRestartFlag: keepRestartFlag)
    }

    func requireRemainingTime(_ minSeconds: Int64, strictlyGreater: Bool = false, cleanupOnFailure: Bool = true) async throws {
        guard let rem = remainingBeforeTeardown() else { return }
        let ok = strictlyGreater ? rem > minSeconds : rem >= minSeconds
        if !ok || rem <= 0 {
            if cleanupOnFailure && flow.fields["batch_attempts"] == nil {
                try await cleanupInFlightEpoch()
            }
            throw LiveWalletError.authorizationRequired
        }
    }

    let generation = flow.fields["active_generation"].flatMap(Int64.init) ?? 0
    let isDaily = generation > 0

    if flow.fields["epoch"] == nil {
        let nowSec = Int64(clock().timeIntervalSince1970)
        if isDaily {
            let todayStart = floorDiv(nowSec, 86_400) * 86_400
            let todayDue = todayStart + dailyOffset
            let lastDueDay = flow.fields["last_due_epoch_day"].flatMap(Int64.init)
            guard nowSec >= todayDue, lastDueDay == nil || todayStart > lastDueDay! else {
                throw LiveWalletError.authorizationRequired
            }
            try await requireRemainingTime(300, strictlyGreater: true, cleanupOnFailure: false)
            try await flow.put(["admitted_due_day": String(todayStart)])
        } else {
            if let armedSlot = flow.fields["initial_armed_slot"].flatMap(Int64.init),
               nowSec < armedSlot || !nowSec.isMultiple(of: 300) {
                throw LiveWalletError.authorizationRequired
            }
            try await requireRemainingTime(150, strictlyGreater: true, cleanupOnFailure: false)
        }
    }

    while flow.fields["batch_response"] == nil {
        if flow.fields["epoch"] == nil {
            try await requireRemainingTime(isDaily ? 300 : 150, cleanupOnFailure: false)
            let nonceEndpoint = try endpoint(attestationIssuer, "/openid4vci/\(run)/nonce")
            let fields: [String: Any]
            do {
                fields = try await cover(transport, destination: nonceEndpoint, inner: Data(),
                                         requestSize: 16_384, responseSize: 16_384, requestType: nil)
            } catch is PoaProtocolError {
                throw LiveWalletError.authorizationRequired
            }
            guard Set(fields.keys) == ["c_nonce"], let nonce = fields["c_nonce"] as? String else {
                throw LiveWalletError.unexpectedResponse
            }
            _ = try LiveCredentialWire.canonicalBase64URL(nonce, bytes: 32)
            let aliases = (0..<30).map { _ in "credential.poa." + UUID().uuidString.lowercased() }
            try await flow.put([
                "epoch": LiveWalletCredentialAuthorizer.random(16),
                "nonce": nonce,
                "aliases": aliases.joined(separator: ","),
                "wia_process_id": LiveWalletCredentialAuthorizer.random(16),
            ])
            try await flow.removeKeys(["initial_armed_slot"])
        }
        let epoch = try flow.field("epoch")
        let nonce = try flow.field("nonce")
        let aliases = try flow.field("aliases").split(separator: ",").map(String.init)
        guard aliases.count == 30, Set(aliases).count == 30 else { throw LiveWalletError.unexpectedResponse }

        if flow.fields["wia"] == nil {
            try await requireRemainingTime(isDaily ? 270 : 120)
            let processID: String
            if let existing = flow.fields["wia_process_id"] {
                processID = existing
            } else {
                let fresh = LiveWalletCredentialAuthorizer.random(16)
                try await flow.put(["wia_process_id": fresh])
                processID = fresh
            }
            let targets: [LiveHolderKey] = try aliases.map { alias in
                if let existing = keys.publicKey(alias: alias) {
                    return LiveHolderKey(alias: alias, publicKey: existing)
                }
                guard flow.fields["keys_ready"] != "1" else { throw LiveWalletError.insufficientKeyAssurance }
                return LiveHolderKey(alias: alias, publicKey: try keys.generate(alias: alias))
            }
            guard Set(targets.map(\.publicKey)).count == targets.count else { throw LiveWalletError.insufficientKeyAssurance }
            if flow.fields["keys_ready"] != "1" {
                try await flow.put(["keys_ready": "1"])
            }
            let preparedBody: Data?
            if flow.fields["wia_ka_request"] != nil {
                preparedBody = try flow.payload("wia_ka_request")
            } else if let rawBody = try await transport.prepareAttestBody(runID: run, nonce: nonce, processID: processID, holders: targets) {
                let paddedBytes = try envelope(rawBody, size: 65_536)
                try await flow.put(["wia_ka_request": paddedBytes.base64EncodedString()])
                preparedBody = paddedBytes
            } else {
                preparedBody = nil
            }
            try await flow.attempt("wia_ka", slot: 60)
            let (wia, ka): (LiveClientAttestation, String)
            do {
                if let preparedBody {
                    (wia, ka) = try await transport.sendAttest(runID: run, processID: processID, paddedBody: preparedBody)
                } else {
                    (wia, ka) = try await transport.attest(runID: run, nonce: nonce, holders: targets)
                }
            } catch is PoaProtocolError {
                try await cleanupInFlightEpoch()
                throw LiveWalletError.authorizationRequired
            }
            _ = try compact(ka)
            guard clock() < wia.expiresAt else { throw LiveWalletError.authorizationRequired }
            try await flow.put([
                "wia": wia.jwt,
                "client": wia.clientID,
                "wia_exp": String(wia.expiresAt.timeIntervalSince1970),
                "unit": wia.key.unitHandle,
                "unit_key": wia.key.keyID,
                "unit_spki": wia.key.publicKey.spkiDER.base64EncodedString(),
                "ka": ka,
            ])
            try await flow.removeKeys(["wia_ka_request"])
        }

        let holders = try aliases.map { alias in
            guard let key = keys.publicKey(alias: alias) else { throw LiveWalletError.insufficientKeyAssurance }
            return LiveHolderKey(alias: alias, publicKey: key)
        }
        let ka = try flow.field("ka")

        if flow.fields["access"] == nil {
            let expires = try flow.date("wia_exp")
            guard clock() < expires else {
                try await cleanupInFlightEpoch()
                throw LiveWalletError.authorizationRequired
            }
            try await requireRemainingTime(isDaily ? 240 : 90)
            guard let spki = try Data(base64Encoded: flow.field("unit_spki")) else { throw LiveWalletError.authorizationRequired }
            let unit = try LiveUnitPopKey(unitHandle: flow.field("unit"), keyID: flow.field("unit_key"), publicKey: WalletECDSA.publicKey(fromSPKI: spki))
            let wia = try LiveClientAttestation(jwt: flow.field("wia"), clientID: flow.field("client"), expiresAt: expires, key: unit)
            let destination = try endpoint(pidIssuer, "/oauth/\(run)/token")
            let body = LiveWalletCredentialAuthorizer.form([
                "client_id": wia.clientID, "grant_type": "refresh_token", "refresh_token": currentGrant.refreshToken, "scope": poaScope,
            ])
            let padded = try await flow.request("refresh", size: 65_536) { body }
            let headers = try await authorization.poaRefreshHeaders(currentGrant, attestation: wia, issuer: pidIssuer, destination: destination)
            try await flow.attempt("refresh")
            let token: [String: Any]
            do {
                token = try await send(
                    transport, destination: destination, padded: padded, responseSize: 32_768,
                    requestType: "application/x-www-form-urlencoded", responseType: "application/json",
                    headers: headers, requirePragmaNoCache: true
                )
            } catch is PoaProtocolError {
                try await cleanupInFlightEpoch()
                throw LiveWalletError.authorizationRequired
            }
            guard Set(token.keys) == ["access_token", "refresh_token", "token_type", "expires_in", "scope"],
                  token["token_type"] as? String == "DPoP", token["scope"] as? String == poaScope,
                  let rotated = token["refresh_token"] as? String else { throw LiveWalletError.unexpectedResponse }
            let lifetime = try LiveCredentialWire.integer(token["expires_in"])
            guard (1...900).contains(lifetime) else { throw LiveWalletError.unexpectedResponse }
            try await flow.acceptRefresh(access: compact(token["access_token"]), expires: clock().addingTimeInterval(TimeInterval(lifetime)), rotated: rotated)
            if let refreshedGrant = try await authorization.replenishmentGrant(issuanceID: currentGrant.issuanceTransactionID) {
                currentGrant = refreshedGrant
                flow.updateGrant(currentGrant)
            }
        }

        let access = try flow.field("access")
        if flow.fields["grant"] == nil {
            guard try clock() < flow.date("access_exp") else {
                try await cleanupInFlightEpoch()
                throw LiveWalletError.authorizationRequired
            }
            try await requireRemainingTime(isDaily ? 210 : 60)
            let destination = try endpoint(pidIssuer, "/proof-of-age/v1/\(run)/derivation-grants")
            let wia = try flow.field("wia")
            let grantBindingInner = try CanonicalJSON.encode([
                "issuance_request_id": epoch,
                "ka_compact_jwt": ka,
                "ordered_target_public_keys": holders.map { LiveCredentialWire.jwk($0.publicKey) },
                "profile_id": "onboarding-synthetic-v1",
                "run_id": run,
                "wia_compact_jwt": wia,
            ] as [String: Any])
            let padded = try await flow.request("grant", size: 16_384) { grantBindingInner }
            try await flow.attempt("grant")
            let grant: [String: Any]
            do {
                grant = try await send(
                    transport, destination: destination, padded: padded, responseSize: 16_384,
                    requestType: "application/vnd.bg-open-wallet.proof-of-age-derivation-grant-request.v1+json",
                    responseType: "application/vnd.bg-open-wallet.proof-of-age-derivation-grant.v1+json",
                    headers: authorization.poaHeaders(currentGrant, accessToken: access, destination: destination)
                )
            } catch is PoaProtocolError {
                try await cleanupInFlightEpoch()
                throw LiveWalletError.authorizationRequired
            }
            if Set(grant.keys) == ["outcome", "issuance_request_id"], grant["outcome"] as? String == "PREDICATE_NOT_SATISFIED",
               grant["issuance_request_id"] as? String == epoch {
                try await authorization.retirePoaFamily(
                    issuanceID: currentGrant.issuanceTransactionID,
                    nonEnrolled: true,
                    terminalRequestBinding: grantBindingInner,
                    plannedTeardown: effectiveTeardown
                )
                throw LiveWalletError.predicateNotSatisfied
            }
            guard Set(grant.keys) == ["derivation_grant"] else { throw LiveWalletError.unexpectedResponse }
            try await flow.put(["grant": compact(grant["derivation_grant"])])
            try await flow.removeKeys(["grant_request"])
        }

        // Batch credential leg
        let now = clock()
        let nowSec = Int64(now.timeIntervalSince1970)
        let accessExp = try flow.date("access_exp")
        let batchAttempts = flow.fields["batch_attempts"].flatMap(Int.init) ?? 0
        let batchNext = flow.fields["batch_next"].flatMap(Int64.init)
        let proofExp = flow.fields["proof_exp"].flatMap(Double.init).map { Date(timeIntervalSince1970: $0) }
        let batchExpired = now >= accessExp ||
            (proofExp != nil && now >= proofExp!) ||
            batchAttempts >= 2 ||
            (batchNext != nil && nowSec > batchNext!)
        if batchExpired {
            try await cleanupInFlightEpoch()
            throw LiveWalletError.authorizationRequired
        }
        try await requireRemainingTime(isDaily ? 180 : 30)
        guard let first = holders.first else { throw LiveWalletError.authorizationRequired }
        let destination = try endpoint(attestationIssuer, "/openid4vci/\(run)/credential")
        let grant = try flow.field("grant")
        let issuanceTime = clock()
        if flow.fields["batch_request"] == nil {
            try await flow.put(["proof_exp": String(issuanceTime.addingTimeInterval(60).timeIntervalSince1970)])
        }
        let padded = try await flow.request("batch", size: 65_536) {
            let proof = try LiveCredentialWire.proof(keys: keys, alias: first.alias, publicKey: first.publicKey,
                keyAttestation: ka, audience: attestationIssuer, nonce: nonce, issuedAt: issuanceTime)
            return try CanonicalJSON.encode(["credential_configuration_id": "synthetic_proof_of_age_mdoc_v1",
                "proof_of_age_derivation_grant": grant, "proofs": ["jwt": [proof]]] as [String: Any])
        }
        guard try clock() < flow.date("proof_exp") else {
            try await cleanupInFlightEpoch()
            throw LiveWalletError.authorizationRequired
        }
        try await flow.attempt("batch", maxAttempts: 2)
        let response: [String: Any]
        do {
            response = try await send(
                transport, destination: destination, padded: padded, responseSize: 1_048_576,
                requestType: "application/json", responseType: "application/json",
                headers: authorization.poaHeaders(currentGrant, accessToken: access, destination: destination)
            )
        } catch let error as PoaProtocolError {
            if error.status == 400 && error.errorCode.lowercased() == "invalid_nonce" && flow.fields["nonce_restarted"] != "1" {
                let restartMin: Int64 = isDaily ? 300 : 150
                if let rem = remainingBeforeTeardown(), rem < restartMin {
                    try await cleanupInFlightEpoch()
                    throw LiveWalletError.authorizationRequired
                }
                try await cleanupInFlightEpoch(keepRestartFlag: true)
                try await flow.put(["nonce_restarted": "1"])
                guard let refreshed = try await authorization.replenishmentGrant(issuanceID: currentGrant.issuanceTransactionID) else {
                    throw LiveWalletError.authorizationRequired
                }
                currentGrant = refreshed
                flow.updateGrant(currentGrant)
                continue
            }
            try await cleanupInFlightEpoch()
            throw LiveWalletError.authorizationRequired
        }
        guard Set(response.keys) == ["credentials", "retirement_authorization_receipt"] else { throw LiveWalletError.unexpectedResponse }
        try await flow.put(["batch_response": CanonicalJSON.encode(response).base64EncodedString()])
        try await flow.removeKeys(["batch_request"])
    }

    let epoch = try flow.field("epoch")
    let aliases = try flow.field("aliases").split(separator: ",").map(String.init)
    let holders = try aliases.map { alias in
        guard let key = keys.publicKey(alias: alias) else { throw LiveWalletError.insufficientKeyAssurance }
        return LiveHolderKey(alias: alias, publicKey: key)
    }
    let result = try LiveResponseJSON.object(flow.payload("batch_response"))
    guard let receipt = result["retirement_authorization_receipt"] as? String,
          generation == 0 ? receipt == "NONE" : receipt != "NONE",
          let rows = result["credentials"] as? [[String: Any]], rows.count == holders.count
    else { throw LiveWalletError.unexpectedResponse }
    let now = clock()
    if trust.isCRLExpired(at: now), let refreshCRL {
        try await refreshCRL(run)
    }
    let prefix = statusOrigin + "/poa/v1/\(run)/list-"
    var statusReferences: Set<String> = []
    let instances = try zip(rows, holders).enumerated().map { ordinal, binding in
        let (row, holder) = binding
        guard Set(row.keys) == ["credential"] else { throw LiveWalletError.unexpectedResponse }
        let encoded = try CanonicalJSON.string(row, "credential")
        let bytes = try WalletEncoding.decodeBase64URL(encoded, field: "proof-of-age mdoc")
        let verified = try trust.verify(bytes, target: holder.publicKey, run: run, now: now)
        guard let index = verified.statusIndex, (0..<16_384).contains(index), let uri = verified.statusURI,
              uri.hasPrefix(prefix), fullyMatches(String(uri.dropFirst(prefix.count)), "[1-9][0-9]*"),
              statusReferences.insert(uri + "#" + String(index)).inserted
        else { throw LiveWalletError.unexpectedResponse }
        return SingleUsePidInstance(instanceID: "\(epoch)-\(ordinal)", keyAlias: holder.alias, statusIndex: Int(index),
            encodedCredential: bytes, validUntil: verified.validUntil, statusURI: uri)
    }
    let references: [[String: Any]] = instances.enumerated().map { ordinal, item in
        ["credential_ordinal": ordinal, "list_uri": item.statusURI ?? "", "status_index": item.statusIndex]
    }
    let retiring = generation > 0
    let previous: [[String: Any]]
    if retiring {
        guard let rows = try LiveResponseJSON.array(flow.payload("active_references")) as? [[String: Any]],
              let familyKey = keys.publicKey(alias: currentGrant.keyAlias) else { throw LiveWalletError.authorizationRequired }
        try trust.requireRetirementReceipt(receipt, run: run, generation: generation, references: rows,
                                           familyKey: familyKey, statusOrigin: statusOrigin, now: now)
        if flow.fields["cutover_at"] == nil {
            try await requireRemainingTime(150, cleanupOnFailure: false)
        }
        previous = rows
    } else {
        previous = []
    }
    guard let expiry = instances.map(\.validUntil).min() else { throw LiveWalletError.unexpectedResponse }
    let count = try pool.addBatch(instances, verifiedPair: nil, agePack: true, epochID: epoch, retirePoaBatch: retiring)
    if retiring {
        if flow.fields["cutover_at"] == nil {
            try await flow.put(["cutover_at": String(clock().timeIntervalSince1970)])
        }
        let cutoverAt = try flow.date("cutover_at")
        let retirementDeadline = cutoverAt.addingTimeInterval(120)
        let destination = try endpoint(statusOrigin, "/proof-of-age/v1/\(run)/prior-generation-retirements")
        let padded = try await flow.request("retirement", size: 32_768) {
            try CanonicalJSON.encode(["profile_id": "onboarding-synthetic-v1", "run_id": run, "generation_id": generation,
                "ordered_30_status_references": previous, "target_status": "INVALID"] as [String: Any])
        }
        let remainingBarrier = retirementDeadline.timeIntervalSince(clock())
        if remainingBarrier > 0 && flow.fields["retirement_attempts"] == nil {
            try await Task.sleep(for: .milliseconds(Int64((remainingBarrier * 1_000).rounded(.up))))
        }
        guard clock() >= retirementDeadline else { throw LiveWalletError.authorizationRequired }
        try await requireRemainingTime(30, cleanupOnFailure: false)
        try await flow.attempt("retirement", slot: 300)
        let reply: [String: Any]
        do {
            reply = try await send(
                transport, destination: destination, padded: padded, responseSize: 32_768,
                requestType: "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-request.v1+json",
                responseType: "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-response.v1+json",
                headers: authorization.poaHeaders(currentGrant, accessToken: receipt, destination: destination)
            )
        } catch is PoaProtocolError {
            throw LiveWalletError.authorizationRequired
        }
        let expected = previous.map { row in row.merging(["status": "INVALID"]) { first, _ in first } }
        guard try CanonicalJSON.encode(reply) == CanonicalJSON.encode(["results": expected])
        else { throw LiveWalletError.unexpectedResponse }
        try pool.finishPoaRetirement(epochID: epoch)
    }
    let completedDueDay: Int64
    if let admittedDay = flow.fields["admitted_due_day"].flatMap(Int64.init) {
        completedDueDay = admittedDay
    } else {
        let nowSec = Int64(clock().timeIntervalSince1970)
        let todayStart = floorDiv(nowSec, 86_400) * 86_400
        completedDueDay = nowSec >= todayStart + dailyOffset ? todayStart : todayStart - 86_400
    }
    try await flow.finish(
        generation: generation + 1,
        references: CanonicalJSON.encode(references),
        dailyOffset: dailyOffset,
        lastDueEpochDay: completedDueDay
    )
    return WalletDocument(id: "proof-of-age", kind: .age, issuer: attestationIssuer, issuedAt: now, expires: expiry,
                          formats: ["mso_mdoc"], receipt: nil, count: count, remainingCount: count)
}

private func floorDiv(_ a: Int64, _ b: Int64) -> Int64 {
    let q = a / b
    let r = a % b
    return (r != 0 && (a < 0) != (b < 0)) ? q - 1 : q
}

private struct DurablePoaFlow {
    private let authorization: LiveWalletCredentialAuthorizer
    private var grant: PIDReplenishmentGrant
    private let clock: @Sendable () -> Date
    private(set) var fields: [String: String]

    init(authorization: LiveWalletCredentialAuthorizer, grant: PIDReplenishmentGrant, clock: @escaping @Sendable () -> Date) async throws {
        self.authorization = authorization
        self.grant = grant
        self.clock = clock
        fields = try await authorization.poaFlow(grant)
    }

    mutating func updateGrant(_ updated: PIDReplenishmentGrant) {
        grant = updated
    }

    mutating func ensureDailyOffset() async throws -> Int64 {
        if let existing = fields["daily_offset_seconds"].flatMap(Int64.init), (0..<86_400).contains(existing) {
            return existing
        }
        var generator = SystemRandomNumberGenerator()
        let offset = Int64.random(in: 0..<86_400, using: &generator)
        try await put(["daily_offset_seconds": String(offset)])
        return offset
    }

    func field(_ name: String) throws -> String {
        guard let value = fields[name] else { throw LiveWalletError.unexpectedResponse }
        return value
    }

    func date(_ name: String) throws -> Date {
        guard let value = try Double(field(name)), value.isFinite else { throw LiveWalletError.unexpectedResponse }
        return Date(timeIntervalSince1970: value)
    }

    func payload(_ name: String) throws -> Data {
        guard let data = try Data(base64Encoded: field(name)) else { throw LiveWalletError.unexpectedResponse }
        return data
    }

    mutating func put(_ entries: [String: String]) async throws {
        try await save(fields.merging(entries) { _, latest in latest })
    }

    mutating func removeKeys(_ keys: [String]) async throws {
        var next = fields
        for key in keys { next.removeValue(forKey: key) }
        try await save(next)
    }

    mutating func acceptRefresh(access: String, expires: Date, rotated: String) async throws {
        var next = fields
        next["access"] = access
        next["access_exp"] = String(expires.timeIntervalSince1970)
        next.removeValue(forKey: "refresh_request")
        try await save(next, rotated: rotated)
    }

    mutating func clearInFlight(keepRestartFlag: Bool) async throws {
        var retained: [String: String] = [:]
        if let gen = fields["active_generation"] { retained["active_generation"] = gen }
        if let refs = fields["active_references"] { retained["active_references"] = refs }
        if let offset = fields["daily_offset_seconds"] { retained["daily_offset_seconds"] = offset }
        if let lastDay = fields["last_due_epoch_day"] { retained["last_due_epoch_day"] = lastDay }
        if keepRestartFlag {
            if let admitted = fields["admitted_due_day"] { retained["admitted_due_day"] = admitted }
            if let restarted = fields["nonce_restarted"] { retained["nonce_restarted"] = restarted }
        }
        try await save(retained)
    }

    mutating func finish(generation: Int64, references: Data, dailyOffset: Int64, lastDueEpochDay: Int64) async throws {
        try await save([
            "active_generation": String(generation),
            "active_references": references.base64EncodedString(),
            "daily_offset_seconds": String(dailyOffset),
            "last_due_epoch_day": String(lastDueEpochDay),
        ])
    }

    mutating func request(_ leg: String, size: Int, make: () throws -> Data) async throws -> Data {
        let key = leg + "_request"
        if fields[key] != nil { return try payload(key) }
        let padded = try envelope(make(), size: size)
        try await put([key: padded.base64EncodedString()])
        return padded
    }

    mutating func attempt(_ leg: String, slot: Int64 = 60, maxAttempts: Int = .max) async throws {
        let now = Int64(clock().timeIntervalSince1970)
        let attempts = fields[leg + "_attempts"].flatMap(Int.init) ?? 0
        guard attempts < maxAttempts else { throw LiveWalletError.authorizationRequired }
        if let next = fields[leg + "_next"].flatMap(Int64.init) {
            guard now >= next, now.isMultiple(of: slot), leg != "batch" || now == next else { throw LiveWalletError.authorizationRequired }
        }
        try await put([leg + "_attempts": String(attempts + 1), leg + "_next": String((now / slot + 1) * slot)])
    }

    private mutating func save(_ next: [String: String], rotated: String? = nil) async throws {
        try await authorization.savePoaFlow(grant, fields: next, rotatedToken: rotated)
        fields = next
    }
}

private let poaScope = "proof_of_age_replenishment"
private let encoding = "bgow-pad-v1"

private func compact(_ value: Any?) throws -> String {
    guard let value = value as? String, value.utf8.count <= 32_768,
          fullyMatches(value, "[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+")
    else { throw LiveWalletError.unexpectedResponse }
    return value
}

func cover(_ transport: any WalletHTTPTransport, destination: URL, inner: Data,
           requestSize: Int, responseSize: Int, requestType: String?,
           responseType: String = "application/json", headers: [String: String] = [:]) async throws -> [String: Any] {
    try await send(transport, destination: destination, padded: envelope(inner, size: requestSize), responseSize: responseSize,
                   requestType: requestType, responseType: responseType, headers: headers)
}

func coverPadded(_ transport: any WalletHTTPTransport, destination: URL, padded: Data,
                 responseSize: Int, requestType: String?,
                 responseType: String = "application/json", headers: [String: String] = [:]) async throws -> [String: Any] {
    try await send(transport, destination: destination, padded: padded, responseSize: responseSize,
                   requestType: requestType, responseType: responseType, headers: headers)
}

private func envelope(_ inner: Data, size: Int) throws -> Data {
    guard inner.count <= size - 12 else { throw LiveWalletError.unexpectedResponse }
    var generator = SystemRandomNumberGenerator()
    let padding = Data((0..<(size - 12 - inner.count)).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    return try BGOWPadV1.encode(inner: inner, exactSize: size, padding: padding)
}

private func send(
    _ transport: any WalletHTTPTransport,
    destination: URL,
    padded: Data,
    responseSize: Int,
    requestType: String?,
    responseType: String,
    headers: [String: String],
    requirePragmaNoCache: Bool = false
) async throws -> [String: Any] {
    var request = URLRequest(url: destination)
    request.httpMethod = "POST"
    request.httpBody = padded
    request.setValue(requestType, forHTTPHeaderField: "Content-Type")
    request.setValue(encoding, forHTTPHeaderField: "Content-Encoding")
    request.setValue(encoding, forHTTPHeaderField: "Accept-Encoding")
    request.setValue(String(padded.count), forHTTPHeaderField: "Content-Length")
    request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
    for (name, value) in headers { request.setValue(value, forHTTPHeaderField: name) }
    let response = try await transport.exchange(request, limit: responseSize)
    let encodings = response.headers.filter { $0.key.caseInsensitiveCompare("Content-Encoding") == .orderedSame }
    if [400, 401, 409, 410].contains(response.status),
       encodings.values.elementsEqual([encoding]),
       response.body.count == responseSize {
        let fields = try LiveResponseJSON.object(BGOWPadV1.decode(envelope: response.body, exactSize: responseSize))
        let code = (fields["error"] as? String) ?? ""
        throw PoaProtocolError(status: response.status, errorCode: code)
    }
    if requirePragmaNoCache,
       let pragma = response.headers.first(where: { $0.key.caseInsensitiveCompare("Pragma") == .orderedSame })?.value {
        guard pragma == "no-cache" else { throw LiveWalletError.unexpectedResponse }
    }
    guard response.status == 200, response.mediaType == responseType, encodings.values.elementsEqual([encoding])
    else { throw LiveWalletError.unexpectedResponse }
    return try LiveResponseJSON.object(BGOWPadV1.decode(envelope: response.body, exactSize: responseSize))
}

struct HTTPProofOfAgeTransport: LiveProofOfAgeTransport {
    let transport: any WalletHTTPTransport
    let attestKeys: @Sendable (String, String, [LiveHolderKey]) async throws -> (LiveClientAttestation, String)
    let prepareBody: (@Sendable (String, String, String, [LiveHolderKey]) async throws -> Data)?
    let sendPrepared: (@Sendable (String, String, Data) async throws -> (LiveClientAttestation, String))?

    init(
        transport: any WalletHTTPTransport,
        attestKeys: @escaping @Sendable (String, String, [LiveHolderKey]) async throws -> (LiveClientAttestation, String),
        prepareBody: (@Sendable (String, String, String, [LiveHolderKey]) async throws -> Data)? = nil,
        sendPrepared: (@Sendable (String, String, Data) async throws -> (LiveClientAttestation, String))? = nil
    ) {
        self.transport = transport
        self.attestKeys = attestKeys
        self.prepareBody = prepareBody
        self.sendPrepared = sendPrepared
    }

    func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse {
        try await transport.exchange(request, limit: limit)
    }

    func attest(runID: String, nonce: String, holders: [LiveHolderKey]) async throws -> (LiveClientAttestation, String) {
        try await attestKeys(runID, nonce, holders)
    }

    func prepareAttestBody(runID: String, nonce: String, processID: String, holders: [LiveHolderKey]) async throws -> Data? {
        guard let prepareBody else { return nil }
        return try await prepareBody(runID, nonce, processID, holders)
    }

    func sendAttest(runID: String, processID: String, paddedBody: Data) async throws -> (LiveClientAttestation, String) {
        guard let sendPrepared else { throw LiveWalletError.unexpectedResponse }
        return try await sendPrepared(runID, processID, paddedBody)
    }
}
