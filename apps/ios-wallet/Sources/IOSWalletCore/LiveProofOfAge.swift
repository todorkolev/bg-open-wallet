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
    let rawContentType: String?
}

/// The resumable PoA legs. Each leg owns its journal name (the `<leg>_request` replay body and the
/// `<leg>_attempts`/`<leg>_next` retry slots), its retry cadence, and the minimum time that must remain
/// before the planned teardown for the leg to start: daily replenishment (generation > 0) reserves room
/// for the draining barrier and retirement window, the initial bootstrap does not.
private enum PoaLeg: String {
    case nonce
    case attestation = "wia_ka"
    case refresh
    case derivationGrant = "grant"
    case batch
    case retirement

    var requestKey: String { rawValue + "_request" }
    var attemptsKey: String { rawValue + "_attempts" }
    var nextKey: String { rawValue + "_next" }

    var slotSeconds: Int64 { self == .retirement ? 300 : 60 }
    var maxAttempts: Int { self == .batch ? 2 : .max }
    /// A batch retry must land exactly on the journaled next slot, not merely after it.
    var exactRetrySlot: Bool { self == .batch }

    func teardownBudget(daily: Bool) -> Int64 {
        switch self {
        case .nonce: daily ? 300 : 150
        case .attestation: daily ? 270 : 120
        case .refresh: daily ? 240 : 90
        case .derivationGrant: daily ? 210 : 60
        case .batch: daily ? 180 : 30
        case .retirement: poaRetirementWindowSeconds
        }
    }
}

private let poaDrainingBarrierSeconds: Int64 = 120
private let poaRetirementWindowSeconds: Int64 = 30
/// A daily cutover commits only when the full draining barrier and the retirement window still fit.
private let poaCutoverBudgetSeconds = poaDrainingBarrierSeconds + poaRetirementWindowSeconds

/// Remaining time before the planned teardown; fails closed when teardown is absent.
private struct PoaTeardownClock {
    let teardown: Date?
    let clock: @Sendable () -> Date

    func fits(_ budgetSeconds: Int64, strictlyGreater: Bool = false) -> Bool {
        guard let teardown else { return false }
        return fitsDeadline(teardown, budgetSeconds: budgetSeconds, strictlyGreater: strictlyGreater)
    }

    func fitsDeadline(_ deadline: Date, budgetSeconds: Int64, strictlyGreater: Bool = false) -> Bool {
        let remaining = Int64(deadline.timeIntervalSince1970) - Int64(clock().timeIntervalSince1970)
        return remaining > 0 && (strictlyGreater ? remaining > budgetSeconds : remaining >= budgetSeconds)
    }
}

/// Daily replenishment is admitted at most once per UTC day, strictly within the family's fixed UTC slot window.
private struct PoaDailySchedule {
    static let daySeconds: Int64 = 86_400
    static let initialSlotSeconds: Int64 = 300
    static let dailyWindowSeconds: Int64 = 60

    let offsetSeconds: Int64

    /// The UTC day to admit now, or `nil` outside today's fixed 60-second offset window or once today was already admitted.
    func admissibleDay(now: Int64, lastDueDay: Int64?) -> Int64? {
        let today = Self.utcDayStart(now)
        let dueAt = today + offsetSeconds
        guard now >= dueAt, now < dueAt + Self.dailyWindowSeconds,
              lastDueDay.map({ today > $0 }) ?? true else { return nil }
        return today
    }

    /// The most recent UTC day whose offset has already passed at `now`.
    func latestDueDay(now: Int64) -> Int64 {
        let today = Self.utcDayStart(now)
        return now >= today + offsetSeconds ? today : today - Self.daySeconds
    }

    static func utcDayStart(_ epochSecond: Int64) -> Int64 { floorDiv(epochSecond, daySeconds) * daySeconds }

    static func nextInitialSlot(after epochSecond: Int64) -> Int64 {
        (floorDiv(epochSecond, initialSlotSeconds) + 1) * initialSlotSeconds
    }
}

func armInitialPoaBootstrap(
    authorization: LiveWalletCredentialAuthorizer,
    grant: PIDReplenishmentGrant,
    clock: @escaping @Sendable () -> Date,
    armOfflineSlot: Bool = false
) async throws -> Int64 {
    var flow = try await DurablePoaFlow(authorization: authorization, grant: grant, clock: clock)
    let schedule = try await flow.ensureDailySchedule()
    if armOfflineSlot && flow[PoaField.activeGeneration] == nil && flow.epoch == nil && flow[PoaLeg.nonce.attemptsKey] == nil {
        let slot = PoaDailySchedule.nextInitialSlot(after: Int64(clock().timeIntervalSince1970))
        try await flow.put([PoaField.initialArmedSlot: String(slot)])
    }
    return schedule.offsetSeconds
}

func enforcePoaRetirementBlockIfPending(
    authorization: LiveWalletCredentialAuthorizer,
    grant: PIDReplenishmentGrant,
    pool: PidBatchPool,
    clock: @escaping @Sendable () -> Date
) async {
    guard let fields = try? await authorization.poaFlow(grant),
          let epoch = fields[PoaField.epoch],
          fields[PoaField.retirementConfirmed] != "1",
          !pool.isPoaRetirementFinished(epochID: epoch) else { return }
    let hasAttempt = fields[PoaLeg.retirement.attemptsKey] != nil
    let hasPendingCutover = pool.poaCutoverAt(epochID: epoch) != nil || fields[PoaField.cutoverAt] != nil
    if hasAttempt || hasPendingCutover {
        try? pool.markPoaRetirementRecoveryBlocked(true)
    }
}

func nextPoaScheduledEpochSecond(
    authorization: LiveWalletCredentialAuthorizer,
    grant: PIDReplenishmentGrant,
    trustedNow: Date,
    plannedTeardown: Date?
) async -> Int64? {
    guard let plannedTeardown else { return nil }
    guard let fields = try? await authorization.poaFlow(grant) else { return nil }
    let nowSec = Int64(trustedNow.timeIntervalSince1970)
    let teardownSec = Int64(plannedTeardown.timeIntervalSince1970)
    guard nowSec < teardownSec else { return nil }

    let activeGeneration = fields[PoaField.activeGeneration].flatMap(Int64.init) ?? 0
    // Check durable in-flight pending recovery slots FIRST (for BOTH generation 0 initial epochs
    // and generation >= 1 daily epochs) before falling back to daily schedule or initialArmedSlot.
    if activeGeneration > 0 && fields[PoaField.retirementConfirmed] != "1" {
        if let retNext = fields[PoaLeg.retirement.nextKey].flatMap(Int64.init) {
            let slot = PoaLeg.retirement.slotSeconds
            let candidate = nowSec <= retNext
                ? retNext
                : (nowSec.isMultiple(of: slot) ? nowSec : (floorDiv(nowSec, slot) + 1) * slot)
            return candidate <= teardownSec - PoaLeg.retirement.teardownBudget(daily: true) ? candidate : nil
        }
        if let cutoverRaw = fields[PoaField.cutoverAt].flatMap(Double.init), cutoverRaw.isFinite {
            let barrierEnd = Int64(cutoverRaw.rounded(.up)) + poaDrainingBarrierSeconds
            return barrierEnd <= teardownSec - PoaLeg.retirement.teardownBudget(daily: true) ? barrierEnd : nil
        }
    }
    for leg in [PoaLeg.batch, .derivationGrant, .refresh, .attestation, .nonce] {
        if let legNext = fields[leg.nextKey].flatMap(Int64.init) {
            let candidate: Int64
            if leg.exactRetrySlot {
                guard nowSec <= legNext else { return nil }
                candidate = legNext
            } else {
                let slot = leg.slotSeconds
                candidate = nowSec <= legNext
                    ? legNext
                    : (nowSec.isMultiple(of: slot) ? nowSec : (floorDiv(nowSec, slot) + 1) * slot)
            }
            return candidate < teardownSec ? candidate : nil
        }
    }
    if activeGeneration > 0 {
        guard let offset = fields[PoaField.dailyOffsetSeconds].flatMap(Int64.init),
              (0..<PoaDailySchedule.daySeconds).contains(offset) else { return nil }
        let lastDue = fields[PoaField.lastDueEpochDay].flatMap(Int64.init)
        let today = PoaDailySchedule.utcDayStart(nowSec)
        let todayDue = today + offset
        let candidate: Int64
        if nowSec < todayDue + PoaDailySchedule.dailyWindowSeconds && (lastDue.map { today > $0 } ?? true) {
            candidate = max(nowSec, todayDue)
        } else {
            candidate = today + PoaDailySchedule.daySeconds + offset
        }
        return candidate < teardownSec - PoaLeg.nonce.teardownBudget(daily: true) ? candidate : nil
    }
    if let armedSlot = fields[PoaField.initialArmedSlot].flatMap(Int64.init) {
        let candidate = nowSec <= armedSlot ? armedSlot : PoaDailySchedule.nextInitialSlot(after: nowSec)
        return candidate < teardownSec - PoaLeg.nonce.teardownBudget(daily: false) ? candidate : nil
    }
    return nil
}

func issueLiveProofOfAge(
    _ transport: any LiveProofOfAgeTransport, authorization: LiveWalletCredentialAuthorizer,
    keys: any LiveCredentialKeys, pool: PidBatchPool, grant persisted: PIDReplenishmentGrant,
    pidIssuer: String, attestationIssuer: String, statusOrigin: String, trust: LivePoaIssuerTrust,
    clock: @escaping @Sendable () -> Date,
    trustedTime: (@Sendable () -> Date?)? = nil,
    plannedTeardown: Date? = nil,
    refreshCRL: (@Sendable (String) async throws -> Void)? = nil
) async throws -> WalletDocument {
    let run = persisted.runID
    _ = try LiveCredentialWire.canonicalBase64URL(run, bytes: 16)
    func requireTrustedNow() throws -> Date {
        if let trustedTime {
            guard let accepted = trustedTime() else { throw LiveWalletError.trustRequired }
            return accepted
        }
        return clock()
    }
    let initialTrustedNow = try requireTrustedNow()
    let effectiveClock: @Sendable () -> Date = {
        if let trustedTime, let accepted = trustedTime() { return accepted }
        return clock()
    }
    func endpoint(_ issuer: String, _ path: String) throws -> URL {
        guard let resource = URL(string: issuer + path) else { throw LiveWalletError.unexpectedResponse }
        return resource
    }
    var currentGrant = persisted
    var flow = try await DurablePoaFlow(authorization: authorization, grant: currentGrant, clock: effectiveClock)
    let schedule = try await flow.ensureDailySchedule()
    let effectiveTeardown = plannedTeardown ?? trust.plannedTeardown
    let teardown = PoaTeardownClock(teardown: effectiveTeardown, clock: effectiveClock)
    let generation = flow.activeGeneration
    let isDaily = generation > 0

    func cleanupInFlightEpoch(keepRestartFlag: Bool = false) async throws {
        for alias in flow.aliases where keys.publicKey(alias: alias) != nil {
            try? keys.delete(alias: alias)
        }
        try await flow.clearInFlight(keepRestartFlag: keepRestartFlag)
    }

    func refuse(cleanup: Bool = true) async throws -> Never {
        if cleanup { try await cleanupInFlightEpoch() }
        throw LiveWalletError.authorizationRequired
    }

    /// Refuses a leg that no longer fits before teardown; a sent batch keeps its epoch for replay.
    func requireBudget(_ budgetSeconds: Int64, strictlyGreater: Bool = false, cleanupOnFailure: Bool = true) async throws {
        _ = try requireTrustedNow()
        guard teardown.fits(budgetSeconds, strictlyGreater: strictlyGreater) else {
            try await refuse(cleanup: cleanupOnFailure && flow[PoaLeg.batch.attemptsKey] == nil)
        }
    }

    func requireNotExpired(_ expiry: Date?, cleanupOnFailure: Bool = true) async throws {
        let now = try requireTrustedNow()
        if let expiry, now >= expiry {
            try await refuse(cleanup: cleanupOnFailure && flow[PoaLeg.batch.attemptsKey] == nil)
        }
    }

    func requireDependencyDeadlines(_ leg: PoaLeg, cleanupOnFailure: Bool = true) async throws {
        _ = try requireTrustedNow()
        guard let effectiveTeardown else {
            try await refuse(cleanup: cleanupOnFailure && flow[PoaLeg.batch.attemptsKey] == nil)
        }
        let budget = leg.teardownBudget(daily: isDaily)
        var deadlines: [Date] = [effectiveTeardown]
        switch leg {
        case .nonce:
            break
        case .attestation:
            if let d = flow.optionalDate(PoaField.nonceExp) { deadlines.append(d) }
        case .refresh:
            if let d = flow.optionalDate(PoaField.nonceExp) { deadlines.append(d) }
            if let d = flow.optionalDate(PoaField.wiaExp) { deadlines.append(d) }
            if let d = flow.optionalDate(PoaField.kaExp) { deadlines.append(d) }
        case .derivationGrant:
            if let d = flow.optionalDate(PoaField.nonceExp) { deadlines.append(d) }
            if let d = flow.optionalDate(PoaField.wiaExp) { deadlines.append(d) }
            if let d = flow.optionalDate(PoaField.kaExp) { deadlines.append(d) }
            if let d = flow.optionalDate(PoaField.accessExp) { deadlines.append(d) }
            if let firstGrant = flow.optionalDate(PoaField.grantFirstAttemptAt) {
                deadlines.append(firstGrant.addingTimeInterval(300))
            }
        case .batch:
            if let d = flow.optionalDate(PoaField.nonceExp) { deadlines.append(d) }
            if let d = flow.optionalDate(PoaField.wiaExp) { deadlines.append(d) }
            if let d = flow.optionalDate(PoaField.kaExp) { deadlines.append(d) }
            if let d = flow.optionalDate(PoaField.accessExp) { deadlines.append(d) }
            if let d = flow.optionalDate(PoaField.grantExp) { deadlines.append(d) }
            try await requireNotExpired(flow.optionalDate(PoaField.proofExp), cleanupOnFailure: cleanupOnFailure)
        case .retirement:
            if let d = flow.optionalDate(PoaField.retirementExpiry) { deadlines.append(d) }
        }
        guard let earliest = deadlines.min(), teardown.fitsDeadline(earliest, budgetSeconds: budget) else {
            try await refuse(cleanup: cleanupOnFailure && flow[PoaLeg.batch.attemptsKey] == nil)
        }
    }

    func requireLegBudget(_ leg: PoaLeg, cleanupOnFailure: Bool = true) async throws {
        try await requireDependencyDeadlines(leg, cleanupOnFailure: cleanupOnFailure)
        try await requireBudget(leg.teardownBudget(daily: isDaily), cleanupOnFailure: cleanupOnFailure)
    }

    // Admission: at most one epoch per due daily UTC offset, or per armed initial five-minute slot.
    if flow.epoch == nil {
        let nowSec = Int64(initialTrustedNow.timeIntervalSince1970)
        if isDaily {
            if flow[PoaField.admittedDueDay] == nil {
                guard let dueDay = schedule.admissibleDay(now: nowSec, lastDueDay: flow.int64(PoaField.lastDueEpochDay)) else {
                    try await refuse(cleanup: false)
                }
                try await requireBudget(PoaLeg.nonce.teardownBudget(daily: true), strictlyGreater: true, cleanupOnFailure: false)
                try await flow.put([PoaField.admittedDueDay: String(dueDay)])
            } else {
                try await requireBudget(PoaLeg.nonce.teardownBudget(daily: true), strictlyGreater: true, cleanupOnFailure: false)
            }
        } else {
            if flow[PoaLeg.nonce.attemptsKey] == nil,
               let armedSlot = flow.int64(PoaField.initialArmedSlot),
               nowSec < armedSlot || !nowSec.isMultiple(of: PoaDailySchedule.initialSlotSeconds) {
                try await refuse(cleanup: false)
            }
            try await requireBudget(PoaLeg.nonce.teardownBudget(daily: false), strictlyGreater: true, cleanupOnFailure: false)
        }
    }

    // 5-leg acquisition loop (supports at most one bounded full 5-leg restart on authenticated 400 invalid_nonce).
    while flow[PoaField.batchResponse] == nil {
        if flow.epoch == nil {
            try await requireLegBudget(.nonce, cleanupOnFailure: false)
            try await flow.attempt(.nonce)
            let nonceEndpoint = try endpoint(attestationIssuer, "/openid4vci/\(run)/nonce")
            let fields: [String: Any]
            do {
                fields = try await cover(transport, destination: nonceEndpoint, inner: Data(),
                                         requestSize: 16_384, responseSize: 16_384, requestType: nil)
            } catch is PoaProtocolError {
                try await refuse(cleanup: false)
            }
            guard Set(fields.keys) == ["c_nonce"], let nonce = fields["c_nonce"] as? String else {
                throw LiveWalletError.unexpectedResponse
            }
            _ = try LiveCredentialWire.canonicalBase64URL(nonce, bytes: 32)
            let nonceNow = try requireTrustedNow()
            let aliases = (0..<30).map { _ in "credential.poa." + UUID().uuidString.lowercased() }
            try await flow.put([
                PoaField.epoch: LiveWalletCredentialAuthorizer.random(16),
                PoaField.nonce: nonce,
                PoaField.nonceExp: String(nonceNow.addingTimeInterval(300).timeIntervalSince1970),
                PoaField.aliases: aliases.joined(separator: ","),
                PoaField.wiaProcessID: LiveWalletCredentialAuthorizer.random(16),
            ])
            try await flow.remove(PoaField.initialArmedSlot)
        }
        let epoch = try flow.field(PoaField.epoch)
        let nonce = try flow.field(PoaField.nonce)
        let aliases = flow.aliases
        guard aliases.count == 30, Set(aliases).count == 30 else { throw LiveWalletError.unexpectedResponse }

        if flow[PoaField.wia] == nil {
            try await requireLegBudget(.attestation)
            let processID: String
            if let existing = flow[PoaField.wiaProcessID] {
                processID = existing
            } else {
                processID = LiveWalletCredentialAuthorizer.random(16)
                try await flow.put([PoaField.wiaProcessID: processID])
            }
            let keysReady = flow.keysReady
            let targets: [LiveHolderKey] = try aliases.map { alias in
                if let existing = keys.publicKey(alias: alias) {
                    return LiveHolderKey(alias: alias, publicKey: existing)
                }
                guard !keysReady else { throw LiveWalletError.insufficientKeyAssurance }
                return LiveHolderKey(alias: alias, publicKey: try keys.generate(alias: alias))
            }
            guard Set(targets.map(\.publicKey)).count == targets.count else { throw LiveWalletError.insufficientKeyAssurance }
            if !keysReady {
                try await flow.put([PoaField.keysReady: "1"])
            }
            let preparedBody: Data?
            if flow[PoaLeg.attestation.requestKey] != nil {
                preparedBody = try flow.payload(PoaLeg.attestation.requestKey)
            } else if let rawBody = try await transport.prepareAttestBody(runID: run, nonce: nonce, processID: processID, holders: targets) {
                let paddedBytes = try envelope(rawBody, size: 65_536)
                try await flow.put([PoaLeg.attestation.requestKey: paddedBytes.base64EncodedString()])
                preparedBody = paddedBytes
            } else {
                preparedBody = nil
            }
            // Re-check full WIA/KA leg deadline budget against accepted trusted time and all
            // expiring dependencies IMMEDIATELY before transmitting after 30-key generation.
            try await requireLegBudget(.attestation)
            try await flow.attempt(.attestation)
            let (wia, ka): (LiveClientAttestation, String)
            do {
                if let preparedBody {
                    (wia, ka) = try await transport.sendAttest(runID: run, processID: processID, paddedBody: preparedBody)
                } else {
                    (wia, ka) = try await transport.attest(runID: run, nonce: nonce, holders: targets)
                }
            } catch is PoaProtocolError {
                try await refuse()
            }
            _ = try compact(ka)
            let attestNow = try requireTrustedNow()
            guard attestNow < wia.expiresAt else { throw LiveWalletError.authorizationRequired }
            let kaExpiry = jwtExpiry(ka) ?? min(wia.expiresAt, attestNow.addingTimeInterval(300))
            guard attestNow < kaExpiry else { throw LiveWalletError.authorizationRequired }
            try await flow.put([
                PoaField.wia: wia.jwt,
                PoaField.client: wia.clientID,
                PoaField.wiaExp: String(wia.expiresAt.timeIntervalSince1970),
                PoaField.unit: wia.key.unitHandle,
                PoaField.unitKey: wia.key.keyID,
                PoaField.unitSPKI: wia.key.publicKey.spkiDER.base64EncodedString(),
                PoaField.ka: ka,
                PoaField.kaExp: String(kaExpiry.timeIntervalSince1970),
            ])
            try await flow.remove(PoaLeg.attestation.requestKey)
        }

        let holders = try aliases.map { alias in
            guard let key = keys.publicKey(alias: alias) else { throw LiveWalletError.insufficientKeyAssurance }
            return LiveHolderKey(alias: alias, publicKey: key)
        }
        let ka = try flow.field(PoaField.ka)

        if flow[PoaField.access] == nil {
            let expires = try flow.date(PoaField.wiaExp)
            try await requireNotExpired(expires)
            try await requireLegBudget(.refresh)
            let wia = try flow.attestation(expiresAt: expires)
            let destination = try endpoint(pidIssuer, "/oauth/\(run)/token")
            let body = LiveWalletCredentialAuthorizer.form([
                "client_id": wia.clientID, "grant_type": "refresh_token", "refresh_token": currentGrant.refreshToken, "scope": poaScope,
            ])
            let padded = try await flow.request(.refresh, size: 65_536) { body }
            let headers = try await authorization.poaRefreshHeaders(currentGrant, attestation: wia, issuer: pidIssuer, destination: destination)
            try await requireLegBudget(.refresh)
            try await flow.attempt(.refresh)
            let token: [String: Any]
            do {
                token = try await send(
                    transport, destination: destination, padded: padded, responseSize: 32_768,
                    requestType: "application/x-www-form-urlencoded", responseType: "application/json",
                    headers: headers, requirePragmaNoCache: true
                )
            } catch is PoaProtocolError {
                try await refuse()
            }
            guard Set(token.keys) == ["access_token", "refresh_token", "token_type", "expires_in", "scope"],
                  token["token_type"] as? String == "DPoP", token["scope"] as? String == poaScope,
                  let rotated = token["refresh_token"] as? String else { throw LiveWalletError.unexpectedResponse }
            let lifetime = try LiveCredentialWire.integer(token["expires_in"])
            guard (1...900).contains(lifetime) else { throw LiveWalletError.unexpectedResponse }
            let refreshNow = try requireTrustedNow()
            try await flow.acceptRefresh(access: compact(token["access_token"]), expires: refreshNow.addingTimeInterval(TimeInterval(lifetime)), rotated: rotated)
            if let refreshedGrant = try await authorization.replenishmentGrant(issuanceID: currentGrant.issuanceTransactionID) {
                currentGrant = refreshedGrant
                flow.updateGrant(currentGrant)
            }
        }

        let access = try flow.field(PoaField.access)
        let accessExpiry = try flow.date(PoaField.accessExp)
        if flow[PoaField.grant] == nil {
            try await requireNotExpired(accessExpiry)
            try await requireLegBudget(.derivationGrant)
            let destination = try endpoint(pidIssuer, "/proof-of-age/v1/\(run)/derivation-grants")
            let wia = try flow.field(PoaField.wia)
            let holderJWKs = holders.map { LiveCredentialWire.jwk($0.publicKey) }
            let grantBindingInner = try CanonicalJSON.encode([
                "issuance_request_id": epoch,
                "ka_compact_jwt": ka,
                "ordered_target_public_keys": holderJWKs,
                "profile_id": "onboarding-synthetic-v1",
                "run_id": run,
                "wia_compact_jwt": wia,
            ] as [String: Any])
            let nonEnrolledBindingDigest = try computePoaNonEnrollmentBindingDigest(
                runID: run,
                issuanceRequestID: epoch,
                wiaCompactJWT: wia,
                kaCompactJWT: ka,
                orderedTargetPublicKeys: holderJWKs
            )
            let padded = try await flow.request(.derivationGrant, size: 16_384) { grantBindingInner }
            if flow[PoaField.grantFirstAttemptAt] == nil {
                let firstNow = try requireTrustedNow()
                try await flow.put([PoaField.grantFirstAttemptAt: String(firstNow.timeIntervalSince1970)])
            }
            try await requireLegBudget(.derivationGrant)
            try await flow.attempt(.derivationGrant)
            let grant: [String: Any]
            do {
                grant = try await send(
                    transport, destination: destination, padded: padded, responseSize: 16_384,
                    requestType: "application/vnd.bg-open-wallet.proof-of-age-derivation-grant-request.v1+json",
                    responseType: "application/vnd.bg-open-wallet.proof-of-age-derivation-grant.v1+json",
                    headers: authorization.poaHeaders(currentGrant, accessToken: access, destination: destination)
                )
            } catch is PoaProtocolError {
                try await refuse()
            }
            if Set(grant.keys) == ["outcome", "issuance_request_id"], grant["outcome"] as? String == "PREDICATE_NOT_SATISFIED",
               grant["issuance_request_id"] as? String == epoch {
                try await authorization.retirePoaFamily(
                    issuanceID: currentGrant.issuanceTransactionID,
                    nonEnrolled: true,
                    terminalRequestBindingDigest: nonEnrolledBindingDigest,
                    firstAttemptAt: flow.optionalDate(PoaField.grantFirstAttemptAt),
                    plannedTeardown: effectiveTeardown
                )
                throw LiveWalletError.predicateNotSatisfied
            }
            guard Set(grant.keys) == ["derivation_grant"] else { throw LiveWalletError.unexpectedResponse }
            let grantCompact = try compact(grant["derivation_grant"])
            let grantNow = try requireTrustedNow()
            let grantExpiry = jwtExpiry(grantCompact) ?? grantNow.addingTimeInterval(300)
            guard grantNow < grantExpiry else { try await refuse() }
            try await flow.put([
                PoaField.grant: grantCompact,
                PoaField.grantExp: String(grantExpiry.timeIntervalSince1970),
            ])
            try await flow.remove(PoaLeg.derivationGrant.requestKey)
        }

        // Batch credential leg: at most two attempts, each inside the access-token and proof lifetimes.
        let batchAttempts = flow[PoaLeg.batch.attemptsKey].flatMap(Int.init) ?? 0
        let batchNext = flow.int64(PoaLeg.batch.nextKey)
        try await requireNotExpired(accessExpiry)
        try await requireNotExpired(flow.optionalDate(PoaField.proofExp))
        let batchCheckNow = try requireTrustedNow()
        if batchAttempts >= PoaLeg.batch.maxAttempts || batchNext.map({ Int64(batchCheckNow.timeIntervalSince1970) > $0 }) == true {
            try await refuse()
        }
        try await requireLegBudget(.batch)
        guard let first = holders.first else { throw LiveWalletError.authorizationRequired }
        let destination = try endpoint(attestationIssuer, "/openid4vci/\(run)/credential")
        let grant = try flow.field(PoaField.grant)
        let issuanceTime = try requireTrustedNow()
        if flow[PoaLeg.batch.requestKey] == nil {
            try await flow.put([PoaField.proofExp: String(issuanceTime.addingTimeInterval(60).timeIntervalSince1970)])
        }
        let padded = try await flow.request(.batch, size: 65_536) {
            let proof = try LiveCredentialWire.proof(keys: keys, alias: first.alias, publicKey: first.publicKey,
                keyAttestation: ka, audience: attestationIssuer, nonce: nonce, issuedAt: issuanceTime)
            return try CanonicalJSON.encode(["credential_configuration_id": "synthetic_proof_of_age_mdoc_v1",
                "proof_of_age_derivation_grant": grant, "proofs": ["jwt": [proof]]] as [String: Any])
        }
        try await requireNotExpired(flow.date(PoaField.proofExp))
        try await requireLegBudget(.batch)
        try await flow.attempt(.batch)
        let response: [String: Any]
        do {
            response = try await send(
                transport, destination: destination, padded: padded, responseSize: 1_048_576,
                requestType: "application/json", responseType: "application/json",
                headers: authorization.poaHeaders(currentGrant, accessToken: access, destination: destination)
            )
        } catch let error as PoaProtocolError {
            let restartable = error.status == 400 && error.errorCode == "invalid_nonce" &&
                error.rawContentType == "application/json" && !flow.nonceRestarted
            guard restartable, teardown.fits(PoaLeg.nonce.teardownBudget(daily: isDaily)) else { try await refuse() }
            try await cleanupInFlightEpoch(keepRestartFlag: true)
            try await flow.put([PoaField.nonceRestarted: "1"])
            guard let refreshed = try await authorization.replenishmentGrant(issuanceID: currentGrant.issuanceTransactionID) else {
                throw LiveWalletError.authorizationRequired
            }
            currentGrant = refreshed
            flow.updateGrant(currentGrant)
            continue
        }
        guard Set(response.keys) == ["credentials", "retirement_authorization_receipt"] else { throw LiveWalletError.unexpectedResponse }
        try await flow.put([PoaField.batchResponse: CanonicalJSON.encode(response).base64EncodedString()])
        try await flow.remove(PoaLeg.batch.requestKey)
    }

    let epoch = try flow.field(PoaField.epoch)
    let retiring = generation > 0
    let now = try requireTrustedNow()
    let retirementAlreadyConfirmed = flow[PoaField.retirementConfirmed] == "1" || pool.isPoaRetirementFinished(epochID: epoch)
    let alreadyCutOverAt = pool.poaCutoverAt(epochID: epoch) ?? flow.optionalDate(PoaField.cutoverAt)

    let receipt: String
    let previous: [[String: Any]]
    let references: [[String: Any]]
    let cutoverAt: Date
    let count: Int
    let expiry: Date

    if retiring, (alreadyCutOverAt != nil || retirementAlreadyConfirmed) {
        // Restart after pool cutover or retirement confirmation: never reopen successor holder keys (some may already be consumed).
        receipt = try flow.field(PoaField.retirementReceipt)
        guard let prevRows = try LiveResponseJSON.array(flow.payload(PoaField.activeReferences)) as? [[String: Any]],
              let nextRows = try LiveResponseJSON.array(flow.payload(PoaField.successorReferences)) as? [[String: Any]]
        else { throw LiveWalletError.authorizationRequired }
        previous = prevRows
        references = nextRows
        cutoverAt = alreadyCutOverAt ?? now
        count = nextRows.count
        expiry = flow.optionalDate(PoaField.successorExpiry) ?? now.addingTimeInterval(86_400)
    } else {
        let holders = try flow.aliases.map { alias in
            guard let key = keys.publicKey(alias: alias) else { throw LiveWalletError.insufficientKeyAssurance }
            return LiveHolderKey(alias: alias, publicKey: key)
        }
        let result = try LiveResponseJSON.object(flow.payload(PoaField.batchResponse))
        guard let parsedReceipt = result["retirement_authorization_receipt"] as? String,
              generation == 0 ? parsedReceipt == "NONE" : parsedReceipt != "NONE",
              let rows = result["credentials"] as? [[String: Any]], rows.count == holders.count
        else { throw LiveWalletError.unexpectedResponse }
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
        let builtRefs: [[String: Any]] = instances.enumerated().map { ordinal, item in
            ["credential_ordinal": ordinal, "list_uri": item.statusURI ?? "", "status_index": item.statusIndex]
        }
        guard let minExpiry = instances.map(\.validUntil).min() else { throw LiveWalletError.unexpectedResponse }
        let prevRows: [[String: Any]]
        if retiring {
            guard let activeRows = try LiveResponseJSON.array(flow.payload(PoaField.activeReferences)) as? [[String: Any]],
                  let familyKey = keys.publicKey(alias: currentGrant.keyAlias) else { throw LiveWalletError.authorizationRequired }
            try trust.requireRetirementReceipt(parsedReceipt, run: run, generation: generation, references: activeRows,
                                               familyKey: familyKey, statusOrigin: statusOrigin, now: now)
            if flow[PoaField.cutoverAt] == nil {
                try await requireBudget(poaCutoverBudgetSeconds, cleanupOnFailure: false)
            }
            prevRows = activeRows
            // Persist retirement metadata and padded request BEFORE atomic pool cutover so crash recovery needs no holder keys.
            var preCutoverFields: [String: String] = [
                PoaField.retirementReceipt: parsedReceipt,
                PoaField.successorReferences: try CanonicalJSON.encode(builtRefs).base64EncodedString(),
                PoaField.successorExpiry: String(minExpiry.timeIntervalSince1970),
            ]
            if let receiptExp = jwtExpiry(parsedReceipt) {
                preCutoverFields[PoaField.retirementExpiry] = String(receiptExp.timeIntervalSince1970)
            }
            try await flow.put(preCutoverFields)
            _ = try await flow.request(.retirement, size: 32_768) {
                try CanonicalJSON.encode(["profile_id": "onboarding-synthetic-v1", "run_id": run, "generation_id": generation,
                    "ordered_30_status_references": prevRows, "target_status": "INVALID"] as [String: Any])
            }
        } else {
            prevRows = []
        }
        let commitInstant = try requireTrustedNow()
        let added = try pool.addBatch(
            instances,
            verifiedPair: nil,
            agePack: true,
            epochID: epoch,
            retirePoaBatch: retiring,
            cutoverAt: retiring ? commitInstant : nil
        )
        receipt = parsedReceipt
        previous = prevRows
        references = builtRefs
        cutoverAt = pool.poaCutoverAt(epochID: epoch) ?? commitInstant
        count = added
        expiry = minExpiry
    }

    if retiring {
        if retirementAlreadyConfirmed {
            try pool.finishPoaRetirement(epochID: epoch)
        } else {
            do {
                if flow[PoaField.cutoverAt] == nil {
                    try await flow.put([PoaField.cutoverAt: String(cutoverAt.timeIntervalSince1970)])
                }
                let retirementDeadline = cutoverAt.addingTimeInterval(TimeInterval(poaDrainingBarrierSeconds))
                let destination = try endpoint(statusOrigin, "/proof-of-age/v1/\(run)/prior-generation-retirements")
                let padded = try await flow.request(.retirement, size: 32_768) {
                    try CanonicalJSON.encode(["profile_id": "onboarding-synthetic-v1", "run_id": run, "generation_id": generation,
                        "ordered_30_status_references": previous, "target_status": "INVALID"] as [String: Any])
                }
                let remainingBarrier = retirementDeadline.timeIntervalSince(try requireTrustedNow())
                if remainingBarrier > 0 && flow[PoaLeg.retirement.attemptsKey] == nil {
                    try await Task.sleep(for: .milliseconds(Int64((remainingBarrier * 1_000).rounded(.up))))
                }
                guard (try requireTrustedNow()) >= retirementDeadline else { throw LiveWalletError.authorizationRequired }
                try await requireLegBudget(.retirement, cleanupOnFailure: false)
                try await flow.attempt(.retirement)
                // Persist recovery block BEFORE sending the outgoing retirement request so an
                // immediate process crash during transport cannot leave the pool unblocked on restart.
                try pool.markPoaRetirementRecoveryBlocked(true)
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
                try await flow.put([PoaField.retirementConfirmed: "1"])
                try pool.finishPoaRetirement(epochID: epoch)
            } catch {
                try? pool.markPoaRetirementRecoveryBlocked(true)
                throw error
            }
        }
    }
    let finishNow = try requireTrustedNow()
    let completedDueDay = flow.int64(PoaField.admittedDueDay) ?? schedule.latestDueDay(now: Int64(finishNow.timeIntervalSince1970))
    try await flow.finish(
        generation: generation + 1,
        references: CanonicalJSON.encode(references),
        schedule: schedule,
        lastDueEpochDay: completedDueDay
    )
    return WalletDocument(id: "proof-of-age", kind: .age, issuer: attestationIssuer, issuedAt: now, expires: expiry,
                          formats: ["mso_mdoc"], receipt: nil, count: count, remainingCount: count)
}

internal func computePoaTargetKeySetDigest(_ orderedTargetPublicKeys: [[String: String]]) throws -> String {
    let rows: [[String: Any]] = try orderedTargetPublicKeys.enumerated().map { ordinal, jwk in
        let canonicalJWK = try CanonicalJSON.encode([
            "crv": jwk["crv"] ?? "",
            "kty": jwk["kty"] ?? "",
            "x": jwk["x"] ?? "",
            "y": jwk["y"] ?? "",
        ] as [String: Any])
        let thumbprint = WalletEncoding.base64URL(try WalletCrypto.sha256(canonicalJWK))
        return [
            "credential_ordinal": ordinal,
            "rfc7638_jkt": thumbprint,
        ]
    }
    let aggregate = try CanonicalJSON.encode([
        "domain": "BGOW_POA_TARGET_KEY_SET_V1",
        "keys": rows,
    ] as [String: Any])
    return try WalletEncoding.sha256Hex(aggregate)
}

internal func computePoaNonEnrollmentBindingDigest(
    runID: String,
    issuanceRequestID: String,
    wiaCompactJWT: String,
    kaCompactJWT: String,
    orderedTargetPublicKeys: [[String: String]]
) throws -> String {
    let orderedKeysDigest = try computePoaTargetKeySetDigest(orderedTargetPublicKeys)
    let wiaDigest = try WalletEncoding.sha256Hex(Data(wiaCompactJWT.utf8))
    let kaDigest = try WalletEncoding.sha256Hex(Data(kaCompactJWT.utf8))
    let canonical = try CanonicalJSON.encode([
        "issuance_request_id": issuanceRequestID,
        "ka_sha256": kaDigest,
        "ordered_target_key_set_sha256": orderedKeysDigest,
        "profile_id": "onboarding-synthetic-v1",
        "run_id": runID,
        "wia_sha256": wiaDigest,
    ] as [String: Any])
    return try WalletEncoding.sha256Hex(canonical)
}

private func jwtExpiry(_ compact: String) -> Date? {
    let parts = compact.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3,
          let payloadBytes = try? WalletEncoding.decodeBase64URL(String(parts[1]), field: "jwt payload"),
          let payload = try? LiveResponseJSON.object(payloadBytes),
          let exp = try? LiveCredentialWire.integer(payload["exp"]), exp > 0
    else { return nil }
    return Date(timeIntervalSince1970: TimeInterval(exp))
}

private func floorDiv(_ a: Int64, _ b: Int64) -> Int64 {
    let q = a / b
    let r = a % b
    return (r != 0 && (a < 0) != (b < 0)) ? q - 1 : q
}

/// Field names of the encrypted per-family PoA journal. The stored row stays a flat string map so
/// existing journals remain readable; `DurablePoaFlow` gives the fields their types.
private enum PoaField {
    // Committed generation and schedule: survive every in-flight cleanup.
    static let activeGeneration = "active_generation"
    static let activeReferences = "active_references"
    static let dailyOffsetSeconds = "daily_offset_seconds"
    static let lastDueEpochDay = "last_due_epoch_day"

    // Admission of the in-flight epoch.
    static let admittedDueDay = "admitted_due_day"
    static let initialArmedSlot = "initial_armed_slot"
    static let nonceRestarted = "nonce_restarted"

    // In-flight epoch: nonce, journaled target keys and the leg results.
    static let epoch = "epoch"
    static let nonce = "nonce"
    static let nonceExp = "nonce_exp"
    static let aliases = "aliases"
    static let keysReady = "keys_ready"
    static let wiaProcessID = "wia_process_id"
    static let wia = "wia"
    static let client = "client"
    static let wiaExp = "wia_exp"
    static let unit = "unit"
    static let unitKey = "unit_key"
    static let unitSPKI = "unit_spki"
    static let ka = "ka"
    static let kaExp = "ka_exp"
    static let access = "access"
    static let accessExp = "access_exp"
    static let grantFirstAttemptAt = "grant_first_attempt_at"
    static let grant = "grant"
    static let grantExp = "grant_exp"
    static let proofExp = "proof_exp"
    static let batchResponse = "batch_response"
    static let cutoverAt = "cutover_at"
    static let retirementReceipt = "retirement_receipt"
    static let retirementExpiry = "retirement_expiry"
    static let retirementConfirmed = "retirement_confirmed"
    static let successorReferences = "successor_references"
    static let successorExpiry = "successor_expiry"

    static let committed: Set<String> = [activeGeneration, activeReferences, dailyOffsetSeconds, lastDueEpochDay]
    /// Kept across the single bounded invalid_nonce restart so it is neither re-admitted nor repeated.
    static let restart: Set<String> = [admittedDueDay, nonceRestarted]
}

private struct DurablePoaFlow {
    private let authorization: LiveWalletCredentialAuthorizer
    private var grant: PIDReplenishmentGrant
    private let clock: @Sendable () -> Date
    private var fields: [String: String]

    init(authorization: LiveWalletCredentialAuthorizer, grant: PIDReplenishmentGrant, clock: @escaping @Sendable () -> Date) async throws {
        self.authorization = authorization
        self.grant = grant
        self.clock = clock
        fields = try await authorization.poaFlow(grant)
    }

    subscript(key: String) -> String? { fields[key] }

    var epoch: String? { fields[PoaField.epoch] }
    var aliases: [String] { fields[PoaField.aliases]?.split(separator: ",").map(String.init) ?? [] }
    var activeGeneration: Int64 { int64(PoaField.activeGeneration) ?? 0 }
    var keysReady: Bool { fields[PoaField.keysReady] == "1" }
    var nonceRestarted: Bool { fields[PoaField.nonceRestarted] == "1" }

    mutating func updateGrant(_ updated: PIDReplenishmentGrant) {
        grant = updated
    }

    mutating func ensureDailySchedule() async throws -> PoaDailySchedule {
        if let existing = int64(PoaField.dailyOffsetSeconds), (0..<PoaDailySchedule.daySeconds).contains(existing) {
            return PoaDailySchedule(offsetSeconds: existing)
        }
        var generator = SystemRandomNumberGenerator()
        let offset = Int64.random(in: 0..<PoaDailySchedule.daySeconds, using: &generator)
        try await put([PoaField.dailyOffsetSeconds: String(offset)])
        return PoaDailySchedule(offsetSeconds: offset)
    }

    func field(_ name: String) throws -> String {
        guard let value = fields[name] else { throw LiveWalletError.unexpectedResponse }
        return value
    }

    func int64(_ name: String) -> Int64? { fields[name].flatMap(Int64.init) }

    func date(_ name: String) throws -> Date {
        guard let value = try Double(field(name)), value.isFinite else { throw LiveWalletError.unexpectedResponse }
        return Date(timeIntervalSince1970: value)
    }

    func optionalDate(_ name: String) -> Date? {
        fields[name].flatMap(Double.init).map { Date(timeIntervalSince1970: $0) }
    }

    func payload(_ name: String) throws -> Data {
        guard let data = try Data(base64Encoded: field(name)) else { throw LiveWalletError.unexpectedResponse }
        return data
    }

    func attestation(expiresAt: Date) throws -> LiveClientAttestation {
        guard let spki = try Data(base64Encoded: field(PoaField.unitSPKI)) else { throw LiveWalletError.authorizationRequired }
        let unit = try LiveUnitPopKey(unitHandle: field(PoaField.unit), keyID: field(PoaField.unitKey),
                                      publicKey: WalletECDSA.publicKey(fromSPKI: spki))
        return try LiveClientAttestation(jwt: field(PoaField.wia), clientID: field(PoaField.client), expiresAt: expiresAt, key: unit)
    }

    mutating func put(_ entries: [String: String]) async throws {
        try await save(fields.merging(entries) { _, latest in latest })
    }

    mutating func remove(_ key: String) async throws {
        var next = fields
        next.removeValue(forKey: key)
        try await save(next)
    }

    mutating func acceptRefresh(access: String, expires: Date, rotated: String) async throws {
        var next = fields
        next[PoaField.access] = access
        next[PoaField.accessExp] = String(expires.timeIntervalSince1970)
        next.removeValue(forKey: PoaLeg.refresh.requestKey)
        try await save(next, rotated: rotated)
    }

    mutating func clearInFlight(keepRestartFlag: Bool) async throws {
        let retained = keepRestartFlag ? PoaField.committed.union(PoaField.restart) : PoaField.committed
        try await save(fields.filter { retained.contains($0.key) })
    }

    mutating func finish(generation: Int64, references: Data, schedule: PoaDailySchedule, lastDueEpochDay: Int64) async throws {
        try await save([
            PoaField.activeGeneration: String(generation),
            PoaField.activeReferences: references.base64EncodedString(),
            PoaField.dailyOffsetSeconds: String(schedule.offsetSeconds),
            PoaField.lastDueEpochDay: String(lastDueEpochDay),
        ])
    }

    /// Returns the leg's journaled padded body, creating and journaling it on first use.
    mutating func request(_ leg: PoaLeg, size: Int, make: () throws -> Data) async throws -> Data {
        if fields[leg.requestKey] != nil { return try payload(leg.requestKey) }
        let padded = try envelope(make(), size: size)
        try await put([leg.requestKey: padded.base64EncodedString()])
        return padded
    }

    /// Journals one more attempt of `leg`, refusing a retry outside the leg's next slot or attempt cap.
    mutating func attempt(_ leg: PoaLeg) async throws {
        let now = Int64(clock().timeIntervalSince1970)
        let attempts = fields[leg.attemptsKey].flatMap(Int.init) ?? 0
        guard attempts < leg.maxAttempts else { throw LiveWalletError.authorizationRequired }
        if let next = int64(leg.nextKey) {
            guard now >= next, now.isMultiple(of: leg.slotSeconds), !leg.exactRetrySlot || now == next
            else { throw LiveWalletError.authorizationRequired }
        }
        try await put([leg.attemptsKey: String(attempts + 1), leg.nextKey: String((now / leg.slotSeconds + 1) * leg.slotSeconds)])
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
    if let cacheControl = response.headers.first(where: { $0.key.caseInsensitiveCompare("Cache-Control") == .orderedSame })?.value {
        guard cacheControl == "no-store" else { throw LiveWalletError.unexpectedResponse }
    }
    let rawContentType = response.contentType
        ?? response.headers.first(where: { $0.key.caseInsensitiveCompare("Content-Type") == .orderedSame })?.value
    if [400, 401, 409, 410].contains(response.status),
       response.mediaType == responseType,
       encodings.values.elementsEqual([encoding]),
       response.body.count == responseSize {
        let fields = try LiveResponseJSON.object(BGOWPadV1.decode(envelope: response.body, exactSize: responseSize))
        let code = (fields["error"] as? String) ?? ""
        throw PoaProtocolError(status: response.status, errorCode: code, rawContentType: rawContentType)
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
