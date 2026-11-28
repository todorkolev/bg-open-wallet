import Foundation

public enum PIDFormat: CaseIterable, Hashable, Sendable { case mdoc, sdJWTVC }
public enum PIDCredentialOutcome: Equatable, Sendable { case success, authenticatedInvalidNonceNoSideEffects }
public enum PIDTransactionState: Equatable, Sendable { case tokenReady, mdocPending, sdJWTPending, pairPending, active, terminated }

public struct PIDAuthorizationTokenTransaction: Equatable {
    public let authorizationRequestID: String
    public let issuanceTransactionID: String
    public let runID: String
    public let authorizationBindingDigest: String
    public let wiaDigest: String
    public let accessTokenDigest: String
    public let ordinaryDPoPJKT: String
    public let proofOfAgeFamilyDPoPJKT: String
    public let parCount: Int
    public let tokenCount: Int
    public let issuedAt: Int64
    public let expiresAt: Int64

    public init(
        authorizationRequestID: String, issuanceTransactionID: String, runID: String,
        authorizationBindingDigest: String, wiaDigest: String, accessTokenDigest: String,
        ordinaryDPoPJKT: String, proofOfAgeFamilyDPoPJKT: String,
        parCount: Int, tokenCount: Int, issuedAt: Int64, expiresAt: Int64
    ) {
        self.authorizationRequestID = authorizationRequestID
        self.issuanceTransactionID = issuanceTransactionID
        self.runID = runID
        self.authorizationBindingDigest = authorizationBindingDigest
        self.wiaDigest = wiaDigest
        self.accessTokenDigest = accessTokenDigest
        self.ordinaryDPoPJKT = ordinaryDPoPJKT
        self.proofOfAgeFamilyDPoPJKT = proofOfAgeFamilyDPoPJKT
        self.parCount = parCount
        self.tokenCount = tokenCount
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
    }
}

public struct PIDCredentialExchange: Equatable {
    public let format: PIDFormat
    public let formatOrdinal: Int
    public let configurationID: String
    public let credentialEndpoint: String
    public let targetKeyJKT: String
    public let cNonce: String
    public let kaNonce: String
    public let kaTargetKeyJKT: String
    public let proofNonce: String
    public let proofJWKJKT: String
    public let proofCount: Int
    public let wiaDigest: String
    public let accessTokenDigest: String
    public let credentialDPoPJKT: String
    public let credentialDigest: String
    public let credentialCount: Int
    public let usableBeforePairActivation: Bool
    public let observedAt: Int64

    public init(
        format: PIDFormat, formatOrdinal: Int, configurationID: String, credentialEndpoint: String,
        targetKeyJKT: String, cNonce: String, kaNonce: String, kaTargetKeyJKT: String,
        proofNonce: String, proofJWKJKT: String, proofCount: Int, wiaDigest: String,
        accessTokenDigest: String, credentialDPoPJKT: String, credentialDigest: String,
        credentialCount: Int, usableBeforePairActivation: Bool, observedAt: Int64
    ) {
        self.format = format
        self.formatOrdinal = formatOrdinal
        self.configurationID = configurationID
        self.credentialEndpoint = credentialEndpoint
        self.targetKeyJKT = targetKeyJKT
        self.cNonce = cNonce
        self.kaNonce = kaNonce
        self.kaTargetKeyJKT = kaTargetKeyJKT
        self.proofNonce = proofNonce
        self.proofJWKJKT = proofJWKJKT
        self.proofCount = proofCount
        self.wiaDigest = wiaDigest
        self.accessTokenDigest = accessTokenDigest
        self.credentialDPoPJKT = credentialDPoPJKT
        self.credentialDigest = credentialDigest
        self.credentialCount = credentialCount
        self.usableBeforePairActivation = usableBeforePairActivation
        self.observedAt = observedAt
    }
}

public struct PIDPairActivationReceipt: Equatable {
    public let issuanceTransactionID: String
    public let runID: String
    public let mdocCredentialDigest: String
    public let sdJWTCredentialDigest: String
    public let mdocTargetKeyJKT: String
    public let sdJWTTargetKeyJKT: String
    public let pairBindingDigest: String
    public let receiptDigest: String
    public let activatedAt: Int64
    public let expiresAt: Int64
    public let gateLiftCount: Int

    public init(
        issuanceTransactionID: String, runID: String, mdocCredentialDigest: String,
        sdJWTCredentialDigest: String, mdocTargetKeyJKT: String, sdJWTTargetKeyJKT: String,
        pairBindingDigest: String, receiptDigest: String, activatedAt: Int64,
        expiresAt: Int64, gateLiftCount: Int
    ) {
        self.issuanceTransactionID = issuanceTransactionID
        self.runID = runID
        self.mdocCredentialDigest = mdocCredentialDigest
        self.sdJWTCredentialDigest = sdJWTCredentialDigest
        self.mdocTargetKeyJKT = mdocTargetKeyJKT
        self.sdJWTTargetKeyJKT = sdJWTTargetKeyJKT
        self.pairBindingDigest = pairBindingDigest
        self.receiptDigest = receiptDigest
        self.activatedAt = activatedAt
        self.expiresAt = expiresAt
        self.gateLiftCount = gateLiftCount
    }
}

public struct PIDClientSnapshot: Equatable {
    public let state: PIDTransactionState
    public let parCount: Int
    public let tokenCount: Int
    public let invalidNonceRecoveryCount: Int
    public let pendingCredentialCount: Int
    public let activeCredentialCount: Int
    public let compensationCount: Int
}

public enum PIDContract {
    public static let contractID = "CTR-002"
    public static let maximumInvalidNonceRecoveries = 1
    public static let exactFormatOrder: [PIDFormat] = [.mdoc, .sdJWTVC]
    public static let configurationByFormat: [PIDFormat: String] = [
        .mdoc: "pid_mdoc_v1",
        .sdJWTVC: "pid_sd_jwt_vc_v1",
    ]
}

/// A WIA PoP signs with the unit key bound by the provider's WIA. The caller
/// supplies that already-admitted public key and its client and audience.
public enum WIAProofOfPossession {
    public static let type = "oauth-client-attestation-pop+jwt"

    public static func sign(
        clientID: String, audience: String, issuedAt: Int64, expectedKey: WalletECPublicKey,
        unitKeyID: String, hardware: any PhysicalSecureEnclaveBridge
    ) throws -> Data {
        try WalletEncoding.requireVisibleASCII(clientID, bytes: 1...512, field: "WIA PoP issuer")
        try WalletEncoding.requireVisibleASCII(audience, bytes: 1...512, field: "WIA PoP audience")
        let handle = try hardware.openKey(id: unitKeyID, purpose: .unit)
        let spki = try hardware.publicKey(for: handle)
        try requireContract(spki == expectedKey.spkiDER, "WIA PoP unit binding mismatch")
        let claims: [String: Any] = ["iss": clientID, "aud": audience, "iat": issuedAt, "jti": try walletReference()]
        return try WalletFixtureJWS.sign(type: type, claims: claims) {
            try ECDSASignatureCodec.derToRawLowS(hardware.signFresh($0, with: handle))
        }
    }
}

public final class PIDIssuanceClient {
    private let transaction: PIDAuthorizationTokenTransaction
    private var pending: [PIDCredentialExchange] = []
    private var activeReceipt: PIDPairActivationReceipt?
    private var recoveryCount = 0
    private var compensationCount = 0
    private var recoverySource: PIDCredentialExchange?
    public private(set) var state = PIDTransactionState.tokenReady

    public init(transaction: PIDAuthorizationTokenTransaction) throws {
        self.transaction = transaction
        try requireID128(transaction.authorizationRequestID, field: "authorization request")
        try requireID128(transaction.issuanceTransactionID, field: "issuance transaction")
        try requireID128(transaction.runID, field: "run_id")
        try requireDigest(transaction.authorizationBindingDigest, field: "authorization binding")
        try requireDigest(transaction.wiaDigest, field: "WIA digest")
        try requireDigest(transaction.accessTokenDigest, field: "access token digest")
        try requireChallenge256(transaction.ordinaryDPoPJKT, field: "ordinary DPoP JKT")
        try requireChallenge256(transaction.proofOfAgeFamilyDPoPJKT, field: "PoA DPoP JKT")
        try requireContract(transaction.ordinaryDPoPJKT != transaction.proofOfAgeFamilyDPoPJKT, "one DPoP key cannot serve both roles")
        try requireContract(transaction.parCount == 1 && transaction.tokenCount == 1, "PID requires one PAR/token transaction")
        try requireContract(transaction.issuedAt < transaction.expiresAt, "invalid token lifetime")
        state = .mdocPending
    }

    public func submit(_ exchange: PIDCredentialExchange, outcome: PIDCredentialOutcome) throws {
        try requireContract(state == .mdocPending || state == .sdJWTPending, "PID format subflow is not pending")
        let expectedFormat = PIDContract.exactFormatOrder[pending.count]
        try requireContract(exchange.format == expectedFormat, "PID format order is mdoc then SD-JWT VC")
        try validate(exchange)

        if let source = recoverySource {
            try requireContract(source.format == exchange.format, "recovery changed affected format")
            try requireContract(source.targetKeyJKT == exchange.targetKeyJKT, "recovery changed the still-unissued target key")
            try requireContract(
                source.cNonce != exchange.cNonce && source.kaNonce != exchange.kaNonce && source.proofNonce != exchange.proofNonce,
                "invalid_nonce recovery must use fresh nonce-bound material"
            )
            try requireContract(
                source.wiaDigest == exchange.wiaDigest && source.accessTokenDigest == exchange.accessTokenDigest,
                "invalid_nonce recovery repeated or changed the authorization/token transaction"
            )
        }

        if outcome == .authenticatedInvalidNonceNoSideEffects {
            guard recoveryCount < PIDContract.maximumInvalidNonceRecoveries else {
                terminalizeAndCompensate()
                throw WalletContractError.rejected("second invalid_nonce terminates PID issuance")
            }
            recoveryCount += 1
            recoverySource = exchange
            return
        }

        recoverySource = nil
        pending.append(exchange)
        state = pending.count == 1 ? .sdJWTPending : .pairPending
    }

    public func activate(
        receipt: PIDPairActivationReceipt,
        trustedNow: Int64
    ) throws -> PIDPairActivationReceipt {
        try requireContract(state == .pairPending || activeReceipt != nil, "complete pending PID pair required")
        if let prior = activeReceipt {
            try requireContract(prior == receipt, "conflicting PID activation replay")
            return prior
        }
        try requireContract(pending.count == 2, "atomic PID activation requires both formats")
        let mdoc = pending[0]
        let sdJWT = pending[1]
        try requireContract(
            receipt.issuanceTransactionID == transaction.issuanceTransactionID && receipt.runID == transaction.runID,
            "PID receipt transaction/run mismatch"
        )
        try requireContract(
            receipt.mdocCredentialDigest == mdoc.credentialDigest &&
                receipt.sdJWTCredentialDigest == sdJWT.credentialDigest &&
                receipt.mdocTargetKeyJKT == mdoc.targetKeyJKT &&
                receipt.sdJWTTargetKeyJKT == sdJWT.targetKeyJKT,
            "PID receipt pair/key binding mismatch"
        )
        try requireDigest(receipt.pairBindingDigest, field: "pair binding")
        try requireDigest(receipt.receiptDigest, field: "pair receipt")
        try requireContract(receipt.gateLiftCount == 1, "PID pair gate must lift exactly once")
        try requireContract(
            receipt.activatedAt <= trustedNow && trustedNow < receipt.expiresAt &&
                receipt.expiresAt == receipt.activatedAt + 86_400,
            "PID pair receipt is expired or has wrong lifetime"
        )
        activeReceipt = receipt
        state = .active
        return receipt
    }

    public func cancelOrCrash() {
        terminalizeAndCompensate()
    }

    public func snapshot() -> PIDClientSnapshot {
        PIDClientSnapshot(
            state: state,
            parCount: transaction.parCount,
            tokenCount: transaction.tokenCount,
            invalidNonceRecoveryCount: recoveryCount,
            pendingCredentialCount: pending.count,
            activeCredentialCount: activeReceipt == nil ? 0 : 2,
            compensationCount: compensationCount
        )
    }

    private func validate(_ exchange: PIDCredentialExchange) throws {
        try requireContract(exchange.formatOrdinal == PIDContract.exactFormatOrder.firstIndex(of: exchange.format), "wrong PID format ordinal")
        try requireContract(exchange.configurationID == PIDContract.configurationByFormat[exchange.format], "wrong PID configuration")
        try requireContract(
            exchange.credentialEndpoint == "https://pid.bg-open-wallet.test/openid4vci/\(transaction.runID)/credential",
            "wrong PID Credential Endpoint"
        )
        try requireChallenge256(exchange.targetKeyJKT, field: "PID target key JKT")
        try requireChallenge256(exchange.cNonce, field: "PID c_nonce")
        try requireContract(exchange.kaNonce == exchange.cNonce && exchange.proofNonce == exchange.cNonce, "KA/proof nonce binding mismatch")
        try requireContract(
            exchange.kaTargetKeyJKT == exchange.targetKeyJKT && exchange.proofJWKJKT == exchange.targetKeyJKT,
            "KA/proof target key binding mismatch"
        )
        try requireContract(exchange.proofCount == 1 && exchange.credentialCount == 1, "each PID format requires one proof and one credential")
        try requireContract(
            exchange.wiaDigest == transaction.wiaDigest && exchange.accessTokenDigest == transaction.accessTokenDigest,
            "PID WIA/token binding mismatch"
        )
        try requireContract(exchange.credentialDPoPJKT == transaction.ordinaryDPoPJKT, "PID credential request used wrong DPoP key")
        try requireDigest(exchange.credentialDigest, field: "PID credential")
        try requireContract(!exchange.usableBeforePairActivation, "individual PID format became usable before pair activation")
        try requireContract(
            transaction.issuedAt <= exchange.observedAt && exchange.observedAt < transaction.expiresAt,
            "PID token or WIA expired"
        )
    }

    private func terminalizeAndCompensate() {
        if !pending.isEmpty { compensationCount += pending.count }
        pending.removeAll(keepingCapacity: false)
        recoverySource = nil
        activeReceipt = nil
        state = .terminated
    }
}
