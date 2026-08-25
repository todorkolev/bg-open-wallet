public enum ActiveIOSClientRoutes {
    /// Closed allowlist: active SVC-WUS and generic-attestation operations do
    /// not exist. Unknown routes are rejected before any call or durable write.
    public static let exact: Set<String> = [
        "SVC_WP_ACTIVATION",
        "SVC_WP_ISSUANCE_ATTESTATIONS",
        "SVC_PID_AUTHORIZATION",
        "SVC_PID_TOKEN",
        "SVC_PID_NONCE",
        "SVC_PID_CREDENTIAL",
        "SVC_PID_PAIR_ACTIVATION",
        "SVC_PID_POA_GRANT",
        "SVC_ATTEST_POA_NONCE",
        "SVC_ATTEST_POA_CREDENTIAL",
        "SVC_STATUS_POA_RETIREMENT",
    ]
}

public struct FailClosedAttempt: Equatable {
    public let route: String
    public let crashFree: Bool
    public let unexpired: Bool
    public let notCancelled: Bool
    public let freshRequest: Bool
    public let bindingMatches: Bool
    public let stateCoherent: Bool
    public let remainingSeconds: Int64
    public let requiredRemainingSeconds: Int64

    public init(
        route: String, crashFree: Bool, unexpired: Bool, notCancelled: Bool,
        freshRequest: Bool, bindingMatches: Bool, stateCoherent: Bool,
        remainingSeconds: Int64, requiredRemainingSeconds: Int64
    ) {
        self.route = route
        self.crashFree = crashFree
        self.unexpired = unexpired
        self.notCancelled = notCancelled
        self.freshRequest = freshRequest
        self.bindingMatches = bindingMatches
        self.stateCoherent = stateCoherent
        self.remainingSeconds = remainingSeconds
        self.requiredRemainingSeconds = requiredRemainingSeconds
    }
}

public struct FailClosedResult: Equatable {
    public let accepted: Bool
    public let externalCallCount: Int
    public let durableWriteCount: Int
    public let leakedMaterialCount: Int
    public let reason: String
}

public enum FlowSafetyBoundary {
    public static func execute(
        attempt: FailClosedAttempt,
        epoch: ProofOfAgeEpochClient
    ) -> FailClosedResult {
        let reason: String? = if !ActiveIOSClientRoutes.exact.contains(attempt.route) {
            "disabled route"
        } else if !attempt.crashFree {
            "crash"
        } else if !attempt.unexpired {
            "expiry"
        } else if !attempt.notCancelled {
            "cancellation"
        } else if !attempt.freshRequest {
            "replay"
        } else if !attempt.bindingMatches {
            "wrong binding"
        } else if !attempt.stateCoherent {
            "mixed state"
        } else if attempt.remainingSeconds < attempt.requiredRemainingSeconds {
            "insufficient teardown time"
        } else {
            nil
        }
        guard let reason else {
            return FailClosedResult(
                accepted: true, externalCallCount: 1, durableWriteCount: 1,
                leakedMaterialCount: 0, reason: "accepted"
            )
        }
        epoch.failClosed()
        return FailClosedResult(
            accepted: false, externalCallCount: 0, durableWriteCount: 0,
            leakedMaterialCount: epoch.snapshot().targetKeyCount, reason: reason
        )
    }
}

public enum GeneratedIOSContractSurface {
    public static let operations: [String: Set<String>] = [
        "CTR-001": [
            "INSTALL_WALLET_UNIT", "ACTIVATE_WALLET_UNIT", "RECONCILE_WALLET_UNIT_ACTIVATION",
            "ISSUE_ONE_PROCESS_WIA", "ISSUE_PID_NONCE_BOUND_KA", "ISSUE_POA_30_KEY_NONCE_BOUND_KA",
            "CHANGE_WALLET_UNIT_STATUS",
        ],
        "CTR-002": [
            "VERIFY_ANDROID_CALLBACK_ASSOCIATION", "VERIFY_IOS_CALLBACK_ASSOCIATION", "SUBMIT_PID_PAR",
            "CONSUME_PID_AUTHORIZATION_CALLBACK", "EXCHANGE_PID_AUTHORIZATION_CODE", "OBTAIN_PID_MDOC_C_NONCE",
            "OBTAIN_PID_SD_JWT_VC_C_NONCE", "ISSUE_PID_MDOC_CREDENTIAL", "ISSUE_PID_SD_JWT_VC_CREDENTIAL",
            "COMPLETE_ORDERED_PID_CREDENTIAL_SEQUENCE", "RESTART_ONE_PID_FORMAT_AFTER_INVALID_NONCE",
            "COMPENSATE_PARTIAL_PID_RESULT", "ACTIVATE_PID_PAIR_ATOMICALLY", "ISSUE_WALLET_TO_ATTESTATION_GRANT",
        ],
        "CTR-010": [
            "PUBLISH_SIGNED_STATUS_LIST", "ALLOCATE_STATUS_INDEX_CAS", "PUBLISH_PID_PAIR_STATUS_SNAPSHOT",
            "REGISTER_WIA_KA_TO_30_POA_ASSOCIATION", "CASCADE_STATUS_INVALIDATION",
        ],
        "CTR-025": ["VERIFY_NO_ROUTE"],
        "CTR-026": [
            "REQUEST_30_POA_CREDENTIALS_ON_STANDARD_ENDPOINT", "REGISTER_30_POA_STATUS_ASSOCIATION",
            "RETURN_EXACT_30_POA_CREDENTIALS",
        ],
        "CTR-043": [
            "RETURN_DEVICE_CAPABILITY_EVIDENCE", "EXECUTE_DEVICE_KEY_OPERATION", "AUTHORIZE_DEVICE_OPERATION",
            "EXECUTE_READER_AUTH_OPERATION",
        ],
    ]
}
