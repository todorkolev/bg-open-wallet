package bg.openwallet.androidwallet

object ActiveClientRoutes {
    // Closed allowlist: SVC-WUS and generic-attestation routes are absent by construction.
    val exact = setOf(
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
        "SVC_VERIFIER_ONLINE_PRESENTATION",
        "APP_VERIFIER_PROXIMITY_PRESENTATION",
        "PKG_TESTKIT_SYNTHETIC_SIGNING_CA",
        "SVC_VAL_SYNTHETIC_SIGNING",
        "APP_SELFCARE_RECOVERY_HANDOFF",
        "ADP_SUPPORT_HANDOFF",
        "CONTROLLER_RIGHTS_HANDOFF",
    )
}

data class FailClosedAttempt(
    val route: String,
    val crashFree: Boolean,
    val unexpired: Boolean,
    val notCancelled: Boolean,
    val freshRequest: Boolean,
    val bindingMatches: Boolean,
    val stateCoherent: Boolean,
    val remainingSeconds: Long,
    val requiredRemainingSeconds: Long,
)

data class FailClosedResult(
    val accepted: Boolean,
    val externalCallCount: Int,
    val durableWriteCount: Int,
    val leakedMaterialCount: Int,
    val reason: String,
)

class EphemeralProtocolSecrets(material: List<ByteArray>) {
    private val material = material.map(ByteArray::copyOf).toMutableList()
    private val destructionWitness = this.material.toList()

    fun destroy() {
        material.forEach { it.fill(0) }
        material.clear()
    }

    fun retainedMaterialCount(): Int = material.size

    internal fun destructionWitnessForTest(): List<ByteArray> = destructionWitness
}

object FlowSafetyBoundary {
    fun execute(attempt: FailClosedAttempt, epoch: ProofOfAgeEpochClient): FailClosedResult {
        val reason = when {
            attempt.route !in ActiveClientRoutes.exact -> "disabled route"
            !attempt.crashFree -> "crash"
            !attempt.unexpired -> "expiry"
            !attempt.notCancelled -> "cancellation"
            !attempt.freshRequest -> "replay"
            !attempt.bindingMatches -> "wrong binding"
            !attempt.stateCoherent -> "mixed state"
            attempt.remainingSeconds < attempt.requiredRemainingSeconds -> "insufficient teardown time"
            else -> null
        }
        if (reason != null) {
            epoch.failClosed()
            return FailClosedResult(false, 0, 0, epoch.snapshot().targetKeyCount, reason)
        }
        return FailClosedResult(true, 1, 1, 0, "accepted")
    }
}

object GeneratedContractSurface {
    val operations = mapOf(
        "CTR-001" to setOf(
            "INSTALL_WALLET_UNIT",
            "ACTIVATE_WALLET_UNIT",
            "RECONCILE_WALLET_UNIT_ACTIVATION",
            "ISSUE_ONE_PROCESS_WIA",
            "ISSUE_PID_NONCE_BOUND_KA",
            "ISSUE_POA_30_KEY_NONCE_BOUND_KA",
            "CHANGE_WALLET_UNIT_STATUS",
        ),
        "CTR-002" to setOf(
            "VERIFY_ANDROID_CALLBACK_ASSOCIATION",
            "VERIFY_IOS_CALLBACK_ASSOCIATION",
            "SUBMIT_PID_PAR",
            "CONSUME_PID_AUTHORIZATION_CALLBACK",
            "EXCHANGE_PID_AUTHORIZATION_CODE",
            "OBTAIN_PID_MDOC_C_NONCE",
            "OBTAIN_PID_SD_JWT_VC_C_NONCE",
            "ISSUE_PID_MDOC_CREDENTIAL",
            "ISSUE_PID_SD_JWT_VC_CREDENTIAL",
            "COMPLETE_ORDERED_PID_CREDENTIAL_SEQUENCE",
            "RESTART_ONE_PID_FORMAT_AFTER_INVALID_NONCE",
            "COMPENSATE_PARTIAL_PID_RESULT",
            "ACTIVATE_PID_PAIR_ATOMICALLY",
            "ISSUE_WALLET_TO_ATTESTATION_GRANT",
        ),
        "CTR-010" to setOf(
            "PUBLISH_SIGNED_STATUS_LIST",
            "ALLOCATE_STATUS_INDEX_CAS",
            "PUBLISH_PID_PAIR_STATUS_SNAPSHOT",
            "REGISTER_WIA_KA_TO_30_POA_ASSOCIATION",
            "CASCADE_STATUS_INVALIDATION",
        ),
        "CTR-025" to setOf("VERIFY_NO_ROUTE"),
        "CTR-026" to setOf(
            "REQUEST_30_POA_CREDENTIALS_ON_STANDARD_ENDPOINT",
            "REGISTER_30_POA_STATUS_ASSOCIATION",
            "RETURN_EXACT_30_POA_CREDENTIALS",
        ),
        "CTR-043" to setOf(
            "RETURN_DEVICE_CAPABILITY_EVIDENCE",
            "EXECUTE_DEVICE_KEY_OPERATION",
            "AUTHORIZE_DEVICE_OPERATION",
            "EXECUTE_READER_AUTH_OPERATION",
        ),
    )
}
