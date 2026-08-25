package bg.openwallet.androidwallet

import java.time.Instant
import java.time.format.DateTimeParseException

enum class WalletUnitActivationState { INSTALLED, OPERATIONAL, CANCELLED_NON_OPERATIONAL, FAILED_NON_OPERATIONAL }

data class ActivationWireRequest(val fields: Map<String, String>)

data class ActivationReceipt(
    val activationRequestId: String,
    val activationBindingDigest: String,
    val receiptDigest: String,
    val state: WalletUnitActivationState,
)

/**
 * Portable boundary for independent WebAuthn and fresh Android keystore/user-control evidence.
 * BGOW-001.48 owns physical WebAuthn, Keystore/StrongBox and OS-authorization evidence.
 */
interface AndroidActivationEvidenceBridge {
    fun independentWebAuthnEvidence(): Map<String, String>
    fun freshKeystoreUserControlEvidence(): Map<String, String>
}

object ActivationContract {
    const val CONTRACT_ID = "CTR-001"

    // An exact allowlist removes an activation-time credential WIA/KA extension point.
    val exactActivationFields = setOf(
        "account_handle",
        "unit_handle",
        "activation_request_id",
        "activation_binding_digest",
        "activation_attempt",
        "challenge_issued_at",
        "challenge_expires_at",
        "webauthn_credential_id",
        "webauthn_rp_id",
        "webauthn_origin",
        "webauthn_user_verification",
        "webauthn_confirmation_digest",
        "independent_recovery_enrollment",
        "recovery_enrollment_receipt_digest",
        "keystore_key_digest",
        "selected_keystore_evidence_digest",
        "selected_keystore_result",
        "user_control_challenge",
        "user_control_proof_digest",
        "user_control_result",
        "future_attestation_capability",
        "idempotency_disposition",
        "project_activation_phase",
        "arf_resulting_state",
        "activation_receipt_digest",
        "credential_flow_wia_count",
        "credential_flow_ka_count",
        "cancelled",
        "abandoned",
    )
}

class WalletUnitActivationClient {
    var state: WalletUnitActivationState = WalletUnitActivationState.INSTALLED
        private set
    private var committed: ActivationReceipt? = null

    fun activate(request: ActivationWireRequest, trustedNowEpochSecond: Long): ActivationReceipt {
        require(state == WalletUnitActivationState.INSTALLED || committed != null) { "activation is terminal" }
        require(request.fields.keys == ActivationContract.exactActivationFields) { "activation wire fields are not exact" }
        val fields = request.fields
        requireId128(fields.required("account_handle"), "account_handle")
        requireId128(fields.required("unit_handle"), "unit_handle")
        requireId128(fields.required("activation_request_id"), "activation_request_id")
        requireDigest(fields.required("activation_binding_digest"), "activation_binding_digest")
        fields.required("activation_attempt").toNonNegativeLongStrict("activation_attempt")
        requireId128(fields.required("webauthn_credential_id"), "webauthn_credential_id")
        require(fields.required("webauthn_rp_id") == "selfcare.bg-open-wallet.test") { "wrong WebAuthn RP" }
        require(fields.required("webauthn_origin") == "https://selfcare.bg-open-wallet.test") { "wrong WebAuthn origin" }
        require(fields.required("webauthn_user_verification") == "VERIFIED") { "WebAuthn user verification missing" }
        requireDigest(fields.required("webauthn_confirmation_digest"), "WebAuthn confirmation")
        require(fields.required("independent_recovery_enrollment") == "CONFIRMED") { "independent recovery missing" }
        requireDigest(fields.required("recovery_enrollment_receipt_digest"), "recovery receipt")
        requireDigest(fields.required("keystore_key_digest"), "keystore key")
        requireDigest(fields.required("selected_keystore_evidence_digest"), "keystore evidence")
        require(fields.required("selected_keystore_result") == "PASS") { "fresh keystore evidence failed" }
        requireChallenge256(fields.required("user_control_challenge"), "user control challenge")
        requireDigest(fields.required("user_control_proof_digest"), "user control proof")
        require(fields.required("user_control_result") == "PASS") { "fresh user control failed" }
        require(fields.required("future_attestation_capability") == "AUTHORIZED") { "future attestation not authorized" }
        require(fields.required("project_activation_phase") == "COMMITTED") { "activation project phase is not committed" }
        require(fields.required("arf_resulting_state") == "OPERATIONAL") { "activation result is not operational" }
        requireDigest(fields.required("activation_receipt_digest"), "activation receipt")
        require(fields.required("credential_flow_wia_count") == "0") { "activation-time WIA is prohibited" }
        require(fields.required("credential_flow_ka_count") == "0") { "activation-time KA is prohibited" }
        require(fields.required("cancelled") == "false" && fields.required("abandoned") == "false") {
            "cancelled or abandoned activation"
        }
        val issuedAt = fields.required("challenge_issued_at").toCanonicalUtcSecond("challenge_issued_at")
        val expiresAt = fields.required("challenge_expires_at").toCanonicalUtcSecond("challenge_expires_at")
        require(issuedAt <= trustedNowEpochSecond && trustedNowEpochSecond < expiresAt && expiresAt - issuedAt <= 300) {
            "keystore/user-control challenge is stale"
        }

        val prior = committed
        if (prior != null) {
            require(fields.required("idempotency_disposition") == "SAME_COMMITTED_RESULT") {
                "committed activation replay lacks idempotency disposition"
            }
            require(prior.activationRequestId == fields.required("activation_request_id") &&
                prior.activationBindingDigest == fields.required("activation_binding_digest") &&
                prior.receiptDigest == fields.required("activation_receipt_digest")) {
                "conflicting activation replay"
            }
            return prior
        }
        require(fields.required("idempotency_disposition") == "FIRST_COMMIT") { "first activation is not FIRST_COMMIT" }
        return ActivationReceipt(
            fields.required("activation_request_id"),
            fields.required("activation_binding_digest"),
            fields.required("activation_receipt_digest"),
            WalletUnitActivationState.OPERATIONAL,
        ).also {
            committed = it
            state = WalletUnitActivationState.OPERATIONAL
        }
    }

    fun cancel() {
        require(committed == null) { "committed activation cannot be cancelled" }
        state = WalletUnitActivationState.CANCELLED_NON_OPERATIONAL
    }

    fun recoverAfterCrash(committedReceipt: ActivationReceipt?): WalletUnitActivationState {
        if (committedReceipt == null) {
            committed = null
            state = WalletUnitActivationState.FAILED_NON_OPERATIONAL
        } else {
            require(committedReceipt.state == WalletUnitActivationState.OPERATIONAL) { "invalid activation receipt" }
            committed = committedReceipt
            state = WalletUnitActivationState.OPERATIONAL
        }
        return state
    }
}

internal fun Map<String, String>.required(name: String): String = requireNotNull(this[name]) { "missing $name" }

internal fun requireId128(value: String, label: String) {
    require(Encoding.decodeBase64Url(value, label).size == 16) { "$label must be 128 bits" }
}

internal fun requireChallenge256(value: String, label: String) {
    require(Encoding.decodeBase64Url(value, label).size == 32) { "$label must be 256 bits" }
}

internal fun requireDigest(value: String, label: String) {
    require(Regex("^[0-9a-f]{64}$").matches(value)) { "$label must be lowercase SHA-256" }
}

internal fun digestText(value: String): String = Encoding.lowercaseHex(Encoding.sha256(value.toByteArray()))

private fun String.toNonNegativeLongStrict(label: String): Long {
    require(Regex("^(0|[1-9][0-9]*)$").matches(this)) { "$label is not canonical seconds" }
    return toLong()
}

private fun String.toCanonicalUtcSecond(label: String): Long {
    require(Regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$").matches(this)) {
        "$label is not a canonical UTC-second timestamp"
    }
    return try {
        Instant.parse(this).epochSecond
    } catch (_: DateTimeParseException) {
        throw IllegalArgumentException("$label is not a valid UTC-second timestamp")
    }
}
