package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.ActivationReceipt
import bg.openwallet.androidwallet.ActivationWireRequest
import bg.openwallet.androidwallet.AndroidActivationEvidenceBridge
import bg.openwallet.androidwallet.WalletUnitActivationClient
import bg.openwallet.androidwallet.WalletUnitActivationState
import bg.openwallet.androidwallet.demo.SyntheticCorePrimitives
import bg.openwallet.synthetic.wallet.b64
import bg.openwallet.synthetic.wallet.digest
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.json
import bg.openwallet.synthetic.wallet.reference
import bg.openwallet.synthetic.wallet.sha

/** Separate key pairs model the synthetic device and independent recovery authenticator. */
internal class DemoActivationEvidence(
    private val now: Long,
    val account: String = reference(),
) : AndroidActivationEvidenceBridge {
    private val device = p256()
    private val recovery = p256()
    private val unit = reference()
    private val requestId = reference()
    private val challenge = reference(32)
    private val binding = digest(json(listOf(account, unit, requestId, challenge)))

    override fun freshKeystoreUserControlEvidence(): Map<String, String> {
        val proof = signedEvidence(device, "device-user-control")
        return mapOf(
            "keystore_key_digest" to digest(device.public.encoded),
            "selected_keystore_evidence_digest" to digest(json(listOf("synthetic-keystore", binding))),
            "selected_keystore_result" to "PASS",
            "user_control_challenge" to challenge,
            "user_control_proof_digest" to digest(proof),
            "user_control_result" to "PASS",
            "future_attestation_capability" to "AUTHORIZED",
        )
    }

    override fun independentWebAuthnEvidence(): Map<String, String> {
        val proof = signedEvidence(recovery, "https://selfcare.bg-open-wallet.test")
        return mapOf(
            "webauthn_credential_id" to b64(sha(recovery.public.encoded).copyOf(16)),
            "webauthn_rp_id" to "selfcare.bg-open-wallet.test",
            "webauthn_origin" to "https://selfcare.bg-open-wallet.test",
            "webauthn_user_verification" to "VERIFIED",
            "webauthn_confirmation_digest" to digest(proof),
            "independent_recovery_enrollment" to "CONFIRMED",
            "recovery_enrollment_receipt_digest" to digest(json(listOf(binding, b64(proof)))),
        )
    }

    fun request(deviceEvidence: Map<String, String>, recoveryEvidence: Map<String, String>) =
        ActivationWireRequest(
            deviceEvidence + recoveryEvidence + mapOf(
                "account_handle" to account,
                "unit_handle" to unit,
                "activation_request_id" to requestId,
                "activation_binding_digest" to binding,
                "activation_attempt" to "1",
                "challenge_issued_at" to utc(now),
                "challenge_expires_at" to utc(now + 300),
                "idempotency_disposition" to "FIRST_COMMIT",
                "project_activation_phase" to "COMMITTED",
                "arf_resulting_state" to "OPERATIONAL",
                "activation_receipt_digest" to digest(json(deviceEvidence + recoveryEvidence + ("binding" to binding))),
                "credential_flow_wia_count" to "0",
                "credential_flow_ka_count" to "0",
                "cancelled" to "false",
                "abandoned" to "false",
            ),
        )

    private fun signedEvidence(key: java.security.KeyPair, domain: String): ByteArray {
        val payload = json(listOf(domain, binding, challenge))
        val proof = SyntheticCorePrimitives.sign(key.private, payload)
        check(SyntheticCorePrimitives.verify(key.public, payload, proof))
        return proof
    }
}

internal class DemoActivation(
    private val now: () -> Long,
    receipt: ActivationReceipt?,
    restoredState: WalletUnitActivationState,
) {
    private var client = WalletUnitActivationClient().apply {
        when {
            receipt != null -> recoverAfterCrash(receipt)
            restoredState == WalletUnitActivationState.CANCELLED_NON_OPERATIONAL -> cancel()
            restoredState == WalletUnitActivationState.FAILED_NON_OPERATIONAL -> recoverAfterCrash(null)
        }
    }
    var committedIdentity: Pair<String, String>? = null
        private set
    private var evidence: DemoActivationEvidence? = null
    private var device: Map<String, String>? = null
    private var recovery: Map<String, String>? = null
    var progress = ActivationProgress(client.state, if (receipt == null) ActivationStep.DEVICE else ActivationStep.COMPLETE, receipt)
        private set

    fun begin(): ActivationProgress {
        check(client.state != WalletUnitActivationState.OPERATIONAL)
        client = WalletUnitActivationClient()
        evidence = DemoActivationEvidence(now())
        device = requireNotNull(evidence).freshKeystoreUserControlEvidence()
        recovery = null
        return ActivationProgress(client.state, ActivationStep.RECOVERY).also { progress = it }
    }

    fun confirm(): ActivationProgress {
        check(progress.step == ActivationStep.RECOVERY)
        recovery = requireNotNull(evidence).independentWebAuthnEvidence()
        return progress.copy(step = ActivationStep.COMPLETE).also { progress = it }
    }

    fun finish(fail: Boolean): ActivationProgress {
        check(progress.step == ActivationStep.COMPLETE && progress.receipt == null)
        val valid = requireNotNull(evidence).request(requireNotNull(device), requireNotNull(recovery))
        val request = if (fail) valid.copy(fields = valid.fields + ("user_control_result" to "FAIL")) else valid
        val next = try {
            val receipt = client.activate(request, now())
            committedIdentity = requireNotNull(evidence).account to requireNotNull(device).getValue("keystore_key_digest")
            ActivationProgress(client.state, ActivationStep.COMPLETE, receipt)
        } catch (_: IllegalArgumentException) {
            ActivationProgress(client.recoverAfterCrash(null), issue = ActivationIssue.BOOTSTRAP_FAILED)
        }
        clearEvidence()
        return next.also { progress = it }
    }

    fun replay(): ActivationProgress {
        val receipt = requireNotNull(progress.receipt)
        val replay = DemoActivationEvidence(now())
        val request = replay.request(replay.freshKeystoreUserControlEvidence(), replay.independentWebAuthnEvidence())
        val conflicting = request.copy(fields = request.fields + mapOf(
            "activation_request_id" to receipt.activationRequestId,
            "idempotency_disposition" to "SAME_COMMITTED_RESULT",
        ))
        check(runCatching { client.activate(conflicting, now()) }.exceptionOrNull() is IllegalArgumentException)
        return progress.copy(issue = ActivationIssue.REPLAY_REJECTED).also { progress = it }
    }

    fun cancel(): ActivationProgress {
        client.cancel()
        clearEvidence()
        return ActivationProgress(client.state).also { progress = it }
    }

    private fun clearEvidence() {
        evidence = null
        device = null
        recovery = null
    }
}
