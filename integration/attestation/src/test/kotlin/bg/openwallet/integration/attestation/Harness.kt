package bg.openwallet.integration.attestation

import bg.openwallet.attestationprovider.FailureReason as AttestFailureReason
import bg.openwallet.attestationprovider.ProtocolFailure as AttestProtocolFailure

internal var currentTest: String = "<none>"
internal val assertionCounts = linkedMapOf<String, Int>()
internal val exercisedAttestationReasons = linkedSetOf<AttestFailureReason>()

internal fun checkThat(value: Boolean, message: String) {
    assertionCounts[currentTest] = (assertionCounts[currentTest] ?: 0) + 1
    if (!value) throw AssertionError("[$currentTest] $message")
}

internal fun expectAttest(reason: AttestFailureReason, action: () -> Unit) {
    val actual = try { action(); null } catch (failure: AttestProtocolFailure) { failure.reason }
    checkThat(actual == reason, "expected attestation refusal $reason, got ${actual ?: "none"}")
    if (actual != null) exercisedAttestationReasons += actual
}

internal fun expectComposition(reason: CompositionRejectionReason, action: () -> Unit) {
    val actual = try { action(); null } catch (failure: CompositionRejection) { failure.reason }
    checkThat(actual == reason, "expected composition refusal $reason, got ${actual ?: "none"}")
}
