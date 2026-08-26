package bg.openwallet.integration.onboarding

import bg.openwallet.pidprovider.FailureReason
import bg.openwallet.pidprovider.ProtocolFailure
import bg.openwallet.walletprovider.WalletProviderException

internal var currentTest: String = "<none>"
internal val assertionCounts = linkedMapOf<String, Int>()

internal fun checkThat(value: Boolean, message: String) {
    assertionCounts[currentTest] = (assertionCounts[currentTest] ?: 0) + 1
    if (!value) throw AssertionError("[$currentTest] $message")
}

internal fun expectPid(reason: FailureReason, action: () -> Unit) {
    val actual = try { action(); null } catch (failure: ProtocolFailure) { failure.reason }
    checkThat(actual == reason, "expected PID refusal $reason, got ${actual ?: "none"}")
}

internal fun expectWallet(code: String, action: () -> Unit) {
    val actual = try { action(); null } catch (failure: WalletProviderException) { failure.code }
    checkThat(actual == code, "expected wallet refusal $code, got ${actual ?: "none"}")
}

internal fun expectComposition(reason: CompositionRejectionReason, action: () -> Unit) {
    val actual = try { action(); null } catch (failure: CompositionRejection) { failure.reason }
    checkThat(actual == reason, "expected composition refusal $reason, got ${actual ?: "none"}")
}
