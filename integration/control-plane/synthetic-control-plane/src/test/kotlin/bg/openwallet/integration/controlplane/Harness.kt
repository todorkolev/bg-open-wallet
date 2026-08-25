package bg.openwallet.integration.controlplane

import bg.openwallet.infra.keys.KeyBrokerRefusalException
import bg.openwallet.infra.keys.KeyBrokerRefusalReason

internal var currentTest: String = "<none>"
internal val assertionCounts = LinkedHashMap<String, Int>()

internal fun checkThat(value: Boolean, message: String) {
    assertionCounts[currentTest] = (assertionCounts[currentTest] ?: 0) + 1
    if (!value) throw AssertionError("[$currentTest] $message")
}

internal fun expectComposition(reason: CompositionRejectionReason, operation: () -> Unit) {
    val actual = try {
        operation()
        null
    } catch (failure: CompositionRejection) {
        failure.reason
    }
    checkThat(actual == reason, "expected composition refusal $reason, got ${actual ?: "none"}")
}

internal fun expectPrivilege(reason: PrivilegedRejectionReason, operation: () -> Unit) {
    val actual = try {
        operation()
        null
    } catch (failure: PrivilegedRejection) {
        failure.reason
    }
    checkThat(actual == reason, "expected privilege refusal $reason, got ${actual ?: "none"}")
}

internal fun expectKey(reason: KeyBrokerRefusalReason, operation: () -> Unit) {
    val actual = try {
        operation()
        null
    } catch (failure: KeyBrokerRefusalException) {
        failure.reason
    }
    checkThat(actual == reason, "expected key refusal $reason, got ${actual ?: "none"}")
}

internal fun expectRestore(operation: () -> Unit) {
    val rejected = try {
        operation()
        false
    } catch (_: RestoreRejection) {
        true
    }
    checkThat(rejected, "invalid restore was accepted")
}
