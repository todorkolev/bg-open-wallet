package bg.openwallet.integration.onboarding

/** Minimal assertion hook required by the reused real-service PID flow harness. */
internal fun checkThat(value: Boolean, message: String) {
    if (!value) throw AssertionError(message)
}
