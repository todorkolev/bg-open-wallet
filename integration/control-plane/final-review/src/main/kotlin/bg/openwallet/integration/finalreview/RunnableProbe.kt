package bg.openwallet.integration.finalreview

private const val RUNNABLE_PROBE_MARKER = "main object expression executed"

/** Executes a non-capturing object expression and returns its emitted class. */
internal fun exercisedRunnableObjectExpressionClass(): Class<*> {
    val runnable = object : Runnable {
        override fun run() {
            throw IllegalArgumentException(RUNNABLE_PROBE_MARKER)
        }
    }
    val executed = try {
        runnable.run()
        false
    } catch (failure: IllegalArgumentException) {
        failure.message == RUNNABLE_PROBE_MARKER
    }
    if (!executed) throw IllegalArgumentException("main object expression did not execute")
    return runnable.javaClass
}
