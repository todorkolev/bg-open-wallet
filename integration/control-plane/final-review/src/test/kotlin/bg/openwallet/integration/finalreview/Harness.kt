package bg.openwallet.integration.finalreview

internal var currentTest: String = "<none>"
internal val assertionCounts = LinkedHashMap<String, Int>()

/**
 * Every refusal a test actually observed, in order.
 *
 * The `PROOF` lines print this list rather than a hand-written count, so no
 * token on a proof line can claim a refusal the run did not produce.
 */
private val observedRefusals = LinkedHashMap<String, MutableList<FinalReviewRejectionReason>>()

internal fun refusals(): List<FinalReviewRejectionReason> = observedRefusals[currentTest].orEmpty()

/** Every refusal reason the whole suite provoked, for the coverage check. */
private val everyObservedReason = LinkedHashSet<FinalReviewRejectionReason>()

internal fun observedReasons(): Set<FinalReviewRejectionReason> = everyObservedReason

private fun record(reason: FinalReviewRejectionReason?) {
    if (reason != null) {
        observedRefusals.getOrPut(currentTest) { mutableListOf() } += reason
        everyObservedReason += reason
    }
}

internal fun checkThat(value: Boolean, label: String) {
    assertionCounts[currentTest] = (assertionCounts[currentTest] ?: 0) + 1
    if (!value) throw AssertionError("[$currentTest] $label")
}

internal class CapturedRefusal(
    val reason: FinalReviewRejectionReason,
    val detail: String,
)

/** The single test-side catch boundary. Every caller still has to pin a reason. */
internal fun captureRejection(operation: () -> Unit): CapturedRefusal? = try {
    operation()
    null
} catch (failure: FinalReviewRejection) {
    CapturedRefusal(failure.reason, failure.detail)
}

private fun requireExactRejection(
    expected: FinalReviewRejectionReason,
    label: String,
    refusal: CapturedRefusal?,
) {
    checkThat(
        refusal?.reason == expected,
        "$label: expected $expected, got ${refusal?.reason ?: "no refusal"} (${refusal?.detail.orEmpty()})",
    )
}

/**
 * Runs [operation] and requires it to refuse with exactly [expected].
 *
 * Only [FinalReviewRejection] is caught. An `AssertionError`, an
 * `IllegalArgumentException` leaking from the parser or any other throwable
 * escapes to the harness, so a helper can never absorb the failure it is
 * supposed to observe.
 */
internal fun expectRejection(
    expected: FinalReviewRejectionReason,
    label: String,
    operation: () -> Unit,
) {
    val refusal = captureRejection(operation)
    record(refusal?.reason)
    requireExactRejection(expected, label, refusal)
}

/**
 * Self-test for the catch allowance and the exact-reason contract.
 *
 * The operation runs in a thread whose uncaught-exception handler records what
 * escaped, so this test introduces no second catch allowance of its own.
 */
internal fun testRefusalHarnessContract() {
    fun escaped(operation: () -> Unit): Throwable? {
        var failure: Throwable? = null
        val thread = Thread(operation, "final-review-harness-self-test")
        thread.uncaughtExceptionHandler = Thread.UncaughtExceptionHandler { _, thrown -> failure = thrown }
        thread.start()
        thread.join(30_000)
        checkThat(!thread.isAlive, "the harness self-test thread did not terminate")
        return failure
    }

    val mismatch = escaped {
        expectRejection(
            FinalReviewRejectionReason.WRONG_RUN,
            "deliberately wrong reason",
        ) { throw FinalReviewRejection(FinalReviewRejectionReason.CALLER_PIN_MISMATCH, "self-test") }
    }
    checkThat(
        mismatch is AssertionError && mismatch.message.orEmpty().contains("expected WRONG_RUN, got CALLER_PIN_MISMATCH"),
        "the harness accepted the wrong refusal reason: ${mismatch?.javaClass?.name}:${mismatch?.message}",
    )
    val absent = escaped {
        expectRejection(FinalReviewRejectionReason.WRONG_RUN, "deliberately absent refusal") { }
    }
    checkThat(
        absent is AssertionError && absent.message.orEmpty().contains("got no refusal"),
        "the harness accepted an operation that did not refuse: ${absent?.javaClass?.name}:${absent?.message}",
    )
    val exact = escaped {
        expectRejection(FinalReviewRejectionReason.WRONG_RUN, "exact reason") {
            throw FinalReviewRejection(FinalReviewRejectionReason.WRONG_RUN, "self-test")
        }
    }
    checkThat(exact == null, "the harness rejected its exact reason: ${exact?.javaClass?.name}:${exact?.message}")
    val unrelated = escaped {
        expectRejection(FinalReviewRejectionReason.WRONG_RUN, "unrelated failure") {
            throw IllegalStateException("must escape")
        }
    }
    checkThat(
        unrelated is IllegalStateException && unrelated.message == "must escape",
        "the catch allowance swallowed an unrelated failure: ${unrelated?.javaClass?.name}:${unrelated?.message}",
    )
    println("PROOF refusal harness exact_mismatch=failed absent=failed exact=passed unrelated=escaped catches=1")
}
