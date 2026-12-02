package bg.openwallet.adapters.notifications

private const val R3_TS = 1763203200L

private fun r3Rejected(block: () -> Unit): Boolean =
    try {
        block()
        false
    } catch (_: PrivacyPolicyViolationException) {
        true
    }

/** L13: EGN / LNCh split into digit groups by `-`, `_` or `.` is still a personal identifier. */
internal fun notificationRound3Tests() {
    // 7523169263: valid EGN (1875-03-16); 8506151239: valid EGN; 1234567893: valid LNCh.
    check(PrivacyGuard.isValidBulgarianEgn("7523169263")) { "test vector must be a valid EGN" }
    check(PrivacyGuard.isValidBulgarianEgn("8506151239")) { "test vector must be a valid EGN" }
    check(PrivacyGuard.isValidBulgarianLnch("1234567893")) { "test vector must be a valid LNCh" }
    val split = listOf(
        "evt_75_23_16_9263",
        "752316-9263",
        "corr-8506-1512-39",
        "ref_85.06.15.1239",
        "x_850615_1239_y",
        "tok_8_5_0_6_1_5_1_2_3_9",
        "id_75__23--16_9263",
        "tok_1234_567_893",
        "pre_9_75_23_16_9263_1",
    )
    for (value in split) {
        check(r3Rejected { PrivacyGuard.assertNoPiiPatterns("probe", value) }) { "delimited personal identifier accepted: $value" }
        check(r3Rejected { PrivacySafePayload(value, NotificationEventType.CREDENTIAL_ISSUANCE_READY, "corr_r3_0001", R3_TS) }) {
            "delimited personal identifier accepted as eventId: $value"
        }
        check(r3Rejected { PrivacySafePayload("evt_r3_0001", NotificationEventType.CREDENTIAL_ISSUANCE_READY, value, R3_TS) }) {
            "delimited personal identifier accepted as correlation id: $value"
        }
    }
    // Delimited digit groups that contain no valid EGN/LNCh window stay usable in opaque identifiers.
    // A group containing a hex letter breaks a numeric token run. The UUID below has one
    // all-decimal group and its tail has no contiguous ten-digit window.
    for (value in listOf("evt_2024_01_15", "req_12_34_56_78_90", "evt_2024_01_15_0001", "batch-17-42", "e5f5fc6f-0e5c-e2de-1413-6746863ae424")) {
        PrivacyGuard.validateOpaqueIdentifier("probe", value)
    }
    check(PrivacyGuard.collapsedDigitTokenRuns("evt_75__23--16_9263") == listOf("7523169263"))
    check(PrivacyGuard.collapsedDigitTokenRuns("a75_23_16_9263").isEmpty())
    check(PrivacyGuard.collapsedDigitTokenRuns("75_23_x16_9263").isEmpty())
    PrivacyGuard.validateOpaqueIdentifier("probe", "a75_23_16_9263")
    PrivacyGuard.validateOpaqueIdentifier("probe", "75_23_x16_9263")

    // UUIDv4 can collide through adjacent decimal groups or a contiguous decimal window in its tail.
    val collapsedUuid = "99752316-9263-4abc-8def-abcdefabcdef"
    val tailUuid = "aabbccdd-ffff-4abc-8def-a07523169263"
    check(PrivacyGuard.collapsedDigitTokenRuns(collapsedUuid) == listOf("997523169263"))
    check(PrivacyGuard.collapsedDigitTokenRuns(tailUuid).isEmpty())
    for (value in listOf(collapsedUuid, tailUuid)) {
        check(r3Rejected { PrivacyGuard.validateOpaqueIdentifier("probe", value) })
    }
    println("PASS notification round-3 delimited personal identifier guard")
}

internal fun testGenerateSafeOpaqueId() {
    val ids = List(64) { PrivacyGuard.generateSafeOpaqueId() }
    check(ids.toSet().size == ids.size)
    check(ids.all { it.length == 32 && it.all { char -> char in "bcdfghjklmnpqrsv" } })
    for ((eventId, correlationId) in ids.chunked(2)) {
        PrivacySafePayload(eventId, NotificationEventType.CREDENTIAL_ISSUANCE_READY, correlationId, R3_TS)
    }
    println("PASS notification round-4 safe opaque ID generation")
}
