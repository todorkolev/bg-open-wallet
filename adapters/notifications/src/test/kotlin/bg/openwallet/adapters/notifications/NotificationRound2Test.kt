package bg.openwallet.adapters.notifications

private const val R2_TS = 1763203200L

private fun r2Rejected(block: () -> Unit): Boolean =
    try {
        block()
        false
    } catch (_: PrivacyPolicyViolationException) {
        true
    }

private fun r2LnchCheckDigit(firstNine: String): Int {
    val weights = intArrayOf(21, 19, 17, 13, 11, 9, 7, 3, 1)
    return weights.indices.sumOf { weights[it] * (firstNine[it] - '0') } % 10
}

/** A-M6: all-digit opaque IDs, LNCh checksum and sliding-window scanning. */
internal fun notificationRound2Tests() {
    // All-digit opaque identifiers (phone numbers such as 0888123456) are never opaque.
    for (value in listOf("0888123456", "00000000", "359888123456", "12345678901234")) {
        check(r2Rejected { PrivacySafePayload("evt_r2_0001", NotificationEventType.CREDENTIAL_ISSUANCE_READY, value, R2_TS) }) {
            "all-digit correlation id accepted: $value"
        }
        check(r2Rejected { PrivacySafePayload(value, NotificationEventType.CREDENTIAL_ISSUANCE_READY, "corr_r2_0001", R2_TS) }) {
            "all-digit event id accepted: $value"
        }
    }

    // LNCh: weights 21,19,17,13,11,9,7,3,1 mod 10; 0000000000 is not an LNCh.
    val lnchs = listOf("100000000", "123456789", "987654321", "400012345").map { it + r2LnchCheckDigit(it) }
    for (lnch in lnchs) {
        check(PrivacyGuard.isValidBulgarianLnch(lnch)) { "LNCh must validate: $lnch" }
        check(r2Rejected { PrivacyGuard.assertNoPiiPatterns("probe", "corr_${lnch}_x") }) { "embedded LNCh accepted: $lnch" }
        val wrong = lnch.substring(0, 9) + ((lnch[9] - '0' + 1) % 10)
        check(!PrivacyGuard.isValidBulgarianLnch(wrong)) { "wrong LNCh check digit validated: $wrong" }
    }
    check(PrivacyGuard.isValidBulgarianLnch("1234567893")) { "known LNCh vector" }
    check(!PrivacyGuard.isValidBulgarianLnch("0000000000")) { "all-zero LNCh must not validate" }
    check(!PrivacyGuard.isValidBulgarianLnch("123456789")) { "9 digits is not an LNCh" }
    check(!PrivacyGuard.isValidBulgarianLnch("12345678a2")) { "non-digit LNCh" }

    // Sliding windows: an EGN or LNCh embedded in a longer digit run is still found.
    val egn = "8506151239"
    for (wrapped in listOf("tok_7${egn}", "tok_${egn}4", "tok_31${egn}55", "x${egn}${egn}y")) {
        check(r2Rejected { PrivacyGuard.assertNoPiiPatterns("probe", wrapped) }) { "EGN in longer run accepted: $wrapped" }
    }
    check(r2Rejected { PrivacyGuard.assertNoPiiPatterns("probe", "ref_9${lnchs[1]}0") }) { "LNCh in longer run accepted" }
    // A run with no EGN/LNCh window is still allowed inside an otherwise opaque token.
    val clean = "corr_1234567890"
    check(!r2Rejected { PrivacyGuard.assertNoPiiPatterns("probe", clean) }) { "non-identifier run rejected" }
    PrivacySafePayload("evt_r2_ok01", NotificationEventType.BATCH_REPLENISHMENT_DUE, "c_9f3a2b7e44d1", R2_TS)
    println("PASS notifications::r2-am6-all-digit-lnch-sliding-window")
}
