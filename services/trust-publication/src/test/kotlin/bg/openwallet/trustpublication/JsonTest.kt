package bg.openwallet.trustpublication

internal fun jcsEdgeCases() {
    // RFC 8785 section 3.2.3 orders raw property names by UTF-16 code units.
    val unordered = """{"\ufb33":7,"\ud83d\ude00":6,"\u20ac":5,"\u00f6":4,"\u0080":3,"1":2,"\r":1}"""
    val expected = """{"\r":1,"1":2,"${'\u0080'}":3,"ö":4,"€":5,"😀":6,"דּ":7}"""
    check(Jcs.encodeRaw(unordered.toByteArray()).contentEquals(expected.toByteArray()))
    check(Jcs.encode(JSON.readTree(unordered)).contentEquals(expected.toByteArray()))

    // RFC 8785 Appendix B covers signed zero, subnormal numbers, rounding and exponential notation.
    val numbers = """[-0.0,4.9e-324,1.7976931348623157E308,9.999999999999999e22,1.0e21,0.0000010]"""
    val canonical = """[0,5e-324,1.7976931348623157e+308,1e+23,1e+21,0.000001]"""
    check(Jcs.encodeRaw(numbers.toByteArray()).contentEquals(canonical.toByteArray()))
    check(Jcs.encodeRaw(canonical.toByteArray()).contentEquals(canonical.toByteArray()))

    for (invalid in listOf("""{"a":1,"a":2}""", """{"\ud800":1}""", """["\udc00"]""", """[1e400]""")) {
        val failure = runCatching { Jcs.encodeRaw(invalid.toByteArray()) }.exceptionOrNull()
        check(failure is TrustRefusal && failure.code == RefusalCode.WRONG_BODY) { "invalid JCS input passed: $invalid" }
    }

    // Strict duplicate-key detection must also reject duplicate keys on direct JSON parsing.
    for (duplicate in listOf("""{"a":1,"a":2}""", """{"outer":{"k":1,"k":2}}""")) {
        check(runCatching { JSON.readTree(duplicate) }.isFailure) { "duplicate JSON key accepted by readTree: $duplicate" }
        val failure = runCatching { parseExactObject(duplicate.toByteArray(), setOf("a", "outer"), emptySet()) }.exceptionOrNull()
        check(failure is TrustRefusal && failure.code == RefusalCode.WRONG_BODY) { "duplicate JSON key accepted by parseExactObject: $duplicate" }
    }
}
