package bg.openwallet.statusservice

import java.time.Instant

fun main() {
    listOf(::signedTwoBitLifecycle, ::unknownAndStale, ::setIsAtomicOnSigningFailure, ::batchIsAtomicOnIssuerFailure)
        .forEach { it(); println("PASS membership status ${it.name}") }
}

private class Case {
    val clock = MutableClock(Instant.parse("2026-08-01T12:00:00Z"))
    val until: Instant = clock.instant().plusSeconds(1800)
    val signer = TestSigner("membership-status-signer")
    val authority = TestAuthority()
    val service = MembershipStatus(clock, until, "run", "list", signer, authority)
    fun allocate(count: Int) = service.allocate(count, until) { it }
}

private fun signedTwoBitLifecycle() {
    val c = Case()
    val references = c.allocate(2)
    check(references.size == 2 && references.distinct().size == 2)
    check(references.all { it.listUri == "https://status.bg-open-wallet.test/membership/run/list" })
    references.forEach { check(c.service.read(it) == StatusCode.VALID) }
    c.service.set(references[0], StatusCode.SUSPENDED)
    c.service.set(references[1], StatusCode.INVALID)
    val publication = c.service.current()
    val compact = CompactJwsCodec(c.signer).verify(publication.compact.bytes(), "statuslist+jwt",
        setOf("iss", "sub", "iat", "exp", "ttl", "status_list"), statusHeader = false)
    check(compact["status_list"]["bits"].asInt() == 2)
    val values = decodeStatusList(2, compact["status_list"]["lst"].asString())
    check(values[references[0].statusIndex] == 2 && values[references[1].statusIndex] == 1)
    c.service.set(references[0], StatusCode.VALID)
    expectRefusal(RefusalCode.INVALID_WIRE) { c.service.set(references[1], StatusCode.VALID) }
}

private fun unknownAndStale() {
    val c = Case()
    expectRefusal(RefusalCode.AUTHORITY_UNAVAILABLE) { c.service.current() }
    val reference = c.allocate(1).single()
    expectRefusal(RefusalCode.INVALID_WIRE) { c.service.read(reference.copy(listUri = "https://status.bg-open-wallet.test/poa/run/list")) }
    expectRefusal(RefusalCode.INVALID_WIRE) { c.service.read(reference.copy(statusIndex = (reference.statusIndex + 1) % 16384)) }
    c.clock.advanceSeconds(900)
    expectRefusal(RefusalCode.AUTHORITY_UNAVAILABLE) { c.service.read(reference) }
    c.service.refresh()
    check(c.service.read(reference) == StatusCode.VALID)
    c.clock.advanceSeconds(900)
    expectRefusal(RefusalCode.TEARDOWN_SEALED) { c.service.refresh() }
    expectRefusal(RefusalCode.INVALID_WIRE) { c.service.read(reference) }
}

private fun setIsAtomicOnSigningFailure() {
    val c = Case()
    val reference = c.allocate(1).single()
    c.authority.available = false
    expectRefusal(RefusalCode.AUTHORITY_UNAVAILABLE) { c.service.set(reference, StatusCode.INVALID) }
    c.authority.available = true
    check(c.service.read(reference) == StatusCode.VALID)
}

private fun batchIsAtomicOnIssuerFailure() {
    val c = Case()
    val references = mutableListOf<StatusReference>()
    check(runCatching {
        c.service.allocate(2, c.until) {
            references += it
            throw IllegalStateException("test issuer failure")
        }
    }.exceptionOrNull()?.message == "test issuer failure")
    expectRefusal(RefusalCode.AUTHORITY_UNAVAILABLE) { c.service.current() }
    references.forEach { expectRefusal(RefusalCode.INVALID_WIRE) { c.service.read(it) } }
}
