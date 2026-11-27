package bg.openwallet.adapters.authenticsources

import bg.openwallet.services.catalogue.CatalogueFixture
import bg.openwallet.services.catalogue.CatalogueReason
import bg.openwallet.services.catalogue.CatalogueRefusal

private const val PROFILE = "synthetic-registry-v1"

fun main() {
    val tests = listOf(::useIndependentBinding, ::missing, ::expired, ::unknown, ::conflict, ::rollback)
    tests.forEach { it(); println("PASS ADP-REG catalogue ${it.name}") }
}

private fun useIndependentBinding() {
    val f = CatalogueFixture()
    val policy = CatalogueSourcePolicy(f.cache(), setOf(PROFILE))
    policy.refresh(f.envelope(sourceProfiles = """["$PROFILE","unconfigured_source"]"""))
    check(policy.requireSourceProfile(PROFILE).length == 64)
    refusal(CatalogueReason.UNKNOWN) { policy.requireSourceProfile("unconfigured_source") }
}

private fun missing() {
    val policy = CatalogueSourcePolicy(CatalogueFixture().cache(), setOf(PROFILE))
    refusal(CatalogueReason.MISSING) { policy.requireSourceProfile(PROFILE) }
    refusal(CatalogueReason.MISSING) { policy.refresh(null) }
}

private fun expired() {
    val f = CatalogueFixture()
    val policy = CatalogueSourcePolicy(f.cache(), setOf(PROFILE))
    policy.refresh(f.envelope(until = f.clock.instant().plusSeconds(1)))
    f.clock.advance(1)
    refusal(CatalogueReason.EXPIRED) { policy.requireSourceProfile(PROFILE) }
}

private fun unknown() {
    val f = CatalogueFixture()
    val policy = CatalogueSourcePolicy(f.cache(), setOf(PROFILE))
    refusal(CatalogueReason.UNKNOWN) { policy.refresh(f.envelope(manifestOverlay = "SYNTHETIC_E2E_V1")) }
    refusal(CatalogueReason.UNKNOWN) { policy.requireSourceProfile(PROFILE) }
}

private fun conflict() {
    val f = CatalogueFixture()
    val policy = CatalogueSourcePolicy(f.cache(), setOf(PROFILE))
    policy.refresh(f.envelope())
    refusal(CatalogueReason.CONFLICT) { policy.refresh(f.envelope(sourceProfiles = "[]")) }
    refusal(CatalogueReason.CONFLICT) { policy.requireSourceProfile(PROFILE) }
}

private fun rollback() {
    val f = CatalogueFixture()
    val policy = CatalogueSourcePolicy(f.cache(), setOf(PROFILE))
    val first = f.envelope()
    policy.refresh(first)
    policy.refresh(f.envelope(2, policy.requireSourceProfile(PROFILE)))
    refusal(CatalogueReason.ROLLBACK) { policy.refresh(first) }
    refusal(CatalogueReason.ROLLBACK) { policy.requireSourceProfile(PROFILE) }
}

private fun refusal(expected: CatalogueReason, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull() as? CatalogueRefusal
    check(failure?.reason == expected) { "Expected $expected, got ${failure?.reason}" }
}
