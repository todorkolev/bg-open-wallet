package bg.openwallet.services.providerregistry

import bg.openwallet.services.catalogue.ApprovalRole
import bg.openwallet.services.catalogue.CatalogueProviderView
import bg.openwallet.services.catalogue.CatalogueReason
import bg.openwallet.services.catalogue.CatalogueRefusal
import bg.openwallet.services.catalogue.ProviderRole
import bg.openwallet.services.catalogue.ProviderState

fun main() {
    val tests = listOf(::registrationAndProjection, ::staleAndReplay, ::approvalBinding, ::policySeparation, ::keyRollover)
    tests.forEach { it(); println("PASS provider registry ${it.name}") }
}

private fun registrationAndProjection() {
    val f = RegistryFixture()
    val application = f.application()
    f.apply(application)
    val approved = f.decide(f.command(RegistryAction.APPROVE, application, 1))
    val view = CatalogueProviderView("spiffe://project.test/preg", f.fixture.clock, f.catalogue, f.fixture.teardown)
    fun publish() = view.accept("spiffe://project.test/preg", f.registry.catalogueProjection(f.peer, application.providerId))
    publish()
    check(view.read(application.providerId) == approved.projection)
    check(f.decide(f.command(RegistryAction.SUSPEND, application, 2)).projection.state == ProviderState.SUSPENDED)
    publish()
    check((runCatching { view.read(application.providerId) }.exceptionOrNull() as? CatalogueRefusal)?.reason == CatalogueReason.WITHDRAWN)
    check(f.registry.lifecycleEvents(0, 10).map { it.action } == listOf(RegistryAction.APPLY, RegistryAction.APPROVE, RegistryAction.SUSPEND))
    reject(RegistryReason.UNAUTHORISED) { f.registry.catalogueProjection("spiffe://project.test/wrong", application.providerId) }
}

private fun staleAndReplay() {
    val f = RegistryFixture()
    val app = f.application()
    f.apply(app)
    val approve = f.command(RegistryAction.APPROVE, app, 1)
    f.decide(approve)
    reject(RegistryReason.REPLAY) { f.decide(approve) }
    reject(RegistryReason.STALE_VERSION) { f.decide(f.command(RegistryAction.SUSPEND, app, 1)) }
    reject(RegistryReason.ROLE_CONFLICT) { f.decide(f.command(RegistryAction.SUSPEND, app.copy(role = ProviderRole.WRP_REGISTRAR), 2)) }
}

private fun approvalBinding() {
    val f = RegistryFixture()
    val app = f.application()
    f.apply(app)
    val command = f.command(RegistryAction.APPROVE, app, 1)
    val other = f.command(RegistryAction.APPROVE, app, 1)
    val failure = runCatching {
        f.registry.decide(command, f.signed(command, ApprovalRole.MAKER), f.signed(other, ApprovalRole.CHECKER))
    }.exceptionOrNull() as? CatalogueRefusal
    check(failure?.reason == CatalogueReason.APPROVAL_REQUIRED)
    check(f.registry.catalogueProjection(f.peer, app.providerId).state == ProviderState.APPLIED)
}

private fun policySeparation() {
    val f = RegistryFixture()
    val demo = f.application(ProviderRole.DEMO_MEMBERSHIP)
    reject(RegistryReason.UNKNOWN_PROVIDER) { f.registry.catalogueProjection(f.peer, demo.providerId) }
    val registered = f.approved(ProviderRole.DEMO_MEMBERSHIP)
    reject(RegistryReason.NOT_ADMITTED) { f.registry.requireDispatchAuthority(registered) }
    f.fixture.clock.advance(7200)
    val app = f.application()
    val failure = runCatching { f.apply(app) }.exceptionOrNull() as? CatalogueRefusal
    check(failure?.reason == CatalogueReason.EXPIRED)
    reject(RegistryReason.UNKNOWN_PROVIDER) { f.registry.catalogueProjection(f.peer, app.providerId) }
}


private fun keyRollover() {
    val f = RegistryFixture()
    val approved = f.approved(ProviderRole.PID_PROVIDER)
    val application = f.application().copy(publicKeySha256 = "b".repeat(64))
    val successor = f.decide(f.command(RegistryAction.ROLL_KEY, application, 2))
    check(successor.keyDigest == application.publicKeySha256 && successor.projection.version == 3L)
    reject(RegistryReason.STALE_VERSION) { f.registry.requireDispatchAuthority(approved) }
    f.registry.requireDispatchAuthority(successor)
}

private fun reject(reason: RegistryReason, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull() as? RegistryRefusal
    check(failure?.reason == reason) { "Expected $reason, got ${failure?.reason}" }
}
