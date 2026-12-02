package bg.openwallet.services.providerregistry

import bg.openwallet.services.catalogue.ApprovalPrincipal
import bg.openwallet.services.catalogue.ApprovalRole
import bg.openwallet.services.catalogue.CatalogueFixture
import bg.openwallet.services.catalogue.CatalogueProviderView
import bg.openwallet.services.catalogue.CatalogueReason
import bg.openwallet.services.catalogue.CatalogueRefusal
import bg.openwallet.services.catalogue.DetachedApproval
import bg.openwallet.services.catalogue.FourEyes
import bg.openwallet.services.catalogue.ProviderRole
import bg.openwallet.services.catalogue.ProviderState
import java.security.KeyPair
import java.security.interfaces.ECPublicKey

fun main() {
    val tests = listOf(::registrationAndProjection, ::staleAndReplay, ::approvalBinding, ::policySeparation, ::keyRollover, ::multiMakerPostApprovalLifecycleAndAuthOrder,
        ::providerRegistryLauncherServes, ::providerRegistryLauncherBoundsConcurrency, ::providerRegistryLauncherRefreshDeadline,
        ::providerRegistryLauncherAdmission, ::providerRegistryLauncherConfigFailsClosed)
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

private fun multiMakerPostApprovalLifecycleAndAuthOrder() {
    val base = CatalogueFixture()
    val catalogue = base.cache()
    val maker1Key = CatalogueFixture.keyPair()
    val maker2Key = CatalogueFixture.keyPair()
    val checkerKey = CatalogueFixture.keyPair()
    val peer = "spiffe://project.test/catalogue"
    val registry = ProviderRegistry(catalogue, FourEyes("REGISTRAR", listOf(
        ApprovalPrincipal("maker1", "REGISTRAR", ApprovalRole.MAKER, maker1Key.public as ECPublicKey),
        ApprovalPrincipal("maker2", "REGISTRAR", ApprovalRole.MAKER, maker2Key.public as ECPublicKey),
        ApprovalPrincipal("checker", "REGISTRAR", ApprovalRole.CHECKER, checkerKey.public as ECPublicKey),
    )), base.clock, base.teardown, peer)
    registry.refreshPolicy(base.envelope())

    var seq = 0
    fun cmd(action: RegistryAction, app: ProviderApplication, version: Long) =
        RegistryCommand((++seq).toString().padStart(22, 'm'), action, version, app)

    fun sign(command: RegistryCommand, role: ApprovalRole, id: String, key: KeyPair): DetachedApproval {
        val expiry = base.clock.instant().plusSeconds(60)
        return DetachedApproval(id, expiry, CatalogueFixture.sign(key,
            FourEyes.signingInput("REGISTRAR", role, id, command.digest(), expiry)))
    }

    val app = ProviderApplication("1".padStart(22, 'p'), ProviderRole.PID_PROVIDER, "https://provider.bg-open-wallet.test", "a".repeat(64))

    // Unauthenticated decide() on an unknown provider must fail approval verification before state lookup.
    val unknownCmd = cmd(RegistryAction.SUSPEND, app, 1)
    val badMaker = DetachedApproval("maker1", base.clock.instant().plusSeconds(60), ByteArray(64))
    val preAuthFailure = runCatching {
        registry.decide(unknownCmd, badMaker, sign(unknownCmd, ApprovalRole.CHECKER, "checker", checkerKey))
    }.exceptionOrNull() as? CatalogueRefusal
    check(preAuthFailure?.reason == CatalogueReason.APPROVAL_REQUIRED) { "expected APPROVAL_REQUIRED, got $preAuthFailure" }

    // maker1 applies; maker2 cannot APPROVE maker1's application.
    val applyCmd = cmd(RegistryAction.APPLY, app, 0)
    registry.apply(applyCmd, sign(applyCmd, ApprovalRole.MAKER, "maker1", maker1Key))
    val wrongMakerApprove = cmd(RegistryAction.APPROVE, app, 1)
    reject(RegistryReason.UNAUTHORISED) {
        registry.decide(
            wrongMakerApprove,
            sign(wrongMakerApprove, ApprovalRole.MAKER, "maker2", maker2Key),
            sign(wrongMakerApprove, ApprovalRole.CHECKER, "checker", checkerKey),
        )
    }

    // maker1 + checker approve.
    val approveCmd = cmd(RegistryAction.APPROVE, app, 1)
    check(registry.decide(
        approveCmd,
        sign(approveCmd, ApprovalRole.MAKER, "maker1", maker1Key),
        sign(approveCmd, ApprovalRole.CHECKER, "checker", checkerKey),
    ).projection.state == ProviderState.REGISTERED)

    // Any authorized maker (maker2) + distinct checker can execute SUSPEND, RESUME, ROLL_KEY, and WITHDRAW.
    val suspendCmd = cmd(RegistryAction.SUSPEND, app, 2)
    check(registry.decide(
        suspendCmd,
        sign(suspendCmd, ApprovalRole.MAKER, "maker2", maker2Key),
        sign(suspendCmd, ApprovalRole.CHECKER, "checker", checkerKey),
    ).projection.state == ProviderState.SUSPENDED)

    val resumeCmd = cmd(RegistryAction.RESUME, app, 3)
    check(registry.decide(
        resumeCmd,
        sign(resumeCmd, ApprovalRole.MAKER, "maker2", maker2Key),
        sign(resumeCmd, ApprovalRole.CHECKER, "checker", checkerKey),
    ).projection.state == ProviderState.REGISTERED)

    val rolledApp = app.copy(publicKeySha256 = "b".repeat(64))
    val rollCmd = cmd(RegistryAction.ROLL_KEY, rolledApp, 4)
    check(registry.decide(
        rollCmd,
        sign(rollCmd, ApprovalRole.MAKER, "maker2", maker2Key),
        sign(rollCmd, ApprovalRole.CHECKER, "checker", checkerKey),
    ).keyDigest == rolledApp.publicKeySha256)

    val withdrawCmd = cmd(RegistryAction.WITHDRAW, rolledApp, 5)
    check(registry.decide(
        withdrawCmd,
        sign(withdrawCmd, ApprovalRole.MAKER, "maker2", maker2Key),
        sign(withdrawCmd, ApprovalRole.CHECKER, "checker", checkerKey),
    ).projection.state == ProviderState.WITHDRAWN)
}

private fun reject(reason: RegistryReason, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull() as? RegistryRefusal
    check(failure?.reason == reason) { "Expected $reason, got ${failure?.reason}" }
}
