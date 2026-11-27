package bg.openwallet.services.providerregistry

import bg.openwallet.services.catalogue.ApprovalPrincipal
import bg.openwallet.services.catalogue.ApprovalRole
import bg.openwallet.services.catalogue.CatalogueFixture
import bg.openwallet.services.catalogue.DetachedApproval
import bg.openwallet.services.catalogue.FourEyes
import bg.openwallet.services.catalogue.MEMBERSHIP_ISSUER
import bg.openwallet.services.catalogue.ProviderRole
import java.security.interfaces.ECPublicKey

class RegistryFixture {
    val fixture = CatalogueFixture()
    val catalogue = fixture.cache()
    val makerKey = CatalogueFixture.keyPair()
    val checkerKey = CatalogueFixture.keyPair()
    val peer = "spiffe://project.test/catalogue"
    val registry = ProviderRegistry(catalogue, FourEyes("REGISTRAR", listOf(
        ApprovalPrincipal("maker", "REGISTRAR", ApprovalRole.MAKER, makerKey.public as ECPublicKey),
        ApprovalPrincipal("checker", "REGISTRAR", ApprovalRole.CHECKER, checkerKey.public as ECPublicKey),
    )), fixture.clock, fixture.teardown, peer)
    private var commands = 0

    init { registry.refreshPolicy(fixture.envelope()) }

    fun application(role: ProviderRole = ProviderRole.PID_PROVIDER): ProviderApplication =
        ProviderApplication(role.ordinal.toString().padStart(22, 'p'), role,
            if (role == ProviderRole.DEMO_MEMBERSHIP) MEMBERSHIP_ISSUER else "https://provider.bg-open-wallet.test",
            "a".repeat(64))

    fun command(action: RegistryAction, application: ProviderApplication, version: Long) =
        RegistryCommand((++commands).toString().padStart(22, 'c'), action, version, application)

    fun signed(command: RegistryCommand, role: ApprovalRole): DetachedApproval {
        val id = role.name.lowercase()
        val expiry = fixture.clock.instant().plusSeconds(60)
        val key = if (role == ApprovalRole.MAKER) makerKey else checkerKey
        return DetachedApproval(id, expiry, CatalogueFixture.sign(key,
            FourEyes.signingInput("REGISTRAR", role, id, command.digest(), expiry)))
    }

    fun apply(application: ProviderApplication): ProviderEvent {
        val command = command(RegistryAction.APPLY, application, 0)
        return registry.apply(command, signed(command, ApprovalRole.MAKER))
    }

    fun decide(command: RegistryCommand): ProviderEvent =
        registry.decide(command, signed(command, ApprovalRole.MAKER), signed(command, ApprovalRole.CHECKER))

    fun approved(role: ProviderRole): ProviderEvent = application(role).let {
        apply(it)
        decide(command(RegistryAction.APPROVE, it, 1))
    }
}
