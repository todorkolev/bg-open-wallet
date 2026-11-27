package bg.openwallet.demostack

import bg.openwallet.apps.operatorportal.JsonObject
import bg.openwallet.apps.operatorportal.OperatorRefusal
import bg.openwallet.services.catalogue.ApprovalPrincipal
import bg.openwallet.services.catalogue.ApprovalRole
import bg.openwallet.services.catalogue.CatalogueCache
import bg.openwallet.services.catalogue.CatalogueRefusal
import bg.openwallet.services.catalogue.DetachedApproval
import bg.openwallet.services.catalogue.FourEyes
import bg.openwallet.services.catalogue.MEMBERSHIP_ISSUER
import bg.openwallet.services.catalogue.ProviderProjection
import bg.openwallet.services.catalogue.ProviderRole
import bg.openwallet.services.catalogue.ProviderState
import bg.openwallet.services.providerregistry.ProviderApplication
import bg.openwallet.services.providerregistry.ProviderRegistry
import bg.openwallet.services.providerregistry.RegistryAction
import bg.openwallet.services.providerregistry.RegistryCommand
import bg.openwallet.services.providerregistry.RegistryRefusal
import bg.openwallet.services.providerregistry.RegistryReason
import tools.jackson.databind.JsonNode
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.Instant
import java.time.ZoneId

private const val providerScope = "demo-provider-registration"

internal class DemoProviderAuthority(private val directory: Path) {
    private val receiver = directory.resolve("provider-registry.json")
    private val maker = keyPair("provider-maker")
    private val checker = keyPair("provider-checker")
    private val approvals = FourEyes(providerScope, listOf(
        ApprovalPrincipal("demo-provider-maker", providerScope, ApprovalRole.MAKER, maker.public as ECPublicKey),
        ApprovalPrincipal("demo-provider-checker", providerScope, ApprovalRole.CHECKER, checker.public as ECPublicKey),
    ))

    fun rows(): List<JsonObject> = receipts().map(::row)

    fun register(reference: String, category: String, version: Long, changeRef: String, approval: CheckedApproval): JsonObject {
        if (version != 0L) throw OperatorRefusal("STALE_VERSION")
        val role = when (category) {
            "DEMO_ISSUER" -> ProviderRole.DEMO_MEMBERSHIP
            "QTSP", "QEAA" -> throw OperatorRefusal("CATEGORY_NOT_ELIGIBLE")
            else -> ProviderRole.valueOf(category)
        }
        val prior = receipts()
        prior.singleOrNull { it.field("command") == changeRef }?.let { return row(it) }
        if (prior.any { it.field("reference") == reference }) throw OperatorRefusal("STALE_VERSION")
        val snapshot = try {
            currentCatalogue()
        } catch (_: IOException) {
            throw OperatorRefusal("BACKEND_UNAVAILABLE", 503)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw OperatorRefusal("BACKEND_UNAVAILABLE", 503)
        }
        // ProviderRegistry is process-local. Restore admitted identities from exact
        // prior command inputs under the live policy before attempting a new write.
        // Receipt timestamps and displayed versions remain those of the original commit.
        val replayClock = ProviderReplayClock()
        val replayCache = CatalogueCache(catalogueVerifier(), clock, 1)
        val authoritative = ProviderRegistry(replayCache, approvals, replayClock, teardown, "spiffe://bgow.demo/svc-catalogue")
        try {
            replayCache.refresh(snapshot)
            prior.forEach { item ->
                replayClock.time = item.instant("occurredAt")
                val application = ProviderApplication(item.field("providerId"), ProviderRole.valueOf(item.field("role")),
                    item.field("endpoint"), item.field("keyDigest"))
                val restored = execute(authoritative, application, item.field("command"), item.instant("approvalExpiresAt"))
                check(restored.version == item["version"].asLong() && restored.state.name == item.field("status"))
            }
            replayClock.time = clock.instant()
            val providerId = b64(hash(canonical(listOf(run, "provider", reference))).copyOf(16))
            val endpoint = if (role == ProviderRole.DEMO_MEMBERSHIP) MEMBERSHIP_ISSUER
                else "https://synthetic-provider.bg-open-wallet.test/registry/${hex(hash(reference.toByteArray()))}"
            val providerKey = if (role == ProviderRole.DEMO_MEMBERSHIP) publicKey("membership-credential-signer") else p256().public
            val application = ProviderApplication(providerId, role, endpoint, digest(providerKey.encoded))
            val projected = execute(authoritative, application, changeRef, approval.expiry)
            val receipt = mapOf("command" to changeRef, "reference" to reference, "category" to category,
                "providerId" to projected.providerId, "role" to projected.role.name, "endpoint" to projected.endpoint,
                "keyDigest" to application.publicKeySha256, "version" to projected.version, "status" to projected.state.name,
                "occurredAt" to replayClock.time.toString(), "approvalExpiresAt" to approval.expiry.toString(),
                "transport" to "NOT_SENT", "publication" to "NOT_PUBLISHED")
            val node = json.readTree(json.writeValueAsBytes(receipt))
            replaceProjection(receiver, json.writeValueAsString(mapOf("run" to run, "receipts" to prior + listOf(node))), durable = true)
            return row(node)
        } catch (_: CatalogueRefusal) {
            throw OperatorRefusal("CATALOGUE_SNAPSHOT_UNAVAILABLE", 503)
        } catch (failure: RegistryRefusal) {
            when (failure.reason) {
                RegistryReason.NOT_ADMITTED -> throw OperatorRefusal("CATEGORY_NOT_ELIGIBLE")
                RegistryReason.ROLE_CONFLICT -> throw OperatorRefusal("ROLE_CONFLICT")
                RegistryReason.STALE_VERSION -> throw OperatorRefusal("STALE_VERSION")
                else -> throw OperatorRefusal("BACKEND_UNAVAILABLE", 503)
            }
        }
    }

    private fun execute(
        registry: ProviderRegistry, application: ProviderApplication, ref: String, expiry: Instant,
    ): ProviderProjection {
        fun command(action: RegistryAction, version: Long) =
            RegistryCommand(b64(hash(canonical(listOf(run, ref, action.name))).copyOf(16)), action, version, application)
        fun proof(command: RegistryCommand, role: ApprovalRole, principal: String, key: KeyPair) =
            DetachedApproval(principal, expiry, sign(key, FourEyes.signingInput(providerScope, role, principal, command.digest(), expiry)))
        val apply = command(RegistryAction.APPLY, 0)
        val applied = registry.apply(apply, proof(apply, ApprovalRole.MAKER, "demo-provider-maker", maker))
        val decide = command(RegistryAction.APPROVE, applied.projection.version)
        return registry.decide(decide, proof(decide, ApprovalRole.MAKER, "demo-provider-maker", maker),
            proof(decide, ApprovalRole.CHECKER, "demo-provider-checker", checker)).projection
    }

    private fun receipts(): List<JsonNode> {
        if (!Files.exists(receiver)) return emptyList()
        val document = json.readTree(Files.readAllBytes(receiver))
        check(document.field("run") == run)
        return document["receipts"].toList()
    }

    private fun row(node: JsonNode): JsonObject = mapOf(
        "reference" to node.field("reference"), "category" to node.field("category"), "version" to node["version"].asLong(),
        "status" to ProviderState.valueOf(node.field("status")).name, "transport" to node.field("transport"),
        "publication" to node.field("publication"),
    )

    private class ProviderReplayClock : Clock() {
        var time: Instant = clock.instant()
        override fun instant() = time
        override fun getZone(): ZoneId = clock.zone
        override fun withZone(zone: ZoneId): Clock = fixed(time, zone)
    }
}
