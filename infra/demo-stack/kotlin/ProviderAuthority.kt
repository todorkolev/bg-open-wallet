package bg.openwallet.demostack

import bg.openwallet.apps.operatorportal.JsonObject
import bg.openwallet.apps.operatorportal.OperatorRefusal
import bg.openwallet.apps.operatorportal.decodeBase64Url
import bg.openwallet.apps.operatorportal.jsonInteger
import bg.openwallet.apps.operatorportal.parseJson
import bg.openwallet.services.catalogue.ApprovalPrincipal
import bg.openwallet.services.catalogue.ApprovalRole
import bg.openwallet.services.catalogue.CatalogueCache
import bg.openwallet.services.catalogue.CatalogueRefusal
import bg.openwallet.services.catalogue.CatalogueReason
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
import java.time.Clock
import java.time.Instant
import java.time.ZoneId

private const val providerScope = "demo-provider-registration"

internal class DemoProviderAuthority(private val directory: Path, pins: OperatorApprovalPins) {
    private val receiver = directory.resolve("provider-registry.json")
    private val approvals = FourEyes(providerScope, ApprovalRole.entries.map { role ->
        val subject = pins.registrar(role.name)
        ApprovalPrincipal(subject, providerScope, role, pins.key(subject))
    })

    private data class Registration(
        val apply: RegistryCommand,
        val approve: RegistryCommand,
        val applyProof: DetachedApproval,
        val maker: DetachedApproval,
        val checker: DetachedApproval,
    ) {
        fun execute(registry: ProviderRegistry): ProviderProjection {
            registry.apply(apply, applyProof)
            return registry.decide(approve, maker, checker).projection
        }
    }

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
                val restored = registration(decodeReceipt(item), item.field("reference"),
                    ProviderRole.valueOf(item.field("role"))).execute(authoritative)
                check(restored.version == item["version"].asLong() && restored.state.name == item.field("status"))
            }
            replayClock.time = clock.instant()
            val evidence = RegistrationEvidence(approval.registryCommands, approval.maker, approval.makerExpiry, approval.registryMaker,
                approval.checker, approval.checkerExpiry, approval.registryChecker)
            val registration = registration(evidence, reference, role)
            val projected = registration.execute(authoritative)
            val receipt = mapOf("command" to changeRef, "reference" to reference, "category" to category,
                "providerId" to projected.providerId, "role" to projected.role.name, "endpoint" to projected.endpoint,
                "keyDigest" to registration.approve.application.publicKeySha256, "version" to projected.version, "status" to projected.state.name,
                "occurredAt" to replayClock.time.toString(), "registryCommands" to evidence.commands,
                "maker" to evidence.maker, "makerExpires" to evidence.makerExpiry.toString(), "makerProofs" to evidence.makerProofs,
                "checker" to evidence.checker, "checkerExpires" to evidence.checkerExpiry.toString(), "checkerProofs" to evidence.checkerProofs,
                "transport" to "NOT_SENT", "publication" to "NOT_PUBLISHED")
            val node = json.readTree(json.writeValueAsBytes(receipt))
            replaceProjection(receiver, json.writeValueAsString(mapOf("run" to run, "receipts" to prior + listOf(node))), durable = true)
            return row(node)
        } catch (failure: CatalogueRefusal) {
            if (failure.reason == CatalogueReason.APPROVAL_REQUIRED) throw OperatorRefusal("INVALID_APPROVAL")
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

    private data class RegistrationEvidence(
        val commands: List<JsonObject>,
        val maker: String, val makerExpiry: Instant, val makerProofs: List<String>,
        val checker: String, val checkerExpiry: Instant, val checkerProofs: List<String>,
    )

    private fun decodeReceipt(item: JsonNode): RegistrationEvidence =
        RegistrationEvidence(
            item["registryCommands"].toList().map { parseJson(json.writeValueAsBytes(it)) },
            item.field("maker"), item.instant("makerExpires"), item["makerProofs"].toList().map { it.asString() },
            item.field("checker"), item.instant("checkerExpires"), item["checkerProofs"].toList().map { it.asString() },
        )

    private fun registration(evidence: RegistrationEvidence, reference: String, role: ProviderRole): Registration =
        runCatching {
            require(evidence.commands.size == 2 && evidence.makerProofs.size == 2 && evidence.checkerProofs.size == 1)
            val providerId = b64(hash(canonical(listOf(run, "provider", reference))).copyOf(16))
            val endpoint = if (role == ProviderRole.DEMO_MEMBERSHIP) MEMBERSHIP_ISSUER
                else "https://synthetic-provider.bg-open-wallet.test/registry/${digest(reference.toByteArray())}"
            val commands = evidence.commands.mapIndexed { index, input ->
                val action = if (index == 0) RegistryAction.APPLY else RegistryAction.APPROVE
                require(input.keys == setOf("command_id", "action", "expected_version", "provider_id", "role", "endpoint", "public_key_sha256"))
                require(input["action"] == action.name && jsonInteger(input["expected_version"]) == index.toLong() &&
                    input["provider_id"] == providerId && input["role"] == role.name && input["endpoint"] == endpoint)
                val keyDigest = input["public_key_sha256"] as String
                if (role == ProviderRole.DEMO_MEMBERSHIP) require(keyDigest == digest(publicKey("membership-credential-signer").encoded))
                RegistryCommand(input["command_id"] as String, action, index.toLong(), ProviderApplication(providerId, role, endpoint, keyDigest))
            }
            require(commands[0].commandId != commands[1].commandId && commands[0].application == commands[1].application)
            fun signature(compact: String) = decodeBase64Url(compact).also { require(it.size == 64) }
            Registration(commands[0], commands[1],
                DetachedApproval(evidence.maker, evidence.makerExpiry, signature(evidence.makerProofs[0])),
                DetachedApproval(evidence.maker, evidence.makerExpiry, signature(evidence.makerProofs[1])),
                DetachedApproval(evidence.checker, evidence.checkerExpiry, signature(evidence.checkerProofs.single())),
            )
        }.getOrElse { throw OperatorRefusal("INVALID_APPROVAL") }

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
