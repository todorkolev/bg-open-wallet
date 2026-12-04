package bg.openwallet.demostack

import bg.openwallet.adapters.rpaccessca.AccessCertificateReference
import bg.openwallet.adapters.rpaccessca.AccessPurpose
import bg.openwallet.adapters.rpaccessca.AccessSelection
import bg.openwallet.adapters.rpaccessca.CaKeyBroker
import bg.openwallet.adapters.rpaccessca.IssueRequest
import bg.openwallet.adapters.rpaccessca.OnlineLeafKeyBinding
import bg.openwallet.adapters.rpaccessca.ReaderAuthLeafKeyBinding
import bg.openwallet.adapters.rpaccessca.RpBinding
import bg.openwallet.adapters.rpaccessca.RunHorizon
import bg.openwallet.adapters.rpaccessca.SyntheticRpAccessCa
import bg.openwallet.rpreg.AccessArtifact
import bg.openwallet.rpreg.CanonicalRpProfile
import bg.openwallet.rpreg.RunContext
import tools.jackson.databind.JsonNode
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.time.Instant
import java.time.temporal.ChronoUnit

internal const val rpProjectionKey = "rp-projection-signer"
internal val rpProfiles = AccessSelection.entries.map(AccessSelection::profileId)

internal fun rpMaterial(out: Path) {
    val horizon = ensureDemoRunHorizon(out, run)
    val runStart = horizon.runStart
    val runEnd = horizon.plannedTeardown
    var verifierStore: KeyStore? = null
    for (selection in AccessSelection.entries) {
        val profile = CanonicalRpProfile.load(selection.profileId)
        val caKey = p256()
        val ca = SyntheticRpAccessCa(RunHorizon(profile.profileId, run, runStart, runEnd, selection),
            object : CaKeyBroker {
                override val keyVersionId = kid("rp-access-ca", caKey.public)
                override fun publicKeySpki() = caKey.public.encoded
                override fun signCertificateOrCrl(tbsDer: ByteArray) = sign(caKey, tbsDer, der = true)
            }, { maxOf(clock.instant(), runStart).truncatedTo(ChronoUnit.SECONDS) })
        val crl = ca.publishedCrl()
        val root = ca.rootCertificate.der()
        val records = profile.records.map { record ->
            val leaf = p256()
            val binding = RpBinding(record.rpId, record.serviceId, record.serviceInstanceId, record.intendedUse, record.policyVersion,
                digest(canonical(mapOf("domain" to profile.allowedAttributesDigestDomain, "allowed_attributes" to record.allowedAttributes.sorted()))))
            val actor = selection.actor(record.useCaseId)
            val purpose = if (actor == null) AccessPurpose.PROXIMITY_READER_AUTH else AccessPurpose.ONLINE_OPENID4VP
            val leafKey = if (actor == null) ReaderAuthLeafKeyBinding("reader-device-local:demo-age-check", leaf.public.encoded)
                else OnlineLeafKeyBinding(kid(actor.keyId, leaf.public), leaf.public.encoded, actor)
            val issued = ca.issue(IssueRequest("demo-rp-${record.useCaseId}", profile.profileId, run, binding, purpose, leafKey,
                runStart, runEnd, actor?.domain ?: "egov-login.rp.bg-open-wallet.test"))
            if (record.useCaseId == "RP-SYN-EGOV-LOGIN") {
                verifierStore = verifierKeyStore(leaf, issued.der(), root)
                val rootKey = CertificateFactory.getInstance("X.509").generateCertificate(root.inputStream()).publicKey
                Files.write(out.resolve("rp-root.pub"), rootKey.encoded)
            }
            val ref = issued.reference
            mapOf("useCaseId" to record.useCaseId, "leaf" to b64(issued.der()), "reference" to mapOf(
                "profileId" to ref.profileId, "runId" to ref.runId, "leafDerSha256" to ref.leafDerSha256,
                "leafSpkiSha256" to ref.leafSpkiSha256, "leafKeyId" to ref.leafKeyId, "issuerKeyId" to ref.issuerKeyId,
                "serialHex" to ref.serialHex, "subjectCn" to ref.subjectCn, "notBefore" to ref.notBefore.toString(),
                "notAfter" to ref.notAfter.toString(), "crlDistributionPoint" to ref.crlDistributionPoint,
                "purpose" to ref.purpose.name, "binding" to ref.binding,
            ))
        }
        replaceProjection(out.resolve("rp-${profile.profileId}.json"), json.writeValueAsString(mapOf(
            "run" to run, "start" to runStart.toString(), "end" to runEnd.toString(),
            "root" to b64(root), "crl" to b64(crl.der()), "thisUpdate" to crl.thisUpdate.toString(),
            "nextUpdate" to crl.nextUpdate.toString(), "records" to records,
        )))
    }
    listOf(rpProjectionKey, "rp-lookup", "audit-dsse-signer")
        .forEach { writeKey(out, it) }
    Files.newOutputStream(out.resolve("rp-access.p12")).use { checkNotNull(verifierStore).store(it, charArrayOf()) }
}

private fun verifierKeyStore(leaf: KeyPair, der: ByteArray, root: ByteArray): KeyStore =
    KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        val factory = CertificateFactory.getInstance("X.509")
        setKeyEntry("rp-access", leaf.private, charArrayOf(),
            arrayOf(der, root).map { factory.generateCertificate(it.inputStream()) }.toTypedArray())
    }

internal fun JsonNode.field(name: String): String = checkNotNull(get(name)?.takeIf { it.isString }?.asString())
internal fun JsonNode.bytes(name: String): ByteArray = java.util.Base64.getUrlDecoder().decode(field(name))
internal fun JsonNode.instant(name: String): Instant = Instant.parse(field(name))

internal fun rpArtifacts(profile: CanonicalRpProfile): Pair<RunContext, List<AccessArtifact>> {
    val doc = json.readTree(Files.readAllBytes(material.resolve("rp-${profile.profileId}.json")))
    check(doc.field("run") == run)
    val root = doc.bytes("root")
    val crl = doc.bytes("crl")
    val artifacts = doc["records"].toList().map { row ->
        val ref = row["reference"]
        val binding = ref["binding"]
        val reference = AccessCertificateReference(
            ref.field("profileId"), ref.field("runId"), ref.field("leafDerSha256"), ref.field("leafSpkiSha256"),
            ref.field("leafKeyId"), ref.field("issuerKeyId"), ref.field("serialHex"), ref.field("subjectCn"),
            ref.instant("notBefore"), ref.instant("notAfter"), ref.field("crlDistributionPoint"), AccessPurpose.valueOf(ref.field("purpose")),
            RpBinding(binding.field("rpId"), binding.field("serviceId"), binding.field("serviceInstanceId"), binding.field("intendedUse"),
                binding.field("policyVersion"), binding.field("allowedAttributesSha256")),
        )
        AccessArtifact(row.field("useCaseId"), row.bytes("leaf"), root, crl, reference, digest(crl),
            doc.instant("thisUpdate"), doc.instant("nextUpdate"), "VALID")
    }
    return RunContext(profile.profileId, run, doc.instant("start"), doc.instant("end")) to artifacts
}
