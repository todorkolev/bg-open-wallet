package bg.openwallet.integration.attestation

import bg.openwallet.attestationprovider.*
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Date

internal fun attestEcKey(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
    initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
}.generateKeyPair()

internal data class MdocCerts(
    val material: DocumentSignerMaterial,
    val signer: X509Certificate,
    val teardown: Instant,
    val activation: Instant,
)

internal data class TlsCerts(val material: TlsServerMaterial, val root: X509Certificate)

internal fun mdocCerts(now: Instant, runId: String, trustProjectionKey: KeyPair = attestEcKey()): MdocCerts {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val activation = now.minusSeconds(5 * 3600 + 37)
    val teardown = now.plusSeconds(10L * 86400)
    val iacaKey = attestEcKey()
    val signerKey = attestEcKey()
    val iacaName = X500Name("CN=BGOW Synthetic PoA IACA")
    val signerName = X500Name("CN=BGOW Synthetic PoA Document Signer")
    val extensions = JcaX509ExtensionUtils()
    val iacaBuilder = JcaX509v3CertificateBuilder(
        iacaName, BigInteger.ONE, Date.from(activation.minusSeconds(3600)),
        Date.from(activation.plusSeconds(31L * 86400)), iacaName, iacaKey.public,
    ).apply {
        addExtension(Extension.basicConstraints, true, BasicConstraints(0))
        addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
        addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(iacaKey.public))
    }
    val iaca = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        iacaBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)),
    )
    val signerBuilder = JcaX509v3CertificateBuilder(
        iacaName, BigInteger.TWO, Date.from(activation.minusSeconds(1800)),
        Date.from(activation.plusSeconds(20L * 86400)), signerName, signerKey.public,
    ).apply {
        addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
        addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(signerKey.public))
        addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(iaca))
    }
    val signer = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        signerBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)),
    )
    val crlBuilder = X509v2CRLBuilder(iacaName, Date.from(now.minusSeconds(60))).apply {
        setNextUpdate(Date.from(now.plusSeconds(23 * 3600)))
        addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(iaca))
    }
    val crl = CertificateFactory.getInstance("X.509").generateCRL(
        crlBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private))
            .encoded.inputStream(),
    ) as X509CRL
    val keyVersionId = deriveKeyVersionId(CanonicalAttestationProfile.signerLogicalKeyId, signerKey.public)
    val keyHistory = JSON.createObjectNode()
        .put("activation_sequence", 1)
        .set("artifact_ids", JSON.createArrayNode().add("CREDENTIAL_PROOF_OF_AGE_MDOC_ISSUER_AUTH"))
        .put("algorithm", "ES256")
        .put("certificate_der_sha256", sha256Hex(signer.encoded))
        .put("key_version_id", keyVersionId)
        .put("logical_key_id", CanonicalAttestationProfile.signerLogicalKeyId)
        .put("purpose", "PROOF_OF_AGE_MDOC_ISSUER_AUTH")
        .set("public_jwk", PublicJwk.fromKey(signerKey.public).node())
        .put("signing_not_after", teardown.toString())
        .put("signing_not_before", activation.toString())
        .put("spki_sha256", sha256Hex(signerKey.public.encoded))
        .put("state", "CURRENT")
        .put("valid_from", signer.notBefore.toInstant().toString())
        .put("valid_until", signer.notAfter.toInstant().toString())
    check(keyHistory.propertyNames().toSet() == CanonicalAttestationProfile.keyHistoryFields)
    val projectionPayload = JSON.createObjectNode()
        .put("bootstrap_digest", "0".repeat(64))
        .put("final_teardown_publication", "NONE")
        .set("key_history", JSON.createArrayNode().add(keyHistory))
        .put("profile_id", CanonicalAttestationProfile.profileId)
        .put("run_id", runId)
        .put("schema_version", 1)
        .set("trust_domains", JSON.createArrayNode())
    val claims = JSON.createObjectNode()
        .put("expires_at", teardown.toString())
        .put("issued_at", now.toString())
        .set("payload", projectionPayload)
        .put("payload_digest", sha256Hex(Jcs.encode(projectionPayload)))
        .put("previous_digest", "0".repeat(64))
        .put("profile_id", CanonicalAttestationProfile.profileId)
        .put("run_id", runId)
        .put("sequence", 1)
    val projection = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256")
            .put("kid", deriveKeyVersionId(CanonicalAttestationProfile.trustProjectionKeyId, trustProjectionKey.public))
            .put("typ", CanonicalAttestationProfile.trustProjectionType),
        claims,
        trustProjectionKey,
    )
    val material = DocumentSignerMaterial(
        keyVersionId, teardown, signerKey, signer.encoded, iaca.encoded, crl.encoded,
        projection, trustProjectionKey.public, runId,
    )
    return MdocCerts(material, signer, teardown, activation)
}

// The JDK TLS verifier checks transport validity against the real system date,
// not the fixed application clock, so these bounds are fixed and not derived from it.
private val tlsNotBefore: Instant = Instant.parse("2026-01-01T00:00:00Z")
private val tlsNotAfter: Instant = Instant.parse("2036-01-01T00:00:00Z")

internal fun tlsCerts(now: Instant): TlsCerts {
    check(!now.isBefore(tlsNotBefore) && now.isBefore(tlsNotAfter)) { "transport validity must cover $now" }
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val rootKey = attestEcKey()
    val edgeKey = attestEcKey()
    val rootName = X500Name("CN=BGOW Synthetic Transport Root")
    val edgeName = X500Name("CN=BGOW Synthetic Run Edge")
    val extensions = JcaX509ExtensionUtils()
    val root = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            rootName, BigInteger.valueOf(301), Date.from(tlsNotBefore),
            Date.from(tlsNotAfter), rootName, rootKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(0))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rootKey.private)),
    )
    val edge = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            rootName, BigInteger.valueOf(302), Date.from(tlsNotBefore),
            Date.from(tlsNotAfter), edgeName, edgeKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth))
            addExtension(Extension.subjectAlternativeName, false,
                GeneralNames(GeneralName(GeneralName.dNSName, "attest.bg-open-wallet.test")))
            addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(edgeKey.public))
            addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(root))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rootKey.private)),
    )
    return TlsCerts(TlsServerMaterial(edgeKey, listOf(edge.encoded, root.encoded)), root)
}

private val P256_ORDER = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
private val P256_HALF_ORDER = P256_ORDER.shiftRight(1)

internal fun detachedSignature(key: KeyPair, digest: String): ExactBytes {
    val signer = Signature.getInstance("SHA256withECDSAinP1363Format")
    signer.initSign(key.private)
    signer.update(digest.toByteArray(StandardCharsets.US_ASCII))
    val raw = signer.sign()
    val s = BigInteger(1, raw.copyOfRange(32, 64))
    if (s > P256_HALF_ORDER) {
        val low = P256_ORDER.subtract(s).toByteArray()
        val fixed = ByteArray(32)
        val srcOffset = (low.size - 32).coerceAtLeast(0)
        val length = low.size.coerceAtMost(32)
        System.arraycopy(low, srcOffset, fixed, 32 - length, length)
        System.arraycopy(fixed, 0, raw, 32, 32)
    }
    return ExactBytes(raw)
}

internal class StatusCounterpart(
    private val key: KeyPair,
    private val now: () -> Instant,
) : StatusLifecycleCounterpart {
    var allocations = 0
    var associationPrepares = 0
    var associationCommits = 0
    var retirementCommits = 0
    var crashAfterAllocation = false
    var refuseAssociationCommit = false
    var corruptAssociationEvidence = false
    var corruptRetirementEvidence = false
    var allocationSawDurableIntent = false
    var allocationIntentProbe: ((String) -> Boolean)? = null
    val retired = mutableListOf<RetirementCommand>()
    private val allocated = linkedMapOf<String, List<StatusReference>>()

    override fun resolveWiaStatus(runId: String, wiaDigest: String): UpstreamStatus {
        check(wiaDigest.matches(Regex("[0-9a-f]{64}")))
        return UpstreamStatus("https://status.bg-open-wallet.test/wia/v1/$runId/list-1", 7,
            now().plusSeconds(41L * 86400))
    }

    override fun allocate(runId: String, associationId: String, count: Int, validUntil: Instant): List<StatusReference> {
        allocationSawDurableIntent = allocationIntentProbe?.invoke(associationId) == true
        allocated[associationId]?.let { return it.map(StatusReference::copy) }
        allocations += 1
        val result = (0 until count).map { ordinal ->
            StatusReference(ordinal, "https://status.bg-open-wallet.test/poa/v1/$runId/list-$allocations",
                allocations * 100 + ordinal, validUntil)
        }
        allocated[associationId] = result
        if (crashAfterAllocation) {
            crashAfterAllocation = false
            throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        }
        return result.map(StatusReference::copy)
    }

    override fun prepareAssociation(association: StatusAssociation, prior: RetirementCommand?): String {
        associationPrepares += 1
        return if (prior == null) "NONE" else "retirement-receipt-${prior.generationId}"
    }

    override fun commitAssociation(
        association: StatusAssociation,
        prior: RetirementCommand?,
        preparedRetirementReceipt: String,
    ): StatusCommitEvidence {
        associationCommits += 1
        if (refuseAssociationCommit) throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        val digest = statusCommitDigest(associationDigest(association), preparedRetirementReceipt)
        val signature = detachedSignature(key, digest).let { if (corruptAssociationEvidence) corrupt(it) else it }
        return StatusCommitEvidence(digest, now(), signature, preparedRetirementReceipt)
    }

    override fun retire(command: RetirementCommand): RetirementEvidence {
        retirementCommits += 1
        retired += command.copy(references = command.references.toList())
        val digest = retirementDigest(command)
        val signature = detachedSignature(key, digest).let { if (corruptRetirementEvidence) corrupt(it) else it }
        return RetirementEvidence(digest, now(), signature)
    }

    private fun corrupt(value: ExactBytes): ExactBytes = value.bytes().also {
        it[0] = (it[0].toInt() xor 1).toByte()
    }.let(::ExactBytes)
}

internal class TerminalizerCounterpart(
    private val pidKey: KeyPair,
    private val walletKey: KeyPair,
    private val now: () -> Instant,
) : EpochTerminalizer {
    var pidCommands = 0
    var walletCommands = 0
    var corruptEvidence = false

    override fun terminalizePid(command: EpochTerminalizationCommand): EpochTerminalizationEvidence {
        pidCommands += 1
        return evidence(command, pidKey)
    }

    override fun invalidateWalletAttestations(command: EpochTerminalizationCommand): EpochTerminalizationEvidence {
        walletCommands += 1
        return evidence(command, walletKey)
    }

    private fun evidence(command: EpochTerminalizationCommand, key: KeyPair): EpochTerminalizationEvidence {
        val digest = terminalizationDigest(command)
        val signature = detachedSignature(key, digest).let { value ->
            if (!corruptEvidence) value else value.bytes().also { it[0] = (it[0].toInt() xor 1).toByte() }.let(::ExactBytes)
        }
        return EpochTerminalizationEvidence(digest, now(), signature)
    }
}

private fun associationDigest(value: StatusAssociation): String {
    val refs = JSON.createArrayNode()
    value.references.forEach { refs.add(JSON.createObjectNode().put("credential_ordinal", it.ordinal)
        .put("credential_valid_until", it.validUntil.epochSecond).put("list_uri", it.uri).put("status_index", it.index)) }
    return sha256Hex(Jcs.encode(JSON.createObjectNode().put("association_id", value.associationId)
        .put("created_at", value.createdAt.epochSecond).put("expires_at", value.expiresAt.epochSecond)
        .put("wia_status_exp", value.wia.expiresAt.epochSecond).put("wia_status_index", value.wia.index)
        .put("wia_status_uri", value.wia.uri).put("ka_status_exp", value.ka.expiresAt.epochSecond)
        .put("ka_status_index", value.ka.index).put("ka_status_uri", value.ka.uri)
        .put("profile_id", value.profileId).put("run_id", value.runId).set("proof_of_age_status_references", refs)))
}

private fun statusCommitDigest(associationDigest: String, receipt: String): String = sha256Hex(Jcs.encode(
    JSON.createObjectNode().put("association_sha256", associationDigest).put("retirement_authorization_receipt", receipt),
))

private fun retirementDigest(command: RetirementCommand): String {
    val refs = JSON.createArrayNode()
    command.references.forEach { refs.add(JSON.createObjectNode().put("credential_ordinal", it.ordinal)
        .put("list_uri", it.uri).put("status_index", it.index)) }
    return sha256Hex(Jcs.encode(JSON.createObjectNode().put("generation_id", command.generationId)
        .put("profile_id", CanonicalAttestationProfile.profileId).put("run_id", command.runId)
        .set("ordered_30_status_references", refs).put("target_status", "INVALID")))
}

private fun terminalizationDigest(command: EpochTerminalizationCommand): String = sha256Hex(Jcs.encode(
    JSON.createObjectNode().put("access_token_jti", command.accessTokenJti).put("epoch_id", command.epochId)
        .put("grant_jti", command.grantJti).put("ka_sha256", command.kaDigest).put("profile_id", command.profileId)
        .put("run_id", command.runId).put("wia_sha256", command.wiaDigest),
))

internal fun deleteTree(path: Path) {
    if (!Files.exists(path)) return
    Files.walk(path).use { stream -> stream.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
}
